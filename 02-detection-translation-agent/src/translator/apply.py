"""Write a validated candidate into a project 01 folder: the rule, its cases, replay and budget entries.

``write_candidate`` is used twice: by the harness on a temporary copy of the repository, and by
``apply_to_project`` on the real project 01 folder once the harness passed. It never runs git.

The replay entry follows decision D9: when the rule hits attack events of the pinned OTRF
recordings, the counts are proposed from the attack/benign split with a note to hand-count them
before merging; otherwise the rule is ``unit_tested_only`` with the reason. The FP budget entry
follows D10: budget = measured hits, with agent 4's reason from 04-validate/fp_reasons.json.
"""
from __future__ import annotations

import hashlib
import importlib.util
import logging
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Literal

import duckdb
import yaml
from pydantic import TypeAdapter, ValidationError

from dac.coverage import read_rule_tags
from dac.events import is_linux
from translator.harness import CommandResult, compose_cases, load_status, project_env, run_command, run_harness
from translator.paths import DAC_DIR, REPO_DIR
from translator.runs import (
    APPLIED_FILE,
    FP_REASONS_FILE,
    NOTES_FILE,
    VALIDATE_CANDIDATE_FILE,
    ledger_file,
    load_run,
    verify_frozen,
    write_json,
)
from translator.schemas import AuthorNotes, Scenario, Text

logger = logging.getLogger(__name__)

Baseline = Literal["baseline_a", "baseline_b"]
FP_REASONS = TypeAdapter(dict[Baseline, Text])
REPLAY_EVENTS_NOTE = (
    "Proposed by project 02 run {run_id} from the attack/benign split; hand-count the raw events before merging."
)
WINDOWS_UNIT_ONLY = (
    "Proposed by project 02 run {run_id}: the rule has no attack-event hit on the pinned OTRF recordings"
    " (attack/benign split), so only its unit cases test it."
)
LINUX_UNIT_ONLY = (
    "Proposed by project 02 run {run_id}: Linux rule, and no Linux recording is pinned, so only its unit cases test it."
)
# Folders of project 01 that applying a rule changes; applied.json lists the changed files.
CHANGED_FOLDERS = ("rules", "tests", "reports")


@dataclass
class WriteResult:
    """What ``write_candidate`` wrote and measured, and its regeneration commands."""

    files: list[str]
    measurement: dict[str, Any]
    reasons: dict[str, str]
    replay: dict[str, Any]
    budget: dict[str, Any] | None
    commands: list[CommandResult] = field(default_factory=list)

    def proposed(self) -> dict[str, Any]:
        """The entries written for project 01, for the run report (no local paths)."""
        measured = {key: value for key, value in self.measurement.items() if key != "per_recording"}
        measured["per_recording"] = {
            name: counts for name, counts in self.measurement["per_recording"].items() if any(counts.values())
        }
        return {"files": self.files, "replay": self.replay, "fp_budget": self.budget, "measurement": measured}


def _load_script(project_dir: Path, name: str) -> ModuleType:
    """Import ``scripts/<name>.py`` of ``project_dir`` without leaving its path on sys.path."""
    module_name = f"translator_project01_{name}"
    spec = importlib.util.spec_from_file_location(module_name, Path(project_dir) / "scripts" / f"{name}.py")
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot import scripts/{name}.py from {project_dir}")
    module = importlib.util.module_from_spec(spec)
    saved_path = list(sys.path)
    # dataclasses look the module up in sys.modules while the script is executing.
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
        sys.modules.pop(module_name, None)
    return module


def measure_candidate(project_dir: Path, rule_path: Path) -> dict[str, Any]:
    """The rule's hits on baseline A (per recording, attack and benign) and baseline B.

    Uses project 01's scripts/fp_report.py functions, so the numbers are the ones its report
    and fp_gate will see. Linux rules are not measured (all values None).
    """
    fp_report = _load_script(project_dir, "fp_report")
    if is_linux(fp_report._load_rule(rule_path).logsource):
        return {"baseline_a_hits": None, "baseline_b_hits": None, "per_recording": {}, "missing_recordings": []}
    tests = Path(project_dir) / "tests"
    replay = fp_report._read_yaml(tests / "replay.yml")
    labels = fp_report._read_yaml(tests / "attack_labels.yml")
    recordings, missing = fp_report.load_recordings(Path(project_dir) / "data", replay, labels)
    synthetic = duckdb.connect()
    try:
        events = fp_report.benign.generate(fp_report.benign.DEFAULT_SEED, fp_report.benign.Fleet())
        with tempfile.TemporaryDirectory(prefix="translator-benign-") as scratch:
            fp_report.benign.load_written_events(synthetic, fp_report.benign.write_events(events, Path(scratch)))
        by_behavior = fp_report.synthetic_hits(synthetic, rule_path)
        per_recording = fp_report.recording_hits(recordings, rule_path) if recordings else {}
    finally:
        synthetic.close()
        for recording in recordings:
            recording.connection.close()
    return {
        "baseline_a_hits": sum(counts["benign"] for counts in per_recording.values()) if recordings else None,
        "baseline_b_hits": sum(by_behavior.values()),
        "baseline_b_hits_by_behavior": by_behavior,
        "per_recording": per_recording,
        "missing_recordings": missing,
    }


def replay_entry(rule_path: Path, measurement: dict[str, Any], datasets: dict[str, Any], run_id: str) -> dict[str, Any]:
    """The rule's tests/replay.yml entry (decision D9)."""
    techniques = list(read_rule_tags(rule_path).techniques)
    attack = {name: counts["attack"] for name, counts in measurement["per_recording"].items() if counts["attack"]}
    if attack:
        return {
            "replay": {
                name: {
                    "hits": hits,
                    "technique": datasets[name]["simulates"] if datasets[name]["simulates"] in techniques else techniques[0],
                    "events": REPLAY_EVENTS_NOTE.format(run_id=run_id),
                }
                for name, hits in attack.items()
            }
        }
    linux = measurement["baseline_b_hits"] is None
    reason = (LINUX_UNIT_ONLY if linux else WINDOWS_UNIT_ONLY).format(run_id=run_id)
    return {"technique": techniques[0], "unit_tested_only": reason}


def budget_entry(measurement: dict[str, Any], reasons: dict[str, str]) -> dict[str, Any] | None:
    """The rule's tests/fp_budget.yml entry: budget = measured hits (decision D10), or None at 0 hits."""
    labels = {"baseline_a": "Baseline A", "baseline_b": "Baseline B"}
    hits = {key: measurement[f"{key}_hits"] for key in labels if measurement.get(f"{key}_hits")}
    if not hits:
        return None
    # A missing reason is written empty, so scripts/fp_gate.py fails on it.
    reason = " ".join(f"{labels[key]}: {reasons[key]}" for key in hits if reasons.get(key))
    return {**hits, "reason": reason}


def _indented_entry(name: str, entry: dict[str, Any]) -> str:
    text = yaml.safe_dump({name: entry}, sort_keys=False, allow_unicode=True, width=100, default_flow_style=False)
    return "".join(f"  {line}" for line in text.splitlines(keepends=True))


def append_rules_entry(path: Path, name: str, entry: dict[str, Any]) -> None:
    """Append ``name: entry`` to the top-level ``rules:`` mapping that ends the file."""
    text = path.read_text(encoding="utf-8")
    if not text.endswith("\n"):
        text += "\n"
    updated = text + _indented_entry(name, entry)
    parsed = yaml.safe_load(updated)
    if not isinstance(parsed, dict) or parsed.get("rules", {}).get(name) != entry:
        raise ValueError(f"{path.name}: appending {name} did not land in its rules: mapping")
    path.write_text(updated, encoding="utf-8")


def _one_line(text: str) -> str:
    return " ".join(text.split())


def render_cases(stem: str, run_id: str, match: list[Scenario], no_match: list[Scenario]) -> str:
    """tests/cases/<stem>.yml in the style of project 01's case files, one comment per event."""
    lines = [
        f"# Synthetic events for rules/{stem}.yml",
        f"# Written by project 02 run {run_id}: spec scenarios, rulebook entries and events added by agent 4.",
    ]
    for side, cases in (("match", match), ("no_match", no_match)):
        lines.append(f"{side}:")
        for case in cases:
            lines.append(f"  - # {_one_line(case.description)}")
            body = yaml.safe_dump(dict(case.event), sort_keys=False, allow_unicode=True, width=1000, default_flow_style=False)
            lines += [f"    {line}" for line in body.splitlines()]
    return "\n".join(lines) + "\n"


def load_fp_reasons(run_dir: Path) -> dict[str, str]:
    """Read 04-validate/fp_reasons.json: baseline name -> why its hits are acceptable."""
    path = Path(run_dir) / FP_REASONS_FILE
    try:
        return dict(FP_REASONS.validate_json(path.read_text(encoding="utf-8")))
    except (OSError, ValidationError) as error:
        raise ValueError(f"{FP_REASONS_FILE}: not valid: {error}") from error


def write_candidate(project_dir: Path, python: Path, run_dir: Path) -> WriteResult:
    """Write the run's validated candidate into ``project_dir`` and regenerate its generated files.

    Writes rules/<stem>.yml and tests/cases/<stem>.yml, appends the replay entry and, when a
    baseline has hits, the FP budget entry, then runs ``python -m dac build --out-dir
    tests/golden``, ``python -m dac coverage`` and ``python scripts/fp_report.py`` with the
    given interpreter. Refuses when the rule file already exists.
    """
    project_dir, run_dir = Path(project_dir), Path(run_dir)
    match, no_match = compose_cases(run_dir)
    notes = AuthorNotes.model_validate_json((run_dir / NOTES_FILE).read_text(encoding="utf-8"))
    stem, run_id = notes.rule_stem, load_run(run_dir).run_id
    rule_path = project_dir / "rules" / f"{stem}.yml"
    if rule_path.exists():
        raise FileExistsError(f"rules/{stem}.yml already exists in {project_dir.name}")
    reasons = load_fp_reasons(run_dir)
    rule_text = (run_dir / VALIDATE_CANDIDATE_FILE).read_text(encoding="utf-8")
    replay = yaml.safe_load((project_dir / "tests" / "replay.yml").read_text(encoding="utf-8"))
    # Measure before writing anything, on a copy with the rule's final file name.
    with tempfile.TemporaryDirectory(prefix="translator-measure-") as scratch:
        scratch_rule = Path(scratch) / rule_path.name
        scratch_rule.write_text(rule_text, encoding="utf-8")
        measurement = measure_candidate(project_dir, scratch_rule)
        entry = replay_entry(scratch_rule, measurement, replay["datasets"], run_id)
    rule_path.write_text(rule_text, encoding="utf-8")
    (project_dir / "tests" / "cases" / f"{stem}.yml").write_text(render_cases(stem, run_id, match, no_match), encoding="utf-8")
    append_rules_entry(project_dir / "tests" / "replay.yml", stem, entry)
    files = [f"rules/{stem}.yml", f"tests/cases/{stem}.yml", "tests/replay.yml"]
    budget = budget_entry(measurement, reasons)
    if budget is not None:
        append_rules_entry(project_dir / "tests" / "fp_budget.yml", stem, budget)
        files.append("tests/fp_budget.yml")
    env = project_env(project_dir)
    commands = [
        run_command("golden", [str(python), "-m", "dac", "build", "--out-dir", "tests/golden"], project_dir, env),
        run_command("coverage", [str(python), "-m", "dac", "coverage"], project_dir, env),
        run_command("fp_report", [str(python), "scripts/fp_report.py"], project_dir, env),
    ]
    return WriteResult(
        files=files, measurement=measurement, reasons=reasons, replay=entry, budget=budget, commands=commands
    )


def _snapshot(project_dir: Path) -> dict[str, str]:
    return {
        path.relative_to(project_dir).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for folder in CHANGED_FOLDERS
        for path in sorted((project_dir / folder).rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    }


def apply_to_project(run_dir: Path, project_dir: Path = DAC_DIR) -> list[str]:
    """Write the passed candidate into the real project 01 folder; return the changed files.

    Needs status.json ``passed`` and every frozen artifact equal to the run's freeze ledger,
    then runs the harness once more (not counted as an attempt) and refuses when that fails or
    the rule already exists. Generated files are rebuilt with
    project 01's own venv. Writes 04-validate/applied.json. Never runs git.
    """
    run_dir = Path(run_dir).resolve()
    if not load_status(run_dir).passed:
        raise ValueError("status.json is not passed; run the harness until it passes")
    # run.json is agent-writable; only the ledger outside runs/ proves the frozen files are unchanged.
    unverified = verify_frozen(run_dir, require_ledger=True)
    if unverified:
        raise ValueError(f"frozen artifacts do not match the freeze ledger ({ledger_file(run_dir).name}): {', '.join(unverified)}")
    python = project_dir / ".venv" / "bin" / "python"
    if not python.is_file():
        raise FileNotFoundError(f"project 01's venv is missing ({python.relative_to(project_dir.parent)}); create it first")
    final = run_harness(run_dir, final=True)
    if not final.passed:
        raise ValueError(f"the final harness run failed: {', '.join(final.failed_gates)}")
    stem = AuthorNotes.model_validate_json((run_dir / NOTES_FILE).read_text(encoding="utf-8")).rule_stem
    if (project_dir / "rules" / f"{stem}.yml").exists():
        raise FileExistsError(f"rules/{stem}.yml already exists in project 01")
    before = _snapshot(project_dir)
    written = write_candidate(project_dir, python, run_dir)
    after = _snapshot(project_dir)
    changed = sorted(name for name in set(before) | set(after) if before.get(name) != after.get(name))
    prefix = project_dir.resolve().relative_to(REPO_DIR).as_posix() if project_dir.resolve().is_relative_to(REPO_DIR) else project_dir.name
    files = [f"{prefix}/{name}" for name in changed]
    failed = [result.name for result in written.commands if result.returncode != 0]
    write_json(run_dir / APPLIED_FILE, {"files": files, "failed_commands": failed})
    if failed:
        raise ValueError(f"applied, but regenerating failed: {', '.join(failed)}; see {APPLIED_FILE}")
    logger.info("Applied %s: %d files changed", stem, len(files))
    return files
