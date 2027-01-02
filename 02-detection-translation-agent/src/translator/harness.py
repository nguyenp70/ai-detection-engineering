"""Agent 4's validation harness: run project 01's real gates on the candidate rule.

``prepare_validate`` freezes agent 3's output and starts 04-validate/. ``run_harness`` runs the
gates in this order and records each one in ``04-validate/attempt-<n>/gates.json``:

* in process: template, compile, unit (the composed cases), rulebook;
* on a temporary copy of the repository (tracked files of .github/, the root .gitignore and
  01-detection-as-code/, with data/ linked to the real recordings): the candidate is written
  with ``apply.write_candidate``, then replay and both FP baselines (``scripts/fp_report.py``),
  golden_build, coverage, fp_gate (against the pre-candidate commit) and project 01's full
  test suite.

The real project 01 folder is never written. ``status.json`` is written by this code only;
agent 4's loop stops when it says ``passed``.
"""
from __future__ import annotations

import filecmp
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ElementTree
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from translator.paths import DAC_DIR, REPO_DIR
from translator.rulebook import rulebook_cases
from translator.runs import (
    ADDED_EVENTS_FILE,
    CANDIDATE_FILE,
    FP_REASONS_FILE,
    NOTES_FILE,
    RULEBOOK_SNAPSHOT_FILE,
    SPEC_FILE,
    STATUS_FILE,
    TEMPLATE_SNAPSHOT_FILE,
    VALIDATE_CANDIDATE_FILE,
    freeze,
    load_run,
    verify_frozen,
    write_json,
)
from translator.scenarios import event_problems, run_rule_on_events, schema_for
from translator.schemas import AddedEvents, AuthorNotes, GateResult, Scenario, Spec, ValidationStatus
from translator.template import (
    candidate_rulebook_problems,
    check_candidate,
    load_candidate,
    metadata_problems,
    notes_problems,
    rule_problems,
)
from translator.validators import validation_issues

logger = logging.getLogger(__name__)

# Two loop iterations of agent 4, each allowed two harness runs (decision D12).
MAX_ATTEMPTS = 4
FINAL_ATTEMPT = "final"
GATE_NAMES = (
    "template",
    "compile",
    "unit",
    "rulebook",
    "replay",
    "fp_baseline_a",
    "fp_baseline_b",
    "golden_build",
    "coverage",
    "fp_gate",
    "project01_suite",
)
# What the temporary repository holds, from `git ls-files` of the real one.
TRACKED_PATHS = (".github", ".gitignore", DAC_DIR.name)
# Agent 4 changes none of these: the spec, agent 3's output and the run's template and rulebook copies.
FROZEN_INPUTS = (SPEC_FILE, CANDIDATE_FILE, NOTES_FILE, TEMPLATE_SNAPSHOT_FILE, RULEBOOK_SNAPSHOT_FILE)
COMMAND_TIMEOUT_SECONDS = 900
DETAIL_LINES = 20
NOT_RUN = "not run: an earlier gate failed"
GATES_NAME = "gates.json"
PROPOSED_NAME = "proposed.json"
GIT_IDENTITY = ("-c", "user.name=translator harness", "-c", "user.email=harness@example.invalid",
                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null")


def attempt_dir(run_dir: Path, attempt: int | str) -> Path:
    """04-validate/attempt-<n>, or attempt-final for apply's own run."""
    return Path(run_dir) / "04-validate" / f"attempt-{attempt}"


def load_status(run_dir: Path) -> ValidationStatus:
    """Read 04-validate/status.json."""
    path = Path(run_dir) / STATUS_FILE
    if not path.is_file():
        raise ValueError(f"{STATUS_FILE} missing; run `python -m translator prepare-validate` first")
    return ValidationStatus.model_validate_json(path.read_text(encoding="utf-8"))


def _load_spec(run_dir: Path) -> Spec:
    return Spec.model_validate_json((Path(run_dir) / SPEC_FILE).read_text(encoding="utf-8"))


def _load_notes(run_dir: Path) -> AuthorNotes:
    return AuthorNotes.model_validate_json((Path(run_dir) / NOTES_FILE).read_text(encoding="utf-8"))


def prepare_validate(run_dir: Path) -> list[str]:
    """Start agent 4's stage; return the files written, relative to the run.

    The author's candidate must pass ``check candidate`` in full. The spec and agent 3's
    candidate and notes are frozen, so agent 4 can only change its own copy of the rule and
    add events. Refuses when 04-validate/candidate.yml already exists.
    """
    run_dir = Path(run_dir)
    if (run_dir / VALIDATE_CANDIDATE_FILE).exists():
        raise FileExistsError(f"{VALIDATE_CANDIDATE_FILE} already exists; the validate stage was prepared")
    problems = check_candidate(run_dir, source="author")
    if problems:
        raise ValueError("the author's candidate does not pass `check candidate`:\n" + "\n".join(problems))
    freeze(run_dir, [SPEC_FILE, CANDIDATE_FILE, NOTES_FILE])
    shutil.copy(run_dir / CANDIDATE_FILE, run_dir / VALIDATE_CANDIDATE_FILE)
    (run_dir / ADDED_EVENTS_FILE).write_text("match: []\nno_match: []\n", encoding="utf-8")
    write_json(run_dir / FP_REASONS_FILE, {})
    write_json(run_dir / STATUS_FILE, ValidationStatus(passed=False, attempt=0, failed_gates=[]).model_dump())
    return [VALIDATE_CANDIDATE_FILE, ADDED_EVENTS_FILE, FP_REASONS_FILE, STATUS_FILE]


def load_added_events(run_dir: Path) -> AddedEvents:
    """Read 04-validate/added_events.yml, the events agent 4 added."""
    path = Path(run_dir) / ADDED_EVENTS_FILE
    try:
        return AddedEvents.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (yaml.YAMLError, ValidationError) as error:
        raise ValueError(f"{ADDED_EVENTS_FILE}: not valid: {error}") from error


def _frozen_or_raise(run_dir: Path) -> None:
    meta = load_run(run_dir)
    unfrozen = [name for name in FROZEN_INPUTS if name not in meta.frozen]
    if unfrozen:
        raise ValueError(f"not frozen: {', '.join(unfrozen)}; run `python -m translator prepare-validate` first")
    changed = verify_frozen(run_dir)
    if changed:
        labels = [f"{name} (spec modified)" if name == SPEC_FILE else name for name in changed]
        raise ValueError(f"frozen artifacts changed after an earlier stage: {', '.join(labels)}")


def compose_cases(run_dir: Path) -> tuple[list[Scenario], list[Scenario]]:
    """The candidate's unit cases: (match, no_match).

    match = spec attack events + still-alert events of the rulebook entries marked relevant +
    events agent 4 added; no_match = spec benign events + suppress events of every applicable
    rulebook entry + added no_match events. The rulebook events come from the run's frozen copy
    (03-author/rulebook.md), not the live rulebook.md. Agent 4 can only add: the spec, agent 3's
    notes and the rulebook copy are checked unchanged first (ValueError otherwise).
    """
    _frozen_or_raise(run_dir)
    spec = _load_spec(run_dir)
    notes = _load_notes(run_dir)
    schema = schema_for(spec.logsource.model_dump())
    added = load_added_events(run_dir)
    problems = []
    for side in ("match", "no_match"):
        problems += event_problems([item.event for item in getattr(added, side)], schema, f"{ADDED_EVENTS_FILE}: {side}")
    if problems:
        raise ValueError("\n".join(problems))
    extra_match, extra_no_match = rulebook_cases(notes, schema, Path(run_dir) / RULEBOOK_SNAPSHOT_FILE)
    match = list(spec.scenarios.attack) + extra_match + [Scenario(description=item.why, event=item.event) for item in added.match]
    no_match = (
        list(spec.scenarios.benign)
        + extra_no_match
        + [Scenario(description=item.why, event=item.event) for item in added.no_match]
    )
    return match, no_match


# --- gates ------------------------------------------------------------------------------------


@dataclass
class CommandResult:
    """One subprocess run: its name, arguments, exit code and combined output."""

    name: str
    args: list[str]
    returncode: int
    output: str


def run_command(name: str, args: Sequence[str], cwd: Path, env: dict[str, str]) -> CommandResult:
    """Run a command without a shell; a timeout counts as a failure, not a crash."""
    logger.info("Running %s", name)
    try:
        completed = subprocess.run(
            list(args), cwd=cwd, env=env, capture_output=True, text=True, check=False, timeout=COMMAND_TIMEOUT_SECONDS
        )
    except subprocess.TimeoutExpired as error:
        return CommandResult(name, list(args), -1, f"timed out after {error.timeout} s\n")
    return CommandResult(name, list(args), completed.returncode, completed.stdout + completed.stderr)


def project_env(project_dir: Path) -> dict[str, str]:
    """Environment for project 01 commands: its ``src`` first on the path, no inherited git settings."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["PYTHONPATH"] = str(Path(project_dir) / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


class Scrubber:
    """Replace local paths in recorded commands and details with placeholders."""

    def __init__(self, replacements: dict[str, str]) -> None:
        # Longest first, so a path inside another is replaced as a whole.
        self.pairs = sorted(((old, new) for old, new in replacements.items() if old), key=lambda pair: -len(pair[0]))

    def __call__(self, text: str) -> str:
        for old, new in self.pairs:
            text = text.replace(old, new)
        return text


def _scrubber(temp_root: Path | None, run_dir: Path) -> Scrubber:
    replacements = {sys.executable: "python", str(REPO_DIR): "<repo>", str(Path(run_dir)): "<run>",
                    str(Path(run_dir).resolve()): "<run>", str(Path.home()): "~"}
    if temp_root is not None:
        replacements[str(temp_root)] = "<tmp>"
        replacements[str(temp_root.resolve())] = "<tmp>"
    return Scrubber(replacements)


def _tail(text: str, lines: int = DETAIL_LINES) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def _gate(name: str, problems: Sequence[str], passed_detail: str) -> GateResult:
    return GateResult(name=name, passed=not problems, detail="\n".join(problems) or passed_detail, command=None, returncode=None)


def _unit_problems(candidate_yaml: str, schema: str, match: list[Scenario], no_match: list[Scenario]) -> list[str]:
    hits = run_rule_on_events(candidate_yaml, schema, [case.event for case in match + no_match])
    problems = [f"misses match case {index}: {case.description}" for index, case in enumerate(match) if index not in hits]
    problems += [
        f"matches no_match case {index}: {case.description}"
        for index, case in enumerate(no_match)
        if len(match) + index in hits
    ]
    return problems


def in_process_gates(run_dir: Path, match: list[Scenario], no_match: list[Scenario]) -> list[GateResult]:
    """template, compile, unit and rulebook on 04-validate/candidate.yml."""
    candidate = load_candidate(run_dir, source="validate")
    template = candidate.problems + metadata_problems(candidate) + notes_problems(candidate)
    compile_problems = rule_problems(candidate)
    if not compile_problems and candidate.text is not None and candidate.stem is not None:
        template += [f"pySigma {issue}" for issue in validation_issues(candidate.text, candidate.stem)]
    gates = [
        _gate("template", template, "metadata, notes and all pySigma validators pass"),
        _gate("compile", compile_problems, "parses and converts for duckdb, splunk and elastic"),
    ]
    if compile_problems or candidate.text is None or candidate.schema is None:
        return gates + [_gate(name, [NOT_RUN], "") for name in ("unit", "rulebook")]
    unit = _unit_problems(candidate.text, candidate.schema, match, no_match)
    gates.append(_gate("unit", unit, f"matches all {len(match)} match cases and none of {len(no_match)} no_match cases"))
    gates.append(_gate("rulebook", candidate_rulebook_problems(candidate), "follows every applicable rulebook entry"))
    return gates


def tracked_files(repo_dir: Path = REPO_DIR) -> list[str]:
    """The repository's tracked files under TRACKED_PATHS, from ``git ls-files``."""
    result = subprocess.run(
        ["git", "-C", str(repo_dir), "ls-files", "-z", "--", *TRACKED_PATHS],
        capture_output=True, text=True, check=True,
    )
    return sorted(name for name in result.stdout.split("\0") if name)


def build_temp_repo(root: Path, repo_dir: Path = REPO_DIR) -> Path:
    """Copy the tracked files into ``root``, link data/, and commit them; return the project 01 copy."""
    for name in tracked_files(repo_dir):
        source = repo_dir / name
        if not source.is_file():
            continue  # deleted in the working tree
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    project = root / DAC_DIR.name
    data = project / "data"
    data.mkdir(exist_ok=True)
    for entry in sorted((repo_dir / DAC_DIR.name / "data").glob("*")):
        link = data / entry.name
        if not link.exists():
            link.symlink_to(entry.resolve())
    env = project_env(project)
    for args in (
        ["git", "init", "-q", "-b", "main"],
        ["git", "add", "-A"],
        ["git", *GIT_IDENTITY, "commit", "-q", "-m", "Pre-candidate state"],
    ):
        subprocess.run(args, cwd=root, env=env, capture_output=True, text=True, check=True)
    return project


def _command_gate(name: str, result: CommandResult | None, scrub: Scrubber, detail: str | None = None) -> GateResult:
    if result is None:
        return GateResult(name=name, passed=False, detail=NOT_RUN, command=None, returncode=None)
    passed = result.returncode == 0
    text = detail if passed and detail else _tail(result.output) or f"exit code {result.returncode}"
    return GateResult(
        name=name, passed=passed, detail=scrub(text), command=scrub(" ".join(result.args)), returncode=result.returncode
    )


def _compare_dirs(left: Path, right: Path) -> list[str]:
    """Files that differ or exist on one side only, relative to the folders."""
    def files(folder: Path) -> set[str]:
        return {path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file()}

    left_files, right_files = files(left), files(right)
    problems = [f"only in build/: {name}" for name in sorted(left_files - right_files)]
    problems += [f"only in tests/golden/: {name}" for name in sorted(right_files - left_files)]
    problems += [
        f"differs: {name}"
        for name in sorted(left_files & right_files)
        if not filecmp.cmp(left / name, right / name, shallow=False)
    ]
    return problems


def _junit_counts(path: Path) -> dict[str, int]:
    root = ElementTree.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    return {key: sum(int(suite.get(key, 0)) for suite in suites) for key in ("tests", "failures", "errors", "skipped")}


def _baseline_gate(name: str, key: str, written: Any) -> GateResult:
    hits = written.measurement.get(f"{key}_hits")
    reason = written.reasons.get(key)
    if hits is None:
        return GateResult(name=name, passed=True, detail="not measured (Linux rule)", command=None, returncode=None)
    if hits and not reason:
        detail = f"{hits} hits; add a reason for {key} to 04-validate/fp_reasons.json or narrow the rule"
        return GateResult(name=name, passed=False, detail=detail, command=None, returncode=None)
    detail = f"{hits} hits" + (f"; budget {hits}, reason: {reason}" if hits else "")
    return GateResult(name=name, passed=True, detail=detail, command=None, returncode=None)


def temp_repo_gates(run_dir: Path, out_dir: Path) -> list[GateResult]:
    """replay .. project01_suite on a temporary copy of the repository; logs go to ``out_dir``."""
    from translator.apply import write_candidate  # apply imports this module

    with tempfile.TemporaryDirectory(prefix="translator-harness-") as scratch:
        root = Path(scratch)
        scrub = _scrubber(root, run_dir)
        project = build_temp_repo(root)
        written = write_candidate(project, Path(sys.executable), run_dir)
        write_json(out_dir / PROPOSED_NAME, written.proposed())
        commands = {result.name: result for result in written.commands}
        env = project_env(project)
        build = run_command("build", [sys.executable, "-m", "dac", "build"], project, env)
        fp_gate = run_command("fp_gate", [sys.executable, "scripts/fp_gate.py", "--base-ref", "main"], project, env)
        junit = out_dir / "pytest.xml"
        suite = run_command(
            "project01_suite",
            [sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", f"--junitxml={junit}"],
            project, env,
        )
        for result in (*written.commands, build, fp_gate, suite):
            # The temporary repository is gone after this run, so its paths carry no information.
            (out_dir / f"{result.name}.log").write_text(
                scrub(f"$ {' '.join(result.args)}\nexit code {result.returncode}\n\n{result.output}"), encoding="utf-8"
            )
        report = commands["fp_report"]
        replay = _command_gate("replay", report, scrub, "the attack/benign split agrees with tests/replay.yml")
        if report.returncode == 0:
            baselines = [_baseline_gate("fp_baseline_a", "baseline_a", written), _baseline_gate("fp_baseline_b", "baseline_b", written)]
        else:
            baselines = [_command_gate(name, None, scrub) for name in ("fp_baseline_a", "fp_baseline_b")]
        golden = _command_gate("golden_build", commands["golden"], scrub, "tests/golden regenerated")
        if golden.passed:
            golden = _command_gate("golden_build", build, scrub)
        if golden.passed:
            differences = _compare_dirs(project / "build", project / "tests" / "golden")
            golden = GateResult(
                name="golden_build",
                passed=not differences,
                detail="\n".join(differences) or "python -m dac build output equals tests/golden",
                command=golden.command,
                returncode=golden.returncode,
            )
        coverage = _command_gate("coverage", commands["coverage"], scrub, "reports/attack_coverage.md and the layer regenerated")
        gate = _command_gate("fp_gate", fp_gate, scrub, "no rule over its budget or above its base-ref hits")
        project01 = _command_gate("project01_suite", suite, scrub)
        if junit.is_file():
            counts = _junit_counts(junit)
            bad = counts["failures"] or counts["errors"] or counts["skipped"]
            project01 = GateResult(
                name="project01_suite",
                passed=suite.returncode == 0 and not bad,
                detail=(
                    f"{counts['tests']} tests: {counts['failures']} failed, {counts['errors']} errors, {counts['skipped']} skipped"
                    + ("" if suite.returncode == 0 and not bad else "\n" + scrub(_tail(suite.output)))
                ),
                command=project01.command,
                returncode=suite.returncode,
            )
        return [replay, *baselines, golden, coverage, gate, project01]


def run_harness(run_dir: Path, final: bool = False) -> ValidationStatus:
    """Run every gate on 04-validate/candidate.yml and record the attempt.

    Refuses an attempt above MAX_ATTEMPTS. ``final`` is apply's own run: it writes
    attempt-final/ and does not count as an attempt or change status.json. Raises ValueError
    when the spec or agent 3's artifacts changed after they were frozen.
    """
    run_dir = Path(run_dir).resolve()
    status = load_status(run_dir)
    attempt = status.attempt if final else status.attempt + 1
    if not final and attempt > MAX_ATTEMPTS:
        raise ValueError(f"attempt {attempt} refused: the harness runs at most {MAX_ATTEMPTS} times per run")
    match, no_match = compose_cases(run_dir)
    out_dir = attempt_dir(run_dir, FINAL_ATTEMPT if final else attempt)
    if final and out_dir.exists():
        shutil.rmtree(out_dir)  # apply's previous final run, written by this code
    out_dir.mkdir(parents=True)  # an existing attempt-<n> folder raises: attempts are never reused
    gates = in_process_gates(run_dir, match, no_match)
    if all(gate.passed for gate in gates):
        gates += temp_repo_gates(run_dir, out_dir)
    else:
        gates += [GateResult(name=name, passed=False, detail=NOT_RUN, command=None, returncode=None)
                  for name in GATE_NAMES[len(gates):]]
    (out_dir / GATES_NAME).write_text(
        json.dumps([gate.model_dump() for gate in gates], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    failed = [gate.name for gate in gates if not gate.passed]
    result = ValidationStatus(passed=not failed, attempt=attempt, failed_gates=failed)
    if not final:
        write_json(run_dir / STATUS_FILE, result.model_dump())
    logger.info("Harness attempt %s: %s", out_dir.name, "passed" if result.passed else f"failed {', '.join(failed)}")
    return result
