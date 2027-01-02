"""Offline dry run: every code-side gate of the pipeline on synthetic fixtures, without a model.

``python -m translator dry-run`` plays the four agents with the fixtures in
``translator/examples/``: it writes their artifacts into a temporary run folder and checks that
each gate accepts the valid artifact and rejects an invalid one. The Windows example goes
through the full validation harness. Prints a JSON summary; exit code 1 if any expectation
fails. ``--keep DIR`` copies the finished run folder to DIR.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from translator.checks import check_attack, check_decision, check_overlap, check_spec, stage_artifacts
from translator.harness import prepare_validate, run_harness
from translator.overlap import run_events, shortlist
from translator.paths import EXAMPLES_DIR
from translator.report import report
from translator.runs import (
    CANDIDATE_FILE,
    DECISION_FILE,
    FP_REASONS_FILE,
    NOTES_FILE,
    OVERLAP_FILE,
    SHORTLIST_FILE,
    SPEC_FILE,
    freeze,
    init_run,
    write_json,
)
from translator.schemas import Decision
from translator.template import check_candidate, scaffold

# Fixed, so the example run's dates and folder name do not depend on when it was made.
FIXED_NOW = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
WINDOWS_EXAMPLE = "rundll32_user_writable"
LINUX_EXAMPLE = "linux_curl_pipe_shell"
REQUESTS = {
    WINDOWS_EXAMPLE: "Alert when rundll32 loads a DLL from a user-writable folder (synthetic dry-run request).",
    LINUX_EXAMPLE: "Alert when a Linux shell runs a script piped from curl or wget (synthetic dry-run request).",
}
SLUGS = {WINDOWS_EXAMPLE: "rundll32-user-writable", LINUX_EXAMPLE: "linux-curl-pipe-shell"}


def example_file(example: str, name: str) -> Path:
    """A fixture file of an example."""
    return EXAMPLES_DIR / example / name


def _rule_id(example: str) -> str:
    return str(yaml.safe_load(example_file(example, "candidate.yml").read_text(encoding="utf-8"))["id"])


def start_example_run(example: str, runs_dir: Path, now: datetime = FIXED_NOW) -> Path:
    """A run folder with the example's spec, checked and frozen (agent 1's output)."""
    run_dir = init_run(REQUESTS[example], runs_dir=runs_dir, now=now, slug=SLUGS[example])
    shutil.copy(example_file(example, "spec.json"), run_dir / SPEC_FILE)
    problems = check_spec(run_dir)
    if problems:
        raise ValueError(f"example {example} spec fails check spec:\n" + "\n".join(problems))
    freeze(run_dir, stage_artifacts(run_dir, "spec"))
    return run_dir


def author_example(run_dir: Path, example: str) -> None:
    """Scaffold, then fill the candidate and notes from the fixtures (agent 3's output)."""
    scaffold(run_dir, rule_id=_rule_id(example))
    shutil.copy(example_file(example, "candidate.yml"), run_dir / CANDIDATE_FILE)
    shutil.copy(example_file(example, "notes.json"), run_dir / NOTES_FILE)


def prepare_example_validation(run_dir: Path, example: str) -> None:
    """Start agent 4's stage, with the example's FP reasons when it has any."""
    prepare_validate(run_dir)
    reasons = example_file(example, "fp_reasons.json")
    if reasons.is_file():
        shutil.copy(reasons, run_dir / FP_REASONS_FILE)


@dataclass
class Expectations:
    """The dry run's checks, in order."""

    results: list[dict[str, Any]] = field(default_factory=list)

    def expect(self, name: str, ok: bool, detail: str = "") -> bool:
        self.results.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    def rejects(self, name: str, problems: list[str], needle: str) -> bool:
        """An invalid artifact must fail, with a problem that mentions ``needle``."""
        hit = next((problem for problem in problems if needle in problem), None)
        return self.expect(name, hit is not None, hit or f"expected a problem mentioning {needle!r}, got {problems}")

    def accepts(self, name: str, problems: list[str]) -> bool:
        return self.expect(name, not problems, "\n".join(problems) or "passed")

    @property
    def passed(self) -> bool:
        return all(result["ok"] for result in self.results)


def _scratch_copy(run_dir: Path, scratch: Path, name: str) -> Path:
    copy = scratch / name
    shutil.copytree(run_dir, copy)
    return copy


def _edit_json(path: Path, edit: Callable[[Any], None]) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    write_json(path, data)


def _spec_checks(checks: Expectations, scratch: Path) -> None:
    """Three invalid spec variants fail, and attack-validate rejects an unknown technique."""
    variants: list[tuple[str, Callable[[Any], None], str]] = [
        ("technique id format", lambda spec: spec["attack"].update(techniques=["T1218.11"]), "attack.techniques"),
        ("event field outside the schema", lambda spec: spec["scenarios"]["attack"][0]["event"].update(ProcessName="x"),
         "ProcessName"),
        ("device does not match the log source", lambda spec: spec["device"].update(os="linux"), "device.os"),
    ]
    for index, (name, edit, needle) in enumerate(variants):
        run_dir = init_run(REQUESTS[WINDOWS_EXAMPLE], runs_dir=scratch / f"spec-{index}", now=FIXED_NOW, slug="invalid-spec")
        shutil.copy(example_file(WINDOWS_EXAMPLE, "spec.json"), run_dir / SPEC_FILE)
        _edit_json(run_dir / SPEC_FILE, edit)
        checks.rejects(f"check spec rejects: {name}", check_spec(run_dir), needle)
    problems = check_attack(run_dir, {"tactics": ["stealth"], "techniques": ["T9999"]})
    checks.rejects("attack-validate rejects T9999", problems, "T9999")


def _overlap_checks(checks: Expectations, run_dir: Path, scratch: Path) -> None:
    first = shortlist(run_dir)
    first_bytes = (run_dir / SHORTLIST_FILE).read_bytes()
    shortlist(run_dir)
    checks.expect(
        "shortlist against the real project 01 rules is non-empty",
        bool(first.rules),
        ", ".join(f"{entry.rule} ({entry.score})" for entry in first.rules),
    )
    checks.expect("shortlist is deterministic", (run_dir / SHORTLIST_FILE).read_bytes() == first_bytes)
    hits = run_events(run_dir)
    checks.expect("run-events runs every existing rule of the log source", bool(hits.rules), f"{len(hits.rules)} rules")
    shutil.copy(example_file(WINDOWS_EXAMPLE, "overlap.json"), run_dir / OVERLAP_FILE)
    invalid = _scratch_copy(run_dir, scratch, "overlap-invalid")
    _edit_json(invalid / OVERLAP_FILE, lambda overlap: overlap["compared_rules"].pop())
    checks.rejects("check overlap rejects a missing shortlisted rule", check_overlap(invalid), "missing shortlisted rules")
    if checks.accepts("check overlap accepts the fixture", check_overlap(run_dir)):
        freeze(run_dir, stage_artifacts(run_dir, "overlap"))
    decision = Decision(recorded=True, verdict="new", asked_user=False, user_answer=None, proceed=True)
    write_json(run_dir / DECISION_FILE, decision.model_dump(mode="json"))
    if checks.accepts("check decision accepts proceed on a new verdict", check_decision(run_dir)):
        freeze(run_dir, stage_artifacts(run_dir, "decision"))


def _author_checks(checks: Expectations, run_dir: Path, scratch: Path) -> None:
    scaffold(run_dir, rule_id=_rule_id(WINDOWS_EXAMPLE))
    checks.rejects("scaffold output fails the metadata check until filled", check_candidate(run_dir, stage="metadata"),
                   "placeholder")
    shutil.copy(example_file(WINDOWS_EXAMPLE, "candidate.yml"), run_dir / CANDIDATE_FILE)
    shutil.copy(example_file(WINDOWS_EXAMPLE, "notes.json"), run_dir / NOTES_FILE)
    invalid = _scratch_copy(run_dir, scratch, "candidate-invalid")
    rule = yaml.safe_load((invalid / CANDIDATE_FILE).read_text(encoding="utf-8"))
    del rule["falsepositives"]
    (invalid / CANDIDATE_FILE).write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")
    checks.rejects("check candidate rejects a rule without falsepositives", check_candidate(invalid), "falsepositives")
    if checks.accepts("check candidate accepts the fixture (all stages and pySigma validators)", check_candidate(run_dir)):
        freeze(run_dir, stage_artifacts(run_dir, "candidate"))


def _validate_checks(checks: Expectations, run_dir: Path, scratch: Path) -> dict[str, Any]:
    prepare_example_validation(run_dir, WINDOWS_EXAMPLE)
    status = run_harness(run_dir)
    gates = json.loads((run_dir / "04-validate" / f"attempt-{status.attempt}" / "gates.json").read_text(encoding="utf-8"))
    checks.expect(
        "harness passes every gate on a temporary repository copy",
        status.passed,
        ", ".join(f"{gate['name']}={'pass' if gate['passed'] else 'FAIL'}" for gate in gates),
    )
    modified = _scratch_copy(run_dir, scratch, "spec-modified")
    _edit_json(modified / SPEC_FILE, lambda spec: spec["scenarios"]["attack"].pop())
    try:
        run_harness(modified)
        problem = ""
    except ValueError as error:
        problem = str(error)
    checks.expect("harness refuses a run whose spec was modified", "spec modified" in problem, problem)
    return {"status": status.model_dump(), "gates": gates}


def dry_run(keep: Path | None = None) -> dict[str, Any]:
    """Run every expectation; return the summary. ``keep`` receives a copy of the run folder."""
    if keep is not None and Path(keep).exists():
        raise FileExistsError(f"{keep} already exists; remove it first to regenerate the example")
    checks = Expectations()
    with tempfile.TemporaryDirectory(prefix="translator-dry-run-") as scratch_name:
        scratch = Path(scratch_name)
        try:
            run_dir = start_example_run(WINDOWS_EXAMPLE, scratch / "runs")
        except ValueError as error:
            checks.expect("check spec accepts the example spec", False, str(error))
            return {"passed": False, "run_id": None, "expectations": checks.results, "harness": {}}
        checks.expect("check spec accepts the example spec", True, "passed and frozen")
        _spec_checks(checks, scratch)
        _overlap_checks(checks, run_dir, scratch)
        _author_checks(checks, run_dir, scratch)
        harness: dict[str, Any] = {}
        if checks.passed:
            harness = _validate_checks(checks, run_dir, scratch)
            report(run_dir)
            checks.expect("report writes 04-validate/report.md", (run_dir / "04-validate" / "report.md").is_file())
        if keep is not None:
            Path(keep).parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(run_dir, keep)
        return {
            "passed": checks.passed,
            "run_id": run_dir.name,
            "expectations": checks.results,
            "harness": harness,
        }
