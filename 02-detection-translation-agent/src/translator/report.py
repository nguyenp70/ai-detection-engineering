"""The run report, 04-validate/report.md: what each agent produced and what a human must still check."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any

from translator.harness import GATES_NAME, PROPOSED_NAME
from translator.paths import REPO_DIR, RULEBOOK_FILE
from translator.runs import (
    APPLIED_FILE,
    ATTACK_CHECK_FILE,
    DECISION_FILE,
    NOTES_FILE,
    OVERLAP_FILE,
    REPORT_FILE,
    REQUEST_FILE,
    RULEBOOK_SNAPSHOT_FILE,
    SPEC_FILE,
    STATUS_FILE,
    TEMPLATE_SNAPSHOT_FILE,
    file_sha256,
    load_run,
)
from translator.template import TEMPLATE_FILE

ATTEMPT_NAME = re.compile(r"^attempt-(\d+|final)$")


def _json(run_dir: Path, name: str) -> Any:
    path = Path(run_dir) / name
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _cell(text: Any) -> str:
    """One Markdown table cell: first line only, pipes escaped."""
    lines = str(text).strip().splitlines() or [""]
    first = lines[0] + (" ..." if len(lines) > 1 else "")
    return first.replace("|", "\\|")


def _attempts(run_dir: Path) -> list[Path]:
    folder = Path(run_dir) / "04-validate"
    found = [path for path in folder.glob("attempt-*") if path.is_dir() and ATTEMPT_NAME.match(path.name)]
    # Numbered attempts in order, then apply's final run.
    return sorted(found, key=lambda path: (path.name == "attempt-final", int(path.name[8:]) if path.name[8:].isdigit() else 0))


def _request_section(run_dir: Path) -> list[str]:
    request = (Path(run_dir) / REQUEST_FILE).read_text(encoding="utf-8").strip()
    return ["## Request", "", *[f"> {line}" for line in request.splitlines()], ""]


def _steps_section(run_dir: Path) -> list[str]:
    meta = load_run(run_dir)
    lines = ["## Models and steps", ""]
    if not meta.steps:
        return lines + ["No workflow steps recorded in run.json (a dry run plays the agents with fixtures).", ""]
    lines += ["| Workflow | Step | Model | Recorded |", "|---|---|---|---|"]
    lines += [f"| {step.workflow} | {step.step} | {step.model} | {step.recorded_at} |" for step in meta.steps]
    return lines + [""]


def _spec_section(run_dir: Path) -> list[str]:
    spec = _json(run_dir, SPEC_FILE)
    if spec is None:
        return ["## Spec", "", "No spec.", ""]
    attack = _json(run_dir, ATTACK_CHECK_FILE) or {}
    names = attack.get("techniques", {})
    operational = spec["operational"]
    schedule, volume = operational["schedule"], operational["expected_volume"]
    techniques = ", ".join(f"{tid} {names.get(tid, '(not validated)')}" for tid in spec["attack"]["techniques"])
    return [
        "## Spec",
        "",
        f"* Title: {spec['title']}",
        f"* Detects: {spec['detects']}",
        f"* Device: {spec['device']['os']} ({spec['logsource']['product']} / {spec['logsource']['category']})",
        f"* ATT&CK {attack.get('attack_version', '?')} (validated by code): tactics {', '.join(spec['attack']['tactics'])};"
        f" techniques {techniques}",
        f"* Severity: {operational['severity']}",
        f"* Schedule: every {schedule['interval_minutes']} minutes, looking back {schedule['lookback_minutes']} minutes",
        f"* Expected alerts per day: {volume['alerts_per_day_min']} to {volume['alerts_per_day_max']} ({volume['basis']})",
        f"* Scenarios: {len(spec['scenarios']['attack'])} attack, {len(spec['scenarios']['benign'])} benign",
        "",
    ]


def _overlap_section(run_dir: Path) -> list[str]:
    overlap, decision = _json(run_dir, OVERLAP_FILE), _json(run_dir, DECISION_FILE)
    lines = ["## Overlap with existing rules", ""]
    if overlap is None:
        return lines + ["No overlap check.", ""]
    lines += [f"* Verdict: {overlap['verdict']}", f"* Compared: {', '.join(overlap['compared_rules']) or 'none'}"]
    lines += [f"* Reason: {reason}" for reason in overlap["reasons"]]
    lines += [f"* Why it may not be needed: {reason}" for reason in overlap["why_not_needed"]]
    if decision is not None:
        answer = decision["user_answer"] if decision["asked_user"] else "not asked (verdict new)"
        lines += [f"* Decision: proceed {'yes' if decision['proceed'] else 'no'}; user's answer: {answer}"]
    return lines + [""]


def _rulebook_section(run_dir: Path) -> list[str]:
    notes = _json(run_dir, NOTES_FILE)
    lines = ["## Rulebook decisions", ""]
    if notes is None or not notes["rulebook"]:
        return lines + ["No rulebook entry applies to this log source.", ""]
    lines += ["| Entry | Risk | Relevant | Narrowed | How / reason |", "|---|---|---|---|---|"]
    for decision in notes["rulebook"]:
        flag = " **(flagged: high risk)**" if decision["risk"] == "high" and decision["applicable"] else ""
        lines.append(
            f"| {decision['id']}{flag} | {decision['risk']} | {'yes' if decision['applicable'] else 'no'} |"
            f" {'yes' if decision['narrowed'] else 'no'} | {_cell(decision['how'] or decision['reason'])} |"
        )
    return lines + [""]


def head_sha256(path: Path) -> str | None:
    """SHA-256 of ``path`` as committed at git HEAD, or None when git cannot show it."""
    name = Path(path).resolve().relative_to(REPO_DIR).as_posix()
    result = subprocess.run(["git", "-C", str(REPO_DIR), "show", f"HEAD:{name}"], capture_output=True, check=False)
    return hashlib.sha256(result.stdout).hexdigest() if result.returncode == 0 else None


def _snapshot_section(run_dir: Path) -> list[str]:
    # A reviewer sees here whether the run followed the committed rulebook and template; a
    # differing copy means the live file changed during the run, or the copy was edited.
    lines = ["## Frozen rulebook and template", "", "| Copy | SHA-256 of the copy | SHA-256 at git HEAD | Same as HEAD |", "|---|---|---|---|"]
    for name, live in ((RULEBOOK_SNAPSHOT_FILE, RULEBOOK_FILE), (TEMPLATE_SNAPSHOT_FILE, TEMPLATE_FILE)):
        path = Path(run_dir) / name
        copy = file_sha256(path) if path.is_file() else None
        head = head_sha256(live)
        same = "n/a" if copy is None or head is None else ("yes" if copy == head else "**no**")
        lines.append(f"| {name} | {copy or 'missing'} | {head or 'not available'} | {same} |")
    return lines + [""]


def _harness_section(run_dir: Path) -> list[str]:
    lines = ["## Validation harness", ""]
    attempts = _attempts(run_dir)
    if not attempts:
        return lines + ["The harness has not run.", ""]
    for folder in attempts:
        gates = json.loads((folder / GATES_NAME).read_text(encoding="utf-8")) if (folder / GATES_NAME).is_file() else []
        lines += [f"### {folder.name}", "", "| Gate | Result | Detail |", "|---|---|---|"]
        lines += [f"| {gate['name']} | {'pass' if gate['passed'] else 'FAIL'} | {_cell(gate['detail'])} |" for gate in gates]
        lines.append("")
    status = _json(run_dir, STATUS_FILE)
    if status is not None:
        result = "passed" if status["passed"] else f"failed ({', '.join(status['failed_gates'])})"
        lines += [f"Final status: {result} after {status['attempt']} attempt(s).", ""]
    return lines


def _latest_proposed(run_dir: Path) -> dict[str, Any] | None:
    for folder in reversed(_attempts(run_dir)):
        if (folder / PROPOSED_NAME).is_file():
            return json.loads((folder / PROPOSED_NAME).read_text(encoding="utf-8"))
    return None


def _apply_section(run_dir: Path) -> list[str]:
    applied = _json(run_dir, APPLIED_FILE)
    lines = ["## Files applied to project 01", ""]
    if applied is None:
        return lines + ["Not applied: `python -m translator apply RUN_DIR` writes them after the harness passes.", ""]
    return lines + [f"* {name}" for name in applied["files"]] + [""]


def _human_checks(run_dir: Path) -> list[str]:
    proposed = _latest_proposed(run_dir)
    lines = ["## Human checks still needed", ""]
    replay = (proposed or {}).get("replay", {})
    if "replay" in replay:
        counts = ", ".join(f"{name}: {entry['hits']}" for name, entry in replay["replay"].items())
        lines.append(f"* Replay counts were proposed from the attack/benign split ({counts}); hand-count the raw events.")
    elif replay:
        lines.append(f"* Replay: unit_tested_only. Check the reason: {replay['unit_tested_only']}")
    budget = (proposed or {}).get("fp_budget")
    if budget:
        lines.append(f"* New FP budget: {json.dumps({k: v for k, v in budget.items() if k != 'reason'})}. Review it and its reason.")
    else:
        lines.append("* FP budget: none needed (0 hits on the measured baselines).")
    notes = _json(run_dir, NOTES_FILE) or {"rulebook": []}
    flagged = [d["id"] for d in notes["rulebook"] if d["risk"] == "high" and d["applicable"]]
    if flagged:
        lines.append(f"* Review the narrowing of high-risk rulebook entries: {', '.join(flagged)}.")
    lines.append("* Update the rule and test counts in 01-detection-as-code/README.md by hand.")
    return lines + [""]


def report(run_dir: Path) -> Path:
    """Write 04-validate/report.md from the run folder's artifacts and return its path."""
    run_dir = Path(run_dir)
    meta = load_run(run_dir)
    lines = [f"# Run report: {meta.run_id}", "", f"Created {meta.created}.", ""]
    for section in (_request_section, _steps_section, _spec_section, _overlap_section, _rulebook_section,
                    _snapshot_section, _harness_section, _apply_section, _human_checks):
        lines += section(run_dir)
    path = run_dir / REPORT_FILE
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return path
