"""scripts/fp_gate.py fails a rule over its false-positive budget or above its hits on main.

Most tests change one count in a copy of the committed report and need no download. The tests
that measure the rules need every OTRF recording in ``data/`` and skip without them.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

PROJECT_DIR = Path(__file__).resolve().parent.parent
SCRIPT = PROJECT_DIR / "scripts" / "fp_gate.py"
TUNED_RULE = "proc_creation_whoami_privilege_discovery"


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("fp_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


fp_gate = _load_script()
REPORT = json.loads(fp_gate.REPORT_FILE.read_text(encoding="utf-8"))
BUDGET = fp_gate.parse_budget(fp_gate.BUDGET_FILE.read_text(encoding="utf-8"), fp_gate.BUDGET_NAME)

with (PROJECT_DIR / "tests" / "replay.yml").open(encoding="utf-8") as handle:
    _DATASETS = yaml.safe_load(handle)["datasets"]
ALL_RECORDINGS = all((PROJECT_DIR / "data" / entry["file"]).exists() for entry in _DATASETS.values())
needs_recordings = pytest.mark.skipif(not ALL_RECORDINGS, reason="not all OTRF recordings are downloaded")


def _with_hits(rule: str, key: str, hits: int, report: dict[str, Any] = REPORT) -> dict[str, Any]:
    changed = copy.deepcopy(report)
    [entry] = [entry for entry in changed["rules"] if entry["rule"] == rule]
    entry[fp_gate.BASELINES[key]] = hits
    return changed


def _with_budget(rule: str, key: str, value: int, budget: dict[str, dict[str, int]] = BUDGET) -> dict[str, dict[str, int]]:
    changed = copy.deepcopy(budget)
    changed.setdefault(rule, {name: 0 for name in fp_gate.BASELINES})[key] = value
    return changed


def test_committed_report_is_within_the_committed_budgets() -> None:
    assert fp_gate.check(REPORT, BUDGET, REPORT, BUDGET) == []


def test_every_budget_equals_the_measured_hits() -> None:
    """The budgets were copied from the report, not invented: each listed one equals its count."""
    hits = fp_gate.report_hits(REPORT, "committed report")
    for rule, values in BUDGET.items():
        assert {key: value for key, value in values.items() if value} == {
            key: count for key, count in hits[rule].items() if count
        }, rule


def test_rule_over_its_budget_fails() -> None:
    over = BUDGET[TUNED_RULE]["baseline_b"] + 1
    problems = fp_gate.check(_with_hits(TUNED_RULE, "baseline_b", over), BUDGET, REPORT, BUDGET)
    assert problems == [
        f"{TUNED_RULE}: {over} hits on baseline B (synthetic), over its budget of {over - 1}",
        f"{TUNED_RULE}: {over} hits on baseline B (synthetic), up from {over - 1} on the base ref;"
        " raise its budget in tests/fp_budget.yml to approve the increase",
    ]


def test_rule_without_a_budget_entry_may_have_no_hits() -> None:
    rule = "proc_creation_comsvcs_minidump"
    assert rule not in BUDGET
    problems = fp_gate.check(_with_hits(rule, "baseline_a", 1), BUDGET, REPORT, BUDGET)
    assert problems[0] == f"{rule}: 1 hits on baseline A (OTRF, not attack), over its budget of 0"


def test_increase_within_an_old_budget_is_a_regression() -> None:
    """A budget left above the count, for example after tuning, does not hide a new increase."""
    roomy = _with_budget(TUNED_RULE, "baseline_b", 559)
    count = fp_gate.report_hits(REPORT, "")[TUNED_RULE]["baseline_b"]
    problems = fp_gate.check(_with_hits(TUNED_RULE, "baseline_b", count + 5), roomy, REPORT, roomy)
    assert problems == [
        f"{TUNED_RULE}: {count + 5} hits on baseline B (synthetic), up from {count} on the base ref;"
        " raise its budget in tests/fp_budget.yml to approve the increase"
    ]


def test_budget_raised_in_the_same_change_approves_the_increase() -> None:
    count = fp_gate.report_hits(REPORT, "")[TUNED_RULE]["baseline_b"]
    raised = _with_budget(TUNED_RULE, "baseline_b", count + 5)
    assert fp_gate.check(_with_hits(TUNED_RULE, "baseline_b", count + 5), raised, REPORT, BUDGET) == []


def test_new_rule_is_checked_against_its_budget_only() -> None:
    new = copy.deepcopy(REPORT)
    new["rules"].append({**new["rules"][0], "rule": "new_rule", "baseline_a_hits": 0, "baseline_b_hits": 3})
    assert fp_gate.check(new, BUDGET, REPORT, BUDGET) == [
        "new_rule: 3 hits on baseline B (synthetic), over its budget of 0"
    ]
    assert fp_gate.check(new, _with_budget("new_rule", "baseline_b", 3), REPORT, BUDGET) == []


def test_budget_for_a_rule_that_does_not_exist_fails() -> None:
    problems = fp_gate.check(REPORT, _with_budget("removed_rule", "baseline_b", 1), REPORT, BUDGET)
    assert problems == ["removed_rule: has a budget in tests/fp_budget.yml but no rule file"]


def test_report_without_every_recording_is_refused() -> None:
    partial = copy.deepcopy(REPORT)
    partial["baseline_a"]["recordings_present"] -= 1
    with pytest.raises(fp_gate.GateError, match="baseline A measured on 13 of 14 recordings"):
        fp_gate.check(partial, BUDGET, REPORT, BUDGET)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("budgets: {}", "unknown top-level keys"),
        ("rules: {r: {baseline_b: 2}}", "needs a reason"),
        ("rules: {r: {baseline_b: 2, reason: ' '}}", "needs a reason"),
        ("rules: {r: {baseline_b: -1, reason: x}}", "whole number"),
        ("rules: {r: {baseline_b: 1.5, reason: x}}", "whole number"),
        ("rules: {r: {baseline_b: true, reason: x}}", "whole number"),
        ("rules: {r: {baseline_c: 1, reason: x}}", "unknown keys"),
        ("rules: {r: {baseline_a: 0, reason: x}}", "remove the entry"),
        ("rules: {r: 3}", "must be a mapping"),
    ],
)
def test_malformed_budget_file_is_refused(text: str, message: str) -> None:
    with pytest.raises(fp_gate.GateError, match=message):
        fp_gate.parse_budget(text, "budget")


def test_empty_budget_file_means_every_budget_is_zero() -> None:
    assert fp_gate.parse_budget("", "budget") == {}


def test_unknown_base_ref_is_refused() -> None:
    assert fp_gate.main(["--base-ref", "no-such-ref-for-fp-gate"]) == 1


@needs_recordings
def test_gate_passes_on_the_current_rules() -> None:
    assert fp_gate.main(["--base-ref", "HEAD"]) == 0


@needs_recordings
def test_gate_fails_when_a_rule_goes_over_its_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Undoing the whoami tuning (67 to 559 hits on baseline B) fails the gate."""
    rules = tmp_path / "rules"
    shutil.copytree(fp_gate.fp_report.RULES_DIR, rules)
    shutil.copy(fp_gate.fp_report.TUNING_DIR / f"{TUNED_RULE}.before.yml", rules / f"{TUNED_RULE}.yml")
    monkeypatch.setattr(fp_gate.fp_report, "RULES_DIR", rules)
    # The committed report and budgets stand in for main's.
    assert fp_gate.check(fp_gate.measure(fp_gate.fp_report.DATA_DIR), BUDGET, REPORT, BUDGET) == [
        f"{TUNED_RULE}: 559 hits on baseline B (synthetic), over its budget of 67",
        f"{TUNED_RULE}: 559 hits on baseline B (synthetic), up from 67 on the base ref;"
        " raise its budget in tests/fp_budget.yml to approve the increase",
    ]
    assert fp_gate.main(["--base-ref", "HEAD"]) == 1
