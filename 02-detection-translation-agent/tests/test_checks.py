"""The schema gates: the example spec passes, and each kind of mistake fails with its own message."""
from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from conftest import EXAMPLE_SPEC, needs_bundle, read_json, write_json
from translator.checks import check_decision, check_overlap, check_request, check_spec
from translator.runs import (
    ATTACK_CHECK_FILE,
    DECISION_FILE,
    EVENT_HITS_FILE,
    OVERLAP_FILE,
    REQUEST_FILE,
    SHORTLIST_FILE,
    SPEC_FILE,
    freeze,
)

Mutation = Callable[[dict[str, Any]], None]


def _spec() -> dict[str, Any]:
    return read_json(EXAMPLE_SPEC)


def _mutated(run_dir: Path, mutate: Mutation) -> list[str]:
    spec = _spec()
    mutate(spec)
    write_json(run_dir / SPEC_FILE, spec)
    return check_spec(run_dir)


def test_check_request(run_dir: Path) -> None:
    assert check_request(run_dir) == []
    (run_dir / REQUEST_FILE).write_text("  \n", encoding="utf-8")
    assert check_request(run_dir) == [f"{REQUEST_FILE}: missing or empty"]


@needs_bundle
def test_example_spec_passes_and_writes_the_attack_check(spec_run: Path) -> None:
    assert check_spec(spec_run) == []
    assert read_json(spec_run / ATTACK_CHECK_FILE) == {
        "attack_version": "20.1",
        "tactics": ["stealth"],
        "techniques": {"T1218.011": "Rundll32"},
    }


def _drop_scenarios(spec: dict[str, Any]) -> None:
    del spec["scenarios"]


def _one_attack_event(spec: dict[str, Any]) -> None:
    del spec["scenarios"]["attack"][1:]


def _unknown_event_field(spec: dict[str, Any]) -> None:
    spec["scenarios"]["benign"][0]["event"]["ProcessGuid"] = "{00000000-0000-0000-0000-000000000000}"


def _unknown_technique(spec: dict[str, Any]) -> None:
    spec["attack"]["techniques"] = ["T9999"]


def _tactic_not_tagged(spec: dict[str, Any]) -> None:
    spec["attack"]["tactics"] = ["execution"]


def _short_lookback(spec: dict[str, Any]) -> None:
    spec["operational"]["schedule"]["lookback_minutes"] = 10


def _linux_device(spec: dict[str, Any]) -> None:
    spec["device"]["os"] = "linux"


def _duplicate_event(spec: dict[str, Any]) -> None:
    spec["scenarios"]["benign"].append(copy.deepcopy(spec["scenarios"]["attack"][0]))


@needs_bundle
@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_drop_scenarios, f"{SPEC_FILE}: scenarios: Field required"),
        (_one_attack_event, f"{SPEC_FILE}: scenarios.attack: List should have at least 2 items after validation, not 1"),
        (_unknown_event_field, f"{SPEC_FILE}: scenarios.benign[0]: fields not in the process_creation schema: ProcessGuid"),
        (_unknown_technique, f"{SPEC_FILE}: attack: spec: T9999 is not in ATT&CK 20.1"),
        (_tactic_not_tagged, f"{SPEC_FILE}: attack: spec: T1218.011 belongs to stealth, none of which the rule is tagged with"),
        (_short_lookback, f"{SPEC_FILE}: operational.schedule.lookback_minutes (10) must be at least interval_minutes (15)"),
        (_linux_device, f"{SPEC_FILE}: device.os (linux) does not match logsource.product (windows)"),
        (_duplicate_event, f"{SPEC_FILE}: scenarios.benign[3]: same event as scenarios.attack[0]"),
    ],
    ids=lambda value: value.__name__.strip("_") if callable(value) else "",
)
def test_spec_mutation_fails_with_a_specific_message(run_dir: Path, mutate: Mutation, message: str) -> None:
    assert _mutated(run_dir, mutate) == [message]
    # attack_check.json is written only when the ATT&CK part passes.
    assert (run_dir / ATTACK_CHECK_FILE).exists() == (f"{SPEC_FILE}: attack:" not in message)


def test_spec_technique_id_format_is_checked_without_the_bundle(run_dir: Path) -> None:
    problems = _mutated(run_dir, lambda spec: spec["attack"].update(techniques=["t1218"]))
    assert problems == [f"{SPEC_FILE}: attack.techniques.0: String should match pattern '^T\\d{{4}}(\\.\\d{{3}})?$'"]


def test_spec_unknown_key_and_strict_numbers(run_dir: Path) -> None:
    def mutate(spec: dict[str, Any]) -> None:
        spec["notes"] = "x"
        spec["operational"]["schedule"]["interval_minutes"] = "15"

    problems = _mutated(run_dir, mutate)
    assert f"{SPEC_FILE}: notes: Extra inputs are not permitted" in problems
    assert f"{SPEC_FILE}: operational.schedule.interval_minutes: Input should be a valid integer" in problems


@needs_bundle
def test_partial_spec_allows_missing_sections_but_checks_present_ones(run_dir: Path) -> None:
    spec = {key: value for key, value in _spec().items() if key in {"schema_version", "title", "attack", "logsource", "device"}}
    write_json(run_dir / SPEC_FILE, spec)
    assert check_spec(run_dir, partial=True) == []
    assert f"{SPEC_FILE}: scenarios: Field required" in check_spec(run_dir)

    spec["title"] = "x" * 101
    write_json(run_dir / SPEC_FILE, spec)
    assert check_spec(run_dir, partial=True) == [f"{SPEC_FILE}: title: String should have at most 100 characters"]


def _overlap(**changes: Any) -> dict[str, Any]:
    overlap = {
        "verdict": "new",
        "compared_rules": ["proc_creation_rundll32_comsvcs_minidump"],
        "reasons": ["No existing rule looks at rundll32 loading DLLs from user folders."],
        "extend_rule": None,
        "why_not_needed": [],
    }
    return {**overlap, **changes}


def _write_code_outputs(run_dir: Path) -> None:
    """Empty shortlist.json and event_hits.json, as `shortlist` and `run-events` write them."""
    write_json(run_dir / SHORTLIST_FILE, {"schema_version": 1, "rules": []})
    write_json(run_dir / EVENT_HITS_FILE, {"schema_version": 1, "schema_key": "process_creation", "rules": []})


def test_overlap_passes_and_partial_needs_extend_rule(run_dir: Path) -> None:
    _write_code_outputs(run_dir)
    write_json(run_dir / OVERLAP_FILE, _overlap())
    assert check_overlap(run_dir) == []
    write_json(run_dir / OVERLAP_FILE, _overlap(verdict="partial", why_not_needed=["Rule X covers Temp."]))
    assert check_overlap(run_dir) == [f"{OVERLAP_FILE}: Value error, extend_rule is required when verdict is partial"]
    write_json(run_dir / OVERLAP_FILE, _overlap(verdict="duplicate"))
    assert check_overlap(run_dir) == [
        f"{OVERLAP_FILE}: Value error, why_not_needed must not be empty when verdict is duplicate"
    ]


def _decision(**changes: Any) -> dict[str, Any]:
    decision = {"recorded": True, "verdict": "new", "asked_user": False, "user_answer": None, "proceed": True}
    return {**decision, **changes}


def test_decision_must_match_the_overlap_verdict(run_dir: Path) -> None:
    write_json(run_dir / OVERLAP_FILE, _overlap())
    write_json(run_dir / DECISION_FILE, _decision())
    assert check_decision(run_dir) == []
    write_json(run_dir / DECISION_FILE, _decision(verdict="partial"))
    assert check_decision(run_dir) == [
        f"{DECISION_FILE}: verdict partial does not match {OVERLAP_FILE} verdict new",
        f"{DECISION_FILE}: asked_user must be true when the verdict is partial",
        f"{DECISION_FILE}: user_answer is required when the verdict is partial",
    ]


def test_duplicate_decision_needs_the_user_answer(run_dir: Path) -> None:
    write_json(run_dir / OVERLAP_FILE, _overlap(verdict="duplicate", why_not_needed=["Rule X already matches."]))
    write_json(run_dir / DECISION_FILE, _decision(verdict="duplicate", asked_user=True, proceed=False))
    assert check_decision(run_dir) == [f"{DECISION_FILE}: user_answer is required when the verdict is duplicate"]
    write_json(run_dir / DECISION_FILE, _decision(verdict="duplicate", asked_user=True, user_answer="Build it anyway."))
    assert check_decision(run_dir) == []


def test_checks_fail_when_a_frozen_artifact_changes(run_dir: Path) -> None:
    _write_code_outputs(run_dir)
    write_json(run_dir / OVERLAP_FILE, _overlap())
    freeze(run_dir, [REQUEST_FILE])
    (run_dir / REQUEST_FILE).write_text("a different request", encoding="utf-8")
    message = f"{REQUEST_FILE}: changed after it was frozen by an earlier stage"
    assert check_request(run_dir) == [message]
    assert check_overlap(run_dir) == [message]
