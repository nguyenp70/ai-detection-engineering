"""The master template: its YAML block, the scaffold, and the candidate gate's metadata and logic stages."""
from __future__ import annotations

import uuid
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from conftest import FIXED_NOW, needs_bundle, read_json, write_json
from translator.dryrun import WINDOWS_EXAMPLE, author_example, example_file, start_example_run
from translator.rulebook import FILTER_PREFIX
from translator.paths import RULEBOOK_FILE
from translator.report import head_sha256, report
from translator.runs import (
    CANDIDATE_FILE,
    NOTES_FILE,
    RULEBOOK_SNAPSHOT_FILE,
    SCAFFOLD_FILE,
    TEMPLATE_SNAPSHOT_FILE,
    file_sha256,
    load_run,
)
from translator.template import TEMPLATE_FILE, check_candidate, existing_rules, load_template, scaffold, technique_url
from translator.validators import validation_issues

RUNDLL32_URL = "https://attack.mitre.org/techniques/T1218/011/"


def _candidate(run_dir: Path) -> dict[str, Any]:
    return yaml.safe_load((run_dir / CANDIDATE_FILE).read_text(encoding="utf-8"))


def _write_candidate(run_dir: Path, rule: dict[str, Any]) -> None:
    (run_dir / CANDIDATE_FILE).write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")


@pytest.fixture
def scaffolded(tmp_path: Path) -> Path:
    run_dir = start_example_run(WINDOWS_EXAMPLE, tmp_path, now=FIXED_NOW)
    scaffold(run_dir)
    return run_dir


@pytest.fixture
def authored(tmp_path: Path) -> Path:
    run_dir = start_example_run(WINDOWS_EXAMPLE, tmp_path, now=FIXED_NOW)
    author_example(run_dir, WINDOWS_EXAMPLE)
    return run_dir


def test_template_block_parses() -> None:
    template = load_template()
    assert template.key_order[:2] == ["title", "id"] and template.key_order[-1] == "operational"
    assert template.required == template.key_order
    assert set(template.code_owned) | set(template.author_owned) <= set(template.key_order)
    assert not set(template.code_owned) & set(template.author_owned)
    assert template.rulebook_filter_prefix == FILTER_PREFIX
    assert set(template.stem_patterns) == {
        "process_creation", "process_access", "registry_set", "security", "linux_process_creation"
    }
    assert technique_url("T1218.011", template) == RUNDLL32_URL
    assert technique_url("T1033", template) == "https://attack.mitre.org/techniques/T1033/"


@needs_bundle
def test_scaffold_writes_the_code_owned_blocks(scaffolded: Path) -> None:
    rule = _candidate(scaffolded)
    spec = read_json(example_file(WINDOWS_EXAMPLE, "spec.json"))
    assert list(rule) == load_template().key_order
    assert uuid.UUID(rule["id"]).version == 4
    assert rule["status"] == "experimental"
    assert rule["author"] == "Phillip Nguyen (AI-assisted, project 02 pipeline)"
    assert rule["date"] == date(2026, 12, 31)
    assert rule["tags"] == ["attack.stealth", "attack.t1218.011"]
    assert rule["references"] == [RUNDLL32_URL]
    assert rule["logsource"] == {"category": "process_creation", "product": "windows"}
    assert rule["level"] == "high"
    assert rule["operational"] == {
        "schedule": {"interval_minutes": 15, "lookback_minutes": 20},
        "expected_volume": {
            "alerts_per_day_min": 0,
            "alerts_per_day_max": 3,
            "basis": spec["operational"]["expected_volume"]["basis"],
        },
    }
    notes = read_json(scaffolded / NOTES_FILE)
    assert [(entry["id"], entry["risk"], entry["applicable"]) for entry in notes["rulebook"]] == [("RB-001", "high", True)]
    assert {SCAFFOLD_FILE, TEMPLATE_SNAPSHOT_FILE, RULEBOOK_SNAPSHOT_FILE} <= set(load_run(scaffolded).frozen)
    assert (scaffolded / TEMPLATE_SNAPSHOT_FILE).read_bytes() == TEMPLATE_FILE.read_bytes()
    assert (scaffolded / RULEBOOK_SNAPSHOT_FILE).read_bytes() == RULEBOOK_FILE.read_bytes()
    with pytest.raises(FileExistsError):
        scaffold(scaffolded)


@needs_bundle
def test_the_checks_use_the_runs_frozen_rulebook_copy(authored: Path) -> None:
    copy = authored / RULEBOOK_SNAPSHOT_FILE
    copy.write_text(copy.read_text(encoding="utf-8").replace("RB-001", "RB-002"), encoding="utf-8")
    problems = check_candidate(authored)
    assert f"{RULEBOOK_SNAPSHOT_FILE}: changed after it was frozen by an earlier stage" in problems
    copy.unlink()
    assert f"{RULEBOOK_SNAPSHOT_FILE}: missing; run `python -m translator scaffold`" in check_candidate(authored)


@needs_bundle
def test_placeholders_fail_the_check(scaffolded: Path) -> None:
    problems = check_candidate(scaffolded, stage="metadata")
    for key in ("title", "description", "detection", "falsepositives"):
        assert f"{CANDIDATE_FILE}: {key}: still holds the TODO placeholder" in problems
    assert any("rule_stem" in problem for problem in problems)
    assert any("still holds a TODO placeholder" in problem for problem in check_candidate(scaffolded, stage="notes"))


@needs_bundle
def test_the_example_candidate_passes_every_stage(authored: Path) -> None:
    assert check_candidate(authored) == []


@needs_bundle
def test_date_must_equal_the_run_date(authored: Path) -> None:
    rule = _candidate(authored)
    rule["date"] = date(2026, 12, 30)
    _write_candidate(authored, rule)
    problems = check_candidate(authored, stage="metadata")
    assert f"{CANDIDATE_FILE}: date: must be the run date 2026-12-31" in problems
    assert f"{CANDIDATE_FILE}: date: must equal the scaffold's value (code owns this block)" in problems


@needs_bundle
def test_code_owned_blocks_and_key_order_are_enforced(authored: Path) -> None:
    rule = _candidate(authored)
    rule["level"] = "low"
    rule = {"id": rule.pop("id"), **rule, "modified": "2026-12-31"}
    _write_candidate(authored, rule)
    problems = check_candidate(authored, stage="metadata")
    assert f"{CANDIDATE_FILE}: level: must equal the scaffold's value (code owns this block)" in problems
    assert f"{CANDIDATE_FILE}: modified: not a template key" in problems
    assert any("keys must be in template order" in problem for problem in problems)


@needs_bundle
def test_an_existing_stem_or_id_is_rejected(authored: Path) -> None:
    stem, rule_id = next((stem, rule_id) for stem, rule_id in existing_rules().items() if stem.startswith("proc_creation_"))
    notes = read_json(authored / NOTES_FILE)
    notes["rule_stem"] = stem
    write_json(authored / NOTES_FILE, notes)
    rule = _candidate(authored)
    rule["id"] = rule_id
    _write_candidate(authored, rule)
    problems = check_candidate(authored, stage="metadata")
    assert f"{NOTES_FILE}: rule_stem: {stem} is an existing project 01 rule" in problems
    assert f"{CANDIDATE_FILE}: id: {rule_id} is the id of existing rule {stem}" in problems


@needs_bundle
def test_the_stem_must_match_the_log_source_pattern(authored: Path) -> None:
    notes = read_json(authored / NOTES_FILE)
    notes["rule_stem"] = "proc_creation_lnx_rundll32"
    write_json(authored / NOTES_FILE, notes)
    assert any("does not match ^proc_creation_(?!lnx_)" in problem for problem in check_candidate(authored, stage="metadata"))


@needs_bundle
def test_the_logic_stage_needs_every_attack_event_and_no_benign_one(authored: Path) -> None:
    rule = _candidate(authored)
    rule["detection"] = {"selection": {"Image|endswith": "\\rundll32.exe"}, "condition": "selection"}
    _write_candidate(authored, rule)
    problems = check_candidate(authored, stage="logic")
    assert any("misses spec attack event 1" in problem for problem in problems)  # the renamed copy
    assert any("matches spec benign event 0" in problem for problem in problems)
    rule["detection"] = {"match_all": {"Image|endswith": "\\rundll32.exe"}, "condition": "match_all"}
    _write_candidate(authored, rule)
    assert any("block 'match_all' must match" in problem for problem in check_candidate(authored, stage="logic"))


@needs_bundle
def test_the_pysigma_validators_see_the_file_name() -> None:
    text = example_file(WINDOWS_EXAMPLE, "candidate.yml").read_text(encoding="utf-8")
    assert validation_issues(text, "proc_creation_rundll32_user_writable_dll") == []
    issues = validation_issues(text.replace("attack.t1218.011", "attack.t9999"), "short")
    assert {issue.split(":")[0] for issue in issues} == {"FilenameLengthIssue", "InvalidATTACKTagIssue"}
    assert not any("/" in issue.split("rules=")[-1].split("]")[0] for issue in issues), "issues must not hold a path"


@needs_bundle
def test_the_report_states_the_rulebook_copys_hash_and_whether_it_equals_head(scaffolded: Path) -> None:
    copy = scaffolded / RULEBOOK_SNAPSHOT_FILE
    head = head_sha256(RULEBOOK_FILE)
    assert head is not None
    same = "yes" if file_sha256(copy) == head else "**no**"
    assert f"| {RULEBOOK_SNAPSHOT_FILE} | {file_sha256(copy)} | {head} | {same} |" in report(scaffolded).read_text(encoding="utf-8")
    copy.write_text(copy.read_text(encoding="utf-8") + "\nEdited after the scaffold.\n", encoding="utf-8")
    assert f"| {RULEBOOK_SNAPSHOT_FILE} | {file_sha256(copy)} | {head} | **no** |" in report(scaffolded).read_text(encoding="utf-8")
