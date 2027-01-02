"""Agent 2's tools against the real project 01 rules, and the overlap cross-checks."""
from __future__ import annotations

import shutil
from pathlib import Path

from conftest import read_json, write_json
from translator.checks import check_overlap
from translator.dryrun import WINDOWS_EXAMPLE, example_file
from translator.overlap import RULES_DIR, detection_fields, run_events, shortlist
from translator.runs import EVENT_HITS_FILE, OVERLAP_FILE, SHORTLIST_FILE
from translator.schemas import SCHEMA_VERSION, EventHits, RuleEventHits


def test_detection_fields_strip_modifiers_and_walk_nested_blocks() -> None:
    from sigma.rule import SigmaRule

    rule = SigmaRule.from_yaml((RULES_DIR / "proc_creation_whoami_privilege_discovery.yml").read_text(encoding="utf-8"))
    assert detection_fields(rule) == {"Image", "OriginalFileName", "CommandLine", "ParentImage", "ParentCommandLine"}


def test_shortlist_finds_the_rundll32_rule_and_is_deterministic(spec_run: Path) -> None:
    result = shortlist(spec_run)
    first = (spec_run / SHORTLIST_FILE).read_bytes()
    assert shortlist(spec_run) == result
    assert (spec_run / SHORTLIST_FILE).read_bytes() == first
    top = result.rules[0]
    assert (top.rule, top.shared_techniques, top.same_logsource) == ("proc_creation_comsvcs_minidump", ["T1218.011"], True)
    assert top.score == 3 + 2 + len(top.shared_fields)
    assert 1 <= len(result.rules) <= 5
    assert [(-entry.score, entry.rule) for entry in result.rules] == sorted((-entry.score, entry.rule) for entry in result.rules)


def test_run_events_covers_every_rule_of_the_log_source(spec_run: Path) -> None:
    result = run_events(spec_run)
    process_rules = sorted(path.stem for path in RULES_DIR.glob("proc_creation_*.yml"))
    assert [hits.rule for hits in result.rules] == process_rules
    assert not any(hits.matches_all_attack for hits in result.rules)
    assert read_json(spec_run / EVENT_HITS_FILE)["schema_key"] == "process_creation"


def _overlap_run(spec_run: Path) -> Path:
    shortlist(spec_run)
    run_events(spec_run)
    shutil.copy(example_file(WINDOWS_EXAMPLE, "overlap.json"), spec_run / OVERLAP_FILE)
    return spec_run


def test_the_example_overlap_passes(spec_run: Path) -> None:
    assert check_overlap(_overlap_run(spec_run)) == []


def test_new_is_rejected_when_an_existing_rule_matches_every_attack_event(spec_run: Path) -> None:
    run_dir = _overlap_run(spec_run)
    hits = EventHits(
        schema_version=SCHEMA_VERSION,
        schema_key="process_creation",
        rules=[RuleEventHits(rule="proc_creation_comsvcs_minidump", attack=[0, 1, 2], benign=[], matches_all_attack=True)],
    )
    write_json(run_dir / EVENT_HITS_FILE, hits.model_dump())
    assert check_overlap(run_dir) == [
        f"{OVERLAP_FILE}: verdict: cannot be new, proc_creation_comsvcs_minidump already matches every attack event"
    ]


def test_every_shortlisted_rule_must_be_compared(spec_run: Path) -> None:
    run_dir = _overlap_run(spec_run)
    overlap = read_json(run_dir / OVERLAP_FILE)
    overlap["compared_rules"] = overlap["compared_rules"][1:]
    write_json(run_dir / OVERLAP_FILE, overlap)
    assert check_overlap(run_dir) == [
        f"{OVERLAP_FILE}: compared_rules: missing shortlisted rules: proc_creation_comsvcs_minidump"
    ]


def test_overlap_needs_the_code_outputs(spec_run: Path) -> None:
    shutil.copy(example_file(WINDOWS_EXAMPLE, "overlap.json"), spec_run / OVERLAP_FILE)
    assert check_overlap(spec_run) == [
        f"{SHORTLIST_FILE}: missing; run `python -m translator shortlist`",
        f"{EVENT_HITS_FILE}: missing; run `python -m translator run-events`",
    ]
