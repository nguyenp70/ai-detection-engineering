"""The rulebook: RB-001 parses, and each entry is enforced on the rule with its synthetic events."""
from __future__ import annotations

from typing import Any

import pytest

from translator.rulebook import applicable_entries, check_rulebook, load_rulebook, parse_entries, rulebook_cases
from translator.schemas import AuthorNotes

SCHEMA = "process_creation"
# A synthetic rule that alerts on any program run from Downloads or the user's Temp folder, so
# every still-alert event of RB-001 can match it.
BASE_RULE = r"""
title: Program Run From a User Folder
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|contains:
      - '\Downloads\'
      - '\AppData\Local\Temp\'
{filter}
  condition: {condition}
"""
BLANKET_FILTER = r"""
  filter_rulebook_rb_001:
    Image|endswith: '\Microsoft.exe'
"""
NARROWED_FILTER = r"""
  filter_rulebook_rb_001:
    Image|re|i: '^C:\\Users\\[^\\]+\\Downloads\\Microsoft\.exe$'
    OriginalFileName: 'Microsoft.exe'
"""


def _rule(filter_block: str | None) -> str:
    if filter_block is None:
        return BASE_RULE.format(filter="", condition="selection")
    return BASE_RULE.format(filter=filter_block.strip("\n"), condition="selection and not filter_rulebook_rb_001")


def _decision(**changes: Any) -> dict[str, Any]:
    decision = {"id": "RB-001", "applicable": True, "reason": "Relevant: the rule alerts on programs in Downloads.",
                "risk": "high", "narrowed": True, "how": "Path and original file name both required."}
    return {**decision, **changes}


def _notes(*decisions: dict[str, Any]) -> AuthorNotes:
    return AuthorNotes(rule_stem="proc_creation_user_folder_program", rulebook=list(decisions), fp_notes=[], references=[])


def _entry(**changes: Any) -> dict[str, Any]:
    entry = {
        "id": "RB-002",
        "applies_to": {"product": "windows", "category": "process_creation"},
        "rule": "Do not trigger on the backup agent.",
        "risk": "low",
        "suppress_events": [{"description": "backup agent", "event": {"Image": "C:\\Program Files\\Backup\\agent.exe"}}],
    }
    return {**entry, **changes}


def test_rb_001_parses() -> None:
    [entry] = load_rulebook()
    assert (entry.id, entry.risk, entry.schema, entry.filter_name) == ("RB-001", "high", SCHEMA, "filter_rulebook_rb_001")
    assert entry.narrowing and len(entry.suppress_events) >= 1 and len(entry.still_alert_events) >= 2
    assert [e.id for e in applicable_entries(SCHEMA)] == ["RB-001"]
    assert applicable_entries("linux_process_creation") == []


def test_a_narrowed_filter_passes() -> None:
    assert check_rulebook(_rule(NARROWED_FILTER), _notes(_decision()), SCHEMA) == []


def test_a_blanket_file_name_filter_fails_still_alert() -> None:
    problems = check_rulebook(_rule(BLANKET_FILTER), _notes(_decision()), SCHEMA)
    assert any("misses RB-001 still_alert_events[0]: A renamed binary" in problem for problem in problems)
    assert any("misses RB-001 still_alert_events[1]" in problem for problem in problems)


def test_a_rule_without_the_filter_matches_the_suppress_events() -> None:
    problems = check_rulebook(_rule(None), _notes(_decision()), SCHEMA)
    assert any("matches RB-001 suppress_events[0]" in problem for problem in problems)
    assert any("no filter_rulebook_rb_001 block" in problem for problem in problems)


def test_an_unflagged_high_risk_entry_fails() -> None:
    problems = check_rulebook(_rule(NARROWED_FILTER), _notes(_decision(narrowed=False, how=None)), SCHEMA)
    assert problems == ["03-author/notes.json: rulebook: RB-001 is high risk: set narrowed to true and say how in `how`"]


def test_every_applicable_entry_needs_a_decision_with_its_risk() -> None:
    assert check_rulebook(_rule(NARROWED_FILTER), _notes(), SCHEMA) == [
        "03-author/notes.json: rulebook: no decision for RB-001"
    ]
    assert any("risk is high, not low" in problem for problem in check_rulebook(_rule(NARROWED_FILTER), _notes(_decision(risk="low")), SCHEMA))


def test_an_irrelevant_entry_still_enforces_its_suppress_events() -> None:
    notes = _notes(_decision(applicable=False, narrowed=False, how=None))
    assert check_rulebook(_rule(None), notes, SCHEMA)[0].startswith("03-author/candidate.yml: matches RB-001 suppress_events[0]")
    rundll32_only = _rule(None).replace("Image|contains:", "OriginalFileName: 'RUNDLL32.EXE'\n    Image|contains:")
    assert check_rulebook(rundll32_only, notes, SCHEMA) == []


def test_rulebook_cases_become_unit_cases() -> None:
    match, no_match = rulebook_cases(_notes(_decision()), SCHEMA)
    [entry] = load_rulebook()
    assert (match, no_match) == (entry.still_alert_events, entry.suppress_events)
    assert rulebook_cases(_notes(_decision(applicable=False)), SCHEMA) == ([], entry.suppress_events)


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (_entry(risk="high"), "narrowing is required when risk is high"),
        (_entry(risk="high", narrowing="Only the signed agent."), "still_alert_events needs at least 1 event"),
        (_entry(id="RB-2"), "String should match pattern"),
        (_entry(owner="me"), "Extra inputs are not permitted"),
        (_entry(suppress_events=[]), "List should have at least 1 item"),
        (_entry(suppress_events=[{"description": "x", "event": {"ProcessName": "agent.exe"}}]), "fields not in the process_creation schema"),
        (_entry(applies_to={"product": "windows", "category": "dns_query"}), "No event schema"),
    ],
)
def test_a_malformed_entry_fails(entry: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_entries([entry], "test.md")


def test_duplicate_ids_fail() -> None:
    with pytest.raises(ValueError, match="RB-002: duplicate id"):
        parse_entries([_entry(), _entry()], "test.md")
