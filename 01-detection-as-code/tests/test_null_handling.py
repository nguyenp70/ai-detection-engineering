"""A missing field (NULL) does not match a selection, so ``not selection`` matches it.

SQL three-valued logic makes ``NOT (NULL ILIKE ...)`` NULL, which drops the row.
The backend wraps negated expressions so NULL counts as "no match" first.
"""
from __future__ import annotations

from pathlib import Path

import duckdb
import pytest

from dac.compile import compile_rule_file, compile_rule_text
from dac.events import EVENT_ID_COLUMN, load_events
from dac.runner import run_query

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

RULE_TEMPLATE = """
title: NULL handling test
logsource:
  category: process_creation
  product: windows
detection:
  sel_image:
    Image|endswith: '\\cmd.exe'
  sel_cli:
    CommandLine|contains: 'whoami'
  sel_parent:
    ParentImage|endswith: '\\explorer.exe'
  condition: {condition}
"""

# Every event has Image cmd.exe. The others differ in which fields are missing.
EVENTS = [
    {"Image": "C:\\Windows\\System32\\cmd.exe"},  # 0: no CommandLine, no ParentImage
    {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami"},  # 1: no ParentImage
    {"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c dir"},  # 2: no ParentImage
    {  # 3: all fields present
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd /c whoami",
        "ParentImage": "C:\\Windows\\explorer.exe",
    },
]

CASES = [
    # NOT over a missing field: Sigma treats the missing field as "no match", so NOT is true.
    pytest.param("sel_image and not sel_parent", {0, 1, 2}, id="not-null-field"),
    pytest.param("sel_image and not sel_cli", {0, 2}, id="not-null-and-nonmatching-field"),
    pytest.param("sel_image and not (sel_cli or sel_parent)", {0, 2}, id="not-or-group"),
    pytest.param("sel_image and not (sel_cli and sel_parent)", {0, 1, 2}, id="not-and-group"),
    pytest.param("sel_image and not 1 of sel_p*", {0, 1, 2}, id="not-1-of"),
    pytest.param("not not sel_parent", {3}, id="double-not"),
    # Without NOT, a missing field still does not match.
    pytest.param("sel_parent", {3}, id="plain-null-field-no-match"),
    pytest.param("sel_cli", {1, 3}, id="plain-selection"),
    pytest.param("sel_cli or sel_parent", {1, 3}, id="or-with-null"),
    pytest.param("sel_cli and sel_parent", {3}, id="and-with-null"),
]


def matched_events(query: str, events: list[dict], schema: str) -> set[int]:
    connection = duckdb.connect()
    load_events(connection, "events", schema, events)
    return {row[0] for row in run_query(connection, f'SELECT "{EVENT_ID_COLUMN}" FROM ({query})')}


@pytest.mark.parametrize(("condition", "expected"), CASES)
def test_null_field_semantics(condition: str, expected: set[int]) -> None:
    [query] = compile_rule_text(RULE_TEMPLATE.format(condition=condition), "events")
    assert matched_events(query, EVENTS, "process_creation") == expected, query


def test_lsass_rule_matches_when_source_image_is_missing() -> None:
    """The reproduced bug: ``selection and not 1 of filter_*`` dropped events with no SourceImage."""
    events = [
        {"TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1fffff"},
        {
            "SourceImage": "C:\\Windows\\System32\\svchost.exe",
            "TargetImage": "C:\\Windows\\system32\\lsass.exe",
            "GrantedAccess": "0x1fffff",
        },
    ]
    [query] = compile_rule_file(RULES_DIR / "proc_access_lsass_memory_read.yml", "events")
    assert matched_events(query, events, "process_access") == {0}, query
