"""Smoke test: a Sigma rule compiles and matches only the intended synthetic events."""

import duckdb
import pytest

from dac.compile import compile_rule_text
from dac.runner import run_query

WHOAMI_RULE = r"""
title: Whoami Execution
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\whoami.exe'
  condition: selection
"""


@pytest.fixture()
def events() -> duckdb.DuckDBPyConnection:
    connection = duckdb.connect()
    connection.execute(
        "CREATE TABLE events (Image VARCHAR, CommandLine VARCHAR)"
    )
    connection.execute(
        "INSERT INTO events VALUES (?, ?), (?, ?)",
        [
            "C:\\Windows\\System32\\whoami.exe", "whoami /all",
            "C:\\Windows\\System32\\notepad.exe", "notepad.exe",
        ],
    )
    return connection


def test_whoami_rule_matches_only_whoami(events: duckdb.DuckDBPyConnection) -> None:
    [query] = compile_rule_text(WHOAMI_RULE, "events")
    rows = run_query(events, query)
    assert [row[0] for row in rows] == ["C:\\Windows\\System32\\whoami.exe"]


def test_matching_is_case_insensitive(events: duckdb.DuckDBPyConnection) -> None:
    events.execute("INSERT INTO events VALUES ('C:\\WINDOWS\\SYSTEM32\\WHOAMI.EXE', 'WHOAMI')")
    [query] = compile_rule_text(WHOAMI_RULE, "events")
    images = {row[0] for row in run_query(events, query)}
    assert "C:\\WINDOWS\\SYSTEM32\\WHOAMI.EXE" in images


def test_table_name_must_be_plain_identifier() -> None:
    with pytest.raises(ValueError):
        compile_rule_text("title: x", "events; DROP TABLE events")
