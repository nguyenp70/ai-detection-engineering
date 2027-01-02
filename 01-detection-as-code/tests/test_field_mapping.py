"""The OTRF pipeline maps Sigma fields to OTRF columns and scopes each rule to its log source.

These tests use synthetic events in the OTRF shape, so they run without the downloaded dataset.
"""

from __future__ import annotations

import json
from pathlib import Path

import duckdb
import pytest
from sigma.exceptions import SigmaTransformationError
from sigma.rule import SigmaRule

from dac.compile import compile_rule_file, compile_rule_text
from dac.datasets import load_otrf_dataset
from dac.events import is_linux
from dac.pipelines import SYSMON_CHANNEL, otrf_pipeline
from dac.runner import run_query

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
RULE_FILES = sorted(RULES_DIR.glob("*.yml"))
CASE_COLUMN = "case_id"

REG_SAVE = {"Image": "C:\\Windows\\System32\\reg.exe", "CommandLine": "reg save HKLM\\sam sam"}
RUN_KEY = {
    "TargetObject": "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
    "Details": "powershell -w hidden -f C:\\Users\\Public\\u.ps1",
}

# Synthetic events with OTRF column names, one table for all log sources, like a recording.
OTRF_EVENTS = [
    # 0: Sysmon process creation.
    {"Channel": SYSMON_CHANNEL, "EventID": 1, **REG_SAVE},
    # 1: The same process in Security 4688, which the pipeline does not use for process_creation.
    {
        "Channel": "security",
        "EventID": 4688,
        "SourceName": "Microsoft-Windows-Security-Auditing",
        "NewProcessName": REG_SAVE["Image"],
        "CommandLine": REG_SAVE["CommandLine"],
    },
    # 2: Sysmon process access.
    {
        "Channel": SYSMON_CHANNEL,
        "EventID": 10,
        "SourceImage": "C:\\Users\\Public\\p.exe",
        "TargetImage": "C:\\Windows\\system32\\lsass.exe",
        "GrantedAccess": "0x1010",
    },
    # 3: Sysmon registry value set.
    {"Channel": SYSMON_CHANNEL, "EventID": 13, **RUN_KEY},
    # 4: Security log cleared. The provider is in SourceName, not Provider_Name.
    {"Channel": "Security", "EventID": 1102, "SourceName": "Microsoft-Windows-Eventlog"},
    # 5: The dataset also writes the channel in lower case.
    {"Channel": "security", "EventID": 1102, "SourceName": "Microsoft-Windows-Eventlog"},
    # 6: Right event ID, wrong provider.
    {"Channel": "Security", "EventID": 1102, "SourceName": "Microsoft-Windows-Security-Auditing"},
    # 7: Right event ID and provider, wrong channel.
    {"Channel": "Application", "EventID": 1102, "SourceName": "Microsoft-Windows-Eventlog"},
    # 8: Process creation fields on a Sysmon event that is not event 1.
    {"Channel": SYSMON_CHANNEL, "EventID": 10, **REG_SAVE},
    # 9: Run key fields on Sysmon event 12 (key create or delete), not 13.
    {"Channel": SYSMON_CHANNEL, "EventID": 12, **RUN_KEY},
]

# Rules not listed must return nothing.
EXPECTED_HITS = {
    "proc_creation_reg_save_credential_hives": {0},
    "proc_access_lsass_memory_read": {2},
    "registry_set_run_key_suspicious_value": {3},
    "win_security_audit_log_cleared": {4, 5},
}


@pytest.fixture()
def otrf_table(tmp_path: Path) -> duckdb.DuckDBPyConnection:
    path = tmp_path / "otrf_events.json"
    with path.open("w", encoding="utf-8") as handle:
        for index, event in enumerate(OTRF_EVENTS):
            handle.write(json.dumps({CASE_COLUMN: index, **event}) + "\n")
    connection = duckdb.connect()
    load_otrf_dataset(connection, path, "events")
    return connection


def test_provider_name_maps_to_source_name() -> None:
    [query] = compile_rule_file(
        RULES_DIR / "win_security_audit_log_cleared.yml", "events", otrf_pipeline()
    )
    assert "SourceName ILIKE 'Microsoft-Windows-Eventlog'" in query
    assert "Provider_Name" not in query


def test_sysmon_fields_keep_their_names() -> None:
    [query] = compile_rule_file(
        RULES_DIR / "proc_creation_reg_save_credential_hives.yml", "events", otrf_pipeline()
    )
    assert "Channel ILIKE 'Microsoft-Windows-Sysmon/Operational'" in query
    assert "EventID=1)" in query
    assert "Image ILIKE" in query and "CommandLine ILIKE" in query


def test_without_pipeline_sigma_field_names_are_kept() -> None:
    [query] = compile_rule_file(RULES_DIR / "win_security_audit_log_cleared.yml", "events")
    assert "Provider_Name ILIKE" in query
    assert "SourceName" not in query and "Channel" not in query


def test_unsupported_logsource_fails() -> None:
    rule = """
title: DNS query
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName: example.test
  condition: selection
"""
    with pytest.raises(SigmaTransformationError, match="not supported by the OTRF pipeline"):
        compile_rule_text(rule, "events", otrf_pipeline())


def test_loader_adds_missing_columns_as_null(tmp_path: Path) -> None:
    connection = duckdb.connect()
    path = tmp_path / "one_event.json"
    path.write_text(json.dumps(OTRF_EVENTS[4]) + "\n", encoding="utf-8")
    added = load_otrf_dataset(connection, path, "events")
    assert "Image" in added and "OriginalFileName" in added
    assert "Provider_Name" not in added, "Provider_Name is mapped to SourceName"
    assert {"Channel", "EventID", "SourceName"}.isdisjoint(added)
    assert connection.execute('SELECT "Image" FROM events').fetchall() == [(None,)]


# The OTRF table holds only Windows events, so Linux rules are not run on it.
WINDOWS_RULE_FILES = [
    path
    for path in RULE_FILES
    if not is_linux(SigmaRule.from_yaml(path.read_text(encoding="utf-8")).logsource)
]


@pytest.mark.parametrize("rule_path", WINDOWS_RULE_FILES, ids=lambda p: p.stem)
def test_rule_matches_only_its_log_source_events(
    rule_path: Path, otrf_table: duckdb.DuckDBPyConnection
) -> None:
    [query] = compile_rule_file(rule_path, "events", otrf_pipeline())
    hits = {row[0] for row in run_query(otrf_table, f"SELECT {CASE_COLUMN} FROM ({query})")}
    assert hits == EXPECTED_HITS.get(rule_path.stem, set()), query
