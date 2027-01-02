"""Benign baseline A: the attack/benign split of the OTRF replay recordings.

The split itself is tested on a small hand-made table. The labels in ``tests/attack_labels.yml``
are checked against ``tests/replay.yml`` always, and against the recordings when they are in
``data/`` (skipped per recording otherwise).
"""
from __future__ import annotations

import functools
import re
from pathlib import Path
from typing import Any

import duckdb
import pytest
import yaml
from sigma.rule import SigmaRule

from dac.baselines import attack_process_guids, create_benign_table
from dac.compile import compile_rule_file
from dac.datasets import DATA_DIR, load_otrf_dataset
from dac.events import is_linux
from dac.pipelines import SYSMON_CHANNEL, otrf_pipeline

TESTS_DIR = Path(__file__).resolve().parent
RULE_FILES = sorted((TESTS_DIR.parent / "rules").glob("*.yml"))
GUID = re.compile(r"^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$")


def _read(name: str) -> dict[str, Any]:
    with (TESTS_DIR / name).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


REPLAY = _read("replay.yml")
LABELS = _read("attack_labels.yml")["datasets"]


def _roots(dataset: str) -> list[str]:
    return [root["guid"] for root in LABELS[dataset]["roots"]]


def _needs(dataset: str) -> pytest.MarkDecorator:
    path = DATA_DIR / REPLAY["datasets"][dataset]["file"]
    return pytest.mark.skipif(not path.exists(), reason=f"dataset not downloaded: {path.name}")


@pytest.fixture()
def lineage_table() -> duckdb.DuckDBPyConnection:
    """root -> child -> grandchild, an unrelated process, and events of each kind."""
    connection = duckdb.connect()
    connection.execute(
        "CREATE TABLE raw (Channel VARCHAR, EventID INTEGER, ProcessGuid VARCHAR,"
        " ParentProcessGuid VARCHAR, SourceProcessGUID VARCHAR, note VARCHAR)"
    )
    rows = [
        (SYSMON_CHANNEL, 1, "{C}", "{ROOT}", None, "child started by root"),
        (SYSMON_CHANNEL, 1, "{G}", "{C}", None, "grandchild"),
        (SYSMON_CHANNEL, 1, "{X}", "{EXPLORER}", None, "unrelated process"),
        (SYSMON_CHANNEL, 3, "{root}", None, None, "network event of the root, GUID in lower case"),
        (SYSMON_CHANNEL, 10, None, None, "{G}", "grandchild opens a process"),
        (SYSMON_CHANNEL, 10, None, None, "{X}", "unrelated process opens a process"),
        (SYSMON_CHANNEL, 13, "{X}", None, None, "unrelated registry write"),
        ("Security", 1102, None, None, None, "log cleared, no process"),
        ("Security", 4688, "{C}", None, None, "not Sysmon, so not attributed"),
    ]
    connection.executemany("INSERT INTO raw VALUES (?, ?, ?, ?, ?, ?)", rows)
    return connection


def test_attack_processes_are_the_roots_and_their_descendants(lineage_table: duckdb.DuckDBPyConnection) -> None:
    assert attack_process_guids(lineage_table, "raw", ["{ROOT}"]) == {"{root}", "{c}", "{g}"}


def test_benign_table_keeps_only_non_attack_events(lineage_table: duckdb.DuckDBPyConnection) -> None:
    split = create_benign_table(lineage_table, "raw", "benign", ["{ROOT}"])
    notes = {row[0] for row in lineage_table.execute("SELECT note FROM benign").fetchall()}
    assert notes == {
        "unrelated process",
        "unrelated process opens a process",
        "unrelated registry write",
        "log cleared, no process",
        "not Sysmon, so not attributed",
    }
    assert (split.total, split.attack, split.benign, split.attack_processes) == (9, 4, 5, 3)


def test_recording_without_lineage_columns_is_supported() -> None:
    connection = duckdb.connect()
    connection.execute("CREATE TABLE raw (Channel VARCHAR, EventID INTEGER)")
    connection.execute("INSERT INTO raw VALUES ('Security', 1102)")
    split = create_benign_table(connection, "raw", "benign", ["{ROOT}"])
    assert (split.attack, split.benign) == (0, 1)


def test_labels_cover_every_replay_dataset() -> None:
    assert set(LABELS) == set(REPLAY["datasets"])


@pytest.mark.parametrize("dataset", LABELS)
def test_label_entry(dataset: str) -> None:
    roots = LABELS[dataset]["roots"]
    assert roots
    for root in roots:
        assert GUID.match(root["guid"]), root["guid"]
        assert root["host"] and root["process"] and root["why"].strip()


def test_housekeeping_flag_is_only_on_the_log_clear_rule() -> None:
    flagged = {
        rule
        for rule, entry in REPLAY["rules"].items()
        for expectation in entry.get("replay", {}).values()
        if expectation.get("lab_housekeeping")
    }
    assert flagged == {"win_security_audit_log_cleared"}


@functools.cache
def _split_recording(dataset: str) -> duckdb.DuckDBPyConnection:
    connection = duckdb.connect()
    load_otrf_dataset(connection, DATA_DIR / REPLAY["datasets"][dataset]["file"], "events")
    create_benign_table(connection, "events", "benign", _roots(dataset))
    return connection


@pytest.mark.parametrize("dataset", [pytest.param(name, marks=_needs(name)) for name in LABELS])
def test_every_root_is_in_its_recording(dataset: str) -> None:
    connection = _split_recording(dataset)
    for guid in _roots(dataset):
        [(count,)] = connection.execute(
            "SELECT count(*) FROM events WHERE lower(ProcessGuid) = $g"
            " OR lower(ParentProcessGuid) = $g OR lower(SourceProcessGUID) = $g",
            {"g": guid.lower()},
        ).fetchall()
        assert count > 0, f"root {guid} not found"


@pytest.mark.parametrize("dataset", [pytest.param(name, marks=_needs(name)) for name in LABELS])
def test_split_agrees_with_replay_expectations(dataset: str) -> None:
    """Expected attack hits fall on attack events; lab housekeeping hits fall on benign ones."""
    connection = _split_recording(dataset)
    for rule_path in RULE_FILES:
        # The OTRF recordings hold only Windows events, so Linux rules are not replayed.
        if is_linux(SigmaRule.from_yaml(rule_path.read_text(encoding="utf-8")).logsource):
            continue
        entry = REPLAY["rules"][rule_path.stem].get("replay", {}).get(dataset, {})
        expected = entry.get("hits", 0)
        housekeeping = entry.get("lab_housekeeping", False)
        counts = {}
        for table in ("events", "benign"):
            [query] = compile_rule_file(rule_path, table, otrf_pipeline())
            [(counts[table],)] = connection.execute(f"SELECT count(*) FROM ({query})").fetchall()
        benign_hits = counts["benign"]
        attack_hits = counts["events"] - benign_hits
        want = (0, expected) if housekeeping else (expected, 0)
        assert (attack_hits, benign_hits) == want, rule_path.stem
