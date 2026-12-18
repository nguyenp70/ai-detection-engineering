"""The synthetic benign generator (baseline B) is deterministic and writes schema-valid events."""
from __future__ import annotations

from pathlib import Path

import duckdb
import pytest

from dac import benign
from dac.events import EVENT_ID_COLUMN, SCHEMAS, load_events

SMALL_FLEET = benign.Fleet(workstations=3, servers=1, days=1, it_workstations=1, finance_workstations=1, timesheet_users=1)
SQL_TYPES = {"VARCHAR": str, "INTEGER": int}


@pytest.fixture(scope="module")
def default_events() -> list[benign.BenignEvent]:
    return benign.generate()


def test_same_seed_gives_identical_events() -> None:
    first, second = benign.generate(7, SMALL_FLEET), benign.generate(7, SMALL_FLEET)
    assert first == second
    assert benign.digest(first) == benign.digest(second)


def test_different_seed_gives_different_events() -> None:
    assert benign.digest(benign.generate(7, SMALL_FLEET)) != benign.digest(benign.generate(8, SMALL_FLEET))


def test_every_event_has_exactly_its_schema_fields_with_the_right_types(default_events: list[benign.BenignEvent]) -> None:
    for event in default_events:
        schema = SCHEMAS[event.logsource]
        assert set(event.fields) == set(schema), event
        for name, value in event.fields.items():
            assert value is None or isinstance(value, SQL_TYPES[schema[name]]), (name, event)


def test_every_log_source_and_behavior_is_generated(default_events: list[benign.BenignEvent]) -> None:
    assert {event.logsource for event in default_events} == set(SCHEMAS)
    behaviors = {event.behavior for event in default_events}
    assert set(benign.EMITTERS) <= behaviors, "behaviors with a rate that never occurred"


def test_events_load_with_the_unit_test_loader() -> None:
    """load_events rejects fields outside the schema, so this also checks schema validity."""
    events = benign.generate(7, SMALL_FLEET)
    connection = duckdb.connect()
    for logsource in SCHEMAS:
        rows = [event.fields for event in events if event.logsource == logsource]
        load_events(connection, logsource, logsource, rows)
        [(count,)] = connection.execute(f"SELECT count(*) FROM {logsource}").fetchall()
        assert count == len(rows) > 0


def test_bulk_loader_matches_the_unit_test_loader(tmp_path: Path) -> None:
    events = benign.generate(7, SMALL_FLEET)
    bulk, reference = duckdb.connect(), duckdb.connect()
    benign.load_written_events(bulk, benign.write_events(events, tmp_path))
    for logsource, schema in SCHEMAS.items():
        load_events(reference, logsource, logsource, [e.fields for e in events if e.logsource == logsource])
        columns = ", ".join(f'"{name}"' for name in [EVENT_ID_COLUMN, *schema])
        query = f"SELECT {columns} FROM {logsource} ORDER BY 1"
        assert bulk.execute(query).fetchall() == reference.execute(query).fetchall()
        assert bulk.execute(f"DESCRIBE {logsource}").fetchall()[2:] == reference.execute(f"DESCRIBE {logsource}").fetchall()[1:]


def test_write_events_rejects_fields_outside_the_schema(tmp_path: Path) -> None:
    bad = benign.BenignEvent("security", "test", {"EventID": 4624, "Hostname": "WS01"})
    with pytest.raises(ValueError, match="Hostname"):
        benign.write_events([bad], tmp_path)
