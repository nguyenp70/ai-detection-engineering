"""Load synthetic events into DuckDB tables with a fixed schema per Sigma log source."""
from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from typing import Any

import duckdb
from sigma.rule import SigmaLogSource

logger = logging.getLogger(__name__)

# Column used to tell which test events a query returned.
EVENT_ID_COLUMN = "_event_index"

# Field names follow Sysmon and the Windows Security log, which is what Sigma rules expect
# before any field mapping. Keyed by Sigma logsource category, or service when there is no category.
SCHEMAS: dict[str, dict[str, str]] = {
    "process_creation": {
        "Image": "VARCHAR",
        "OriginalFileName": "VARCHAR",
        "CommandLine": "VARCHAR",
        "ParentImage": "VARCHAR",
        "ParentCommandLine": "VARCHAR",
        "User": "VARCHAR",
        "IntegrityLevel": "VARCHAR",
    },
    "process_access": {
        "SourceImage": "VARCHAR",
        "TargetImage": "VARCHAR",
        "GrantedAccess": "VARCHAR",
        "CallTrace": "VARCHAR",
    },
    "registry_set": {
        "EventType": "VARCHAR",
        "Image": "VARCHAR",
        "TargetObject": "VARCHAR",
        "Details": "VARCHAR",
    },
    "security": {
        "EventID": "INTEGER",
        "Provider_Name": "VARCHAR",
        "Channel": "VARCHAR",
        "SubjectUserName": "VARCHAR",
        "SubjectDomainName": "VARCHAR",
    },
}


def schema_key(logsource: SigmaLogSource) -> str:
    """Return the SCHEMAS key for a rule's log source."""
    key = logsource.category or logsource.service
    if key not in SCHEMAS:
        raise ValueError(f"No event schema for log source {logsource}")
    return key


def load_events(
    connection: duckdb.DuckDBPyConnection,
    table: str,
    schema: str,
    events: Iterable[Mapping[str, Any]],
) -> None:
    """Create ``table`` with the named schema and insert ``events``.

    Each row also gets ``EVENT_ID_COLUMN``, its position in ``events``. Fields not in the
    schema raise ValueError, because a misspelled field would otherwise be silently NULL
    and turn a positive test into a false pass for "should not match".
    """
    if not table.isidentifier():
        raise ValueError(f"Invalid table name: {table!r}")
    columns = SCHEMAS[schema]
    column_sql = ", ".join(f'"{name}" {sql_type}' for name, sql_type in columns.items())
    connection.execute(f'CREATE TABLE {table} ("{EVENT_ID_COLUMN}" INTEGER, {column_sql})')

    names = list(columns)
    placeholders = ", ".join("?" for _ in range(len(names) + 1))
    rows = []
    for index, event in enumerate(events):
        unknown = set(event) - set(columns)
        if unknown:
            raise ValueError(f"Event {index} has fields not in the {schema} schema: {sorted(unknown)}")
        rows.append([index, *(event.get(name) for name in names)])
    if rows:
        connection.executemany(f"INSERT INTO {table} VALUES ({placeholders})", rows)
    logger.debug("Loaded %d events into %s", len(rows), table)
