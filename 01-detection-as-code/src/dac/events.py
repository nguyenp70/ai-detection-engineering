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

# Windows schemas. Field names follow Sysmon and the Windows Security log, which is what Sigma
# rules expect before any field mapping. Keyed by Sigma logsource category, or service when there is no category.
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


# Linux rules get their own schemas, kept out of SCHEMAS: the OTRF pipeline and the benign
# generator iterate SCHEMAS and hold only Windows data, and there is no pinned OTRF or synthetic
# Linux data. Field names follow Sigma's Linux process_creation rules (auditd/Sysmon for Linux).
LINUX_PRODUCT = "linux"
LINUX_SCHEMAS: dict[str, dict[str, str]] = {
    "linux_process_creation": {
        "Image": "VARCHAR",
        "CommandLine": "VARCHAR",
        "ParentImage": "VARCHAR",
        "ParentCommandLine": "VARCHAR",
        "User": "VARCHAR",
        "CurrentDirectory": "VARCHAR",
    },
}
# Every schema ``load_events`` accepts.
EVENT_SCHEMAS: dict[str, dict[str, str]] = {**SCHEMAS, **LINUX_SCHEMAS}


def is_linux(logsource: SigmaLogSource) -> bool:
    """Return whether a rule's log source is a Linux one."""
    return logsource.product == LINUX_PRODUCT


def schema_key(logsource: SigmaLogSource) -> str:
    """Return the ``EVENT_SCHEMAS`` key for a rule's log source.

    Windows rules map to their category (or service) in ``SCHEMAS``; Linux rules map to
    ``linux_<category>`` in ``LINUX_SCHEMAS``. Raises ValueError when there is no schema.
    """
    if is_linux(logsource):
        key = f"{LINUX_PRODUCT}_{logsource.category}"
        if key not in LINUX_SCHEMAS:
            raise ValueError(f"No event schema for log source {logsource}")
        return key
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
    """Create ``table`` with the named ``EVENT_SCHEMAS`` schema and insert ``events``.

    Each row also gets ``EVENT_ID_COLUMN``, its position in ``events``. Fields not in the
    schema raise ValueError, because a misspelled field would otherwise be silently NULL
    and turn a positive test into a false pass for "should not match".
    """
    if not table.isidentifier():
        raise ValueError(f"Invalid table name: {table!r}")
    columns = EVENT_SCHEMAS[schema]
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
