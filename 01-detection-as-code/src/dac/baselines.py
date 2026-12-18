"""Benign baseline A: the events in an OTRF recording that are not part of the simulated attack.

``tests/attack_labels.yml`` names the processes that ran the attack in each recording (the
roots). Every process a root started, directly or further down, is attack too, following the
Sysmon 1 ParentProcessGuid links. A Sysmon event is attack when its acting process is in that
set. Everything else, including all non-Sysmon events, is benign. The method and its limits
are described in ``reports/benign_baselines.md``.
"""
from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass

import duckdb

from dac.pipelines import SYSMON_CHANNEL

logger = logging.getLogger(__name__)

# Columns the split reads. A recording without Sysmon 1 events has no ParentProcessGuid.
LINEAGE_COLUMNS = ("ProcessGuid", "ParentProcessGuid", "SourceProcessGUID")

# Sysmon events whose acting process is the source process: 8 is CreateRemoteThread and 10 is
# ProcessAccess. In every other Sysmon event the acting process is ProcessGuid.
SOURCE_PROCESS_EVENT_IDS = (8, 10)


@dataclass(frozen=True)
class Split:
    """Event counts of one recording after the split."""

    total: int
    attack: int
    benign: int
    attack_processes: int


def _check_identifier(table: str) -> None:
    if not table.isidentifier():
        # Table names are interpolated into SQL, so only plain identifiers are allowed.
        raise ValueError(f"Invalid table name: {table!r}")


def _add_missing_lineage_columns(connection: duckdb.DuckDBPyConnection, table: str) -> None:
    # DuckDB column names are case-insensitive.
    existing = {row[0].lower() for row in connection.execute(f"DESCRIBE {table}").fetchall()}
    for name in LINEAGE_COLUMNS:
        if name.lower() not in existing:
            connection.execute(f'ALTER TABLE {table} ADD COLUMN "{name}" VARCHAR')


def attack_process_guids(
    connection: duckdb.DuckDBPyConnection, table: str, roots: Iterable[str]
) -> set[str]:
    """Return the lower-case GUIDs of the roots and every process they started, at any depth."""
    _check_identifier(table)
    _add_missing_lineage_columns(connection, table)
    children: dict[str, list[str]] = {}
    rows = connection.execute(
        f"SELECT lower(ParentProcessGuid), lower(ProcessGuid) FROM {table} "
        "WHERE Channel = $channel AND EventID = 1 AND ProcessGuid IS NOT NULL",
        {"channel": SYSMON_CHANNEL},
    ).fetchall()
    for parent, child in rows:
        children.setdefault(parent, []).append(child)
    attack: set[str] = set()
    pending = [root.lower() for root in roots]
    while pending:
        guid = pending.pop()
        if guid not in attack:
            attack.add(guid)
            pending.extend(children.get(guid, []))
    return attack


def create_benign_table(
    connection: duckdb.DuckDBPyConnection, source: str, target: str, roots: Iterable[str]
) -> Split:
    """Copy the events of ``source`` that are not attack into a new table ``target``."""
    _check_identifier(source)
    _check_identifier(target)
    guids = attack_process_guids(connection, source, roots)
    connection.execute("CREATE TEMP TABLE attack_guids (guid VARCHAR)")
    connection.executemany("INSERT INTO attack_guids VALUES (?)", [[guid] for guid in sorted(guids)])
    event_ids = ", ".join(str(event_id) for event_id in SOURCE_PROCESS_EVENT_IDS)
    acting = (
        f"lower(CASE WHEN EventID IN ({event_ids}) THEN SourceProcessGUID ELSE ProcessGuid END)"
    )
    # COALESCE: an event without a process GUID (NULL) is benign, not dropped.
    is_attack = (
        f"COALESCE(Channel = $channel AND {acting} IN (SELECT guid FROM attack_guids), FALSE)"
    )
    connection.execute(
        f"CREATE TABLE {target} AS SELECT * FROM {source} WHERE NOT {is_attack}",
        {"channel": SYSMON_CHANNEL},
    )
    connection.execute("DROP TABLE attack_guids")
    [(total,)] = connection.execute(f"SELECT count(*) FROM {source}").fetchall()
    [(benign,)] = connection.execute(f"SELECT count(*) FROM {target}").fetchall()
    split = Split(total=total, attack=total - benign, benign=benign, attack_processes=len(guids))
    logger.debug("Split %s into %s: %s", source, target, split)
    return split
