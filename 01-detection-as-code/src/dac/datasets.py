"""Load OTRF Security-Datasets JSON files into DuckDB.

The files are not in git (``data/`` is ignored). See ``reports/schema.md`` for how to
download them and for the schema.
"""

from __future__ import annotations

import logging
from pathlib import Path

import duckdb

from dac.pipelines import otrf_columns

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parents[2] / "data"

# Empire "shell reg save HKLM\sam" recording (ATT&CK T1003.002), unzipped from
# empire_shell_reg_dump_sam.zip.
OTRF_REG_DUMP_SAM = DATA_DIR / "empire_shell_reg_dump_sam_2020-09-22042823.json"


def load_otrf_dataset(connection: duckdb.DuckDBPyConnection, path: Path, table: str) -> list[str]:
    """Load an OTRF newline-delimited JSON file into ``table`` and return the columns added.

    ``timestampformat='ISO'`` is needed because DuckDB detects one timestamp format for the
    whole file. OTRF events mix ``2020-09-22 04:28:20`` (EventTime) with
    ``2020-09-22 08:28:20.866`` (UtcTime), so auto-detection picks one and then fails on
    the other. With ISO only ``@timestamp`` becomes a TIMESTAMP and the rest stay VARCHAR.

    A rule compiled with ``dac.pipelines.otrf_pipeline`` can reference a column that a
    recording does not have, which DuckDB rejects as an unknown column. Such columns are
    added as NULL, which in Sigma terms is a missing field that matches nothing.
    """
    if not table.isidentifier():
        raise ValueError(f"Invalid table name: {table!r}")
    connection.execute(
        f"CREATE TABLE {table} AS SELECT * FROM read_json_auto($path, timestampformat='ISO')",
        {"path": str(path)},
    )
    # DuckDB column names are case-insensitive.
    existing = {row[0].lower() for row in connection.execute(f"DESCRIBE {table}").fetchall()}
    columns = otrf_columns()
    added = [name for name in columns if name.lower() not in existing]
    for name in added:
        connection.execute(f'ALTER TABLE {table} ADD COLUMN "{name}" {columns[name]}')
    logger.debug("Loaded %s into %s, added NULL columns %s", path.name, table, added)
    return added
