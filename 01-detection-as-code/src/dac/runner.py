"""Run compiled detections against events stored in DuckDB."""

from __future__ import annotations

import logging

import duckdb

logger = logging.getLogger(__name__)


def run_query(connection: duckdb.DuckDBPyConnection, query: str) -> list[tuple]:
    """Execute a compiled detection query and return the matching rows."""
    logger.debug("Running query: %s", query)
    return connection.execute(query).fetchall()
