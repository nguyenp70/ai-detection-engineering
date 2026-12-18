"""Compile Sigma rules into SQL that DuckDB can run."""

from __future__ import annotations

import logging
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

from dac.duckdb_backend import DuckDBBackend

logger = logging.getLogger(__name__)


def compile_rule_text(
    rule_yaml: str, table: str, pipeline: ProcessingPipeline | None = None
) -> list[str]:
    """Convert Sigma YAML into one SQL query per rule in the document.

    DuckDB differences from the sqlite backend live in ``dac.duckdb_backend``,
    in one place, and each is covered by a test. ``pipeline`` adapts the rules to a
    dataset's field names (see ``dac.pipelines``). Without it the query uses Sigma's
    field names, which is what the synthetic test tables use.
    """
    if not table.isidentifier():
        # The table name is interpolated into SQL, so only plain identifiers are allowed.
        raise ValueError(f"Invalid table name: {table!r}")
    backend = DuckDBBackend(processing_pipeline=pipeline, table=table)
    return backend.convert(SigmaCollection.from_yaml(rule_yaml))


def compile_rule_file(
    path: Path, table: str, pipeline: ProcessingPipeline | None = None
) -> list[str]:
    """Read a Sigma rule file and compile it."""
    logger.info("Compiling %s", path)
    with path.open(encoding="utf-8") as handle:
        return compile_rule_text(handle.read(), table, pipeline)
