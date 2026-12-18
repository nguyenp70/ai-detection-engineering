"""The OTRF pipeline fits the downloaded OTRF recording.

Skipped when the dataset is missing, because ``data/`` is not in git. See ``reports/schema.md``
for the download steps. Expected hit counts per rule belong to the replay tests (M3).
"""

from __future__ import annotations

from pathlib import Path

import duckdb
import pytest

from dac.compile import compile_rule_file
from dac.datasets import OTRF_REG_DUMP_SAM, load_otrf_dataset
from dac.pipelines import OTRF_LOGSOURCES, otrf_pipeline
from dac.runner import run_query

pytestmark = pytest.mark.skipif(
    not OTRF_REG_DUMP_SAM.exists(), reason=f"dataset not downloaded: {OTRF_REG_DUMP_SAM.name}"
)

Dataset = tuple[duckdb.DuckDBPyConnection, list[str]]

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
RULE_FILES = sorted(RULES_DIR.glob("*.yml"))


@pytest.fixture(scope="module")
def dataset() -> Dataset:
    """The recording in table ``events``, and the NULL columns the loader had to add."""
    connection = duckdb.connect()
    added = load_otrf_dataset(connection, OTRF_REG_DUMP_SAM, "events")
    return connection, added


def test_dataset_has_every_column_the_pipeline_uses(dataset: Dataset) -> None:
    _, added = dataset
    assert added == [], "these columns are missing from the recording"


@pytest.mark.parametrize("key", OTRF_LOGSOURCES)
def test_logsource_conditions_select_events(
    key: str, dataset: Dataset
) -> None:
    connection, _ = dataset
    _, conditions = OTRF_LOGSOURCES[key]
    # Same matching as the compiled rules: ILIKE for strings, = for numbers.
    where = " AND ".join(
        f'"{field}" ILIKE ${field}' if isinstance(value, str) else f'"{field}" = ${field}'
        for field, value in conditions.items()
    )
    query = f"SELECT count(*) FROM events WHERE {where}"
    [(count,)] = connection.execute(query, conditions).fetchall()
    assert count > 0, f"no {key} events match {conditions}"


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_runs_on_dataset(rule_path: Path, dataset: Dataset) -> None:
    connection, _ = dataset
    [query] = compile_rule_file(rule_path, "events", otrf_pipeline())
    run_query(connection, query)
