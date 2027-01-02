"""Replay tests: every rule runs against every OTRF recording listed in ``tests/replay.yml``.

A rule must return exactly the hit count recorded for a dataset under its ``replay`` entry,
and 0 hits on every other dataset. The counts were taken from the raw events, not from rule
output, so a failure means the rule, the pipeline or the recording changed.

Tests that need a recording skip when its JSON file is not in ``data/``, one dataset at a
time. The checks on ``replay.yml`` itself always run. Download steps are in
``reports/schema.md``.
"""
from __future__ import annotations

import functools
import hashlib
import re
from pathlib import Path
from typing import Any

import duckdb
import pytest
import yaml
from sigma.rule import SigmaRule

from dac.compile import compile_rule_file
from dac.datasets import DATA_DIR, load_otrf_dataset
from dac.events import is_linux
from dac.pipelines import otrf_pipeline
from dac.runner import run_query

TESTS_DIR = Path(__file__).resolve().parent
RULES_DIR = TESTS_DIR.parent / "rules"
RULE_FILES = {path.stem: path for path in sorted(RULES_DIR.glob("*.yml"))}
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
TABLE = "events"


def load_replay() -> dict[str, Any]:
    with (TESTS_DIR / "replay.yml").open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


REPLAY = load_replay()
DATASETS: dict[str, dict[str, str]] = REPLAY["datasets"]
RULES: dict[str, dict[str, Any]] = REPLAY["rules"]


def dataset_path(name: str) -> Path:
    return DATA_DIR / DATASETS[name]["file"]


def needs_dataset(name: str) -> pytest.MarkDecorator:
    path = dataset_path(name)
    return pytest.mark.skipif(not path.exists(), reason=f"dataset not downloaded: {path.name}")


@functools.cache
def dataset_connection(name: str) -> duckdb.DuckDBPyConnection:
    """Load a recording once per test session; the replay queries only read it."""
    connection = duckdb.connect()
    load_otrf_dataset(connection, dataset_path(name), TABLE)
    return connection


@functools.cache
def rule_query(rule: str) -> str:
    [query] = compile_rule_file(RULE_FILES[rule], TABLE, otrf_pipeline())
    return query


def load_rule(rule: str) -> SigmaRule:
    with RULE_FILES[rule].open(encoding="utf-8") as handle:
        return SigmaRule.from_yaml(handle.read())


def rule_techniques(rule: str) -> set[str]:
    return {tag.name.upper() for tag in load_rule(rule).tags if tag.namespace == "attack"}


def expected_hits(rule: str, dataset: str) -> int:
    return RULES[rule].get("replay", {}).get(dataset, {}).get("hits", 0)


def test_replay_file_lists_every_rule() -> None:
    assert set(RULES) == set(RULE_FILES)


@pytest.mark.parametrize("name", DATASETS)
def test_dataset_entry(name: str) -> None:
    entry = DATASETS[name]
    assert entry["file"].endswith(".json")
    assert entry["path"].startswith("datasets/atomic/windows/")
    assert entry["path"].endswith(f"/{name}.zip")
    assert SHA256.match(entry["zip_sha256"]) and SHA256.match(entry["json_sha256"])
    assert TECHNIQUE.match(entry["simulates"])


@pytest.mark.parametrize("rule", RULES)
def test_rule_entry(rule: str) -> None:
    entry = RULES[rule]
    techniques = rule_techniques(rule)
    assert ("replay" in entry) != ("unit_tested_only" in entry), (
        "a rule needs either replay datasets or a unit_tested_only reason"
    )
    if "unit_tested_only" in entry:
        assert entry["unit_tested_only"].strip()
        assert entry["technique"] in techniques
        return
    assert entry["replay"], "replay needs at least one dataset"
    for dataset, expectation in entry["replay"].items():
        assert dataset in DATASETS, f"unknown dataset {dataset}"
        assert isinstance(expectation["hits"], int) and expectation["hits"] > 0
        assert expectation["technique"] in techniques, f"{expectation['technique']} not tagged"
        assert expectation["events"].strip()


@pytest.mark.parametrize(
    "name", [pytest.param(name, marks=needs_dataset(name)) for name in DATASETS]
)
def test_dataset_file_matches_recorded_hash(name: str) -> None:
    digest = hashlib.sha256(dataset_path(name).read_bytes()).hexdigest()
    assert digest == DATASETS[name]["json_sha256"], "recording differs from the one counted"


@pytest.mark.parametrize(
    ("rule", "dataset"),
    [
        pytest.param(rule, dataset, id=f"{rule}-{dataset}", marks=needs_dataset(dataset))
        for rule in RULE_FILES
        # The OTRF recordings hold only Windows events, so Linux rules are not replayed.
        if not is_linux(load_rule(rule).logsource)
        for dataset in DATASETS
    ],
)
def test_replay_hit_count(rule: str, dataset: str) -> None:
    hits = run_query(dataset_connection(dataset), rule_query(rule))
    assert len(hits) == expected_hits(rule, dataset)
