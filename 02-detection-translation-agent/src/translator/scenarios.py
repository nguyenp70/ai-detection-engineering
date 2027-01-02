"""Synthetic scenario events: which event schema they use and which of them a rule matches.

The schemas are project 01's (``dac.events``), so a spec's events load into the same DuckDB
tables that project 01's unit tests use.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import duckdb
from sigma.rule import SigmaLogSource

from dac.compile import compile_rule_text
from dac.events import EVENT_ID_COLUMN, EVENT_SCHEMAS, load_events, schema_key
from dac.runner import run_query

EVENTS_TABLE = "events"


def schema_for(logsource: Mapping[str, Any]) -> str:
    """Return the ``dac.events.EVENT_SCHEMAS`` key for a Sigma logsource mapping.

    Raises ValueError when project 01 has no schema for it.
    """
    return schema_key(SigmaLogSource.from_dict(dict(logsource)))


def event_problems(events: Sequence[Mapping[str, Any]], schema: str, label: str = "event") -> list[str]:
    """Return one message per event that has fields outside the schema."""
    fields = EVENT_SCHEMAS[schema]
    problems = []
    for index, event in enumerate(events):
        unknown = sorted(set(event) - set(fields))
        if unknown:
            problems.append(f"{label}[{index}]: fields not in the {schema} schema: {', '.join(unknown)}")
    return problems


def run_rule_on_events(rule_yaml: str, schema: str, events: Sequence[Mapping[str, Any]]) -> set[int]:
    """Return the indices of ``events`` that the Sigma rule matches.

    Same method as project 01's tests/test_rule_cases.py: load the events into a DuckDB table
    with the schema and run the rule compiled without a field-mapping pipeline.
    """
    [query] = compile_rule_text(rule_yaml, EVENTS_TABLE)
    with duckdb.connect() as connection:
        load_events(connection, EVENTS_TABLE, schema, events)
        rows = run_query(connection, f'SELECT "{EVENT_ID_COLUMN}" FROM ({query})')
    return {row[0] for row in rows}
