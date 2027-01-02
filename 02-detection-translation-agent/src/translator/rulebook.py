"""The user's rulebook (``rulebook.md``): parse the entries and enforce them as tests.

Each entry is a fenced YAML block. An entry applies to rules of its log source; the author
records a decision per applicable entry in ``03-author/notes.json``. ``check_rulebook`` runs the
entry's events through the candidate rule, and ``rulebook_cases`` turns them into permanent
project 01 unit cases.
"""
from __future__ import annotations

from collections.abc import Sequence
from functools import cache
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import Field, StringConstraints, ValidationError, model_validator

from translator.mdblocks import yaml_blocks
from translator.paths import RULEBOOK_FILE
from translator.scenarios import event_problems, run_rule_on_events, schema_for
from translator.schemas import Artifact, AuthorNotes, LogSource, Scenario, Text

RULEBOOK_NAME = "rulebook.md"
ENTRY_ID_PATTERN = r"^RB-\d{3}$"
FILTER_PREFIX = "filter_rulebook_"


class RulebookEntry(Artifact):
    """One rule the user set for every future detection."""

    id: Annotated[str, StringConstraints(pattern=ENTRY_ID_PATTERN)]
    applies_to: LogSource
    rule: Text
    risk: Literal["low", "high"]
    narrowing: Text | None = None
    suppress_events: list[Scenario] = Field(min_length=1)
    still_alert_events: list[Scenario] = Field(default_factory=list)

    @model_validator(mode="after")
    def _risky_entries_are_narrowed(self) -> RulebookEntry:
        if self.risk == "high" and self.narrowing is None:
            raise ValueError("narrowing is required when risk is high")
        if self.risk == "high" and not self.still_alert_events:
            raise ValueError("still_alert_events needs at least 1 event when risk is high")
        return self

    @property
    def schema(self) -> str:
        """The project 01 event schema of ``applies_to``."""
        return schema_for(self.applies_to.model_dump())

    @property
    def filter_name(self) -> str:
        """The detection block that applies this entry, e.g. ``filter_rulebook_rb_001``."""
        return FILTER_PREFIX + self.id.lower().replace("-", "_")


def parse_entries(blocks: Sequence[Any], source: str = RULEBOOK_NAME) -> list[RulebookEntry]:
    """Validate rulebook blocks; raise ValueError listing every problem.

    Besides the model, each entry's events must fit the event schema of its ``applies_to``,
    and ids must be unique.
    """
    entries, problems, seen = [], [], set()
    for index, block in enumerate(blocks):
        try:
            entry = RulebookEntry.model_validate(block)
        except ValidationError as error:
            problems += [f"{source}: entry {index}: {'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors()]
            continue
        if entry.id in seen:
            problems.append(f"{source}: {entry.id}: duplicate id")
        seen.add(entry.id)
        try:
            schema = entry.schema
        except ValueError as error:
            problems.append(f"{source}: {entry.id}: applies_to: {error}")
            continue
        for side in ("suppress_events", "still_alert_events"):
            events = [scenario.event for scenario in getattr(entry, side)]
            problems += event_problems(events, schema, f"{source}: {entry.id}: {side}")
        entries.append(entry)
    if problems:
        raise ValueError("\n".join(problems))
    return entries


@cache
def _load(path: Path) -> tuple[RulebookEntry, ...]:
    return tuple(parse_entries(yaml_blocks(path), Path(path).name))


def load_rulebook(path: Path = RULEBOOK_FILE) -> list[RulebookEntry]:
    """Parse every entry of the rulebook file (cached per path)."""
    return list(_load(Path(path)))


def applicable_entries(schema: str, path: Path = RULEBOOK_FILE) -> list[RulebookEntry]:
    """The entries whose ``applies_to`` is the event schema ``schema``."""
    return [entry for entry in load_rulebook(path) if entry.schema == schema]


def _detection_blocks(candidate_yaml: str) -> set[str]:
    rule = yaml.safe_load(candidate_yaml)
    detection = rule.get("detection") if isinstance(rule, dict) else None
    return set(detection) if isinstance(detection, dict) else set()


def check_rulebook(
    candidate_yaml: str,
    notes: AuthorNotes,
    schema: str,
    label: str = "03-author/candidate.yml",
    path: Path = RULEBOOK_FILE,
) -> list[str]:
    """Return every way the candidate breaks the rulebook. Empty means it follows every entry.

    * every applicable entry has a decision in notes.json, with the entry's risk;
    * the rule matches none of an entry's ``suppress_events``;
    * an entry marked applicable (relevant) has its ``filter_rulebook_*`` block and the rule
      still matches every ``still_alert_events`` event;
    * a high-risk entry marked applicable is narrowed, with a non-empty ``how``.
    """
    problems = []
    entries = applicable_entries(schema, path)
    decisions = {decision.id: decision for decision in notes.rulebook}
    known = {entry.id for entry in entries}
    problems += [
        f"03-author/notes.json: rulebook: {entry_id} is not an entry for the {schema} log source"
        for entry_id in sorted(set(decisions) - known)
    ]
    blocks = _detection_blocks(candidate_yaml)
    for entry in entries:
        decision = decisions.get(entry.id)
        if decision is None:
            problems.append(f"03-author/notes.json: rulebook: no decision for {entry.id}")
            continue
        if decision.risk != entry.risk:
            problems.append(f"03-author/notes.json: rulebook: {entry.id} risk is {entry.risk}, not {decision.risk}")
        events = [scenario.event for scenario in entry.suppress_events]
        for index in sorted(run_rule_on_events(candidate_yaml, schema, events)):
            problems.append(f"{label}: matches {entry.id} suppress_events[{index}]: {entry.suppress_events[index].description}")
        if not decision.applicable:
            continue
        if entry.filter_name not in blocks:
            problems.append(f"{label}: detection: no {entry.filter_name} block for {entry.id}")
        if entry.risk == "high" and not (decision.narrowed and (decision.how or "").strip()):
            problems.append(
                f"03-author/notes.json: rulebook: {entry.id} is high risk: set narrowed to true and say how in `how`"
            )
        events = [scenario.event for scenario in entry.still_alert_events]
        matched = run_rule_on_events(candidate_yaml, schema, events) if events else set()
        for index in sorted(set(range(len(events))) - matched):
            problems.append(
                f"{label}: misses {entry.id} still_alert_events[{index}]: {entry.still_alert_events[index].description}"
            )
    return problems


def rulebook_cases(
    notes: AuthorNotes, schema: str, path: Path = RULEBOOK_FILE
) -> tuple[list[Scenario], list[Scenario]]:
    """The rulebook's extra (match, no_match) unit cases for a rule of ``schema``.

    Every applicable entry adds its suppress events as no_match cases; an entry the author
    marked relevant also adds its still-alert events as match cases.
    """
    relevant = {decision.id for decision in notes.rulebook if decision.applicable}
    extra_match, extra_no_match = [], []
    for entry in applicable_entries(schema, path):
        extra_no_match += entry.suppress_events
        if entry.id in relevant:
            extra_match += entry.still_alert_events
    return extra_match, extra_no_match
