"""Pydantic models of the JSON artifacts in a run folder.

Every model forbids unknown keys, so a misspelled key fails the check instead of being ignored.
Counts and event values use strict types: JSON ``"15"`` or ``true`` is not a number of minutes.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    StringConstraints,
    field_validator,
    model_validator,
)

SCHEMA_VERSION = 1
SOURCE_LANGUAGES = ("spl", "kql", "sql", "sigma", "other")
SourceLanguage = Literal["spl", "kql", "sql", "sigma", "other"]
Verdict = Literal["new", "partial", "duplicate"]
# Sigma rule levels.
Severity = Literal["informational", "low", "medium", "high", "critical"]
Risk = Literal["low", "medium", "high"]
TECHNIQUE_PATTERN = r"^T\d{4}(\.\d{3})?$"
TITLE_MAX_LENGTH = 100
EXPLANATION_MIN_LENGTH = 300
MIN_SCENARIOS_PER_SIDE = 2

Text = Annotated[StrictStr, StringConstraints(strip_whitespace=True, min_length=1)]
TechniqueId = Annotated[StrictStr, StringConstraints(pattern=TECHNIQUE_PATTERN)]
Count = Annotated[StrictInt, Field(ge=0)]
EventValue = StrictStr | StrictInt


class Artifact(BaseModel):
    """Base of every artifact model: unknown keys are errors."""

    model_config = ConfigDict(extra="forbid")


# --- run.json ----------------------------------------------------------------------------------


class StepRecord(Artifact):
    """One workflow step that ran on this run folder, with the model its recipe pins."""

    workflow: Text
    step: Text
    model: Text
    recorded_at: Text


class RunMeta(Artifact):
    """``run.json``: the run's identity, inputs, recorded steps and frozen artifact hashes."""

    schema_version: Literal[1]
    run_id: Text
    created: Text
    request_file: Literal["request.md"]
    source_rule_file: StrictStr | None
    source_language: SourceLanguage | None
    steps: list[StepRecord]
    frozen: dict[StrictStr, Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}$")]]
    status: Text

    @field_validator("created")
    @classmethod
    def _created_is_utc(cls, value: str) -> str:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() != timedelta(0):
            raise ValueError("must be an ISO 8601 timestamp in UTC")
        return value


# --- 01-spec/spec.json ------------------------------------------------------------------------


class AttackMapping(Artifact):
    """ATT&CK tactics (shortnames such as ``stealth``) and technique IDs."""

    tactics: list[Text] = Field(min_length=1)
    techniques: list[TechniqueId] = Field(min_length=1)


class Device(Artifact):
    os: Literal["windows", "linux"]


class LogSource(Artifact):
    product: Text
    category: Text


class ExpectedVolume(Artifact):
    alerts_per_day_min: Count
    alerts_per_day_max: Count
    basis: Text


class Schedule(Artifact):
    interval_minutes: Annotated[StrictInt, Field(gt=0)]
    lookback_minutes: Annotated[StrictInt, Field(gt=0)]
    rationale: Text


class Operational(Artifact):
    """How loud the rule is and how often it runs. Severity becomes the Sigma ``level``."""

    severity: Severity
    expected_volume: ExpectedVolume
    schedule: Schedule


class Scenario(Artifact):
    """A synthetic event and what it shows."""

    description: Text
    event: dict[StrictStr, EventValue] = Field(min_length=1)


class Scenarios(Artifact):
    attack: list[Scenario] = Field(min_length=MIN_SCENARIOS_PER_SIDE)
    benign: list[Scenario] = Field(min_length=MIN_SCENARIOS_PER_SIDE)


class Spec(Artifact):
    """``01-spec/spec.json``: agent 1's description of the detection to build."""

    schema_version: Literal[1]
    run_id: Text
    input_kind: Literal["request", "rule", "both"]
    source_language: SourceLanguage | None
    title: Annotated[Text, StringConstraints(max_length=TITLE_MAX_LENGTH)]
    detects: Text
    attack: AttackMapping
    device: Device
    logsource: LogSource
    fields: list[Text] = Field(min_length=1)
    operational: Operational
    explanation: Annotated[Text, StringConstraints(min_length=EXPLANATION_MIN_LENGTH)]
    scenarios: Scenarios


# --- 02-overlap -------------------------------------------------------------------------------


class ShortlistEntry(Artifact):
    """An existing project 01 rule that may overlap the spec, and why it was picked."""

    rule: Text
    score: Count
    shared_techniques: list[Text]
    same_logsource: StrictBool
    shared_fields: list[Text]


class Shortlist(Artifact):
    """``02-overlap/shortlist.json``."""

    schema_version: Literal[1]
    rules: list[ShortlistEntry]


class RuleEventHits(Artifact):
    """Which spec events (by index) an existing rule matches."""

    rule: Text
    attack: list[Count]
    benign: list[Count]
    matches_all_attack: StrictBool


class EventHits(Artifact):
    """``02-overlap/event_hits.json``."""

    schema_version: Literal[1]
    schema_key: Text
    rules: list[RuleEventHits]


class Overlap(Artifact):
    """``02-overlap/overlap.json``: agent 2's verdict on whether the rule is needed."""

    verdict: Verdict
    compared_rules: list[Text]
    reasons: list[Text] = Field(min_length=1)
    extend_rule: Text | None
    why_not_needed: list[Text]

    @model_validator(mode="after")
    def _verdict_details(self) -> Overlap:
        if self.verdict == "partial" and self.extend_rule is None:
            raise ValueError("extend_rule is required when verdict is partial")
        if self.verdict != "new" and not self.why_not_needed:
            raise ValueError(f"why_not_needed must not be empty when verdict is {self.verdict}")
        return self


class Decision(Artifact):
    """``02-overlap/decision.json``: whether to go on, with the user's answer verbatim."""

    recorded: Literal[True]
    verdict: Verdict
    asked_user: StrictBool
    user_answer: StrictStr | None
    proceed: StrictBool


# --- 03-author --------------------------------------------------------------------------------


class RulebookDecision(Artifact):
    """How the author applied one rulebook entry."""

    id: Text
    applicable: StrictBool
    reason: Text
    risk: Risk
    narrowed: StrictBool
    how: Text | None


class AuthorNotes(Artifact):
    """``03-author/notes.json``."""

    rule_stem: Text
    rulebook: list[RulebookDecision]
    fp_notes: list[Text]
    references: list[Text]


# --- 04-validate ------------------------------------------------------------------------------


class AddedEvent(Artifact):
    """An event agent 4 added to the test cases, and why."""

    event: dict[StrictStr, EventValue] = Field(min_length=1)
    why: Text


class AddedEvents(Artifact):
    """``04-validate/added_events.yml``: events added on top of the spec's (add-only)."""

    match: list[AddedEvent]
    no_match: list[AddedEvent]


class GateResult(Artifact):
    """One gate of a harness attempt."""

    name: Text
    passed: StrictBool
    detail: StrictStr
    command: StrictStr | None
    returncode: StrictInt | None


class ValidationStatus(Artifact):
    """``04-validate/status.json``, written by code; the validate loop stops on ``passed``."""

    passed: StrictBool
    attempt: Count
    failed_gates: list[Text]
