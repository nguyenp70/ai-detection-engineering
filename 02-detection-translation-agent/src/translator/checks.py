"""Schema gates for the run folder's artifacts. Each check returns a list of problems.

An empty list means the artifact passed. Every check also fails when an artifact frozen by an
earlier stage has changed (see ``runs.freeze``).
"""
from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, TypeAdapter, ValidationError

from dac.events import EVENT_SCHEMAS
from dac.operational import validate_operational
from translator.attack import validate_mapping
from translator.runs import (
    ATTACK_CHECK_FILE,
    CANDIDATE_FILE,
    DECISION_FILE,
    EVENT_HITS_FILE,
    NOTES_FILE,
    OVERLAP_FILE,
    REQUEST_FILE,
    RUN_FILE,
    SHORTLIST_FILE,
    SOURCE_RULE_FILE,
    SPEC_FILE,
    load_run,
    verify_frozen,
    write_json,
)
from translator.scenarios import event_problems, schema_for
from translator.schemas import Decision, EventHits, Overlap, Shortlist, Spec

# The artifacts each stage's ``check --freeze`` records; source_rule.txt only when it exists.
STAGE_ARTIFACTS = {
    "request": (REQUEST_FILE, SOURCE_RULE_FILE),
    "spec": (SPEC_FILE, ATTACK_CHECK_FILE),
    "overlap": (SHORTLIST_FILE, EVENT_HITS_FILE, OVERLAP_FILE),
    "decision": (DECISION_FILE,),
    "candidate": (CANDIDATE_FILE, NOTES_FILE),
}


def _error_messages(label: str, error: ValidationError, prefix: tuple[Any, ...] = ()) -> list[str]:
    messages = []
    for item in error.errors():
        location = ".".join(str(part) for part in (*prefix, *item["loc"]))
        messages.append(f"{label}: {location}: {item['msg']}" if location else f"{label}: {item['msg']}")
    return messages


def _read_json(run_dir: Path, name: str) -> tuple[Any, list[str]]:
    """Return the parsed JSON file, or None and the reason it could not be read."""
    path = Path(run_dir) / name
    if not path.is_file():
        return None, [f"{name}: missing"]
    try:
        return json.loads(path.read_text(encoding="utf-8")), []
    except json.JSONDecodeError as error:
        return None, [f"{name}: not valid JSON: {error}"]


def _validate(model: type[BaseModel], run_dir: Path, name: str) -> tuple[Any, list[str]]:
    """Return the validated model instance (or None) and the problems."""
    data, problems = _read_json(run_dir, name)
    if data is None:
        return None, problems
    try:
        return model.model_validate(data), []
    except ValidationError as error:
        return None, _error_messages(name, error)


def frozen_problems(run_dir: Path) -> list[str]:
    """One problem per artifact frozen by an earlier stage that is missing or changed."""
    try:
        changed = verify_frozen(run_dir)
    except (OSError, ValueError) as error:
        return [f"{RUN_FILE}: cannot be read: {error}"]
    return [f"{name}: changed after it was frozen by an earlier stage" for name in changed]


@cache
def _field_adapter(model: type[BaseModel], name: str) -> TypeAdapter[Any]:
    info = model.model_fields[name]
    return TypeAdapter(Annotated[info.annotation, info])


def _validate_sections(model: type[BaseModel], data: Any, label: str, partial: bool) -> tuple[dict[str, Any], list[str]]:
    """Validate each top-level key of ``data`` on its own; return the valid ones and the problems.

    With ``partial`` a missing top-level key is not a problem, so a spec can be checked while
    it is being written. Unknown keys are always problems.
    """
    if not isinstance(data, dict):
        return {}, [f"{label}: must be a JSON object"]
    problems = [f"{label}: {key}: Extra inputs are not permitted" for key in sorted(set(data) - set(model.model_fields))]
    values = {}
    for name, info in model.model_fields.items():
        if name not in data:
            if not partial and info.is_required():
                problems.append(f"{label}: {name}: Field required")
            continue
        try:
            values[name] = _field_adapter(model, name).validate_python(data[name])
        except ValidationError as error:
            problems += _error_messages(label, error, (name,))
    return values, problems


def check_request(run_dir: Path) -> list[str]:
    """request.md is not empty and run.json is valid."""
    problems = []
    request = Path(run_dir) / REQUEST_FILE
    if not request.is_file() or not request.read_text(encoding="utf-8").strip():
        problems.append(f"{REQUEST_FILE}: missing or empty")
    try:
        load_run(run_dir)
    except (OSError, ValueError) as error:
        return problems + [f"{RUN_FILE}: not valid: {error}"]
    return problems + frozen_problems(run_dir)


def check_attack(run_dir: Path, attack: Any) -> list[str]:
    """Check the spec's ``attack`` section against the pinned bundle; on a pass write attack_check.json."""
    try:
        mapping = _field_adapter(Spec, "attack").validate_python(attack)
    except ValidationError as error:
        return _error_messages(SPEC_FILE, error, ("attack",))
    result = validate_mapping(mapping.tactics, mapping.techniques)
    if result.problems:
        return [f"{SPEC_FILE}: attack: {problem}" for problem in result.problems]
    write_json(
        Path(run_dir) / ATTACK_CHECK_FILE,
        {"attack_version": result.version, "tactics": mapping.tactics, "techniques": result.techniques},
    )
    return []


def _schema_problems(values: dict[str, Any]) -> list[str]:
    """Device, log source, field and event checks against project 01's event schemas."""
    problems = []
    logsource = values.get("logsource")
    device = values.get("device")
    if logsource is not None and device is not None and device.os != logsource.product:
        problems.append(f"{SPEC_FILE}: device.os ({device.os}) does not match logsource.product ({logsource.product})")
    if logsource is None:
        return problems
    try:
        schema = schema_for(logsource.model_dump())
    except ValueError as error:
        return problems + [f"{SPEC_FILE}: logsource: {error}"]
    known = EVENT_SCHEMAS[schema]
    if "fields" in values:
        unknown = [name for name in values["fields"] if name not in known]
        if unknown:
            problems.append(f"{SPEC_FILE}: fields: not in the {schema} schema: {', '.join(unknown)}")
    scenarios = values.get("scenarios")
    if scenarios is not None:
        for side in ("attack", "benign"):
            events = [scenario.event for scenario in getattr(scenarios, side)]
            problems += event_problems(events, schema, f"{SPEC_FILE}: scenarios.{side}")
    return problems


def _duplicate_problems(values: dict[str, Any]) -> list[str]:
    scenarios = values.get("scenarios")
    if scenarios is None:
        return []
    seen: dict[str, str] = {}
    problems = []
    for side in ("attack", "benign"):
        for index, scenario in enumerate(getattr(scenarios, side)):
            key = json.dumps(scenario.event, sort_keys=True)
            where = f"scenarios.{side}[{index}]"
            if key in seen:
                problems.append(f"{SPEC_FILE}: {where}: same event as {seen[key]}")
            else:
                seen[key] = where
    return problems


def _operational_problems(values: dict[str, Any]) -> list[str]:
    operational = values.get("operational")
    if operational is None:
        return []
    # Project 01's own check, so the spec and the finished rule follow the same schedule rules.
    rule_value = {
        "schedule": operational.schedule.model_dump(exclude={"rationale"}),
        "expected_volume": operational.expected_volume.model_dump(),
    }
    return [f"{SPEC_FILE}: {problem}" for problem in validate_operational(rule_value)]


def check_spec(run_dir: Path, partial: bool = False) -> list[str]:
    """Validate 01-spec/spec.json: schema, event schema fit, ATT&CK mapping, no duplicate events.

    ``partial`` allows missing top-level sections and validates the present ones. On an ATT&CK
    pass, writes 01-spec/attack_check.json with the technique names.
    """
    problems = frozen_problems(run_dir)
    data, read_problems = _read_json(run_dir, SPEC_FILE)
    if data is None:
        return problems + read_problems
    values, section_problems = _validate_sections(Spec, data, SPEC_FILE, partial)
    problems += section_problems
    problems += _schema_problems(values)
    problems += _duplicate_problems(values)
    problems += _operational_problems(values)
    if "attack" in values:
        problems += check_attack(run_dir, data["attack"])
    return problems


def check_overlap(run_dir: Path) -> list[str]:
    """Validate 02-overlap/overlap.json against the code's shortlist and event hits.

    Besides the extend_rule and why_not_needed rules, compared_rules must include every rule
    of shortlist.json, and the verdict cannot be ``new`` when an existing rule matches every
    attack event of the spec (event_hits.json).
    """
    overlap, problems = _validate(Overlap, run_dir, OVERLAP_FILE)
    shortlist, shortlist_problems = _validate(Shortlist, run_dir, SHORTLIST_FILE)
    event_hits, hits_problems = _validate(EventHits, run_dir, EVENT_HITS_FILE)
    problems += [f"{problem}; run `python -m translator shortlist`" for problem in shortlist_problems]
    problems += [f"{problem}; run `python -m translator run-events`" for problem in hits_problems]
    if overlap is not None and shortlist is not None:
        missing = [entry.rule for entry in shortlist.rules if entry.rule not in overlap.compared_rules]
        if missing:
            problems.append(f"{OVERLAP_FILE}: compared_rules: missing shortlisted rules: {', '.join(missing)}")
    if overlap is not None and event_hits is not None and overlap.verdict == "new":
        covering = [hits.rule for hits in event_hits.rules if hits.matches_all_attack]
        if covering:
            problems.append(
                f"{OVERLAP_FILE}: verdict: cannot be new, {', '.join(covering)} already matches every attack event"
            )
    return frozen_problems(run_dir) + problems


def check_decision(run_dir: Path) -> list[str]:
    """Validate 02-overlap/decision.json against overlap.json.

    The verdict must equal the overlap verdict, and a partial or duplicate verdict needs the
    user's answer: the pipeline only goes on past an overlap when the user said so.
    """
    problems = frozen_problems(run_dir)
    decision, decision_problems = _validate(Decision, run_dir, DECISION_FILE)
    overlap, overlap_problems = _validate(Overlap, run_dir, OVERLAP_FILE)
    problems += decision_problems + overlap_problems
    if decision is None:
        return problems
    if overlap is not None and decision.verdict != overlap.verdict:
        problems.append(f"{DECISION_FILE}: verdict {decision.verdict} does not match {OVERLAP_FILE} verdict {overlap.verdict}")
    if decision.verdict != "new":
        if not decision.asked_user:
            problems.append(f"{DECISION_FILE}: asked_user must be true when the verdict is {decision.verdict}")
        if not (decision.user_answer or "").strip():
            problems.append(f"{DECISION_FILE}: user_answer is required when the verdict is {decision.verdict}")
    return problems


CHECKS = {
    "request": check_request,
    "spec": check_spec,
    "overlap": check_overlap,
    "decision": check_decision,
}


def stage_artifacts(run_dir: Path, stage: str) -> list[str]:
    """The artifacts of ``stage`` that exist in the run folder, for ``runs.freeze``."""
    return [name for name in STAGE_ARTIFACTS[stage] if (Path(run_dir) / name).is_file()]
