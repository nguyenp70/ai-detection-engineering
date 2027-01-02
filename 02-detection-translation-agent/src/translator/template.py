"""The master Sigma template: scaffold a candidate rule from the spec and check the filled rule.

``templates/sigma_rule.md`` holds the template's prose and one YAML block that this module
reads. ``scaffold`` writes the blocks code owns (id, status, author, date, tags, references,
logsource, level, operational) and placeholders for the blocks agent 3 owns. It also copies
the template and ``rulebook.md`` into the run (03-author/sigma_rule.md and 03-author/rulebook.md)
and freezes the copies: every later check of the run reads them, not the live files.
``check_candidate`` is the gate for the filled rule, in stages:

* metadata: key order and required keys, no placeholder left, code-owned values equal the
  scaffold's, date is the run date, a new file name stem and id, valid ``operational``;
* logic: the rule parses, converts for every project 01 backend, and matches exactly the
  spec's attack events;
* rulebook: ``translator.rulebook.check_rulebook``;
* notes: notes.json is filled in, falsepositives and the ATT&CK references are present;
* full (no stage): all of them plus project 01's pySigma validators.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from functools import cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import ValidationError
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule

from dac.build import convert_duckdb, convert_elastic, convert_splunk
from dac.operational import OPERATIONAL_KEY, validate_operational
from translator.checks import check_spec, frozen_problems
from translator.mdblocks import yaml_blocks
from translator.paths import DAC_DIR, RULEBOOK_FILE, TEMPLATES_DIR
from translator.rulebook import applicable_entries, check_rulebook
from translator.runs import (
    CANDIDATE_FILE,
    NOTES_FILE,
    RULEBOOK_SNAPSHOT_FILE,
    SCAFFOLD_FILE,
    SPEC_FILE,
    TEMPLATE_SNAPSHOT_FILE,
    VALIDATE_CANDIDATE_FILE,
    freeze,
    load_run,
    write_json,
)
from translator.scenarios import run_rule_on_events, schema_for
from translator.schemas import Artifact, AuthorNotes, Spec, Text
from translator.validators import validation_issues

TEMPLATE_FILE = TEMPLATES_DIR / "sigma_rule.md"
EXISTING_RULES_DIR = DAC_DIR / "rules"
Source = Literal["author", "validate"]
SOURCES: dict[str, str] = {"author": CANDIDATE_FILE, "validate": VALIDATE_CANDIDATE_FILE}
STAGES = ("metadata", "logic", "rulebook", "notes")
BACKENDS: tuple[tuple[str, Callable[[Path], str]], ...] = (
    ("duckdb", convert_duckdb),
    ("splunk", convert_splunk),
    ("elastic", convert_elastic),
)


class TemplateSpec(Artifact):
    """The ``template:`` block of templates/sigma_rule.md."""

    key_order: list[Text]
    required: list[Text]
    code_owned: list[Text]
    author_owned: list[Text]
    placeholder: Text
    status: Text
    author: Text
    date_format: Text
    stem_patterns: dict[Text, Text]
    detection_block_pattern: Text
    rulebook_filter_prefix: Text
    reference_url: Text
    validators: Literal["all"]


@cache
def load_template(path: Path = TEMPLATE_FILE) -> TemplateSpec:
    """Parse the one YAML block of the template file that starts with ``template:``."""
    blocks = [block for block in yaml_blocks(path) if isinstance(block, dict) and "template" in block]
    if len(blocks) != 1:
        raise ValueError(f"{Path(path).name}: expected one yaml block starting with template:, found {len(blocks)}")
    return TemplateSpec.model_validate(blocks[0]["template"])


def technique_url(technique: str, template: TemplateSpec | None = None) -> str:
    """The ATT&CK page of a technique: T1218.011 -> https://attack.mitre.org/techniques/T1218/011/."""
    template = template or load_template()
    return template.reference_url.format(path=technique.replace(".", "/"))


def run_date(run_dir: Path) -> date:
    """The run's creation date (UTC), the value of the rule's ``date`` field."""
    return datetime.fromisoformat(load_run(run_dir).created).date()


def _load_spec(run_dir: Path) -> Spec:
    return Spec.model_validate_json((Path(run_dir) / SPEC_FILE).read_text(encoding="utf-8"))


def scaffold_rule(spec: Spec, created: date, rule_id: str, template: TemplateSpec) -> dict[str, Any]:
    """The candidate rule with code-owned blocks filled and placeholders for the others."""
    todo = template.placeholder
    operational = spec.operational
    rule = {
        "title": f"{todo}: rule title (agent 3)",
        "id": rule_id,
        "status": template.status,
        "description": f"{todo}: what the rule detects, why, and each filter (agent 3)",
        "references": [technique_url(technique, template) for technique in spec.attack.techniques],
        "author": template.author,
        "date": created,
        "tags": [f"attack.{tactic}" for tactic in spec.attack.tactics]
        + [f"attack.{technique.lower()}" for technique in spec.attack.techniques],
        "logsource": {"category": spec.logsource.category, "product": spec.logsource.product},
        "detection": f"{todo}: selection_* and filter_* blocks and a condition (agent 3)",
        "falsepositives": [f"{todo}: legitimate activity that can still match (agent 3)"],
        "level": operational.severity,
        OPERATIONAL_KEY: {
            "schedule": {
                "interval_minutes": operational.schedule.interval_minutes,
                "lookback_minutes": operational.schedule.lookback_minutes,
            },
            "expected_volume": {
                "alerts_per_day_min": operational.expected_volume.alerts_per_day_min,
                "alerts_per_day_max": operational.expected_volume.alerts_per_day_max,
                "basis": operational.expected_volume.basis,
            },
        },
    }
    return {key: rule[key] for key in template.key_order}


def dump_rule(rule: dict[str, Any]) -> str:
    """Rule YAML in template key order, block style."""
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=100, default_flow_style=False)


def scaffold(run_dir: Path, rule_id: str | None = None) -> list[str]:
    """Write 03-author/scaffold.yml, candidate.yml and notes.json from a passing spec.

    ``rule_id`` defaults to a fresh uuid4; examples pass a fixed one so they are reproducible.
    Also writes the run's copies of the template and the rulebook. scaffold.yml and both copies
    are frozen: the candidate's code-owned blocks are checked against the scaffold, and its
    template and rulebook checks read the copies, so no later edit of the live files or of
    the copies can weaken this run's gates.
    Refuses to overwrite existing files. Returns the written paths relative to the run.
    """
    run_dir = Path(run_dir)
    written = (SCAFFOLD_FILE, CANDIDATE_FILE, NOTES_FILE, TEMPLATE_SNAPSHOT_FILE, RULEBOOK_SNAPSHOT_FILE)
    existing = [name for name in written if (run_dir / name).exists()]
    if existing:
        raise FileExistsError(f"already scaffolded: {', '.join(existing)} exist")
    problems = check_spec(run_dir)
    if problems:
        raise ValueError("the spec does not pass `check spec`:\n" + "\n".join(problems))
    spec = _load_spec(run_dir)
    schema = schema_for(spec.logsource.model_dump())
    # Parse the live files first, so a broken template or rulebook leaves no copy behind.
    load_template()
    applicable_entries(schema)
    shutil.copyfile(TEMPLATE_FILE, run_dir / TEMPLATE_SNAPSHOT_FILE)
    shutil.copyfile(RULEBOOK_FILE, run_dir / RULEBOOK_SNAPSHOT_FILE)
    template = load_template(run_dir / TEMPLATE_SNAPSHOT_FILE)
    rule = scaffold_rule(spec, run_date(run_dir), rule_id or str(uuid.uuid4()), template)
    text = dump_rule(rule)
    (run_dir / SCAFFOLD_FILE).write_text(text, encoding="utf-8")
    (run_dir / CANDIDATE_FILE).write_text(text, encoding="utf-8")
    todo = template.placeholder
    notes = {
        "rule_stem": f"{todo}: file name stem (agent 3)",
        "rulebook": [
            {
                "id": entry.id,
                "applicable": True,
                "reason": f"{todo}: is {entry.id} relevant to this rule, and how is it applied (agent 3)",
                "risk": entry.risk,
                "narrowed": False,
                "how": None,
            }
            for entry in applicable_entries(schema, run_dir / RULEBOOK_SNAPSHOT_FILE)
        ],
        "fp_notes": [],
        "references": [],
    }
    write_json(run_dir / NOTES_FILE, notes)
    freeze(run_dir, [SCAFFOLD_FILE, TEMPLATE_SNAPSHOT_FILE, RULEBOOK_SNAPSHOT_FILE])
    return list(written)


# --- check_candidate ---------------------------------------------------------------------------


@dataclass
class Candidate:
    """Everything a candidate check reads, with the problems found while reading it."""

    label: str
    text: str | None = None
    rule: dict[str, Any] | None = None
    notes: AuthorNotes | None = None
    spec: Spec | None = None
    schema: str | None = None
    scaffold: dict[str, Any] | None = None
    created: date | None = None
    template: TemplateSpec | None = None  # from the run's frozen copy of the template
    rulebook_file: Path | None = None  # the run's frozen copy of rulebook.md
    problems: list[str] = field(default_factory=list)

    @property
    def stem(self) -> str | None:
        return self.notes.rule_stem if self.notes is not None else None


def _read_yaml_mapping(path: Path, label: str) -> tuple[str | None, dict[str, Any] | None, list[str]]:
    if not path.is_file():
        return None, None, [f"{label}: missing"]
    text = path.read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return text, None, [f"{label}: not valid YAML: {error}"]
    if not isinstance(data, dict):
        return text, None, [f"{label}: must be a YAML mapping"]
    return text, data, []


def load_candidate(run_dir: Path, source: Source = "author") -> Candidate:
    """Read the candidate of ``source``, notes.json, the spec, the scaffold, the run date and the
    run's copies of the template and rulebook."""
    run_dir = Path(run_dir)
    label = SOURCES[source]
    candidate = Candidate(label=label)
    candidate.text, candidate.rule, problems = _read_yaml_mapping(run_dir / label, label)
    candidate.problems += problems
    _, candidate.scaffold, problems = _read_yaml_mapping(run_dir / SCAFFOLD_FILE, SCAFFOLD_FILE)
    candidate.problems += [f"{problem}; run `python -m translator scaffold`" for problem in problems]
    try:
        candidate.notes = AuthorNotes.model_validate_json((run_dir / NOTES_FILE).read_text(encoding="utf-8"))
    except OSError:
        candidate.problems.append(f"{NOTES_FILE}: missing")
    except ValidationError as error:
        candidate.problems += [f"{NOTES_FILE}: {'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors()]
    try:
        candidate.spec = _load_spec(run_dir)
        candidate.schema = schema_for(candidate.spec.logsource.model_dump())
    except (OSError, ValidationError, ValueError) as error:
        candidate.problems.append(f"{SPEC_FILE}: not valid, run `check spec`: {error}")
    try:
        candidate.created = run_date(run_dir)
    except (OSError, ValueError) as error:
        candidate.problems.append(f"run.json: not valid: {error}")
    for name in (TEMPLATE_SNAPSHOT_FILE, RULEBOOK_SNAPSHOT_FILE):
        if not (run_dir / name).is_file():
            candidate.problems.append(f"{name}: missing; run `python -m translator scaffold`")
    if (run_dir / TEMPLATE_SNAPSHOT_FILE).is_file():
        try:
            candidate.template = load_template(run_dir / TEMPLATE_SNAPSHOT_FILE)
        except (OSError, ValueError, yaml.YAMLError) as error:
            candidate.problems.append(f"{TEMPLATE_SNAPSHOT_FILE}: not valid: {error}")
    if (run_dir / RULEBOOK_SNAPSHOT_FILE).is_file():
        candidate.rulebook_file = run_dir / RULEBOOK_SNAPSHOT_FILE
    return candidate


def _normalized(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _has_placeholder(value: Any, placeholder: str) -> bool:
    if isinstance(value, str):
        return placeholder in value
    if isinstance(value, dict):
        return any(_has_placeholder(item, placeholder) for pair in value.items() for item in pair)
    if isinstance(value, list):
        return any(_has_placeholder(item, placeholder) for item in value)
    return False


@cache
def existing_rules(rules_dir: Path = EXISTING_RULES_DIR) -> dict[str, str]:
    """Stem -> id of every project 01 rule."""
    rules = {}
    for path in sorted(Path(rules_dir).glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules[path.stem] = str(data.get("id")) if isinstance(data, dict) else ""
    return rules


def _stem_problems(candidate: Candidate, template: TemplateSpec) -> list[str]:
    stem = candidate.stem
    if stem is None or candidate.schema is None:
        return []
    pattern = template.stem_patterns.get(candidate.schema)
    if pattern is None:
        return [f"{NOTES_FILE}: rule_stem: the template has no file name pattern for {candidate.schema}"]
    if not re.match(pattern, stem):
        return [f"{NOTES_FILE}: rule_stem: {stem!r} does not match {pattern}"]
    if stem in existing_rules():
        return [f"{NOTES_FILE}: rule_stem: {stem} is an existing project 01 rule"]
    return []


def metadata_problems(candidate: Candidate, template: TemplateSpec | None = None) -> list[str]:
    """Key order, placeholders, code-owned values, run date, new stem and id, operational."""
    template = template or candidate.template or load_template()
    rule, label = candidate.rule, candidate.label
    if rule is None:
        return []
    problems = [f"{label}: {key}: not a template key" for key in rule if key not in template.key_order]
    problems += [f"{label}: {key}: missing" for key in template.required if key not in rule]
    present = [key for key in rule if key in template.key_order]
    if present != sorted(present, key=template.key_order.index):
        problems.append(f"{label}: keys must be in template order: {', '.join(template.key_order)}")
    problems += [
        f"{label}: {key}: still holds the {template.placeholder} placeholder"
        for key in template.author_owned
        if key in rule and _has_placeholder(rule[key], template.placeholder)
    ]
    if candidate.scaffold is not None:
        problems += [
            f"{label}: {key}: must equal the scaffold's value (code owns this block)"
            for key in template.code_owned
            if _normalized(rule.get(key)) != _normalized(candidate.scaffold.get(key))
        ]
    if candidate.created is not None and str(rule.get("date")) != candidate.created.strftime(template.date_format):
        problems.append(f"{label}: date: must be the run date {candidate.created.strftime(template.date_format)}")
    problems += _stem_problems(candidate, template)
    rule_id = str(rule.get("id"))
    clash = [stem for stem, existing_id in existing_rules().items() if existing_id == rule_id]
    if clash:
        problems.append(f"{label}: id: {rule_id} is the id of existing rule {clash[0]}")
    problems += [f"{label}: {problem}" for problem in validate_operational(rule.get(OPERATIONAL_KEY))]
    return problems


def _conversion_problems(candidate: Candidate) -> list[str]:
    label = candidate.label
    with tempfile.TemporaryDirectory(prefix="translator-convert-") as scratch:
        path = Path(scratch) / f"{candidate.stem or 'candidate'}.yml"
        path.write_text(candidate.text or "", encoding="utf-8")
        problems = []
        for name, convert in BACKENDS:
            try:
                convert(path)
            except (SigmaError, ValueError) as error:
                problems.append(f"{label}: does not convert for {name}: {error}")
    return problems


def rule_problems(candidate: Candidate, template: TemplateSpec | None = None) -> list[str]:
    """The rule parses as Sigma, its detection blocks follow the naming, and it converts."""
    template = template or candidate.template or load_template()
    label = candidate.label
    if candidate.rule is None or candidate.text is None:
        return []
    detection = candidate.rule.get("detection")
    if not isinstance(detection, dict):
        return [f"{label}: detection: must be a mapping of named blocks and a condition"]
    problems = [
        f"{label}: detection: block {name!r} must match {template.detection_block_pattern}"
        for name in detection
        if name != "condition" and not re.match(template.detection_block_pattern, str(name))
    ]
    try:
        SigmaRule.from_yaml(candidate.text)
    except SigmaError as error:
        return problems + [f"{label}: not a valid Sigma rule: {error}"]
    return problems + _conversion_problems(candidate)


def spec_event_problems(candidate: Candidate) -> list[str]:
    """The rule matches every spec attack event and no spec benign event."""
    if candidate.spec is None or candidate.schema is None or candidate.text is None:
        return []
    attack = [scenario.event for scenario in candidate.spec.scenarios.attack]
    benign = [scenario.event for scenario in candidate.spec.scenarios.benign]
    hits = run_rule_on_events(candidate.text, candidate.schema, attack + benign)
    problems = [
        f"{candidate.label}: misses spec attack event {index}: {candidate.spec.scenarios.attack[index].description}"
        for index in range(len(attack))
        if index not in hits
    ]
    problems += [
        f"{candidate.label}: matches spec benign event {index}: {candidate.spec.scenarios.benign[index].description}"
        for index in range(len(benign))
        if len(attack) + index in hits
    ]
    return problems


def notes_problems(candidate: Candidate, template: TemplateSpec | None = None) -> list[str]:
    """notes.json is filled in; falsepositives and every technique's ATT&CK URL are in the rule."""
    template = template or candidate.template or load_template()
    problems = []
    if candidate.notes is not None:
        if _has_placeholder(candidate.notes.model_dump(), template.placeholder):
            problems.append(f"{NOTES_FILE}: still holds a {template.placeholder} placeholder")
    rule = candidate.rule
    if rule is None:
        return problems
    falsepositives = rule.get("falsepositives")
    if not (isinstance(falsepositives, list) and falsepositives and all(isinstance(x, str) and x.strip() for x in falsepositives)):
        problems.append(f"{candidate.label}: falsepositives: needs at least one entry")
    references = rule.get("references") if isinstance(rule.get("references"), list) else []
    if candidate.spec is not None:
        problems += [
            f"{candidate.label}: references: missing {url}"
            for url in (technique_url(technique, template) for technique in candidate.spec.attack.techniques)
            if url not in references
        ]
    return problems


def candidate_rulebook_problems(candidate: Candidate) -> list[str]:
    """``check_rulebook`` with the run's rulebook copy; a rule whose events cannot run is one problem."""
    if candidate.text is None or candidate.notes is None or candidate.schema is None or candidate.rulebook_file is None:
        return []
    try:
        return check_rulebook(candidate.text, candidate.notes, candidate.schema, candidate.label, candidate.rulebook_file)
    except (SigmaError, ValueError) as error:
        return [f"{candidate.label}: cannot run the rulebook events: {error}"]


def check_candidate(
    run_dir: Path,
    source: Source = "author",
    stage: Literal["metadata", "logic", "rulebook", "notes"] | None = None,
) -> list[str]:
    """Return every problem with the candidate rule; empty means it passed.

    ``source`` picks 03-author/candidate.yml (author) or 04-validate/candidate.yml (validate).
    Without a stage, every stage runs, then project 01's pySigma validators when the rule
    parses and converts.
    """
    if source not in SOURCES:
        raise ValueError(f"source must be one of {', '.join(SOURCES)}")
    if stage is not None and stage not in STAGES:
        raise ValueError(f"stage must be one of {', '.join(STAGES)}")
    candidate = load_candidate(run_dir, source)
    problems = frozen_problems(run_dir) + candidate.problems
    if stage in (None, "metadata"):
        problems += metadata_problems(candidate)
    # The rulebook and validators need a rule that parses; a broken rule is reported once.
    broken = rule_problems(candidate) if stage in (None, "logic", "rulebook") else []
    problems += broken
    if stage in (None, "logic") and not broken:
        problems += spec_event_problems(candidate)
    if stage in (None, "rulebook") and not broken:
        problems += candidate_rulebook_problems(candidate)
    if stage in (None, "notes"):
        problems += notes_problems(candidate)
    if stage is None and not broken and candidate.text is not None and candidate.stem is not None:
        problems += [f"{candidate.label}: pySigma {issue}" for issue in validation_issues(candidate.text, candidate.stem)]
    return problems
