"""Agent 2's code tools: which existing project 01 rules may already cover the spec.

``shortlist`` ranks the existing rules by shared ATT&CK techniques, log source and detection
fields. ``run_events`` runs every existing rule of the spec's log source on the spec's events.
Agent 2 must compare every shortlisted rule, and ``check overlap`` rejects a ``new`` verdict
when an existing rule already matches every attack event.
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

from dac.coverage import read_rule_tags
from dac.events import schema_key
from translator.paths import DAC_DIR
from translator.runs import EVENT_HITS_FILE, SHORTLIST_FILE, SPEC_FILE, write_json
from translator.scenarios import run_rule_on_events, schema_for
from translator.schemas import SCHEMA_VERSION, EventHits, RuleEventHits, Shortlist, ShortlistEntry, Spec

RULES_DIR = DAC_DIR / "rules"
SHORTLIST_SIZE = 5
TECHNIQUE_WEIGHT = 3
LOGSOURCE_WEIGHT = 2
FIELD_WEIGHT = 1


def _load_spec(run_dir: Path) -> Spec:
    return Spec.model_validate_json((Path(run_dir) / SPEC_FILE).read_text(encoding="utf-8"))


def _load_rule(path: Path) -> SigmaRule:
    return SigmaRule.from_yaml(path.read_text(encoding="utf-8"))


def _items(detection: SigmaDetection) -> Iterator[SigmaDetectionItem]:
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            yield from _items(item)
        else:
            yield item


def detection_fields(rule: SigmaRule) -> set[str]:
    """The field names a rule's detection uses; pySigma has already stripped the modifiers."""
    return {
        item.field
        for detection in rule.detection.detections.values()
        for item in _items(detection)
        if item.field is not None
    }


def score_rule(path: Path, techniques: set[str], schema: str, fields: set[str]) -> ShortlistEntry:
    """Score one existing rule: 3 per shared technique, 2 for the same log source, 1 per shared field."""
    rule = _load_rule(path)
    shared_techniques = sorted(techniques & set(read_rule_tags(path).techniques))
    same_logsource = schema_key(rule.logsource) == schema
    shared_fields = sorted(fields & detection_fields(rule))
    score = TECHNIQUE_WEIGHT * len(shared_techniques) + LOGSOURCE_WEIGHT * same_logsource + FIELD_WEIGHT * len(shared_fields)
    return ShortlistEntry(
        rule=path.stem,
        score=score,
        shared_techniques=shared_techniques,
        same_logsource=same_logsource,
        shared_fields=shared_fields,
    )


def shortlist(run_dir: Path, rules_dir: Path = RULES_DIR) -> Shortlist:
    """Write 02-overlap/shortlist.json: the top 5 existing rules with a score above 0.

    Sorted by score (highest first), then by rule name, so the same inputs give the same file.
    """
    spec = _load_spec(run_dir)
    schema = schema_for(spec.logsource.model_dump())
    entries = [
        score_rule(path, set(spec.attack.techniques), schema, set(spec.fields))
        for path in sorted(Path(rules_dir).glob("*.yml"))
    ]
    ranked = sorted((entry for entry in entries if entry.score > 0), key=lambda entry: (-entry.score, entry.rule))
    result = Shortlist(schema_version=SCHEMA_VERSION, rules=ranked[:SHORTLIST_SIZE])
    write_json(Path(run_dir) / SHORTLIST_FILE, result.model_dump(mode="json"))
    return result


def run_events(run_dir: Path, rules_dir: Path = RULES_DIR) -> EventHits:
    """Write 02-overlap/event_hits.json: which spec events each existing rule of the same log source matches."""
    spec = _load_spec(run_dir)
    schema = schema_for(spec.logsource.model_dump())
    attack = [scenario.event for scenario in spec.scenarios.attack]
    benign = [scenario.event for scenario in spec.scenarios.benign]
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        if schema_key(_load_rule(path).logsource) != schema:
            continue
        hits = run_rule_on_events(path.read_text(encoding="utf-8"), schema, attack + benign)
        attack_hits = sorted(index for index in hits if index < len(attack))
        rules.append(
            RuleEventHits(
                rule=path.stem,
                attack=attack_hits,
                benign=sorted(index - len(attack) for index in hits if index >= len(attack)),
                matches_all_attack=len(attack_hits) == len(attack),
            )
        )
    result = EventHits(schema_version=SCHEMA_VERSION, schema_key=schema, rules=rules)
    write_json(Path(run_dir) / EVENT_HITS_FILE, result.model_dump(mode="json"))
    return result
