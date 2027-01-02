"""Every rule has valid metadata and fires on exactly its positive test events.

Test events live in ``tests/cases/<rule file stem>.yml``:

    match:      # events the rule must return (at least 2)
      - {Image: ..., CommandLine: ...}
    no_match:   # events the rule must not return (at least 2)
      - {Image: ..., CommandLine: ...}
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import duckdb
import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.data import mitre_d3fend
from sigma.plugins import InstalledSigmaPlugins
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator

from dac.compile import compile_rule_file
from dac.events import EVENT_ID_COLUMN, load_events, schema_key
from dac.operational import OPERATIONAL_KEY, validate_operational
from dac.runner import run_query

PROJECT_DIR = Path(__file__).resolve().parent.parent
RULES_DIR = PROJECT_DIR / "rules"
CASES_DIR = Path(__file__).resolve().parent / "cases"
RULE_FILES = sorted(RULES_DIR.glob("*.yml"))
VALIDATOR_CONFIG = Path(__file__).resolve().parent / "sigma_validators.yml"
ATTACK_TAG_VALIDATOR = "attacktag"
MIN_EVENTS_PER_SIDE = 2

ATTACK_TACTICS = {
    # The 15 Enterprise ATT&CK 20.1 tactics (tests/attack_stix.yml); 19.0 split
    # defense-evasion into stealth and defense-impairment.
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
}
TECHNIQUE_TAG = re.compile(r"^t\d{4}(\.\d{3})?$")
# The rule lifecycle (scripts/promote.py): experimental -> test -> stable.
RULE_STATUSES = {"experimental", "test", "stable"}


def load_rule(path: Path) -> SigmaRule:
    with path.open(encoding="utf-8") as handle:
        return SigmaRule.from_yaml(handle.read())


def load_case(path: Path) -> dict[str, list[dict[str, Any]]]:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_metadata(rule_path: Path) -> None:
    rule = load_rule(rule_path)
    attack_tags = [tag.name for tag in rule.tags if tag.namespace == "attack"]

    assert rule.id is not None, "rule needs an id"
    assert rule.description, "rule needs a description"
    assert rule.level is not None, "rule needs a level"
    assert rule.status is not None and str(rule.status) in RULE_STATUSES, "status must be experimental, test or stable"
    assert rule.falsepositives, "rule needs a false-positive note"
    assert any(tag in ATTACK_TACTICS for tag in attack_tags), "rule needs an ATT&CK tactic tag"
    assert any(TECHNIQUE_TAG.match(tag) for tag in attack_tags), "rule needs an ATT&CK technique tag"
    assert len(compile_rule_file(rule_path, "events")) == 1


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_operational_metadata(rule_path: Path) -> None:
    """The optional custom ``operational`` key (run schedule, expected alert volume) is well formed."""
    with rule_path.open(encoding="utf-8") as handle:
        raw = yaml.safe_load(handle)
    if OPERATIONAL_KEY not in raw:
        return
    assert validate_operational(raw[OPERATIONAL_KEY]) == []


def _configured_validators() -> tuple[SigmaValidator, dict[str, type]]:
    """The validators set up by tests/sigma_validators.yml, and every installed validator by name."""
    installed = InstalledSigmaPlugins.autodiscover().validators
    with VALIDATOR_CONFIG.open(encoding="utf-8") as handle:
        return SigmaValidator.from_dict(yaml.safe_load(handle), installed), installed


def _validation_issues(rules_dir: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Issues from every configured validator except attacktag, which needs the ATT&CK bundle."""

    def no_unpinned_download() -> None:
        raise AssertionError("a d3fend tag would make pySigma download the latest D3FEND release")

    monkeypatch.setattr(mitre_d3fend, "_get_cached_data", no_unpinned_download)
    validator, installed = _configured_validators()
    validator.validators = {v for v in validator.validators if type(v) is not installed[ATTACK_TAG_VALIDATOR]}
    issues = validator.validate_rules(SigmaCollection.load_ruleset([rules_dir]))
    return [f"{type(issue).__name__}: {issue}" for issue in issues]


def test_pysigma_validator_config_runs_every_bundled_validator() -> None:
    """No bundled validator is disabled, configured or excluded for a rule without a reason.

    Changing this means editing tests/sigma_validators.yml and README.md with the reason.
    """
    validator, installed = _configured_validators()
    assert {type(v) for v in validator.validators} == set(installed.values())
    assert ATTACK_TAG_VALIDATOR in installed
    assert not any(validator.exclusions.values())


def test_pysigma_bundled_validators_accept_every_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    """pySigma's bundled validators find no issue in any rule.

    attacktag runs against the pinned ATT&CK bundle in
    tests/test_coverage.py::test_pysigma_attack_tag_validator_accepts_every_rule.
    """
    assert _validation_issues(RULES_DIR, monkeypatch) == []


def test_pysigma_bundled_validators_catch_a_bad_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The validators see the rule files, so a defect in one is reported."""
    rule = yaml.safe_load(RULE_FILES[0].read_text(encoding="utf-8"))
    rule["tags"].append(rule["tags"][0])
    (tmp_path / "bad.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    kinds = {issue.split(":")[0] for issue in _validation_issues(tmp_path, monkeypatch)}
    assert kinds == {"DuplicateTagIssue", "FilenameLengthIssue"}


def test_rule_ids_are_unique() -> None:
    ids = [load_rule(path).id for path in RULE_FILES]
    assert len(ids) == len(set(ids))


def test_every_rule_has_a_case_file_and_no_case_is_orphaned() -> None:
    rule_names = {path.stem for path in RULE_FILES}
    case_names = {path.stem for path in CASES_DIR.glob("*.yml")}
    assert rule_names - case_names == set(), "rules without test cases"
    assert case_names - rule_names == set(), "case files without a rule"


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_matches_only_positive_events(rule_path: Path) -> None:
    case = load_case(CASES_DIR / f"{rule_path.stem}.yml")
    positives, negatives = case["match"], case["no_match"]
    assert len(positives) >= MIN_EVENTS_PER_SIDE, "need at least 2 positive events"
    assert len(negatives) >= MIN_EVENTS_PER_SIDE, "need at least 2 negative events"

    events = positives + negatives
    connection = duckdb.connect()
    load_events(connection, "events", schema_key(load_rule(rule_path).logsource), events)
    [query] = compile_rule_file(rule_path, "events")

    hits = {row[0] for row in run_query(connection, f'SELECT "{EVENT_ID_COLUMN}" FROM ({query})')}
    expected = set(range(len(positives)))

    missed = [events[i] for i in sorted(expected - hits)]
    false_hits = [events[i] for i in sorted(hits - expected)]
    assert not missed and not false_hits, (
        f"missed positives: {missed}\nmatched negatives: {false_hits}\nquery: {query}"
    )
