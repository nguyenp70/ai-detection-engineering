"""ATT&CK coverage matrix (``python -m dac coverage``): tag validation, statuses, output files.

Most tests use a small synthetic STIX bundle and need no download. The committed files in
``reports/`` are checked two ways: their statuses must match the ones computed from the
rules, ``tests/replay.yml`` and ``tests/cases/`` (always runs), and they must equal a fresh
run byte for byte (needs the pinned ATT&CK bundle in ``data/``, skips without it).
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml
from sigma.rule import SigmaRule

from dac import coverage
from dac.__main__ import main
from dac.coverage import RuleTags, Status

PROJECT_DIR = Path(__file__).resolve().parent.parent
PIN = coverage.load_pin()
BUNDLE = coverage.DATA_DIR / PIN.file
needs_bundle = pytest.mark.skipif(not BUNDLE.exists(), reason=f"ATT&CK bundle not downloaded: {PIN.file}")
COMMITTED_LAYER = json.loads((coverage.REPORTS_DIR / coverage.LAYER_NAME).read_text(encoding="utf-8"))
COMMITTED_MARKDOWN = (coverage.REPORTS_DIR / coverage.MARKDOWN_NAME).read_text(encoding="utf-8")

with coverage.REPLAY_FILE.open(encoding="utf-8") as handle:
    REPLAY_RULES = yaml.safe_load(handle)["rules"]


# --- a small synthetic ATT&CK bundle -------------------------------------------------------

def _technique(attack_id: str, name: str, tactics: list[str], **extra: Any) -> dict[str, Any]:
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, attack_id + name)}",
        "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": attack_id}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic} for tactic in tactics],
        **extra,
    }


def _bundle(version: str = "1.0") -> dict[str, Any]:
    tactics = [
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Execution", "x_mitre_shortname": "execution"},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--2", "name": "Defense Evasion", "x_mitre_shortname": "defense-evasion"},
    ]
    return {
        "type": "bundle",
        "id": "bundle--1",
        "objects": [
            {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "name": "Enterprise ATT&CK", "x_mitre_version": version},
            {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "tactic_refs": ["x-mitre-tactic--1", "x-mitre-tactic--2"]},
            *tactics,
            _technique("T0001", "Parent", ["execution"]),
            _technique("T0001.001", "Child", ["execution"]),
            _technique("T0002", "Revoked", ["defense-evasion"], revoked=True),
            _technique("T0003", "Deprecated", ["defense-evasion"], x_mitre_deprecated=True),
            _technique("T0004", "Old name", ["defense-evasion"], revoked=True),
            _technique("T0004", "Evade", ["defense-evasion"]),
            {"type": "relationship", "id": "relationship--1"},
        ],
    }


def _write_bundle(tmp_path: Path, version: str = "1.0") -> tuple[Path, Path]:
    """Write a bundle and a pin file for it; return (data dir, pin file)."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    bundle = data_dir / "bundle.json"
    bundle.write_text(json.dumps(_bundle(version)), encoding="utf-8")
    pin = {
        "version": "1.0",
        "domain": "enterprise-attack",
        "url": "https://example.invalid/pinned/bundle.json",
        "file": "bundle.json",
        "sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
    }
    pin_file = tmp_path / "attack_stix.yml"
    pin_file.write_text(yaml.safe_dump(pin), encoding="utf-8")
    return data_dir, pin_file


@pytest.fixture()
def catalog(tmp_path: Path) -> coverage.AttackCatalog:
    data_dir, _ = _write_bundle(tmp_path)
    return coverage.load_catalog(data_dir / "bundle.json")


def _cases(tmp_path: Path, **rules: list[dict[str, Any]]) -> Path:
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir(exist_ok=True)
    for rule, match in rules.items():
        (cases_dir / f"{rule}.yml").write_text(yaml.safe_dump({"match": match, "no_match": [{"a": 1}]}))
    return cases_dir


def _rule_file(rules_dir: Path, stem: str, tags: list[str]) -> None:
    rules_dir.mkdir(exist_ok=True)
    rule = {
        "title": stem,
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, stem)),
        "tags": tags,
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": {"Image|endswith": "\\x.exe"}, "condition": "selection"},
        "level": "low",
    }
    (rules_dir / f"{stem}.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")


# --- bundle parsing and tag validation ----------------------------------------------------

def test_catalog_reads_version_tactics_and_techniques(catalog: coverage.AttackCatalog) -> None:
    assert catalog.version == "1.0"
    assert catalog.tactics == {"execution": "Execution", "defense-evasion": "Defense Evasion"}
    assert catalog.techniques["T0001.001"].name == "Child"
    assert catalog.techniques["T0001.001"].tactics == ("execution",)
    assert not catalog.techniques["T0002"].active
    assert not catalog.techniques["T0003"].active
    # The active object wins over a revoked one with the same ID.
    assert catalog.techniques["T0004"].name == "Evade" and catalog.techniques["T0004"].active


def test_valid_tags_pass(catalog: coverage.AttackCatalog) -> None:
    rule = RuleTags("ok", ("execution", "defense-evasion"), ("T0001", "T0001.001", "T0004"))
    assert coverage.validate_tags([rule], catalog) == []


@pytest.mark.parametrize(
    ("tactics", "techniques", "message"),
    [
        (("execution",), ("T9999",), "T9999 is not in ATT&CK 1.0"),
        (("defense-evasion",), ("T0002",), "T0002 is revoked or deprecated"),
        (("defense-evasion",), ("T0003",), "T0003 is revoked or deprecated"),
        (("stealth", "execution"), ("T0001",), "attack.stealth is not an ATT&CK 1.0 tactic"),
        (("execution",), ("T0004",), "T0004 belongs to defense-evasion, none of which"),
        (("execution",), (), "no ATT&CK technique tag"),
    ],
)
def test_invalid_tags_are_reported(
    catalog: coverage.AttackCatalog, tactics: tuple[str, ...], techniques: tuple[str, ...], message: str
) -> None:
    [error] = coverage.validate_tags([RuleTags("bad", tactics, techniques)], catalog)
    assert error.startswith("bad: ") and message in error


# --- status decisions -----------------------------------------------------------------------

def test_replay_counts_only_for_the_technique_its_entry_records(tmp_path: Path) -> None:
    rule = RuleTags("r", ("execution",), ("T0001", "T0004"))
    replay = {"r": {"replay": {"ds": {"hits": 1, "technique": "T0001"}}}}
    statuses = coverage.technique_statuses([rule], replay, _cases(tmp_path, r=[{"a": 1}]))
    [replayed] = statuses["T0001"]
    [other] = statuses["T0004"]
    assert (replayed.status, replayed.replay_datasets) == (Status.REPLAY_TESTED, ("ds",))
    assert (other.status, other.other_replay_techniques) == (Status.UNIT_TESTED, ("T0001",))


def test_lab_housekeeping_hits_are_not_replay_coverage(tmp_path: Path) -> None:
    rule = RuleTags("r", ("defense-evasion",), ("T0004",))
    replay = {"r": {"replay": {"ds": {"hits": 1, "technique": "T0004", "lab_housekeeping": True}}}}
    [evidence] = coverage.technique_statuses([rule], replay, _cases(tmp_path, r=[{"a": 1}]))["T0004"]
    assert evidence.status is Status.UNIT_TESTED
    assert evidence.housekeeping_datasets == ("ds",)
    assert "lab housekeeping, not counted" in evidence.describe()


def test_best_status_wins_across_rules(tmp_path: Path, catalog: coverage.AttackCatalog) -> None:
    rules = [RuleTags("a", ("execution",), ("T0001",)), RuleTags("b", ("execution",), ("T0001",))]
    replay = {"b": {"replay": {"ds": {"hits": 1, "technique": "T0001"}}}}
    [item] = coverage.build_coverage(rules, replay, _cases(tmp_path, a=[{"a": 1}], b=[{"a": 1}]), catalog)
    assert item.status is Status.REPLAY_TESTED
    assert [(e.rule, e.status) for e in item.evidence] == [("a", Status.UNIT_TESTED), ("b", Status.REPLAY_TESTED)]


def test_parent_gets_no_credit_from_a_sub_technique(tmp_path: Path) -> None:
    rule = RuleTags("r", ("execution",), ("T0001.001",))
    replay = {"r": {"replay": {"ds": {"hits": 1, "technique": "T0001.001"}}}}
    statuses = coverage.technique_statuses([rule], replay, _cases(tmp_path, r=[{"a": 1}]))
    assert list(statuses) == ["T0001.001"]


def test_rule_without_positive_cases_is_untested(tmp_path: Path) -> None:
    rules = [RuleTags("none", ("execution",), ("T0001",)), RuleTags("empty", ("execution",), ("T0004",))]
    statuses = coverage.technique_statuses(rules, {}, _cases(tmp_path, empty=[]))
    assert statuses["T0001"][0].status is Status.UNTESTED
    assert statuses["T0004"][0].status is Status.UNTESTED


def test_invalid_tag_stops_the_build(tmp_path: Path, catalog: coverage.AttackCatalog) -> None:
    with pytest.raises(coverage.CoverageError, match="T0002 is revoked"):
        coverage.build_coverage([RuleTags("r", ("defense-evasion",), ("T0002",))], {}, tmp_path, catalog)


# --- generate() and the command line --------------------------------------------------------

def _generate(tmp_path: Path, out_name: str) -> list[Path]:
    """Run generate() on two synthetic rules, with the bundle that _write_bundle() wrote."""
    rules_dir = tmp_path / "rules"
    _rule_file(rules_dir, "rule_a", ["attack.execution", "attack.t0001.001"])
    _rule_file(rules_dir, "rule_b", ["attack.defense-evasion", "attack.t0004"])
    replay_file = tmp_path / "replay.yml"
    replay_file.write_text(yaml.safe_dump({"rules": {"rule_a": {"replay": {"ds": {"hits": 1, "technique": "T0001.001"}}}}}))
    arguments = {
        "out_dir": tmp_path / out_name,
        "rules_dir": rules_dir,
        "replay_file": replay_file,
        "cases_dir": _cases(tmp_path, rule_a=[{"a": 1}], rule_b=[{"a": 1}]),
        "pin_file": tmp_path / "attack_stix.yml",
        "data_dir": tmp_path / "data",
    }
    return coverage.generate(**arguments)


def test_output_is_identical_across_runs(tmp_path: Path) -> None:
    _write_bundle(tmp_path)
    first = [path.read_bytes() for path in _generate(tmp_path, "a")]
    second = [path.read_bytes() for path in _generate(tmp_path, "b")]
    assert first == second
    layer = json.loads(first[1])
    assert [(item["techniqueID"], item["score"]) for item in layer["techniques"]] == [("T0001.001", 2), ("T0004", 1)]
    check_layer_format(layer)


def test_bundle_with_wrong_hash_is_refused(tmp_path: Path) -> None:
    data_dir, _ = _write_bundle(tmp_path)
    (data_dir / "bundle.json").write_text(json.dumps(_bundle()) + " ", encoding="utf-8")
    with pytest.raises(coverage.CoverageError, match="does not match the pinned"):
        _generate(tmp_path, "out")
    assert not (tmp_path / "out").exists()


def test_bundle_with_wrong_version_is_refused(tmp_path: Path) -> None:
    _write_bundle(tmp_path, version="2.0")
    with pytest.raises(coverage.CoverageError, match="is ATT&CK 2.0, expected 1.0"):
        _generate(tmp_path, "out")
    assert not (tmp_path / "out").exists()


def test_command_fails_without_the_bundle(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["coverage", "--data-dir", str(empty), "--out-dir", str(tmp_path / "out")]) == 1
    assert not (tmp_path / "out").exists()


# --- the committed matrix ------------------------------------------------------------------

LAYOUTS = {"side", "flat", "mini"}
AGGREGATE_FUNCTIONS = {"average", "min", "max", "sum"}
EXPANDED = {"none", "all", "annotated"}
DOMAINS = {"enterprise-attack", "mobile-attack", "ics-attack"}
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
HEX_COLOR = re.compile(r"^#[0-9a-fA-F]{6}([0-9a-fA-F]{2})?$")


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def check_layer_format(layer: dict[str, Any]) -> None:
    """Assert the properties and types that Navigator layer format 4.5 defines.

    Follows layers/spec/v4.5/layerformat.md in mitre-attack/attack-navigator: required
    fields, value sets, gradient and legend shapes, and the technique object fields.
    """
    assert isinstance(layer["name"], str) and layer["name"]
    assert layer["domain"] in DOMAINS
    versions = layer["versions"]
    assert versions["layer"] == "4.5"
    assert _version_tuple(versions["navigator"]) >= (4, 9, 0)
    assert re.fullmatch(r"\d+(\.\d+)?", versions["attack"])
    assert isinstance(layer.get("description", ""), str)
    assert layer.get("sorting", 0) in {0, 1, 2, 3}
    assert isinstance(layer.get("hideDisabled", False), bool)
    layout = layer.get("layout", {})
    assert layout.get("layout", "side") in LAYOUTS
    assert layout.get("aggregateFunction", "average") in AGGREGATE_FUNCTIONS
    assert layout.get("expandedSubtechniques", "none") in EXPANDED
    for key in ("showID", "showName", "showAggregateScores", "countUnscored"):
        assert isinstance(layout.get(key, False), bool)
    gradient = layer["gradient"]
    assert len(gradient["colors"]) >= 2 and all(HEX_COLOR.match(color) for color in gradient["colors"])
    assert gradient["maxValue"] > gradient["minValue"]
    for item in layer.get("legendItems", []):
        assert set(item) == {"label", "color"} and HEX_COLOR.match(item["color"])
    for item in layer.get("metadata", []):
        assert set(item) == {"name", "value"} and all(isinstance(value, str) for value in item.values())
    allowed = {"techniqueID", "tactic", "comment", "enabled", "score", "color", "metadata", "links", "showSubtechniques"}
    for technique in layer["techniques"]:
        assert set(technique) <= allowed
        assert TECHNIQUE_ID.match(technique["techniqueID"])
        assert isinstance(technique.get("score", 0), (int, float))
        assert gradient["minValue"] <= technique.get("score", gradient["minValue"]) <= gradient["maxValue"]
        assert isinstance(technique.get("comment", ""), str)
        assert isinstance(technique.get("enabled", True), bool)
        for item in technique.get("metadata", []):
            assert set(item) == {"name", "value"} and all(isinstance(value, str) for value in item.values())


def test_committed_layer_follows_layer_format_4_5() -> None:
    check_layer_format(COMMITTED_LAYER)


def test_committed_files_record_the_pinned_attack_version() -> None:
    assert COMMITTED_LAYER["versions"]["attack"] == PIN.major_version
    assert COMMITTED_LAYER["domain"] == PIN.domain
    metadata = {item["name"]: item["value"] for item in COMMITTED_LAYER["metadata"]}
    assert metadata == {"ATT&CK version": PIN.version, "STIX bundle": PIN.url, "STIX bundle SHA-256": PIN.sha256}
    assert f"Enterprise ATT&CK {PIN.version}" in COMMITTED_MARKDOWN
    assert PIN.url in COMMITTED_MARKDOWN and PIN.sha256 in COMMITTED_MARKDOWN


def test_committed_statuses_match_rules_replay_and_cases() -> None:
    """Runs without the bundle: the statuses in reports/ follow from the current tests."""
    rules = coverage.load_rules(coverage.RULES_DIR)
    statuses = coverage.technique_statuses(rules, REPLAY_RULES, coverage.CASES_DIR)
    expected = [
        (technique_id, int(max(e.status for e in evidence)), [e.rule for e in evidence])
        for technique_id, evidence in statuses.items()
    ]
    committed = [
        (item["techniqueID"], item["score"], [m["value"] for m in item["metadata"] if m["name"] == "rule"])
        for item in COMMITTED_LAYER["techniques"]
    ]
    assert committed == expected
    rows = re.findall(r"^\| \[(T[\d.]+)\]\(.*?\| (untested|unit-tested|replay-tested) \|", COMMITTED_MARKDOWN, re.M)
    assert rows == [(technique_id, Status(score).label) for technique_id, score, _ in expected]


def test_audit_log_cleared_replay_is_not_counted() -> None:
    rules = [coverage.read_rule_tags(coverage.RULES_DIR / "win_security_audit_log_cleared.yml")]
    [evidence] = coverage.technique_statuses(rules, REPLAY_RULES, coverage.CASES_DIR)["T1685.005"]
    assert evidence.status is Status.UNIT_TESTED
    assert len(evidence.housekeeping_datasets) == len(REPLAY_RULES["win_security_audit_log_cleared"]["replay"])


@needs_bundle
def test_rule_tags_are_valid_in_the_pinned_attack_version() -> None:
    catalog = coverage.load_catalog(BUNDLE)
    assert catalog.version == PIN.version
    assert coverage.validate_tags(coverage.load_rules(coverage.RULES_DIR), catalog) == []


@needs_bundle
def test_pysigma_attack_tag_validator_accepts_every_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pySigma's own attacktag validator agrees, when pointed at the pinned bundle.

    By default the validator downloads the latest ATT&CK release from GitHub into
    ~/.cache; here it reads the pinned file and caches in tmp_path instead.
    """
    from sigma.data import mitre_attack
    from sigma.validators.core.tags import ATTACKTagValidator

    monkeypatch.setattr(mitre_attack, "_custom_url", str(BUNDLE))
    monkeypatch.setattr(mitre_attack, "_custom_cache_dir", tmp_path / "pysigma-cache")
    monkeypatch.setattr(mitre_attack, "_cache", None)
    try:
        assert mitre_attack.mitre_attack_version == PIN.version
        validator = ATTACKTagValidator()
        issues = {
            path.stem: [issue.tag.name for issue in validator.validate(rule)]
            for path in sorted(coverage.RULES_DIR.glob("*.yml"))
            for rule in [SigmaRule.from_yaml(path.read_text(encoding="utf-8"))]
        }
    finally:
        if mitre_attack._cache is not None:
            mitre_attack._cache.close()
    assert {rule: tags for rule, tags in issues.items() if tags} == {}


@needs_bundle
def test_committed_matrix_matches_a_fresh_run(tmp_path: Path) -> None:
    """reports/attack_coverage.md and the layer were generated from the current inputs."""
    written = coverage.generate(out_dir=tmp_path)
    for path in written:
        assert path.read_text(encoding="utf-8") == (coverage.REPORTS_DIR / path.name).read_text(encoding="utf-8"), (
            f"reports/{path.name} is out of date; run python -m dac coverage"
        )
