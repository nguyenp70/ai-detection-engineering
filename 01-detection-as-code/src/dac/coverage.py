"""ATT&CK coverage matrix: which techniques the rules cover, and how each one is tested.

Run it as ``python -m dac coverage``. It reads the ``attack.*`` tags of every rule in
``rules/``, checks them against the pinned MITRE ATT&CK Enterprise STIX bundle named in
``tests/attack_stix.yml`` (downloaded into ``data/`` by ``scripts/fetch_datasets.py``), and
writes two files to ``reports/``:

* ``attack_coverage.md``: one table row per technique, with its status and the evidence.
* ``attack_navigator_layer.json``: the same statuses as an ATT&CK Navigator layer
  (layer format 4.5), scored 0 untested, 1 unit-tested, 2 replay-tested.

How a technique gets its status (the reasons are in ``reports/attack_coverage.md``):

* A rule's status for one of its technique tags is ``replay-tested`` when ``tests/replay.yml``
  has a replay entry for that rule whose ``technique`` is that tag and which is not marked
  ``lab_housekeeping``. Otherwise it is ``unit-tested`` when ``tests/cases/<rule>.yml`` has at
  least one ``match`` event, and ``untested`` when it has none.
* A technique tagged by several rules takes the best status among them.
* A parent technique gets no credit from its sub-techniques. Only a rule tagged with the
  parent ID itself counts for the parent.

The output depends only on the rules, ``tests/replay.yml``, ``tests/cases/`` and the bundle,
so two runs give identical files.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any

import yaml
from sigma.rule import SigmaRule

PROJECT_DIR = Path(__file__).resolve().parents[2]
RULES_DIR = PROJECT_DIR / "rules"
TESTS_DIR = PROJECT_DIR / "tests"
CASES_DIR = TESTS_DIR / "cases"
REPLAY_FILE = TESTS_DIR / "replay.yml"
ATTACK_PIN_FILE = TESTS_DIR / "attack_stix.yml"
DATA_DIR = PROJECT_DIR / "data"
REPORTS_DIR = PROJECT_DIR / "reports"
MARKDOWN_NAME = "attack_coverage.md"
LAYER_NAME = "attack_navigator_layer.json"

TECHNIQUE_TAG = re.compile(r"^t\d{4}(\.\d{3})?$")
# Navigator release the layer was written for; the layer format 4.5 needs at least 4.9.0.
NAVIGATOR_VERSION = "5.3.2"
LAYER_FORMAT_VERSION = "4.5"
LAYER_NAME_TEXT = "Project 01 detection coverage"


class Status(IntEnum):
    """Test status of a technique; the value is its score in the Navigator layer."""

    UNTESTED = 0
    UNIT_TESTED = 1
    REPLAY_TESTED = 2

    @property
    def label(self) -> str:
        return self.name.lower().replace("_", "-")


# Colors for the layer gradient and legend, indexed by Status value.
STATUS_COLORS = {
    Status.UNTESTED: "#e15759",
    Status.UNIT_TESTED: "#f2cf5b",
    Status.REPLAY_TESTED: "#59a14f",
}


class CoverageError(ValueError):
    """A rule tag is not valid in the pinned ATT&CK version, or an input file is wrong."""


@dataclass(frozen=True)
class AttackPin:
    """The pinned ATT&CK bundle from ``tests/attack_stix.yml``."""

    version: str
    domain: str
    url: str
    file: str
    sha256: str

    @property
    def major_version(self) -> str:
        return self.version.split(".")[0]


@dataclass(frozen=True)
class AttackTechnique:
    """One technique or sub-technique of the bundle."""

    technique_id: str
    name: str
    tactics: tuple[str, ...]
    active: bool


@dataclass(frozen=True)
class AttackCatalog:
    """The techniques and tactics of one ATT&CK release."""

    version: str
    tactics: dict[str, str]  # shortname -> name, in matrix order
    techniques: dict[str, AttackTechnique]


@dataclass(frozen=True)
class RuleEvidence:
    """How one rule tests one of its techniques."""

    rule: str
    status: Status
    replay_datasets: tuple[str, ...] = ()
    other_replay_techniques: tuple[str, ...] = ()
    housekeeping_datasets: tuple[str, ...] = ()

    def describe(self) -> str:
        """One line of evidence for the markdown table."""
        if self.status is Status.REPLAY_TESTED:
            text = "replay: " + ", ".join(f"`{name}`" for name in self.replay_datasets)
        elif self.status is Status.UNIT_TESTED:
            text = "unit cases only"
        else:
            text = "no unit cases, no replay"
        notes = []
        if self.other_replay_techniques:
            notes.append("its replay entries record " + ", ".join(self.other_replay_techniques))
        if self.housekeeping_datasets:
            notes.append(
                "replay hits on "
                + ", ".join(f"`{name}`" for name in self.housekeeping_datasets)
                + " are lab housekeeping, not counted"
            )
        if notes:
            text += " (" + "; ".join(notes) + ")"
        return f"`{self.rule}`: {text}"


@dataclass
class TechniqueCoverage:
    """One technique with the evidence of every rule tagged with it."""

    technique: AttackTechnique
    evidence: list[RuleEvidence] = field(default_factory=list)

    @property
    def status(self) -> Status:
        return max(item.status for item in self.evidence)


@dataclass(frozen=True)
class RuleTags:
    """The ATT&CK tags of one rule file."""

    rule: str
    tactics: tuple[str, ...]
    techniques: tuple[str, ...]


def _read_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_pin(path: Path = ATTACK_PIN_FILE) -> AttackPin:
    """Read the pinned bundle's version, URL, file name and SHA-256."""
    data = _read_yaml(path)
    return AttackPin(
        version=str(data["version"]),
        domain=data["domain"],
        url=data["url"],
        file=data["file"],
        sha256=data["sha256"],
    )


def file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def _attack_id(stix_object: dict[str, Any]) -> str | None:
    for reference in stix_object.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


def load_catalog(path: Path) -> AttackCatalog:
    """Read the techniques and tactics of an ATT&CK STIX 2.1 bundle."""
    with path.open(encoding="utf-8") as handle:
        bundle = json.load(handle)
    objects = bundle["objects"]
    [collection] = [item for item in objects if item["type"] == "x-mitre-collection"]
    tactic_objects = {item["id"]: item for item in objects if item["type"] == "x-mitre-tactic"}
    [matrix] = [item for item in objects if item["type"] == "x-mitre-matrix"]
    tactics = {
        tactic_objects[ref]["x_mitre_shortname"]: tactic_objects[ref]["name"]
        for ref in matrix["tactic_refs"]
    }
    techniques: dict[str, AttackTechnique] = {}
    for item in objects:
        if item["type"] != "attack-pattern":
            continue
        technique_id = _attack_id(item)
        if technique_id is None:
            continue
        technique = AttackTechnique(
            technique_id=technique_id,
            name=item["name"],
            tactics=tuple(
                phase["phase_name"]
                for phase in item.get("kill_chain_phases", [])
                if phase["kill_chain_name"] == "mitre-attack"
            ),
            active=not item.get("revoked", False) and not item.get("x_mitre_deprecated", False),
        )
        # A revoked object can share its ID with the active one that replaced it.
        if technique_id not in techniques or technique.active:
            techniques[technique_id] = technique
    return AttackCatalog(version=collection["x_mitre_version"], tactics=tactics, techniques=techniques)


def read_rule_tags(path: Path) -> RuleTags:
    """Split a rule's ``attack.*`` tags into tactics and techniques (upper-case IDs)."""
    with path.open(encoding="utf-8") as handle:
        rule = SigmaRule.from_yaml(handle.read())
    names = [tag.name for tag in rule.tags if tag.namespace == "attack"]
    return RuleTags(
        rule=path.stem,
        tactics=tuple(name for name in names if not TECHNIQUE_TAG.match(name)),
        techniques=tuple(name.upper() for name in names if TECHNIQUE_TAG.match(name)),
    )


def validate_tags(rules: Iterable[RuleTags], catalog: AttackCatalog) -> list[str]:
    """Return one message per tag that is not valid in ``catalog``; empty when all are.

    A technique tag must name an active (not revoked or deprecated) technique, every other
    ``attack.*`` tag must be a tactic of the matrix, and each technique must belong to at
    least one of the rule's tactics.
    """
    errors = []
    for rule in rules:
        if not rule.techniques:
            errors.append(f"{rule.rule}: no ATT&CK technique tag")
        for tactic in rule.tactics:
            if tactic not in catalog.tactics:
                errors.append(f"{rule.rule}: attack.{tactic} is not an ATT&CK {catalog.version} tactic")
        for technique_id in rule.techniques:
            technique = catalog.techniques.get(technique_id)
            if technique is None:
                errors.append(f"{rule.rule}: {technique_id} is not in ATT&CK {catalog.version}")
            elif not technique.active:
                errors.append(f"{rule.rule}: {technique_id} is revoked or deprecated in ATT&CK {catalog.version}")
            elif not set(technique.tactics) & set(rule.tactics):
                errors.append(
                    f"{rule.rule}: {technique_id} belongs to {', '.join(technique.tactics)}, "
                    "none of which the rule is tagged with"
                )
    return errors


def has_unit_cases(cases_dir: Path, rule: str) -> bool:
    """True when ``<cases_dir>/<rule>.yml`` has at least one event the rule must match."""
    path = cases_dir / f"{rule}.yml"
    if not path.exists():
        return False
    case = _read_yaml(path) or {}
    return bool(case.get("match"))


def rule_evidence(rule: RuleTags, replay_entry: dict[str, Any], unit_cases: bool) -> dict[str, RuleEvidence]:
    """Return the evidence for each technique tag of ``rule``, keyed by technique ID."""
    counted: dict[str, list[str]] = {}
    housekeeping: list[str] = []
    for dataset, expectation in sorted(replay_entry.get("replay", {}).items()):
        if expectation.get("lab_housekeeping", False):
            housekeeping.append(dataset)
        else:
            counted.setdefault(expectation["technique"], []).append(dataset)
    evidence = {}
    for technique_id in rule.techniques:
        datasets = tuple(counted.get(technique_id, ()))
        if datasets:
            status = Status.REPLAY_TESTED
        elif unit_cases:
            status = Status.UNIT_TESTED
        else:
            status = Status.UNTESTED
        evidence[technique_id] = RuleEvidence(
            rule=rule.rule,
            status=status,
            replay_datasets=datasets,
            other_replay_techniques=tuple(sorted(set(counted) - {technique_id})) if not datasets else (),
            housekeeping_datasets=tuple(housekeeping) if not datasets else (),
        )
    return evidence


def technique_statuses(
    rules: Iterable[RuleTags], replay_rules: dict[str, Any], cases_dir: Path
) -> dict[str, list[RuleEvidence]]:
    """Return, for each technique ID tagged by any rule, the evidence of every such rule.

    Needs no ATT&CK bundle, so the tests can check statuses when it is not downloaded.
    """
    by_technique: dict[str, list[RuleEvidence]] = {}
    for rule in sorted(rules, key=lambda item: item.rule):
        entry = replay_rules.get(rule.rule, {})
        for technique_id, evidence in rule_evidence(rule, entry, has_unit_cases(cases_dir, rule.rule)).items():
            by_technique.setdefault(technique_id, []).append(evidence)
    return dict(sorted(by_technique.items()))


def build_coverage(
    rules: list[RuleTags], replay_rules: dict[str, Any], cases_dir: Path, catalog: AttackCatalog
) -> list[TechniqueCoverage]:
    """Validate the tags and return the coverage of every tagged technique, sorted by ID."""
    errors = validate_tags(rules, catalog)
    if errors:
        raise CoverageError("invalid ATT&CK tags:\n  " + "\n  ".join(errors))
    return [
        TechniqueCoverage(catalog.techniques[technique_id], evidence)
        for technique_id, evidence in technique_statuses(rules, replay_rules, cases_dir).items()
    ]


def status_counts(coverage: list[TechniqueCoverage]) -> dict[Status, int]:
    return {status: sum(item.status is status for item in coverage) for status in Status}


def render_layer(coverage: list[TechniqueCoverage], pin: AttackPin, catalog: AttackCatalog) -> str:
    """Return the Navigator layer (format 4.5) as JSON text."""
    counts = status_counts(coverage)
    techniques = [
        {
            "techniqueID": item.technique.technique_id,
            "score": int(item.status),
            # Navigator shows comments as plain text, so drop the markdown code quotes.
            "comment": f"{item.status.label}. "
            + " | ".join(evidence.describe().replace("`", "") for evidence in item.evidence),
            "enabled": True,
            "metadata": [{"name": "status", "value": item.status.label}]
            + [{"name": "rule", "value": evidence.rule} for evidence in item.evidence],
        }
        for item in coverage
    ]
    layer = {
        "name": LAYER_NAME_TEXT,
        "versions": {
            "attack": pin.major_version,
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_FORMAT_VERSION,
        },
        "domain": pin.domain,
        "description": (
            f"ATT&CK techniques tagged by the {len({e.rule for i in coverage for e in i.evidence})} "
            f"Sigma rules of project 01, checked against Enterprise ATT&CK {catalog.version}. "
            f"Score 2 replay-tested ({counts[Status.REPLAY_TESTED]}), 1 unit-tested "
            f"({counts[Status.UNIT_TESTED]}), 0 untested ({counts[Status.UNTESTED]}). "
            "Parent techniques get no credit from sub-techniques. Generated by python -m dac coverage."
        ),
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "max",
            "showID": True,
            "showName": True,
            # Aggregate scores would color a parent by its sub-techniques' coverage.
            "showAggregateScores": False,
            "countUnscored": False,
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": [STATUS_COLORS[status] for status in Status],
            "minValue": int(Status.UNTESTED),
            "maxValue": int(Status.REPLAY_TESTED),
        },
        "legendItems": [
            {"label": status.label, "color": STATUS_COLORS[status]} for status in Status
        ],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
        "metadata": [
            {"name": "ATT&CK version", "value": catalog.version},
            {"name": "STIX bundle", "value": pin.url},
            {"name": "STIX bundle SHA-256", "value": pin.sha256},
        ],
    }
    return json.dumps(layer, indent=2, ensure_ascii=False) + "\n"


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|")


def render_markdown(coverage: list[TechniqueCoverage], pin: AttackPin, catalog: AttackCatalog) -> str:
    """Return the coverage table as markdown."""
    counts = status_counts(coverage)
    rules = sorted({evidence.rule for item in coverage for evidence in item.evidence})
    lines = [
        "# ATT&CK coverage matrix",
        "",
        "Generated by `python -m dac coverage` from the `attack.*` tags in `rules/`, "
        "`tests/replay.yml` and `tests/cases/`. Do not edit by hand; "
        "`tests/test_coverage.py` fails when this file or "
        f"[`{LAYER_NAME}`]({LAYER_NAME}) is out of date.",
        "",
        f"- ATT&CK version: Enterprise ATT&CK {catalog.version}, from the STIX bundle "
        f"`{pin.url}` (SHA-256 `{pin.sha256}`). Every tag is checked against it: technique IDs "
        "must exist and not be revoked or deprecated, tactic tags must be tactics of the "
        "matrix, and each technique must belong to one of its rule's tactics.",
        f"- Navigator layer: [`{LAYER_NAME}`]({LAYER_NAME}), layer format {LAYER_FORMAT_VERSION}. "
        "Open it in [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) with "
        "\"Open Existing Layer\".",
        f"- Techniques covered: {len(coverage)}, tagged by {len(rules)} rules. "
        f"Replay-tested: {counts[Status.REPLAY_TESTED]}. Unit-tested only: "
        f"{counts[Status.UNIT_TESTED]}. Untested: {counts[Status.UNTESTED]}.",
        "",
        "## How the status is decided",
        "",
        "- **replay-tested**: at least one rule tagged with the technique has a replay entry in "
        "`tests/replay.yml` whose `technique` is this technique, and the entry is not marked "
        "`lab_housekeeping`. `tests/test_replay.py` asserts the exact hit count on that recording.",
        "- **unit-tested**: a rule tagged with the technique has positive and negative events in "
        "`tests/cases/<rule>.yml`, but no counted replay entry for this technique.",
        "- **untested**: no rule tagged with the technique has either.",
        "",
        "Decisions:",
        "",
        "- *Several rules on one technique*: the technique takes the best status among them, "
        "and the table lists every rule's evidence.",
        "- *A rule whose replay entry records a different technique*: the replay counts only for "
        "the technique recorded in that entry. A recording that shows one technique is not "
        "evidence that the rule catches its other tagged techniques, so those stay unit-tested.",
        "- *Parent techniques*: no credit from sub-techniques. A parent is listed only when a "
        "rule is tagged with the parent ID itself, and gets that rule's status. Covering one "
        "sub-technique says nothing about the others under the same parent. The layer turns "
        "off aggregate scores for the same reason.",
        "- *Lab housekeeping*: replay hits marked `lab_housekeeping: true` in `tests/replay.yml` "
        "(the Security 1102 events the OTRF lab wrote when it cleared its logs before "
        "recording) are not counted as replay coverage. They show the rule fires on a real "
        "log clear, but not on a simulated attack, so the rule counts as unit-tested.",
        "",
        "## Techniques",
        "",
        "| Technique | Name | Tactics | Status | Rules and evidence |",
        "|---|---|---|---|---|",
    ]
    for item in coverage:
        technique = item.technique
        url = "https://attack.mitre.org/techniques/" + technique.technique_id.replace(".", "/") + "/"
        tactics = ", ".join(catalog.tactics[tactic] for tactic in technique.tactics)
        evidence = "<br>".join(_escape_cell(entry.describe()) for entry in item.evidence)
        lines.append(
            f"| [{technique.technique_id}]({url}) | {_escape_cell(technique.name)} | {tactics} "
            f"| {item.status.label} | {evidence} |"
        )
    lines += [
        "",
        "ATT&CK® is a registered trademark of The MITRE Corporation. Technique names and IDs "
        "are from MITRE ATT&CK, used under its [terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).",
    ]
    return "\n".join(lines) + "\n"


def load_rules(rules_dir: Path) -> list[RuleTags]:
    """Read the ATT&CK tags of every ``*.yml`` rule in ``rules_dir``, sorted by file name."""
    paths = sorted(rules_dir.glob("*.yml"))
    if not paths:
        raise CoverageError(f"No rule files (*.yml) found in {rules_dir}")
    return [read_rule_tags(path) for path in paths]


def generate(
    out_dir: Path = REPORTS_DIR,
    rules_dir: Path = RULES_DIR,
    replay_file: Path = REPLAY_FILE,
    cases_dir: Path = CASES_DIR,
    pin_file: Path = ATTACK_PIN_FILE,
    data_dir: Path = DATA_DIR,
) -> list[Path]:
    """Write the markdown table and the Navigator layer to ``out_dir`` and return their paths.

    Everything is checked before anything is written, so an invalid tag leaves the files as
    they were. Raises ``FileNotFoundError`` when the bundle is not in ``data_dir``.
    """
    pin = load_pin(pin_file)
    bundle = data_dir / pin.file
    if not bundle.exists():
        raise FileNotFoundError(
            f"ATT&CK bundle {bundle} not found; run python scripts/fetch_datasets.py"
        )
    digest = file_sha256(bundle)
    if digest != pin.sha256:
        raise CoverageError(f"{bundle.name}: SHA-256 {digest} does not match the pinned {pin.sha256}")
    catalog = load_catalog(bundle)
    if catalog.version != pin.version:
        raise CoverageError(f"{bundle.name} is ATT&CK {catalog.version}, expected {pin.version}")
    rules = load_rules(rules_dir)
    coverage = build_coverage(rules, _read_yaml(replay_file)["rules"], cases_dir, catalog)
    outputs = {
        out_dir / MARKDOWN_NAME: render_markdown(coverage, pin, catalog),
        out_dir / LAYER_NAME: render_layer(coverage, pin, catalog),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    for path, text in outputs.items():
        path.write_text(text, encoding="utf-8")
    return list(outputs)
