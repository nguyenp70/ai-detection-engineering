"""Check a spec's ATT&CK mapping against project 01's pinned ATT&CK bundle.

The model proposes tactics and techniques; this code decides whether they exist in the pinned
release and fit together, with the same rules project 01 applies to its rule tags.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from dac.coverage import (
    ATTACK_PIN_FILE,
    DATA_DIR,
    AttackCatalog,
    RuleTags,
    file_sha256,
    load_catalog,
    load_pin,
    validate_tags,
)

FETCH_COMMAND = "python ../01-detection-as-code/scripts/fetch_datasets.py"
SPEC_RULE_NAME = "spec"


@dataclass(frozen=True)
class AttackCheck:
    """Result of ``validate_mapping``: technique names when valid, else the problems."""

    version: str | None
    techniques: dict[str, str] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


@cache
def _verified_catalog(bundle: Path, sha256: str, version: str) -> AttackCatalog:
    """Load the bundle once per process after checking its hash and version."""
    digest = file_sha256(bundle)
    if digest != sha256:
        raise ValueError(f"{bundle.name}: SHA-256 {digest} does not match the pinned {sha256}")
    catalog = load_catalog(bundle)
    if catalog.version != version:
        raise ValueError(f"{bundle.name} is ATT&CK {catalog.version}, expected {version}")
    return catalog


def validate_mapping(
    tactics: Sequence[str],
    techniques: Sequence[str],
    pin_file: Path = ATTACK_PIN_FILE,
    data_dir: Path = DATA_DIR,
) -> AttackCheck:
    """Check tactics (ATT&CK shortnames) and technique IDs against the pinned bundle.

    Every technique must be active in the pinned release, every tactic must be a tactic of
    the matrix, and each technique must belong to at least one of the tactics.
    """
    pin = load_pin(pin_file)
    bundle = Path(data_dir) / pin.file
    if not bundle.exists():
        return AttackCheck(
            version=pin.version,
            problems=[f"ATT&CK bundle {bundle} not found; run `{FETCH_COMMAND}`"],
        )
    try:
        catalog = _verified_catalog(bundle, pin.sha256, pin.version)
    except ValueError as error:
        return AttackCheck(version=pin.version, problems=[str(error)])
    tags = RuleTags(rule=SPEC_RULE_NAME, tactics=tuple(tactics), techniques=tuple(techniques))
    problems = validate_tags([tags], catalog)
    if problems:
        return AttackCheck(version=catalog.version, problems=problems)
    names = {technique_id: catalog.techniques[technique_id].name for technique_id in techniques}
    return AttackCheck(version=catalog.version, techniques=names)
