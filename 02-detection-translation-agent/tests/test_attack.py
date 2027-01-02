"""ATT&CK mapping checks against project 01's pinned bundle (skips when it is not downloaded)."""
from __future__ import annotations

from pathlib import Path

from conftest import needs_bundle
from translator.attack import FETCH_COMMAND, validate_mapping


@needs_bundle
def test_valid_mapping_returns_technique_names() -> None:
    result = validate_mapping(["stealth", "execution"], ["T1218.011", "T1059.001"])
    assert result.problems == []
    assert result.version == "20.1"
    assert result.techniques == {"T1218.011": "Rundll32", "T1059.001": "PowerShell"}


@needs_bundle
def test_invalid_mapping_lists_every_problem() -> None:
    result = validate_mapping(["defense-evasion", "stealth"], ["T9999", "T1070.001", "T1033"])
    assert result.techniques == {}
    assert result.problems == [
        "spec: attack.defense-evasion is not an ATT&CK 20.1 tactic",
        "spec: T9999 is not in ATT&CK 20.1",
        "spec: T1070.001 is revoked or deprecated in ATT&CK 20.1",
        "spec: T1033 belongs to discovery, none of which the rule is tagged with",
    ]


def test_missing_bundle_tells_the_user_how_to_fetch_it(tmp_path: Path) -> None:
    result = validate_mapping(["stealth"], ["T1218.011"], data_dir=tmp_path)
    assert len(result.problems) == 1
    assert "not found" in result.problems[0] and FETCH_COMMAND in result.problems[0]


def test_bundle_with_a_wrong_hash_is_refused(tmp_path: Path) -> None:
    pin_file = tmp_path / "attack_stix.yml"
    (tmp_path / "enterprise-attack-20.1.json").write_text("{}", encoding="utf-8")
    pin_file.write_text(
        'version: "20.1"\ndomain: enterprise-attack\nurl: https://example.invalid/b.json\n'
        "file: enterprise-attack-20.1.json\nsha256: " + "0" * 64 + "\n",
        encoding="utf-8",
    )
    result = validate_mapping(["stealth"], ["T1218.011"], pin_file=pin_file, data_dir=tmp_path)
    assert len(result.problems) == 1 and "does not match the pinned" in result.problems[0]
