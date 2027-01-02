"""dac.operational.validate_operational accepts a well-formed ``operational`` value and names each problem."""
from __future__ import annotations

import copy
from typing import Any

import pytest

from dac.operational import validate_operational

VALID: dict[str, Any] = {
    "schedule": {"interval_minutes": 15, "lookback_minutes": 20},
    "expected_volume": {"alerts_per_day_min": 0, "alerts_per_day_max": 5, "basis": "Synthetic estimate."},
}


def _changed(section: str, key: str, value: object) -> dict[str, Any]:
    changed = copy.deepcopy(VALID)
    changed[section][key] = value
    return changed


def test_valid_value_has_no_errors() -> None:
    assert validate_operational(VALID) == []


def test_lookback_equal_to_interval_and_equal_min_max_are_valid() -> None:
    value = _changed("schedule", "lookback_minutes", 15)
    value["expected_volume"]["alerts_per_day_max"] = 0
    assert validate_operational(value) == []


@pytest.mark.parametrize("value", [None, [], "daily", 5])
def test_value_must_be_a_mapping(value: object) -> None:
    [error] = validate_operational(value)
    assert "must be a mapping" in error


def test_missing_and_unknown_top_level_keys() -> None:
    value = {"schedule": VALID["schedule"], "owner": "soc"}
    assert validate_operational(value) == [
        "operational.expected_volume is missing",
        "operational.owner is not a known key",
    ]


def test_unknown_nested_keys_are_errors() -> None:
    errors = validate_operational(_changed("schedule", "cron", "*/15 * * * *"))
    assert errors == ["operational.schedule.cron is not a known key"]
    errors = validate_operational(_changed("expected_volume", "severity", "high"))
    assert errors == ["operational.expected_volume.severity is not a known key"]


def test_sections_must_be_mappings() -> None:
    value = {"schedule": 15, "expected_volume": "low"}
    assert validate_operational(value) == [
        "operational.schedule must be a mapping, got int",
        "operational.expected_volume must be a mapping, got str",
    ]


@pytest.mark.parametrize(
    ("section", "key", "value", "fragment"),
    [
        ("schedule", "interval_minutes", 0, "interval_minutes must be a whole number above 0"),
        ("schedule", "interval_minutes", -5, "interval_minutes must be a whole number above 0"),
        ("schedule", "interval_minutes", 1.5, "interval_minutes must be a whole number above 0"),
        ("schedule", "interval_minutes", True, "interval_minutes must be a whole number above 0"),
        ("schedule", "lookback_minutes", 10, "lookback_minutes (10) must be at least interval_minutes (15)"),
        ("schedule", "lookback_minutes", "20", "lookback_minutes must be a whole number"),
        ("schedule", "lookback_minutes", False, "lookback_minutes must be a whole number"),
        ("expected_volume", "alerts_per_day_min", -1, "alerts_per_day_min must be a whole number of at least 0"),
        ("expected_volume", "alerts_per_day_min", True, "alerts_per_day_min must be a whole number of at least 0"),
        ("expected_volume", "alerts_per_day_max", 2.0, "alerts_per_day_max must be a whole number"),
        ("expected_volume", "basis", "", "basis must be a non-empty text"),
        ("expected_volume", "basis", "   ", "basis must be a non-empty text"),
        ("expected_volume", "basis", 3, "basis must be a non-empty text"),
    ],
)
def test_bad_field_values(section: str, key: str, value: object, fragment: str) -> None:
    [error] = validate_operational(_changed(section, key, value))
    assert error.startswith(f"operational.{section}.") and fragment in error


def test_max_below_min_is_an_error() -> None:
    value = _changed("expected_volume", "alerts_per_day_min", 6)
    assert validate_operational(value) == [
        "operational.expected_volume.alerts_per_day_max (5) must be at least alerts_per_day_min (6)"
    ]


def test_missing_nested_keys() -> None:
    value = {"schedule": {}, "expected_volume": {"basis": "x"}}
    assert validate_operational(value) == [
        "operational.schedule.interval_minutes is missing",
        "operational.schedule.lookback_minutes is missing",
        "operational.expected_volume.alerts_per_day_max is missing",
        "operational.expected_volume.alerts_per_day_min is missing",
    ]
