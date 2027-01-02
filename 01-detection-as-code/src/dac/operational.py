"""Check the optional ``operational`` field of a Sigma rule: run schedule and expected alert volume.

Sigma has no standard field for how often a rule runs or how many alerts it should raise, so
rules may carry them in a custom top-level key. pySigma keeps unknown top-level keys in
``SigmaRule.custom_attributes`` and its validators accept them. Example::

    operational:
      schedule:
        interval_minutes: 15
        lookback_minutes: 20
      expected_volume:
        alerts_per_day_min: 0
        alerts_per_day_max: 5
        basis: Admin use of whoami /priv is rare on workstations.
"""
from __future__ import annotations

from collections.abc import Mapping

OPERATIONAL_KEY = "operational"
SCHEDULE_KEYS = {"interval_minutes", "lookback_minutes"}
VOLUME_KEYS = {"alerts_per_day_min", "alerts_per_day_max", "basis"}


def _is_int(value: object) -> bool:
    # bool is a subclass of int, but `true` is not a number of minutes or alerts.
    return isinstance(value, int) and not isinstance(value, bool)


def _key_errors(name: str, value: object, keys: set[str]) -> list[str]:
    """Errors when ``value`` is not a mapping with exactly ``keys``."""
    if not isinstance(value, Mapping):
        return [f"{name} must be a mapping, got {type(value).__name__}"]
    errors = [f"{name}.{key} is missing" for key in sorted(keys - set(value))]
    errors += [f"{name}.{key} is not a known key" for key in sorted(set(value) - keys, key=str)]
    return errors


def _schedule_errors(schedule: object) -> list[str]:
    name = f"{OPERATIONAL_KEY}.schedule"
    errors = _key_errors(name, schedule, SCHEDULE_KEYS)
    if not isinstance(schedule, Mapping):
        return errors
    interval = schedule.get("interval_minutes")
    lookback = schedule.get("lookback_minutes")
    if "interval_minutes" in schedule and not (_is_int(interval) and interval > 0):
        errors.append(f"{name}.interval_minutes must be a whole number above 0, got {interval!r}")
    if "lookback_minutes" in schedule:
        if not _is_int(lookback):
            errors.append(f"{name}.lookback_minutes must be a whole number, got {lookback!r}")
        elif _is_int(interval) and lookback < interval:
            # A lookback shorter than the interval leaves gaps between runs that no run searches.
            errors.append(f"{name}.lookback_minutes ({lookback}) must be at least interval_minutes ({interval})")
    return errors


def _volume_errors(volume: object) -> list[str]:
    name = f"{OPERATIONAL_KEY}.expected_volume"
    errors = _key_errors(name, volume, VOLUME_KEYS)
    if not isinstance(volume, Mapping):
        return errors
    low = volume.get("alerts_per_day_min")
    high = volume.get("alerts_per_day_max")
    basis = volume.get("basis")
    if "alerts_per_day_min" in volume and not (_is_int(low) and low >= 0):
        errors.append(f"{name}.alerts_per_day_min must be a whole number of at least 0, got {low!r}")
    if "alerts_per_day_max" in volume:
        if not _is_int(high):
            errors.append(f"{name}.alerts_per_day_max must be a whole number, got {high!r}")
        elif _is_int(low) and high < low:
            errors.append(f"{name}.alerts_per_day_max ({high}) must be at least alerts_per_day_min ({low})")
    if "basis" in volume and not (isinstance(basis, str) and basis.strip()):
        errors.append(f"{name}.basis must be a non-empty text, got {basis!r}")
    return errors


def validate_operational(value: object) -> list[str]:
    """Return every problem with a rule's ``operational`` value. An empty list means valid.

    The value must be a mapping with exactly ``schedule`` and ``expected_volume``:

    * schedule: ``interval_minutes`` (whole number > 0) and ``lookback_minutes`` (whole
      number >= interval_minutes).
    * expected_volume: ``alerts_per_day_min`` (whole number >= 0), ``alerts_per_day_max``
      (whole number >= the minimum) and ``basis`` (non-empty text saying where the numbers
      come from).

    Booleans are not whole numbers, and unknown keys are errors at every level.
    """
    errors = _key_errors(OPERATIONAL_KEY, value, {"schedule", "expected_volume"})
    if not isinstance(value, Mapping):
        return errors
    if "schedule" in value:
        errors += _schedule_errors(value["schedule"])
    if "expected_volume" in value:
        errors += _volume_errors(value["expected_volume"])
    return errors
