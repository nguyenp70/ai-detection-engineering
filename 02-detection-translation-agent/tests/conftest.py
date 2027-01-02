"""Shared fixtures: a fresh run folder holding the synthetic rundll32 example spec."""
from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from dac.coverage import DATA_DIR, load_pin
from translator.paths import DAC_DIR, EXAMPLES_DIR
from translator.runs import SPEC_FILE, init_run

EXAMPLE_SPEC = EXAMPLES_DIR / "rundll32_user_writable" / "spec.json"
FIXED_NOW = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
ATTACK_BUNDLE = DATA_DIR / load_pin().file
needs_bundle = pytest.mark.skipif(
    not ATTACK_BUNDLE.exists(), reason=f"ATT&CK bundle not downloaded: {ATTACK_BUNDLE.name}"
)


def _missing_recordings() -> list[str]:
    replay = yaml.safe_load((DAC_DIR / "tests" / "replay.yml").read_text(encoding="utf-8"))
    return [entry["file"] for entry in replay["datasets"].values() if not (DATA_DIR / entry["file"]).exists()]


# The harness runs project 01's full suite, which must not skip, so it needs all of 01's data.
MISSING_DATA = _missing_recordings() + ([] if ATTACK_BUNDLE.exists() else [ATTACK_BUNDLE.name])
needs_data = pytest.mark.skipif(
    bool(MISSING_DATA), reason=f"project 01 data not downloaded: {', '.join(MISSING_DATA[:3])}"
)


@pytest.fixture
def run_dir(tmp_path: Path) -> Path:
    """An initialized run folder with no spec yet."""
    return init_run("Detect rundll32 loading a DLL from a user-writable folder", runs_dir=tmp_path, now=FIXED_NOW)


@pytest.fixture
def spec_run(run_dir: Path) -> Path:
    """A run folder whose 01-spec/spec.json is the example spec."""
    shutil.copy(EXAMPLE_SPEC, run_dir / SPEC_FILE)
    return run_dir


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
