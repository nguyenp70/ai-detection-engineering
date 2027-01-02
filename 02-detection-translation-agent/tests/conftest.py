"""Shared fixtures: a fresh run folder holding the synthetic rundll32 example spec."""
from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from dac.coverage import DATA_DIR, load_pin
from translator.paths import EXAMPLES_DIR
from translator.runs import SPEC_FILE, init_run

EXAMPLE_SPEC = EXAMPLES_DIR / "rundll32_user_writable" / "spec.json"
FIXED_NOW = datetime(2026, 12, 31, 12, 0, 0, tzinfo=UTC)
ATTACK_BUNDLE = DATA_DIR / load_pin().file
needs_bundle = pytest.mark.skipif(
    not ATTACK_BUNDLE.exists(), reason=f"ATT&CK bundle not downloaded: {ATTACK_BUNDLE.name}"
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
