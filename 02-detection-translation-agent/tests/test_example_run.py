"""The committed example run (runs/example-rundll32-user-writable) is valid, passed and path-free.

Regenerate it with ``python -m translator dry-run --keep runs/example-rundll32-user-writable``
after removing the folder. The checks run on a copy, so the committed files are never written.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import needs_bundle, read_json
from translator.checks import check_decision, check_overlap, check_spec
from translator.paths import PROJECT_DIR, REPO_DIR
from translator.template import check_candidate

EXAMPLE_RUN = PROJECT_DIR / "runs" / "example-rundll32-user-writable"
LOCAL_PATH_MARKERS = ("/Users/", "/home/", "/var/folders", "/private/", "/tmp/")


@pytest.fixture
def example_copy(tmp_path: Path) -> Path:
    copy = tmp_path / EXAMPLE_RUN.name
    shutil.copytree(EXAMPLE_RUN, copy, ignore=shutil.ignore_patterns("*.log", "pytest.xml"))
    return copy


@needs_bundle
def test_the_example_passes_every_check(example_copy: Path) -> None:
    assert check_spec(example_copy) == []
    assert check_overlap(example_copy) == []
    assert check_decision(example_copy) == []
    assert check_candidate(example_copy, source="author") == []
    assert check_candidate(example_copy, source="validate") == []


def test_the_example_passed_the_harness() -> None:
    status = read_json(EXAMPLE_RUN / "04-validate" / "status.json")
    assert status == {"passed": True, "attempt": 1, "failed_gates": []}
    gates = read_json(EXAMPLE_RUN / "04-validate" / "attempt-1" / "gates.json")
    assert all(gate["passed"] for gate in gates)
    assert (EXAMPLE_RUN / "04-validate" / "report.md").is_file()


def _committed_files() -> list[Path]:
    """The example's files that git would commit (ignored logs excluded)."""
    result = subprocess.run(
        ["git", "-C", str(REPO_DIR), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
         str(EXAMPLE_RUN.relative_to(REPO_DIR))],
        capture_output=True, text=True, check=True,
    )
    return [REPO_DIR / name for name in result.stdout.split("\0") if name]


def test_the_example_holds_no_local_path() -> None:
    files = _committed_files()
    assert any(path.name == "gates.json" for path in files)
    assert not any(path.suffix == ".log" or path.name == "pytest.xml" for path in files)
    found = {
        path.relative_to(EXAMPLE_RUN).as_posix(): marker
        for path in files
        for marker in LOCAL_PATH_MARKERS
        if marker in path.read_text(encoding="utf-8")
    }
    assert found == {}
