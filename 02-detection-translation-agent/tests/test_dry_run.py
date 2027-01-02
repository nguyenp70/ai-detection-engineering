"""The offline dry run passes, including the Windows example's full harness run."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from conftest import needs_data, read_json
from translator.dryrun import dry_run
from translator.harness import GATE_NAMES
from translator.paths import REPO_DIR


@needs_data
def test_dry_run_passes_and_keeps_the_run(tmp_path: Path) -> None:
    kept = tmp_path / "example"
    summary = dry_run(keep=kept)
    failed = [result for result in summary["expectations"] if not result["ok"]]
    assert summary["passed"], failed
    names = [result["name"] for result in summary["expectations"]]
    assert sum(name.startswith("check spec rejects") for name in names) == 3
    for expected in (
        "attack-validate rejects T9999",
        "shortlist against the real project 01 rules is non-empty",
        "check overlap rejects a missing shortlisted rule",
        "scaffold output fails the metadata check until filled",
        "check candidate rejects a rule without falsepositives",
        "harness passes every gate on a temporary repository copy",
        "harness refuses a run whose spec was modified",
    ):
        assert expected in names
    assert [gate["name"] for gate in summary["harness"]["gates"]] == list(GATE_NAMES)
    assert read_json(kept / "04-validate" / "status.json")["passed"] is True
    assert (kept / "04-validate" / "report.md").is_file()
    text = json.dumps(summary)
    for local in (str(Path.home()), tempfile.gettempdir(), str(REPO_DIR)):
        assert local not in text


def test_dry_run_refuses_to_overwrite_keep(tmp_path: Path) -> None:
    with pytest.raises(FileExistsError):
        dry_run(keep=tmp_path)
