"""scripts/fp_report.py runs, writes both report files with the expected shape, and is
reproducible. The committed report must match a fresh run.

Runs that need the OTRF recordings skip when any of them is missing from ``data/``.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

PROJECT_DIR = Path(__file__).resolve().parent.parent
SCRIPT = PROJECT_DIR / "scripts" / "fp_report.py"
RULE_STEMS = sorted(path.stem for path in (PROJECT_DIR / "rules").glob("*.yml"))
SMALL = ["--workstations", "4", "--servers", "1", "--days", "1"]


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("fp_report", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    # dataclasses look the module up in sys.modules while the script is executing.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


fp_report = _load_script()

with (PROJECT_DIR / "tests" / "replay.yml").open(encoding="utf-8") as handle:
    _DATASETS = yaml.safe_load(handle)["datasets"]
ALL_RECORDINGS = all((PROJECT_DIR / "data" / entry["file"]).exists() for entry in _DATASETS.values())
needs_recordings = pytest.mark.skipif(not ALL_RECORDINGS, reason="not all OTRF recordings are downloaded")


def _run(tmp_path: Path, *args: str) -> tuple[dict[str, Any], str, str]:
    report = fp_report.main([*args, "--out-dir", str(tmp_path)])
    return report, (tmp_path / "fp_report.md").read_text(), (tmp_path / "fp_report.json").read_text()


def _check_shape(report: dict[str, Any], measured_a: bool) -> None:
    assert [rule["rule"] for rule in report["rules"]] == RULE_STEMS
    for rule in report["rules"]:
        if rule["logsource"].startswith("linux_"):
            # Linux rules are not measured: both baselines hold only Windows events.
            assert rule["baseline_b_hits"] is None and rule["baseline_a_hits"] is None and rule["attack_hits"] is None
            assert rule["baseline_b_hits_by_behavior"] == {}
            continue
        assert isinstance(rule["baseline_b_hits"], int)
        assert sum(rule["baseline_b_hits_by_behavior"].values()) == rule["baseline_b_hits"]
        if measured_a:
            assert isinstance(rule["baseline_a_hits"], int) and isinstance(rule["attack_hits"], int)
            assert rule["precision"] is None or 0 <= rule["precision"] <= 1
        else:
            assert rule["baseline_a_hits"] is None and rule["attack_hits"] is None
    assert report["noisiest_rule"] in RULE_STEMS
    [tuning] = report["tuning"]
    assert set(tuning["before"]) == set(tuning["after"])
    assert report["baseline_b"]["events"] == sum(report["baseline_b"]["events_by_logsource"].values())


def test_runs_without_recordings(tmp_path: Path) -> None:
    empty = tmp_path / "no-data"
    empty.mkdir()
    report, markdown, written_json = _run(tmp_path, *SMALL, "--data-dir", str(empty))
    _check_shape(report, measured_a=False)
    assert report["baseline_a"]["recordings_present"] == 0
    assert len(report["baseline_a"]["missing"]) == len(_DATASETS)
    assert json.loads(written_json) == report
    for heading in ("## Hits per rule", "## Baseline B hits by behavior", "## Tuning: `"):
        assert heading in markdown
    assert "not measured" in markdown


def test_output_is_identical_across_runs(tmp_path: Path) -> None:
    empty = tmp_path / "no-data"
    empty.mkdir()
    first = _run(tmp_path / "a", *SMALL, "--data-dir", str(empty))
    second = _run(tmp_path / "b", *SMALL, "--data-dir", str(empty))
    assert first[1:] == second[1:]


def test_benign_dir_keeps_the_generated_events(tmp_path: Path) -> None:
    empty = tmp_path / "no-data"
    empty.mkdir()
    report, _, _ = _run(tmp_path, *SMALL, "--data-dir", str(empty), "--benign-dir", str(tmp_path / "benign"))
    lines = sum(len(path.read_text().splitlines()) for path in (tmp_path / "benign").glob("*.jsonl"))
    assert lines == report["baseline_b"]["events"]


@needs_recordings
def test_committed_report_matches_a_fresh_run(tmp_path: Path) -> None:
    """The numbers in reports/ were measured by the current code, rules and data."""
    _, markdown, written_json = _run(tmp_path)
    _check_shape(json.loads(written_json), measured_a=True)
    assert written_json == (PROJECT_DIR / "reports" / "fp_report.json").read_text()
    assert markdown == (PROJECT_DIR / "reports" / "fp_report.md").read_text()


def test_committed_baseline_b_numbers_match_a_fresh_run(tmp_path: Path) -> None:
    """Without the recordings, the baseline B half of the committed report must still match."""
    empty = tmp_path / "no-data"
    empty.mkdir()
    fresh, _, _ = _run(tmp_path, "--data-dir", str(empty))
    committed = json.loads((PROJECT_DIR / "reports" / "fp_report.json").read_text())
    assert fresh["baseline_b"] == committed["baseline_b"]
    for new, old in zip(fresh["rules"], committed["rules"], strict=True):
        assert (new["rule"], new["baseline_b_hits_by_behavior"]) == (old["rule"], old["baseline_b_hits_by_behavior"])
    for new, old in zip(fresh["tuning"], committed["tuning"], strict=True):
        for side in ("before", "after"):
            assert new[side]["baseline_b_hits_by_behavior"] == old[side]["baseline_b_hits_by_behavior"]
