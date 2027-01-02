"""``python -m dac build`` writes every target for every rule, and matches the golden files.

The golden files in ``tests/golden/`` are the reviewed output of every backend. A change to a
rule, a pipeline or a backend version that changes a query fails here with a diff. When the
change is intended, regenerate them with ``python -m dac build --out-dir tests/golden``,
review the diff, and run the tests again. None of these tests needs the OTRF recordings.
"""
from __future__ import annotations

import difflib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from sigma.exceptions import SigmaTransformationError

from dac.build import TARGETS, NoRulesFoundError, Target, build_rules

PROJECT_DIR = Path(__file__).resolve().parents[1]
RULES_DIR = PROJECT_DIR / "rules"
GOLDEN_DIR = PROJECT_DIR / "tests" / "golden"
RULE_PATHS = sorted(RULES_DIR.glob("*.yml"))
REGENERATE = "python -m dac build --out-dir tests/golden"

# The OTRF pipeline has no dns_query log source, so this rule cannot be built for DuckDB.
UNSUPPORTED_RULE = r"""
title: DNS Query For Example Domain
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName|endswith: '.example.com'
  condition: selection
"""


def relative_files(directory: Path) -> list[str]:
    return sorted(str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file())


@pytest.fixture(scope="module")
def fresh_build(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out_dir = tmp_path_factory.mktemp("build")
    build_rules(RULES_DIR, out_dir)
    return out_dir


@pytest.mark.parametrize("target", TARGETS, ids=lambda target: target.name)
def test_build_writes_every_target_for_every_rule(fresh_build: Path, target: Target) -> None:
    files = sorted((fresh_build / target.subdir).glob(f"*{target.extension}"))
    assert [path.stem for path in files] == [path.stem for path in RULE_PATHS]
    assert len(files) == len(RULE_PATHS)
    assert all(path.read_text(encoding="utf-8").strip() for path in files)


def test_golden_file_set_matches(fresh_build: Path) -> None:
    assert relative_files(GOLDEN_DIR) == relative_files(fresh_build), (
        f"Golden file set differs from a fresh build; regenerate with: {REGENERATE}"
    )


@pytest.mark.parametrize("rule_path", RULE_PATHS, ids=lambda path: path.stem)
@pytest.mark.parametrize("target", TARGETS, ids=lambda target: target.name)
def test_golden_file_matches_fresh_build(
    fresh_build: Path, target: Target, rule_path: Path
) -> None:
    name = f"{target.subdir}/{rule_path.stem}{target.extension}"
    golden = (GOLDEN_DIR / name).read_text(encoding="utf-8")
    fresh = (fresh_build / name).read_text(encoding="utf-8")
    if golden != fresh:
        diff = "".join(
            difflib.unified_diff(
                golden.splitlines(keepends=True),
                fresh.splitlines(keepends=True),
                fromfile=f"tests/golden/{name}",
                tofile=f"fresh build/{name}",
            )
        )
        pytest.fail(
            f"{name} differs from the golden file. If intended, regenerate with: "
            f"{REGENERATE}\n{diff}"
        )


def test_conversion_error_writes_nothing(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    shutil.copy(RULE_PATHS[0], rules_dir)
    (rules_dir / "dns_query_example.yml").write_text(UNSUPPORTED_RULE, encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    with pytest.raises(SigmaTransformationError):
        build_rules(rules_dir, out_dir)
    assert list(out_dir.iterdir()) == []


def test_stale_outputs_are_removed(tmp_path: Path) -> None:
    stale = [tmp_path / target.subdir / f"deleted_rule{target.extension}" for target in TARGETS]
    for path in stale:
        path.parent.mkdir(parents=True)
        path.write_text("old\n", encoding="utf-8")
    other = tmp_path / "duckdb" / "notes.txt"
    other.write_text("kept\n", encoding="utf-8")

    build_rules(RULES_DIR, tmp_path)

    assert not any(path.exists() for path in stale)
    assert other.exists()


def write_existing_outputs(out_dir: Path) -> list[Path]:
    """Write one output per target, standing in for a previous build or the golden files."""
    paths = [out_dir / target.subdir / f"kept_rule{target.extension}" for target in TARGETS]
    for path in paths:
        path.parent.mkdir(parents=True)
        path.write_text("reviewed\n", encoding="utf-8")
    return paths


@pytest.mark.parametrize("rules_dir_state", ["missing", "empty"])
def test_no_rule_files_raises_and_keeps_outputs(tmp_path: Path, rules_dir_state: str) -> None:
    rules_dir = tmp_path / "rules"
    if rules_dir_state == "empty":
        rules_dir.mkdir()
    existing = write_existing_outputs(tmp_path / "out")

    with pytest.raises(NoRulesFoundError):
        build_rules(rules_dir, tmp_path / "out")

    assert all(path.read_text(encoding="utf-8") == "reviewed\n" for path in existing)


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(PROJECT_DIR / "src"), env.get("PYTHONPATH")])
    )
    return subprocess.run(
        [sys.executable, "-m", "dac", "build", *args],
        cwd=PROJECT_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_build_runs(tmp_path: Path) -> None:
    result = run_cli("--out-dir", str(tmp_path))
    assert result.returncode == 0, result.stderr
    assert len(relative_files(tmp_path)) == len(TARGETS) * len(RULE_PATHS)


def test_cli_build_fails_on_missing_rules_dir(tmp_path: Path) -> None:
    existing = write_existing_outputs(tmp_path / "out")

    result = run_cli("--rules-dir", str(tmp_path / "missing"), "--out-dir", str(tmp_path / "out"))

    assert result.returncode == 1
    assert "No rule files" in result.stderr
    assert all(path.exists() for path in existing)
