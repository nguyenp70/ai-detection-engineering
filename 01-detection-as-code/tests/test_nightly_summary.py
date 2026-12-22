"""scripts/nightly_summary.py turns step outcomes and pytest's JUnit XML into the nightly summary."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

PROJECT_DIR = Path(__file__).resolve().parent.parent
SCRIPT = PROJECT_DIR / "scripts" / "nightly_summary.py"


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("nightly_summary", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


nightly_summary = _load_script()


def junit(tmp_path: Path, cases: list[str], **counts: int) -> Path:
    attrs = " ".join(f'{key}="{counts.get(key, 0)}"' for key in ("tests", "failures", "errors", "skipped"))
    path = tmp_path / "pytest.xml"
    path.write_text(
        f'<?xml version="1.0"?><testsuites><testsuite name="pytest" {attrs}>{"".join(cases)}</testsuite></testsuites>',
        encoding="utf-8",
    )
    return path


def case(name: str, inner: str = "") -> str:
    return f'<testcase classname="tests.test_x" name="{name}">{inner}</testcase>'


def run(tmp_path: Path, junit_path: Path, *steps: str) -> tuple[int, str]:
    out = tmp_path / "nightly" / "summary.md"
    args = ["--junit", str(junit_path), "--run-url", "https://example.invalid/run", "--commit", "abc123",
            "--out", str(out)]
    for step in steps:
        args += ["--step", step]
    code = nightly_summary.main(args)
    return code, out.read_text(encoding="utf-8") if out.exists() else ""


def test_all_passed(tmp_path: Path) -> None:
    path = junit(tmp_path, [case("test_a"), case("test_b")], tests=2)
    code, text = run(tmp_path, path, "Install=success", "Build=success")
    assert code == 0
    assert text.startswith("# Nightly replay: passed\n")
    assert "pytest: tests=2, failures=0, errors=0, skipped=0" in text
    assert "| Install | success |" in text and "| Build | success |" in text
    assert "Failed" not in text and "Skipped tests" not in text
    assert "https://example.invalid/run" in text and "`abc123`" in text
    assert "#nightly-replay" in text


def test_failure_and_error_are_listed(tmp_path: Path) -> None:
    path = junit(tmp_path, [case("test_a", "<failure message='x'/>"), case("test_b", "<error message='y'/>"),
                            case("test_c")], tests=3, failures=1, errors=1)
    code, text = run(tmp_path, path, "Pytest=failure")
    assert code == 0
    assert text.startswith("# Nightly replay: failed\n")
    assert "- `tests.test_x::test_a`" in text and "- `tests.test_x::test_b`" in text
    assert "test_c" not in text


def test_skips_count_as_failure(tmp_path: Path) -> None:
    path = junit(tmp_path, [case("test_a", "<skipped message='no data'/>"), case("test_b")], tests=2, skipped=1)
    _, text = run(tmp_path, path, "Pytest=success")
    assert text.startswith("# Nightly replay: failed\n")
    assert "## Skipped tests" in text and "- `tests.test_x::test_a`" in text


def test_missing_junit_says_pytest_did_not_run(tmp_path: Path) -> None:
    code, text = run(tmp_path, tmp_path / "missing.xml", "Install=failure", "Pytest=")
    assert code == 0
    assert "pytest did not run" in text
    assert "| Install | failure |" in text and "| Pytest | skipped |" in text
    assert text.startswith("# Nightly replay: failed\n")


def test_long_failure_list_is_truncated(tmp_path: Path) -> None:
    cases = [case(f"test_{index:03d}", "<failure/>") for index in range(60)]
    _, text = run(tmp_path, junit(tmp_path, cases, tests=60, failures=60))
    assert "tests.test_x::test_049" in text
    assert "tests.test_x::test_050" not in text
    assert "- and 10 more" in text


@pytest.mark.parametrize("outcome", ["failure", "cancelled", "skipped"])
def test_any_unsuccessful_step_fails_the_summary(tmp_path: Path, outcome: str) -> None:
    path = junit(tmp_path, [case("test_a")], tests=1)
    _, text = run(tmp_path, path, "Install=success", f"Fetch={outcome}")
    assert text.startswith("# Nightly replay: failed\n")
    assert f"| Fetch | {outcome} |" in text


@pytest.mark.parametrize("step", ["NoEquals", "=success", "Build=maybe"])
def test_bad_step_argument_exits_1(tmp_path: Path, step: str) -> None:
    code, text = run(tmp_path, tmp_path / "missing.xml", step)
    assert code == 1 and text == ""


def test_unreadable_junit_exits_1(tmp_path: Path) -> None:
    path = tmp_path / "pytest.xml"
    path.write_text("<not xml", encoding="utf-8")
    code, _ = run(tmp_path, path, "Install=success")
    assert code == 1
