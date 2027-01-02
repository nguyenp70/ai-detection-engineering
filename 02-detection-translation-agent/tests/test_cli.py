"""``python -m translator`` as the agents call it: exit codes and output."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from conftest import EXAMPLE_SPEC, needs_bundle, read_json, write_json
from translator.paths import PROJECT_DIR
from translator.runs import DECISION_FILE, EVENT_HITS_FILE, OVERLAP_FILE, SHORTLIST_FILE, SPEC_FILE, load_run


def translator(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "translator", *map(str, args)],
        cwd=PROJECT_DIR,
        capture_output=True,
        text=True,
        check=False,
    )


def test_help_lists_the_commands() -> None:
    result = translator("--help")
    assert result.returncode == 0
    for command in ("init-run", "record-step", "check", "attack-validate", "decide", "shortlist", "run-events",
                    "scaffold", "prepare-validate", "harness", "apply", "report", "dry-run"):
        assert command in result.stdout


def _init_run(tmp_path: Path) -> Path:
    result = translator("init-run", "--request", "Detect rundll32 from user folders", "--slug", "cli-test",
                        "--runs-dir", tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    [line] = result.stdout.splitlines()
    run_dir = Path(line)
    assert run_dir.is_absolute() and run_dir.parent == tmp_path.resolve() and run_dir.name.endswith("-cli-test")
    return run_dir


def test_init_run_prints_the_run_folder(tmp_path: Path) -> None:
    run_dir = _init_run(tmp_path)
    assert load_run(run_dir).run_id == run_dir.name
    assert translator("check", "request", run_dir).returncode == 0


def test_init_run_refuses_a_bad_slug(tmp_path: Path) -> None:
    result = translator("init-run", "--request", "x", "--slug", "Bad Slug", "--runs-dir", tmp_path)
    assert result.returncode == 1
    assert "slug must be" in result.stdout
    assert list(tmp_path.iterdir()) == []


@needs_bundle
def test_check_spec_passes_then_fails_after_freeze_and_edit(tmp_path: Path) -> None:
    run_dir = _init_run(tmp_path)
    shutil.copy(EXAMPLE_SPEC, run_dir / SPEC_FILE)
    result = translator("check", "spec", run_dir, "--freeze")
    assert result.returncode == 0, result.stdout
    assert result.stdout.splitlines() == ["check spec: passed", "froze 01-spec/attack_check.json, 01-spec/spec.json"]

    spec = read_json(run_dir / SPEC_FILE)
    spec["attack"]["techniques"] = ["T9999"]
    write_json(run_dir / SPEC_FILE, spec)
    result = translator("check", "spec", run_dir)
    assert result.returncode == 1
    assert result.stdout.splitlines() == [
        f"{SPEC_FILE}: changed after it was frozen by an earlier stage",
        f"{SPEC_FILE}: attack: spec: T9999 is not in ATT&CK 20.1",
    ]
    result = translator("attack-validate", run_dir)
    assert (result.returncode, result.stdout.splitlines()) == (1, [f"{SPEC_FILE}: attack: spec: T9999 is not in ATT&CK 20.1"])


def test_check_of_a_missing_artifact_fails(tmp_path: Path) -> None:
    run_dir = _init_run(tmp_path)
    result = translator("check", "overlap", run_dir)
    assert (result.returncode, result.stdout.splitlines()) == (1, [
        f"{OVERLAP_FILE}: missing",
        f"{SHORTLIST_FILE}: missing; run `python -m translator shortlist`",
        f"{EVENT_HITS_FILE}: missing; run `python -m translator run-events`",
    ])


def test_decide_records_the_answer_verbatim(tmp_path: Path) -> None:
    run_dir = _init_run(tmp_path)
    write_json(run_dir / OVERLAP_FILE, {
        "verdict": "duplicate",
        "compared_rules": ["proc_creation_rundll32_comsvcs_minidump"],
        "reasons": ["Same process and folders."],
        "extend_rule": None,
        "why_not_needed": ["The existing rule already matches every attack event."],
    })
    assert translator("decide", run_dir, "--proceed", "yes").returncode == 0
    assert translator("check", "decision", run_dir).returncode == 1

    answer = "Build it anyway: I want a separate alert for Downloads."
    assert translator("decide", run_dir, "--proceed", "yes", "--answer", answer).returncode == 0
    assert read_json(run_dir / DECISION_FILE) == {
        "asked_user": True,
        "proceed": True,
        "recorded": True,
        "user_answer": answer,
        "verdict": "duplicate",
    }
    result = translator("check", "decision", run_dir)
    assert (result.returncode, result.stdout.splitlines()) == (0, ["check decision: passed"])
