"""scripts/promote.py proposes status promotions from the nightly shadow-run history.

The tests use copies of real rules in a temp dir, a fake git object or a small temp git repo,
and saved run lists, so they need no network and never touch this repository's rule files.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from sigma.rule import SigmaRule

PROJECT_DIR = Path(__file__).resolve().parent.parent
SCRIPT = PROJECT_DIR / "scripts" / "promote.py"
RULES_DIR = PROJECT_DIR / "rules"
UNIT_ONLY = "proc_creation_wevtutil_clear_log"
HOUSEKEEPING_ONLY = "win_security_audit_log_cleared"
REPLAY_TESTED = "proc_access_lsass_memory_read"
SHA_A = "a" * 40
SHA_B = "b" * 40
# Copies get the status a test asks for, whatever the live rule's status is.
STATUS_LINE = re.compile(r"^status: \w+$", re.MULTILINE)


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("promote", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


promote = _load_script()

with (PROJECT_DIR / "tests" / "replay.yml").open(encoding="utf-8") as handle:
    REPLAY = yaml.safe_load(handle)["rules"]


def raw_run(day: int, sha: str = SHA_A, conclusion: str | None = "success", event: str = "schedule",
            branch: str = "main", run_id: int | None = None) -> dict[str, Any]:
    run_id = run_id if run_id is not None else day
    return {
        "id": run_id, "head_sha": sha, "head_branch": branch, "event": event, "status": "completed",
        "conclusion": conclusion, "created_at": f"2027-01-{day:02d}T05:23:00Z",
        "html_url": f"https://github.com/nguyenp70/ai-detection-engineering/actions/runs/{run_id}",
    }


def runs(*raw: dict[str, Any]) -> list[Any]:
    return promote.parse_runs({"total_count": len(raw), "workflow_runs": list(raw)})


class FakeGit:
    """Every rule has blob ``current`` at the ref and in the working tree; ``old_shas`` have ``old``."""

    def __init__(self, old_shas: set[str] = frozenset(), changed: set[str] = frozenset()) -> None:
        self.ref = "origin/main"
        self.old_shas = old_shas
        self.changed = changed

    def blob_at(self, sha: str, rule_file: str) -> str:
        return "old" if sha in self.old_shas else "current"

    def blob_at_ref(self, rule_file: str) -> str:
        return "current"

    def worktree_blob(self, path: Path) -> str:
        return "edited" if path.stem in self.changed else "current"


def copy_rules(tmp_path: Path, statuses: dict[str, str]) -> Path:
    rules = tmp_path / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    for rule, status in statuses.items():
        text = (RULES_DIR / f"{rule}.yml").read_text(encoding="utf-8")
        (rules / f"{rule}.yml").write_text(STATUS_LINE.sub(f"status: {status}", text), encoding="utf-8")
    return rules


def evaluate_one(tmp_path: Path, rule: str, status: str, history: list[Any], git: Any = None) -> Any:
    rules = copy_rules(tmp_path, {rule: status})
    [proposal] = promote.evaluate(rules, REPLAY, history, git or FakeGit())
    return proposal


def test_seven_clean_runs_propose_test(tmp_path: Path) -> None:
    proposal = evaluate_one(tmp_path, REPLAY_TESTED, "experimental", runs(*[raw_run(day) for day in range(1, 8)]))
    assert (proposal.target, proposal.clean_runs) == ("test", 7)
    assert len(proposal.evidence) == 7 and proposal.evidence[0].endswith("/runs/7")


def test_six_clean_runs_do_not(tmp_path: Path) -> None:
    proposal = evaluate_one(tmp_path, REPLAY_TESTED, "experimental", runs(*[raw_run(day) for day in range(1, 7)]))
    assert (proposal.target, proposal.clean_runs) == (None, 6)


def test_a_failure_stops_the_count() -> None:
    history = runs(*[raw_run(day) for day in range(1, 8)], raw_run(8, conclusion="failure"),
                   raw_run(9), raw_run(10))
    assert [run.id for run in promote.clean_streak(history, "current", lambda sha: "current")] == [10, 9]


def test_an_older_rule_blob_stops_the_count(tmp_path: Path) -> None:
    history = runs(*[raw_run(day, sha=SHA_B) for day in range(1, 8)], raw_run(8), raw_run(9))
    proposal = evaluate_one(tmp_path, REPLAY_TESTED, "experimental", history, FakeGit(old_shas={SHA_B}))
    assert (proposal.target, proposal.clean_runs) == (None, 2)


def test_manual_and_non_main_runs_are_ignored() -> None:
    history = runs(raw_run(1), raw_run(2, event="workflow_dispatch"), raw_run(3, branch="m7-cd"),
                   {**raw_run(4), "status": "in_progress"})
    assert [run.id for run in history] == [1]


def test_runs_are_sorted_newest_first() -> None:
    assert [run.id for run in runs(raw_run(2), raw_run(5), raw_run(3))] == [5, 3, 2]


@pytest.mark.parametrize("rule", [UNIT_ONLY, HOUSEKEEPING_ONLY])
def test_test_rule_without_attack_replay_stays_test(tmp_path: Path, rule: str) -> None:
    proposal = evaluate_one(tmp_path, rule, "test", runs(*[raw_run(day) for day in range(1, 8)]))
    assert proposal.target is None
    assert "lab_housekeeping" in proposal.reason


def test_replay_tested_test_rule_proposes_stable(tmp_path: Path) -> None:
    proposal = evaluate_one(tmp_path, REPLAY_TESTED, "test", runs(*[raw_run(day) for day in range(1, 8)]))
    assert proposal.target == "stable"


def test_stable_stays(tmp_path: Path) -> None:
    proposal = evaluate_one(tmp_path, REPLAY_TESTED, "stable", runs(*[raw_run(day) for day in range(1, 30)]))
    assert proposal.target is None and proposal.reason == "stable is the last status"


def test_no_history_proposes_nothing(tmp_path: Path) -> None:
    rules = copy_rules(tmp_path, {rule.stem: "experimental" for rule in RULES_DIR.glob("*.yml")})
    proposals = promote.evaluate(rules, REPLAY, runs(), FakeGit())
    assert len(proposals) == len(list(RULES_DIR.glob("*.yml")))
    assert all(proposal.target is None and proposal.clean_runs == 0 for proposal in proposals)


def test_working_tree_change_is_not_proposed(tmp_path: Path) -> None:
    history = runs(*[raw_run(day) for day in range(1, 8)])
    proposal = evaluate_one(tmp_path, REPLAY_TESTED, "experimental", history, FakeGit(changed={REPLAY_TESTED}))
    assert proposal.target is None and "local changes" in proposal.reason


@pytest.mark.parametrize(
    "bad",
    [{"head_sha": "abc"}, {"html_url": "http://github.com/x"}, {"id": "7"}, {"id": True}, {"conclusion": 1}],
    ids=["short-sha", "http-url", "string-id", "bool-id", "int-conclusion"],
)
def test_malformed_run_is_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(promote.PromotionError):
        runs({**raw_run(1), **bad})


def test_run_with_a_missing_key_is_refused() -> None:
    raw = raw_run(1)
    del raw["created_at"]
    with pytest.raises(promote.PromotionError, match="created_at"):
        runs(raw)


def test_history_without_a_run_list_is_refused() -> None:
    with pytest.raises(promote.PromotionError):
        promote.parse_runs({"workflow_runs": None})


def test_apply_changes_only_the_status_line(tmp_path: Path) -> None:
    rules = copy_rules(tmp_path, {REPLAY_TESTED: "experimental"})
    path = rules / f"{REPLAY_TESTED}.yml"
    before = path.read_text(encoding="utf-8").splitlines()
    proposal = promote.Proposal(REPLAY_TESTED, "experimental", 7, "test", "promote to test")
    promote.apply(proposal, path)
    after = path.read_text(encoding="utf-8").splitlines()
    changed = [(old, new) for old, new in zip(before, after) if old != new]
    assert len(before) == len(after) and changed == [("status: experimental", "status: test")]
    assert str(SigmaRule.from_yaml(path.read_text(encoding="utf-8")).status) == "test"


def test_apply_keeps_crlf_newlines(tmp_path: Path) -> None:
    path = tmp_path / "rule.yml"
    path.write_bytes(b"title: X\r\nstatus: test\r\nlevel: high\r\n")
    promote.apply(promote.Proposal("rule", "test", 7, "stable", "promote"), path)
    assert path.read_bytes() == b"title: X\r\nstatus: stable\r\nlevel: high\r\n"


def test_apply_refuses_a_status_that_does_not_match(tmp_path: Path) -> None:
    rules = copy_rules(tmp_path, {REPLAY_TESTED: "experimental"})
    with pytest.raises(promote.PromotionError, match="expected one"):
        promote.apply(promote.Proposal(REPLAY_TESTED, "test", 7, "stable", "x"), rules / f"{REPLAY_TESTED}.yml")


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    result = subprocess.run(["git", "-c", "commit.gpgsign=false", *args],
                            cwd=cwd, env=env, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, str]:
    """A git repo with proj/rules holding two experimental rules; returns proj and the commit."""
    root = tmp_path / "repo"
    rules = copy_rules(root / "proj", {REPLAY_TESTED: "experimental", UNIT_ONLY: "experimental"})
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "Add rules")
    return rules.parent, _git(root, "rev-parse", "HEAD")


def write_runs(tmp_path: Path, sha: str, count: int = 7) -> Path:
    path = tmp_path / "runs.json"
    path.write_text(json.dumps({"workflow_runs": [raw_run(day, sha=sha) for day in range(1, count + 1)]}),
                    encoding="utf-8")
    return path


def cli(project: Path, runs_file: Path, *extra: str) -> int:
    return promote.main(["--runs-file", str(runs_file), "--ref", "HEAD", "--rules-dir", str(project / "rules"),
                         "--replay-file", str(PROJECT_DIR / "tests" / "replay.yml"), *extra])


def test_cli_apply_edits_the_files_and_runs_only_read_only_git(
    repo: tuple[Path, str], tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    project, sha = repo
    commands: list[str] = []
    real_run = subprocess.run

    def recording_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        commands.append(args[1])
        return real_run(args, **kwargs)

    monkeypatch.setattr(promote.subprocess, "run", recording_run)
    assert cli(project, write_runs(tmp_path, sha), "--apply") == 0
    output = capsys.readouterr().out
    assert "Scheduled nightly runs on main read: 7" in output
    assert "Proposed promotions: 2" in output
    assert "Edited files: 2" in output and "does not commit or push" in output
    for rule in (REPLAY_TESTED, UNIT_ONLY):
        assert yaml.safe_load((project / "rules" / f"{rule}.yml").read_text(encoding="utf-8"))["status"] == "test"
    assert commands and set(commands) <= {"cat-file", "rev-parse", "hash-object"}


def test_cli_without_apply_edits_nothing(repo: tuple[Path, str], tmp_path: Path,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    project, sha = repo
    assert cli(project, write_runs(tmp_path, sha, count=3)) == 0
    output = capsys.readouterr().out
    assert "3/7" in output and "Proposed promotions: 0" in output
    assert "status: experimental" in (project / "rules" / f"{REPLAY_TESTED}.yml").read_text(encoding="utf-8")


def test_unknown_commit_fails_with_the_fetch_hint(repo: tuple[Path, str], tmp_path: Path,
                                                  caplog: pytest.LogCaptureFixture) -> None:
    project, _ = repo
    assert cli(project, write_runs(tmp_path, "c" * 40)) == 1
    assert "git fetch origin main" in caplog.text


def test_invalid_runs_file_exits_1(repo: tuple[Path, str], tmp_path: Path) -> None:
    project, _ = repo
    path = tmp_path / "runs.json"
    path.write_text("{not json", encoding="utf-8")
    assert cli(project, path) == 1
