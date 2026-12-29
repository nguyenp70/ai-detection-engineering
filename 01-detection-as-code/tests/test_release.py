"""``python -m dac bundle`` writes a deterministic, versioned bundle with checksums and a changelog.

The version comes from comparing the bundle with the previous ``dac-v*`` tag. The git tests
build a small repository in a temp dir with two copied rules, so they need no network and do
not touch this repository's tags. None of these tests needs the OTRF recordings.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from dac import release
from dac.build import TARGETS, build_rules
from dac.release import BundleError, Changes, RuleRecord

PROJECT_DIR = Path(__file__).resolve().parents[1]
RULES_DIR = PROJECT_DIR / "rules"
FIXTURE_RULES = ("proc_creation_wevtutil_clear_log", "proc_creation_whoami_privilege_discovery")
# The fixture repo starts every rule at experimental, whatever the live rule's status is.
STATUS_LINE = re.compile(r"^status: \w+$", re.MULTILINE)


def record(rule: str = "r", **overrides: object) -> RuleRecord:
    values = {"rule": rule, "id": f"id-{rule}", "title": "T", "status": "experimental", "level": "high",
              "queries": {target.name: f"{target.name} query" for target in TARGETS}}
    values.update(overrides)
    return RuleRecord(**values)


@pytest.mark.parametrize(
    ("previous", "current", "expected"),
    [
        ({"a": record("a"), "b": record("b")}, {"a": record("a")}, "major"),
        ({"a": record("a")}, {"a": record("a", id="new-id")}, "major"),
        ({"a": record("a")}, {"a": record("a"), "b": record("b")}, "minor"),
        ({"a": record("a")}, {"a": record("a", status="test")}, "minor"),
        ({"a": record("a")}, {"a": record("a", queries={**record("a").queries, "splunk": "x"})}, "patch"),
        ({"a": record("a")}, {"a": record("a", title="New title")}, "patch"),
        ({"a": record("a")}, {"a": record("a", level="low")}, "patch"),
        ({"a": record("a")}, {"a": record("a")}, None),
    ],
    ids=["removed", "id-changed", "added", "status", "query", "title", "level", "unchanged"],
)
def test_bump_follows_the_versioning_rules(previous: dict, current: dict, expected: str | None) -> None:
    assert release.bump(release.diff_snapshots(previous, current)) == expected


def test_diff_lists_each_kind_of_change() -> None:
    previous = {"a": record("a"), "b": record("b"), "gone": record("gone")}
    current = {
        "a": record("a", status="test", level="low"),
        "b": record("b", queries={**record("b").queries, "duckdb": "x", "elastic": "y"}),
        "new": record("new"),
    }
    changes = release.diff_snapshots(previous, current)
    assert changes.added == ["new"]
    assert changes.removed == ["gone"]
    assert changes.status == {"a": ("experimental", "test")}
    assert changes.queries == {"b": ["duckdb", "elastic"]}
    assert changes.metadata == {"a": [("level", "high", "low")]}


@pytest.mark.parametrize(
    ("previous", "kind", "expected"),
    [(None, "initial", (1, 0, 0)), ((1, 2, 3), "major", (2, 0, 0)), ((1, 2, 3), "minor", (1, 3, 0)),
     ((1, 2, 3), "patch", (1, 2, 4))],
)
def test_next_version(previous: tuple[int, int, int] | None, kind: str, expected: tuple[int, int, int]) -> None:
    assert release.next_version(previous, kind) == expected


def test_changelog_has_a_section_for_each_change() -> None:
    changes = Changes(added=["new"], removed=["gone"], status={"a": ("experimental", "test")},
                      queries={"b": ["splunk"]}, metadata={"a": [("level", "high", "low")]})
    text = release.render_changelog("2.0.0", "dac-v2.0.0", "dac-v1.4.1", "major", changes,
                                    {"new": record("new", title="New rule")}, ["abc1234 Add new rule"])
    assert text.startswith("# dac-rules 2.0.0\n")
    assert "previous release `dac-v1.4.1`. Major bump: a rule was removed or its id changed." in text
    for heading in ("## Added", "## Removed", "## Status changes", "## Query changes", "## Metadata changes",
                    "## Commits since dac-v1.4.1"):
        assert heading in text
    assert "- `new` (experimental, high): New rule" in text
    assert "- `a`: experimental -> test" in text
    assert "- `b`: splunk" in text
    assert "- `a`: level 'high' -> 'low'" in text
    assert "- abc1234 Add new rule" in text


def test_changelog_leaves_out_empty_sections() -> None:
    changes = Changes(queries={"b": ["duckdb"]})
    text = release.render_changelog("1.0.1", "dac-v1.0.1", "dac-v1.0.0", "patch", changes, {}, [])
    assert "## Query changes" in text
    assert "## Added" not in text and "## Removed" not in text and "## Status changes" not in text


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    result = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
        cwd=cwd, env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _commit(repo: Path, message: str) -> None:
    project = repo / "proj"
    build_rules(project / "rules", project / "tests" / "golden")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A git repo laid out like this one: proj/rules and proj/tests/golden, one commit."""
    root = tmp_path / "repo"
    rules = root / "proj" / "rules"
    rules.mkdir(parents=True)
    for rule in FIXTURE_RULES:
        shutil.copy(RULES_DIR / f"{rule}.yml", rules)
        set_status(root, rule, "experimental")
    _git(root, "init", "-q", "-b", "main")
    _commit(root, "Add two rules")
    return root


def bundle(repo: Path, out: Path) -> dict:
    return release.make_bundle(repo / "proj", out)


def set_status(repo: Path, rule: str, status: str) -> None:
    path = repo / "proj" / "rules" / f"{rule}.yml"
    path.write_text(STATUS_LINE.sub(f"status: {status}", path.read_text(encoding="utf-8")), encoding="utf-8")


def test_first_release_is_1_0_0(repo: Path, tmp_path: Path) -> None:
    info = bundle(repo, tmp_path / "out")
    assert info == {"publish": True, "tag": "dac-v1.0.0", "version": "1.0.0", "previous_tag": None,
                    "bump": "initial", "assets": ["dac-rules-1.0.0.tar.gz", "SHA256SUMS"]}
    changelog = (tmp_path / "out" / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "the first release" in changelog
    assert all(f"- `{rule}` (experimental" in changelog for rule in FIXTURE_RULES)
    assert "Commits since" not in changelog


def test_status_change_bumps_minor_and_lists_commits(repo: Path, tmp_path: Path) -> None:
    _git(repo, "tag", "dac-v1.0.0")
    set_status(repo, FIXTURE_RULES[0], "test")
    _commit(repo, "Promote wevtutil to test")
    info = bundle(repo, tmp_path / "out")
    assert (info["tag"], info["bump"], info["previous_tag"]) == ("dac-v1.1.0", "minor", "dac-v1.0.0")
    changelog = (tmp_path / "out" / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"- `{FIXTURE_RULES[0]}`: experimental -> test" in changelog
    assert "Promote wevtutil to test" in changelog


def test_removed_rule_bumps_major(repo: Path, tmp_path: Path) -> None:
    _git(repo, "tag", "dac-v1.0.0")
    (repo / "proj" / "rules" / f"{FIXTURE_RULES[1]}.yml").unlink()
    _commit(repo, "Retire whoami")
    info = bundle(repo, tmp_path / "out")
    assert (info["tag"], info["bump"]) == ("dac-v2.0.0", "major")
    assert f"- `{FIXTURE_RULES[1]}`" in (tmp_path / "out" / "CHANGELOG.md").read_text(encoding="utf-8")


def test_no_change_publishes_nothing(repo: Path, tmp_path: Path) -> None:
    _git(repo, "tag", "dac-v1.0.0")
    (repo / "proj" / "README.md").write_text("docs only\n", encoding="utf-8")
    _commit(repo, "Docs only")
    info = bundle(repo, tmp_path / "out")
    assert info == {"publish": False, "tag": None, "version": None, "previous_tag": "dac-v1.0.0",
                    "bump": None, "assets": ["dac-rules-unreleased.tar.gz", "SHA256SUMS"]}
    assert (tmp_path / "out" / "dac-rules-unreleased.tar.gz").is_file()
    assert "publishes no release" in (tmp_path / "out" / "CHANGELOG.md").read_text(encoding="utf-8")


def test_tag_on_head_publishes_nothing(repo: Path, tmp_path: Path) -> None:
    _git(repo, "tag", "dac-v1.0.0")
    assert bundle(repo, tmp_path / "out")["publish"] is False


def test_tags_outside_the_pattern_are_ignored(repo: Path, tmp_path: Path) -> None:
    for tag in ("v9.9.9", "dac-v1.0", "dac-v01.0.0"):
        _git(repo, "tag", tag)
    assert release.previous_release(repo / "proj") is None
    assert bundle(repo, tmp_path / "out")["tag"] == "dac-v1.0.0"


def test_highest_tag_is_the_previous_release(repo: Path) -> None:
    for tag in ("dac-v1.9.0", "dac-v1.10.0", "dac-v1.2.3"):
        _git(repo, "tag", tag)
    assert release.previous_release(repo / "proj") == ("dac-v1.10.0", (1, 10, 0))


def test_bundle_is_deterministic(repo: Path, tmp_path: Path) -> None:
    bundle(repo, tmp_path / "one")
    bundle(repo, tmp_path / "two")
    assert (tmp_path / "one" / "SHA256SUMS").read_bytes() == (tmp_path / "two" / "SHA256SUMS").read_bytes()


def test_tarball_matches_manifest_and_checksums(repo: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    bundle(repo, out)
    tarball = out / "dac-rules-1.0.0.tar.gz"
    digest, name = (out / "SHA256SUMS").read_text(encoding="utf-8").split()
    assert name == tarball.name
    assert digest == hashlib.sha256(tarball.read_bytes()).hexdigest()

    with tarfile.open(tarball) as tar:
        members = {member.name: tar.extractfile(member).read() for member in tar.getmembers()}
        assert all(member.mtime == 0 and member.uid == 0 and member.uname == "" for member in tar.getmembers())
    prefix = "dac-rules-1.0.0/"
    expected = {f"{prefix}CHANGELOG.md", f"{prefix}manifest.json"} | {
        f"{prefix}{target.subdir}/{rule}{target.extension}" for target in TARGETS for rule in FIXTURE_RULES
    }
    assert set(members) == expected
    assert members[f"{prefix}CHANGELOG.md"] == (out / "CHANGELOG.md").read_bytes()
    manifest = json.loads(members[f"{prefix}manifest.json"])
    assert (manifest["version"], manifest["tag"], manifest["previous_tag"]) == ("1.0.0", "dac-v1.0.0", None)
    assert [entry["rule"] for entry in manifest["rules"]] == list(FIXTURE_RULES)
    for entry in manifest["rules"]:
        assert entry["status"] == "experimental"
        for query in entry["queries"].values():
            assert hashlib.sha256(members[prefix + query["path"]]).hexdigest() == query["sha256"]


def test_non_empty_out_dir_is_refused(repo: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "old.tar.gz").write_text("stale", encoding="utf-8")
    with pytest.raises(BundleError, match="not empty"):
        bundle(repo, out)


def test_build_must_match_golden(repo: Path, tmp_path: Path) -> None:
    golden = repo / "proj" / "tests" / "golden" / "splunk" / f"{FIXTURE_RULES[0]}.spl"
    golden.write_text("edited by hand\n", encoding="utf-8")
    with pytest.raises(BundleError, match="differs from tests/golden"):
        bundle(repo, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_unknown_status_is_refused(repo: Path, tmp_path: Path) -> None:
    set_status(repo, FIXTURE_RULES[0], "deprecated")
    with pytest.raises(BundleError, match="status must be one of"):
        bundle(repo, tmp_path / "out")


def test_cli_bundle_runs_on_this_repo(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(PROJECT_DIR / "src"), env.get("PYTHONPATH")]))
    out = tmp_path / "dist"
    result = subprocess.run(
        [sys.executable, "-m", "dac", "bundle", "--out-dir", str(out)],
        cwd=PROJECT_DIR, env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    names = sorted(path.name for path in out.iterdir())
    tarballs = [name for name in names if name.endswith(".tar.gz")]
    assert len(tarballs) == 1
    assert sorted(set(names) - set(tarballs)) == ["CHANGELOG.md", "SHA256SUMS", "release.json"]
