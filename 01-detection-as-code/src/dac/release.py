"""Build the versioned release bundle: compiled queries, a changelog, a manifest and checksums.

Run it as ``python -m dac bundle --out-dir dist``. It writes:

* ``dac-rules-<version>.tar.gz``: a deterministic tarball with ``CHANGELOG.md``,
  ``manifest.json`` and every query from ``tests/golden`` (``duckdb/*.sql``, ``splunk/*.spl``,
  ``elastic/*.lucene``);
* ``SHA256SUMS``: the tarball's SHA-256, in the format ``sha256sum -c`` reads;
* ``CHANGELOG.md``: a copy of the bundled changelog, used as the release notes;
* ``release.json``: whether CI should publish, and the tag, version and previous tag.

The version is computed, not stored. The previous release is the highest ``dac-vX.Y.Z`` tag
reachable from ``--ref``, and its rules and golden files are read with ``git show``. The bundle
is compared with that release:

* **major**: a rule was removed or its ``id`` changed;
* **minor**: a rule was added or its ``status`` changed;
* **patch**: a query changed in any backend, or a rule's ``title`` or ``level`` changed.

With no previous release the version is 1.0.0. With no change, ``release.json`` says
``publish: false`` and the tarball is named ``dac-rules-unreleased.tar.gz``.

The build must equal ``tests/golden`` byte for byte, because earlier releases are read from
their tags' golden files. Rule metadata is read with ``yaml.safe_load`` rather than pySigma, so
rules at older tags still parse.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import re
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from dac.build import TARGETS, build_rules

logger = logging.getLogger(__name__)

TAG_PREFIX = "dac-v"
TAG_PATTERN = re.compile(r"^dac-v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
FIRST_VERSION = (1, 0, 0)
BUNDLE_NAME = "dac-rules"
UNRELEASED = "unreleased"
RULE_STATUSES = ("experimental", "test", "stable")
CHECKSUMS_NAME = "SHA256SUMS"
CHANGELOG_NAME = "CHANGELOG.md"
MANIFEST_NAME = "manifest.json"
RELEASE_INFO_NAME = "release.json"
# A fixed timestamp and owner for every tar member and the gzip header, so the same input
# always gives the same bytes and the same checksum.
FIXED_MTIME = 0
MEMBER_MODE = 0o644
# Fields compared between releases, besides the queries.
METADATA_FIELDS = ("id", "title", "level")
GIT_LOG_PATHS = ("rules", "tests/golden")
REGENERATE = "python -m dac build --out-dir tests/golden"
Version = tuple[int, int, int]


class BundleError(Exception):
    """The bundle cannot be built: stale golden files, a bad rule, a git error or a used out dir."""


@dataclass(frozen=True)
class RuleRecord:
    """What a release says about one rule: its metadata and each target's query text."""

    rule: str
    id: str
    title: str
    status: str
    level: str
    queries: dict[str, str]


Snapshot = dict[str, RuleRecord]


@dataclass
class Changes:
    """The differences between two snapshots, per rule."""

    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    status: dict[str, tuple[str, str]] = field(default_factory=dict)
    queries: dict[str, list[str]] = field(default_factory=dict)
    metadata: dict[str, list[tuple[str, str, str]]] = field(default_factory=dict)

    def any(self) -> bool:
        return bool(self.added or self.removed or self.status or self.queries or self.metadata)


def format_version(version: Version) -> str:
    return ".".join(str(part) for part in version)


def _git(project_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=project_dir, capture_output=True, text=True, check=False,
    )


def _git_ok(project_dir: Path, *args: str) -> str:
    """Stdout of a git command that must succeed."""
    result = _git(project_dir, *args)
    if result.returncode != 0:
        raise BundleError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def _record(rule: str, text: str, queries: dict[str, str], source: str) -> RuleRecord:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise BundleError(f"{source}: not a YAML mapping")
    status = data.get("status")
    if status not in RULE_STATUSES:
        raise BundleError(f"{source}: status must be one of {', '.join(RULE_STATUSES)}, got {status!r}")
    return RuleRecord(
        rule=rule,
        id=str(data.get("id")),
        title=str(data.get("title")),
        status=status,
        level=str(data.get("level")),
        queries=queries,
    )


def snapshot_from_dirs(rules_dir: Path, queries_dir: Path) -> Snapshot:
    """The rules in ``rules_dir`` with their queries from ``queries_dir/<target>/``."""
    snapshot: Snapshot = {}
    for path in sorted(rules_dir.glob("*.yml")):
        queries = {}
        for target in TARGETS:
            query_path = queries_dir / target.subdir / f"{path.stem}{target.extension}"
            if not query_path.is_file():
                raise BundleError(f"{query_path} is missing; run {REGENERATE}")
            queries[target.name] = query_path.read_text(encoding="utf-8")
        snapshot[path.stem] = _record(path.stem, path.read_text(encoding="utf-8"), queries, str(path))
    return snapshot


def snapshot_at_ref(ref: str, project_dir: Path) -> Snapshot:
    """The rules and golden queries committed at ``ref``, read with git."""
    # Paths are listed relative to project_dir, so they match the pathspecs below.
    listed = _git_ok(project_dir, "ls-tree", "-r", "--name-only", ref, "--", *GIT_LOG_PATHS).splitlines()

    def show(path: str) -> str:
        return _git_ok(project_dir, "show", f"{ref}:./{path}")

    snapshot: Snapshot = {}
    paths = set(listed)
    for path in sorted(paths):
        if not (path.startswith("rules/") and path.endswith(".yml") and path.count("/") == 1):
            continue
        rule = path.removeprefix("rules/").removesuffix(".yml")
        queries = {}
        for target in TARGETS:
            query_path = f"tests/golden/{target.subdir}/{rule}{target.extension}"
            if query_path not in paths:
                raise BundleError(f"{ref} has no {query_path}")
            queries[target.name] = show(query_path)
        snapshot[rule] = _record(rule, show(path), queries, f"{ref}:{path}")
    return snapshot


def previous_release(project_dir: Path, ref: str = "HEAD") -> tuple[str, Version] | None:
    """The highest ``dac-vX.Y.Z`` tag reachable from ``ref`` (a tag on ``ref`` counts)."""
    tags = _git_ok(project_dir, "tag", "--merged", ref, "--list", f"{TAG_PREFIX}*").split()
    versions = []
    for tag in tags:
        match = TAG_PATTERN.match(tag)
        if match:
            versions.append((tuple(int(part) for part in match.groups()), tag))
    if not versions:
        return None
    version, tag = max(versions)
    return tag, version


def diff_snapshots(previous: Snapshot, current: Snapshot) -> Changes:
    """What changed from ``previous`` to ``current``."""
    changes = Changes(
        added=sorted(set(current) - set(previous)),
        removed=sorted(set(previous) - set(current)),
    )
    for rule in sorted(set(previous) & set(current)):
        old, new = previous[rule], current[rule]
        if old.status != new.status:
            changes.status[rule] = (old.status, new.status)
        targets = [target.name for target in TARGETS if old.queries.get(target.name) != new.queries.get(target.name)]
        if targets:
            changes.queries[rule] = targets
        fields = [(name, getattr(old, name), getattr(new, name)) for name in METADATA_FIELDS
                  if getattr(old, name) != getattr(new, name)]
        if fields:
            changes.metadata[rule] = fields
    return changes


def bump(changes: Changes) -> str | None:
    """``major``, ``minor``, ``patch`` or None when nothing in the bundle changed."""
    id_changed = any(name == "id" for fields in changes.metadata.values() for name, _, _ in fields)
    if changes.removed or id_changed:
        return "major"
    if changes.added or changes.status:
        return "minor"
    if changes.queries or changes.metadata:
        return "patch"
    return None


def next_version(previous: Version | None, kind: str) -> Version:
    """The version after ``previous`` for a ``kind`` bump, or 1.0.0 for the first release."""
    if previous is None:
        return FIRST_VERSION
    major, minor, patch = previous
    if kind == "major":
        return (major + 1, 0, 0)
    if kind == "minor":
        return (major, minor + 1, 0)
    if kind == "patch":
        return (major, minor, patch + 1)
    raise ValueError(f"unknown bump {kind!r}")


BUMP_REASONS = {
    "major": "a rule was removed or its id changed",
    "minor": "a rule was added or its status changed",
    "patch": "a query or a rule's title or level changed",
}


def render_changelog(
    version: str,
    tag: str | None,
    previous_tag: str | None,
    kind: str | None,
    changes: Changes,
    current: Snapshot,
    commits: list[str],
) -> str:
    """The changelog for this bundle. It holds no dates, so the same input gives the same text."""
    lines = [f"# {BUNDLE_NAME} {version}", ""]
    if tag is None:
        lines += [
            f"No changes to the compiled queries or rule metadata since {previous_tag};"
            " merging this publishes no release.",
            "",
        ]
        return "\n".join(lines)
    if previous_tag is None:
        lines += [f"Tag `{tag}`, the first release.", ""]
    else:
        lines += [f"Tag `{tag}`, previous release `{previous_tag}`. {kind.capitalize()} bump: {BUMP_REASONS[kind]}.", ""]
    if changes.added:
        lines += ["## Added", ""]
        lines += [f"- `{rule}` ({current[rule].status}, {current[rule].level}): {current[rule].title}"
                  for rule in changes.added]
        lines.append("")
    if changes.removed:
        lines += ["## Removed", ""] + [f"- `{rule}`" for rule in changes.removed] + [""]
    if changes.status:
        lines += ["## Status changes", ""]
        lines += [f"- `{rule}`: {old} -> {new}" for rule, (old, new) in changes.status.items()]
        lines.append("")
    if changes.queries:
        lines += ["## Query changes", ""]
        lines += [f"- `{rule}`: {', '.join(targets)}" for rule, targets in changes.queries.items()]
        lines.append("")
    if changes.metadata:
        lines += ["## Metadata changes", ""]
        for rule, fields in changes.metadata.items():
            described = "; ".join(f"{name} {old!r} -> {new!r}" for name, old, new in fields)
            lines.append(f"- `{rule}`: {described}")
        lines.append("")
    if previous_tag is not None:
        lines += [f"## Commits since {previous_tag}", ""]
        lines += [f"- {commit}" for commit in commits] or ["- none under rules/ or tests/golden/"]
        lines.append("")
    return "\n".join(lines)


def _commits_since(project_dir: Path, previous_tag: str, ref: str) -> list[str]:
    log = _git_ok(project_dir, "log", "--format=%h %s", f"{previous_tag}..{ref}", "--", *GIT_LOG_PATHS)
    return [line for line in log.splitlines() if line.strip()]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def manifest(version: str, tag: str | None, previous_tag: str | None, current: Snapshot) -> dict[str, Any]:
    """Per rule its metadata and each query's path in the bundle and SHA-256. No timestamps."""
    rules = []
    for rule, record in sorted(current.items()):
        queries = {}
        for target in TARGETS:
            text = record.queries[target.name]
            queries[target.name] = {
                "path": f"{target.subdir}/{rule}{target.extension}",
                "sha256": _sha256(text.encode("utf-8")),
            }
        rules.append({
            "rule": rule, "id": record.id, "title": record.title, "status": record.status,
            "level": record.level, "queries": queries,
        })
    return {"bundle": BUNDLE_NAME, "version": version, "tag": tag, "previous_tag": previous_tag, "rules": rules}


def write_tarball(path: Path, root: str, members: dict[str, bytes]) -> None:
    """A gzip tar of ``members`` under ``root/`` with sorted names, fixed times and owners."""
    with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=FIXED_MTIME) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name in sorted(members):
                data = members[name]
                info = tarfile.TarInfo(f"{root}/{name}")
                info.size = len(data)
                info.mtime = FIXED_MTIME
                info.mode = MEMBER_MODE
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, io.BytesIO(data))


def _relative_files(directory: Path) -> dict[str, bytes]:
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*")) if path.is_file()
    }


def check_build_matches_golden(rules_dir: Path, golden_dir: Path) -> None:
    """Build every rule into a temp dir and require it to equal ``golden_dir`` byte for byte."""
    with tempfile.TemporaryDirectory() as tmp:
        build_rules(rules_dir, Path(tmp))
        built = _relative_files(Path(tmp))
    golden = _relative_files(golden_dir) if golden_dir.is_dir() else {}
    differing = sorted(name for name in set(built) | set(golden) if built.get(name) != golden.get(name))
    if differing:
        shown = ", ".join(differing[:10]) + (f" and {len(differing) - 10} more" if len(differing) > 10 else "")
        raise BundleError(f"the build differs from tests/golden ({shown}); run {REGENERATE} and review the diff")


def make_bundle(project_dir: Path, out_dir: Path, ref: str = "HEAD") -> dict[str, Any]:
    """Write the bundle, ``SHA256SUMS``, ``CHANGELOG.md`` and ``release.json`` to ``out_dir``.

    Returns the ``release.json`` content. ``bump`` is ``initial`` for the first release.
    """
    if out_dir.exists() and any(out_dir.iterdir()):
        raise BundleError(f"{out_dir} is not empty; remove it or pass another --out-dir")
    rules_dir = project_dir / "rules"
    golden_dir = project_dir / "tests" / "golden"
    check_build_matches_golden(rules_dir, golden_dir)
    current = snapshot_from_dirs(rules_dir, golden_dir)

    previous = previous_release(project_dir, ref)
    previous_tag = previous[0] if previous else None
    changes = diff_snapshots(snapshot_at_ref(previous_tag, project_dir) if previous else {}, current)
    kind = bump(changes)
    if previous is None:
        kind = "initial"
    if kind is None:
        version, tag = UNRELEASED, None
    else:
        version = format_version(next_version(previous[1] if previous else None, kind))
        tag = f"{TAG_PREFIX}{version}"
    commits = _commits_since(project_dir, previous_tag, ref) if previous_tag and tag else []
    changelog = render_changelog(version, tag, previous_tag, kind, changes, current, commits)

    members = {CHANGELOG_NAME: changelog.encode("utf-8")}
    members[MANIFEST_NAME] = (json.dumps(manifest(version, tag, previous_tag, current), indent=2) + "\n").encode("utf-8")
    for rule, record in current.items():
        for target in TARGETS:
            members[f"{target.subdir}/{rule}{target.extension}"] = record.queries[target.name].encode("utf-8")

    out_dir.mkdir(parents=True, exist_ok=True)
    root = f"{BUNDLE_NAME}-{version}"
    tarball = out_dir / f"{root}.tar.gz"
    write_tarball(tarball, root, members)
    (out_dir / CHECKSUMS_NAME).write_text(f"{_sha256(tarball.read_bytes())}  {tarball.name}\n", encoding="utf-8")
    (out_dir / CHANGELOG_NAME).write_text(changelog, encoding="utf-8")
    info = {
        "publish": tag is not None,
        "tag": tag,
        "version": None if tag is None else version,
        "previous_tag": previous_tag,
        "bump": kind,
        "assets": [tarball.name, CHECKSUMS_NAME],
    }
    (out_dir / RELEASE_INFO_NAME).write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return info
