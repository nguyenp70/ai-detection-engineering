"""Every relative link in the repository's tracked markdown files resolves.

A link target must exist as a file or folder, and a `#anchor` on a markdown target (or on the
same file) must match a heading, using GitHub's heading slugs. Links to web pages are not
fetched: the tests run offline.
"""
from __future__ import annotations

import re
import subprocess
from functools import cache
from pathlib import Path
from urllib.parse import unquote

import pytest

from translator.paths import REPO_DIR

FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
CODE_SPAN = re.compile(r"(`+).*?\1")
# [text](target) or ![alt](target), with an optional "title" after the target.
INLINE_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+\"[^\"]*\")?\s*\)")
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
HTML_ANCHOR = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"", re.IGNORECASE)
LINK_TEXT = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
SLUG_DROP = re.compile(r"[^\w\- ]")


def tracked_markdown() -> list[str]:
    """Return the tracked markdown files, relative to the repository root."""
    result = subprocess.run(
        ["git", "ls-files", "*.md"], cwd=REPO_DIR, check=True, capture_output=True, text=True
    )
    return sorted(line for line in result.stdout.splitlines() if line)


def prose_lines(text: str) -> list[tuple[int, str]]:
    """Return (line number, line) for every line outside fenced code blocks."""
    lines = []
    fence: str | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE.match(line)
        if match:
            marker = match.group(1)
            if fence is None:
                fence = marker
                continue
            if marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
                continue
        if fence is None:
            lines.append((number, line))
    return lines


def github_slug(heading: str) -> str:
    """Slug GitHub gives a heading, before duplicate numbering."""
    text = LINK_TEXT.sub(r"\1", heading).lower()
    return SLUG_DROP.sub("", text).replace(" ", "-")


@cache
def anchors(path: Path) -> frozenset[str]:
    """Return every heading slug (duplicates numbered -1, -2) and HTML anchor in a markdown file."""
    seen: dict[str, int] = {}
    found = set()
    for _, line in prose_lines(path.read_text(encoding="utf-8")):
        found.update(HTML_ANCHOR.findall(line))
        match = HEADING.match(line)
        if not match:
            continue
        slug = github_slug(match.group(2))
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(slug if count == 0 else f"{slug}-{count}")
    return frozenset(found)


def links(text: str) -> list[tuple[int, str]]:
    """Return (line number, target) for every inline link outside code."""
    found = []
    for number, line in prose_lines(text):
        for match in INLINE_LINK.finditer(CODE_SPAN.sub("", line)):
            found.append((number, match.group(1).strip("<>")))
    return found


def broken_links(relative: str) -> list[str]:
    """Return a message for every relative link in one file that does not resolve."""
    source = REPO_DIR / relative
    problems = []
    for number, target in links(source.read_text(encoding="utf-8")):
        if not target or SCHEME.match(target):
            continue
        path_part, _, anchor = target.partition("#")
        resolved = (source.parent / unquote(path_part)).resolve() if path_part else source
        where = f"{relative}:{number}: {target}"
        if not resolved.exists():
            problems.append(f"{where}: {resolved.relative_to(REPO_DIR.resolve(), walk_up=True)} does not exist")
        elif anchor and resolved.is_file() and resolved.suffix == ".md" and unquote(anchor) not in anchors(resolved):
            problems.append(f"{where}: no heading with the slug '{anchor}'")
    return problems


def test_repository_has_tracked_markdown() -> None:
    assert "README.md" in tracked_markdown()


def test_github_slug_rules() -> None:
    assert github_slug("CD and rule lifecycle") == "cd-and-rule-lifecycle"
    assert github_slug("08: AI pipeline (planned, not started)") == "08-ai-pipeline-planned-not-started"
    assert github_slug("Tuning `proc_creation_whoami`") == "tuning-proc_creation_whoami"
    assert github_slug("See [the runbook](RUNBOOK.md)") == "see-the-runbook"


def test_duplicate_headings_are_numbered(tmp_path: Path) -> None:
    doc = tmp_path / "doc.md"
    doc.write_text("# Notes\n## Notes\n```\n# not a heading\n```\n## Notes\n", encoding="utf-8")
    assert anchors(doc) == {"notes", "notes-1", "notes-2"}


def test_links_skip_code() -> None:
    text = "[a](one.md) `[b](two.md)`\n```\n[c](three.md)\n```\n![d](four.png \"title\")\n"
    assert links(text) == [(1, "one.md"), (5, "four.png")]


@pytest.mark.parametrize("relative", tracked_markdown())
def test_relative_links_resolve(relative: str) -> None:
    assert broken_links(relative) == []
