"""Propose rule status promotions from the nightly shadow-run history. Never commits or pushes.

    git fetch origin main
    python scripts/promote.py [--runs-file runs.json] [--ref origin/main] [--apply]

A **shadow-run** is one scheduled run of ``.github/workflows/nightly.yml`` on ``main``: a fresh
replay of every rule with the pinned recordings, the golden-file diff, the full test suite, the
no-skip check and the false-positive gate. Manual (``workflow_dispatch``) runs do not count.

A run is **clean for a rule** when it concluded ``success`` and the rule file at the run's
commit has the same git blob as the rule at ``--ref``. The clean count walks the scheduled runs
newest first and stops at the first run that is not clean, so it counts consecutive runs.

Promotion rules, one step per run of this script:

* ``experimental`` -> ``test``: at least 7 clean runs.
* ``test`` -> ``stable``: at least 7 clean runs, and the rule is replay-tested (a
  ``tests/replay.yml`` replay entry not marked ``lab_housekeeping: true``).
* ``stable`` stays.

The status edit changes the rule file, so its count starts again from 0 after a promotion.

The run history is read from the public GitHub REST API without a token, or from a saved API
response with ``--runs-file``. With ``--apply`` the ``status:`` line of each proposed rule is
edited in place. Commit the edits on a branch and open a pull request; ``main`` is protected.
Exit code 0 means the script ran (proposals or not), 1 means it could not.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger("promote")

PROJECT_DIR = Path(__file__).resolve().parent.parent
RULES_DIR = PROJECT_DIR / "rules"
REPLAY_FILE = PROJECT_DIR / "tests" / "replay.yml"
REQUIRED_CLEAN_RUNS = 7
NEXT_STATUS = {"experimental": "test", "test": "stable"}
STATUSES = ("experimental", "test", "stable")
REPO = "nguyenp70/ai-detection-engineering"
WORKFLOW_FILE = "nightly.yml"
RUNS_URL = (
    f"https://api.github.com/repos/{REPO}/actions/workflows/{WORKFLOW_FILE}/runs"
    "?branch=main&event=schedule&status=completed&per_page=100"
)
API_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
HTTP_TIMEOUT = 60
SHA = re.compile(r"^[0-9a-f]{40}$")
STATUS_LINE = re.compile(r"^status:[ \t]*(experimental|test)[ \t]*(?=\r?$)", re.MULTILINE)
RUN_FIELDS = {"id": int, "head_sha": str, "head_branch": str, "event": str, "status": str,
              "html_url": str, "created_at": str}


class PromotionError(Exception):
    """Bad run history, an unknown commit or an edit that would change more than the status."""


@dataclass(frozen=True)
class Run:
    """One completed scheduled nightly run on main."""

    id: int
    head_sha: str
    conclusion: str | None
    html_url: str
    created_at: str


@dataclass
class Proposal:
    """What the script says about one rule. ``target`` is None when it stays where it is."""

    rule: str
    status: str
    clean_runs: int
    target: str | None
    reason: str
    evidence: list[str] = field(default_factory=list)


def parse_runs(data: Any) -> list[Run]:
    """Validate the API response and keep the scheduled, completed runs on main, newest first."""
    if not isinstance(data, dict) or not isinstance(data.get("workflow_runs"), list):
        raise PromotionError("run history must be an object with a workflow_runs list")
    runs = []
    for index, raw in enumerate(data["workflow_runs"]):
        if not isinstance(raw, dict):
            raise PromotionError(f"workflow_runs[{index}] is not an object")
        for key, kind in RUN_FIELDS.items():
            value = raw.get(key)
            if not isinstance(value, kind) or isinstance(value, bool):
                raise PromotionError(f"workflow_runs[{index}].{key} must be a {kind.__name__}, got {value!r}")
        conclusion = raw.get("conclusion")
        if conclusion is not None and not isinstance(conclusion, str):
            raise PromotionError(f"workflow_runs[{index}].conclusion must be a string or null")
        if not SHA.match(raw["head_sha"]):
            raise PromotionError(f"workflow_runs[{index}].head_sha is not a 40-character hex commit")
        if not raw["html_url"].startswith("https://github.com/"):
            raise PromotionError(f"workflow_runs[{index}].html_url is not a https://github.com/ URL")
        if (raw["head_branch"], raw["event"], raw["status"]) != ("main", "schedule", "completed"):
            continue
        runs.append(Run(raw["id"], raw["head_sha"], conclusion, raw["html_url"], raw["created_at"]))
    return sorted(runs, key=lambda run: (run.created_at, run.id), reverse=True)


def clean_streak(runs: list[Run], current_blob: str, blob_at: Callable[[str], str | None]) -> list[Run]:
    """The consecutive clean runs, newest first, up to the first failure or different blob."""
    streak = []
    for run in runs:
        if run.conclusion != "success" or blob_at(run.head_sha) != current_blob:
            break
        streak.append(run)
    return streak


class Git:
    """Read-only git lookups of a rule file's blob, relative to the project directory."""

    def __init__(self, project_dir: Path, ref: str) -> None:
        self.project_dir = project_dir
        self.ref = ref
        self._known: set[str] = set()

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=self.project_dir, capture_output=True, text=True, check=False)

    def _blob(self, commit: str, rule_file: str) -> str | None:
        result = self._run("rev-parse", "--verify", "--quiet", f"{commit}:./rules/{rule_file}")
        return result.stdout.strip() if result.returncode == 0 else None

    def blob_at(self, sha: str, rule_file: str) -> str | None:
        """The rule's blob at a run's commit, or None if the file did not exist there."""
        if sha not in self._known:
            if self._run("cat-file", "-e", f"{sha}^{{commit}}").returncode != 0:
                raise PromotionError(f"commit {sha} of a nightly run is not in this clone; run git fetch origin main")
            self._known.add(sha)
        return self._blob(sha, rule_file)

    def blob_at_ref(self, rule_file: str) -> str | None:
        if self._run("rev-parse", "--verify", "--quiet", f"{self.ref}^{{commit}}").returncode != 0:
            raise PromotionError(f"ref {self.ref!r} not found; run git fetch origin main")
        return self._blob(self.ref, rule_file)

    def worktree_blob(self, path: Path) -> str:
        result = self._run("hash-object", "--", str(path.resolve()))
        if result.returncode != 0:
            raise PromotionError(f"git hash-object {path} failed: {result.stderr.strip()}")
        return result.stdout.strip()


def replay_tested(entry: dict[str, Any]) -> bool:
    """True when the rule has a replay hit on an attack recording, not only lab housekeeping."""
    return any(not expectation.get("lab_housekeeping", False) for expectation in (entry.get("replay") or {}).values())


def _status(path: Path) -> str:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    status = data.get("status") if isinstance(data, dict) else None
    if status not in STATUSES:
        raise PromotionError(f"{path.name}: status must be one of {', '.join(STATUSES)}, got {status!r}")
    return status


def evaluate(rules_dir: Path, replay: dict[str, Any], runs: list[Run], git: Git) -> list[Proposal]:
    """One proposal (or the reason for none) per rule file in ``rules_dir``."""
    proposals = []
    for path in sorted(rules_dir.glob("*.yml")):
        rule, status = path.stem, _status(path)
        current = git.blob_at_ref(path.name)
        if current is None:
            proposals.append(Proposal(rule, status, 0, None, f"not on {git.ref} yet"))
            continue
        streak = clean_streak(runs, current, lambda sha, name=path.name: git.blob_at(sha, name))
        count = len(streak)
        evidence = [run.html_url for run in streak[:REQUIRED_CLEAN_RUNS]]
        if git.worktree_blob(path) != current:
            proposals.append(Proposal(rule, status, count, None, f"local changes versus {git.ref}; not proposed"))
        elif status == "stable":
            proposals.append(Proposal(rule, status, count, None, "stable is the last status"))
        elif count < REQUIRED_CLEAN_RUNS:
            proposals.append(Proposal(rule, status, count, None,
                                      f"needs {REQUIRED_CLEAN_RUNS} consecutive clean scheduled runs"))
        elif status == "test" and not replay_tested(replay.get(rule, {})):
            proposals.append(Proposal(rule, status, count, None,
                                      "stable needs a replay entry that is not lab_housekeeping in tests/replay.yml"))
        else:
            target = NEXT_STATUS[status]
            proposals.append(Proposal(rule, status, count, target, f"promote to {target}", evidence))
    return proposals


def apply(proposal: Proposal, path: Path) -> None:
    """Change only the rule's ``status:`` line to the proposed status, keeping the newlines."""
    with path.open(encoding="utf-8", newline="") as handle:
        text = handle.read()
    matches = STATUS_LINE.findall(text)
    if matches != [proposal.status]:
        raise PromotionError(f"{path.name}: expected one 'status: {proposal.status}' line, found {matches}")
    edited = STATUS_LINE.sub(f"status: {proposal.target}", text)
    before, after = yaml.safe_load(text), yaml.safe_load(edited)
    if {**before, "status": proposal.target} != after:
        raise PromotionError(f"{path.name}: the edit would change more than the status")
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(edited)


def fetch_runs(url: str = RUNS_URL) -> Any:
    """The nightly run history from the public API, without a token."""
    request = urllib.request.Request(url, headers=API_HEADERS)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        hint = f"; {WORKFLOW_FILE} is not on main yet" if error.code == 404 else ""
        raise PromotionError(f"GET {url} returned HTTP {error.code}{hint}") from error
    except urllib.error.URLError as error:
        raise PromotionError(f"GET {url} failed: {error.reason}") from error


def render(source: str, runs: list[Run], proposals: list[Proposal]) -> str:
    lines = [f"Shadow-run history: {source}", f"Scheduled nightly runs on main read: {len(runs)}", ""]
    width = max([len("rule")] + [len(proposal.rule) for proposal in proposals])
    lines.append(f"{'rule':<{width}}  {'status':<12}  {'clean':<6}  proposal")
    for proposal in proposals:
        clean = f"{proposal.clean_runs}/{REQUIRED_CLEAN_RUNS}"
        lines.append(f"{proposal.rule:<{width}}  {proposal.status:<12}  {clean:<6}  {proposal.reason}")
    proposed = [proposal for proposal in proposals if proposal.target]
    lines += ["", f"Proposed promotions: {len(proposed)}"]
    for proposal in proposed:
        lines.append(f"- {proposal.rule}: {proposal.status} -> {proposal.target}; clean runs:")
        lines += [f"    {url}" for url in proposal.evidence]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    logger.setLevel(logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--runs-file", type=Path, help="saved API response instead of the live API")
    parser.add_argument("--ref", default="origin/main", help="git ref whose rule files the runs must match")
    parser.add_argument("--apply", action="store_true", help="edit the status line of each proposed rule")
    parser.add_argument("--rules-dir", type=Path, default=RULES_DIR, help=argparse.SUPPRESS)
    parser.add_argument("--replay-file", type=Path, default=REPLAY_FILE, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.runs_file:
            source = str(args.runs_file)
            data = json.loads(args.runs_file.read_text(encoding="utf-8"))
        else:
            source = RUNS_URL
            data = fetch_runs()
        runs = parse_runs(data)
        replay = (yaml.safe_load(args.replay_file.read_text(encoding="utf-8")) or {}).get("rules") or {}
        proposals = evaluate(args.rules_dir, replay, runs, Git(args.rules_dir.resolve().parent, args.ref))
        print(render(source, runs, proposals))
        if args.apply:
            edited = []
            for proposal in proposals:
                if proposal.target:
                    path = args.rules_dir / f"{proposal.rule}.yml"
                    apply(proposal, path)
                    edited.append(path)
            print("", f"Edited files: {len(edited)}", *[f"- {path}" for path in edited], sep="\n")
            if edited:
                print("\nNext: create a branch, commit these files, push the branch and open a pull request"
                      " with this output in its description. This script does not commit or push.")
    except (PromotionError, OSError, json.JSONDecodeError, yaml.YAMLError) as error:
        logger.error("Promotion check cannot run: %s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
