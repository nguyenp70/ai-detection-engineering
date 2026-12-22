"""Write the Markdown summary of a nightly replay run, used for the run page and the failure issue.

    python scripts/nightly_summary.py --junit test-results/pytest.xml \\
        --step Install=success --step Fetch=failure ... \\
        --run-url URL --commit SHA --out nightly/summary.md

The summary has each check's outcome, the pytest counts from the JUnit XML, the failed and
errored test ids (at most 50), and the skipped tests, since in the nightly a skip is drift.
The exit code is 0 even when the run failed: the job fails on its check steps, and this step
only reports. It is 1 for bad arguments or an unreadable JUnit file.
"""
from __future__ import annotations

import argparse
import logging
import sys
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger("nightly_summary")

OUTCOMES = ("success", "failure", "skipped", "cancelled")
MAX_LISTED = 50
DRIFT_LINK = (
    "https://github.com/nguyenp70/ai-detection-engineering/blob/main/01-detection-as-code/README.md#nightly-replay"
)


class SummaryError(Exception):
    """A bad --step argument or an unreadable JUnit file."""


@dataclass
class JUnitResult:
    """The counts and the failed, errored and skipped test ids of one pytest run."""

    counts: dict[str, int]
    failed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def parse_step(value: str) -> tuple[str, str]:
    """``NAME=OUTCOME`` with a GitHub step outcome. An empty outcome means the step never ran."""
    name, sep, outcome = value.partition("=")
    if not sep or not name.strip():
        raise SummaryError(f"--step must be NAME=OUTCOME, got {value!r}")
    outcome = outcome.strip() or "skipped"
    if outcome not in OUTCOMES:
        raise SummaryError(f"--step {name}: outcome must be one of {', '.join(OUTCOMES)}, got {outcome!r}")
    return name.strip(), outcome


def read_junit(path: Path) -> JUnitResult:
    """Counts and test ids from pytest's JUnit XML, read as CI's skip check reads it."""
    try:
        suite = ET.parse(path).getroot().find("testsuite")
    except (ET.ParseError, OSError) as error:
        raise SummaryError(f"cannot read {path}: {error}") from error
    if suite is None:
        raise SummaryError(f"{path} has no <testsuite>")
    counts = {key: int(suite.get(key, 0)) for key in ("tests", "failures", "errors", "skipped")}
    result = JUnitResult(counts)
    for case in suite.iter("testcase"):
        test_id = f"{case.get('classname', '')}::{case.get('name', '')}"
        if case.find("failure") is not None or case.find("error") is not None:
            result.failed.append(test_id)
        elif case.find("skipped") is not None:
            result.skipped.append(test_id)
    return result


def _listed(ids: list[str]) -> list[str]:
    lines = [f"- `{test_id}`" for test_id in ids[:MAX_LISTED]]
    if len(ids) > MAX_LISTED:
        lines.append(f"- and {len(ids) - MAX_LISTED} more")
    return lines


def render(steps: list[tuple[str, str]], junit: JUnitResult | None, run_url: str, commit: str) -> str:
    """The summary Markdown. The run failed if a step did not succeed or a test failed or skipped."""
    failed = any(outcome != "success" for _, outcome in steps) or (
        junit is None or junit.failed or junit.skipped or junit.counts["tests"] == 0
    )
    lines = [f"# Nightly replay: {'failed' if failed else 'passed'}", ""]
    lines += [f"Run: {run_url}", "", f"Commit: `{commit}`", ""]
    lines += ["| Check | Outcome |", "|---|---|"] + [f"| {name} | {outcome} |" for name, outcome in steps] + [""]
    if junit is None:
        lines += ["pytest did not run (no JUnit file).", ""]
    else:
        lines += ["pytest: " + ", ".join(f"{key}={value}" for key, value in junit.counts.items()), ""]
        if junit.failed:
            lines += ["## Failed or errored tests", ""] + _listed(junit.failed) + [""]
        if junit.skipped:
            lines += ["## Skipped tests (a skip is drift: a check did not run)", ""] + _listed(junit.skipped) + [""]
    lines += [f"What counts as drift: [project 01 README, Nightly replay]({DRIFT_LINK}).", ""]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    logger.setLevel(logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--junit", type=Path, required=True, help="pytest JUnit XML; may be missing")
    parser.add_argument("--step", action="append", default=[], help="NAME=OUTCOME, in order; repeatable")
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        steps = [parse_step(value) for value in args.step]
        junit = read_junit(args.junit) if args.junit.exists() else None
    except SummaryError as error:
        logger.error("%s", error)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(steps, junit, args.run_url, args.commit), encoding="utf-8")
    logger.info("Wrote %s", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
