"""False-positive gate: fail when a rule goes over its benign-hit budget or regresses versus main.

    python scripts/fp_gate.py --base-ref origin/main

Measures every rule's hits on both benign baselines with ``scripts/fp_report.py`` (nothing is
written), then checks each rule and baseline twice:

* **Budget.** Hits must not exceed the rule's budget in ``tests/fp_budget.yml``. A rule or
  baseline without an entry has a budget of 0.
* **No regression versus main.** Hits must not exceed the rule's hits in the committed
  ``reports/fp_report.json`` at ``--base-ref``, unless this change also raises that rule's budget
  for that baseline. A raised budget in the same pull request is how an increase is approved.

The gate needs every OTRF recording in ``data/``, so baseline A is fully measured; it fails
otherwise. Exit code 0 means the gate passed, 1 means it failed.
"""
from __future__ import annotations

import argparse
import json
import logging
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import fp_report  # noqa: E402

logger = logging.getLogger("fp_gate")

PROJECT_DIR = fp_report.PROJECT_DIR
BUDGET_FILE = PROJECT_DIR / "tests" / "fp_budget.yml"
BUDGET_NAME = BUDGET_FILE.relative_to(PROJECT_DIR).as_posix()
REPORT_FILE = fp_report.REPORTS_DIR / f"{fp_report.REPORT_NAME}.json"
# Budget-file key -> report key, for each gated baseline.
BASELINES = {"baseline_a": "baseline_a_hits", "baseline_b": "baseline_b_hits"}
LABELS = {"baseline_a": "baseline A (OTRF, not attack)", "baseline_b": "baseline B (synthetic)"}
DEFAULT_BUDGET = 0
Budget = dict[str, dict[str, int]]


class GateError(Exception):
    """An input the gate cannot use: a malformed budget file or report, or a missing base ref."""


def parse_budget(text: str, source: str) -> Budget:
    """Read a budget file: per rule, the allowed hits on each baseline. Absent means 0."""
    data = yaml.safe_load(text) or {}
    if set(data) - {"rules"}:
        raise GateError(f"{source}: unknown top-level keys {sorted(set(data) - {'rules'})}")
    budget: Budget = {}
    for rule, entry in (data.get("rules") or {}).items():
        if not isinstance(entry, dict):
            raise GateError(f"{source}: {rule} must be a mapping")
        unknown = set(entry) - set(BASELINES) - {"reason"}
        if unknown:
            raise GateError(f"{source}: {rule} has unknown keys {sorted(unknown)}")
        values = {key: entry.get(key, DEFAULT_BUDGET) for key in BASELINES}
        for key, value in values.items():
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise GateError(f"{source}: {rule}.{key} must be a whole number of hits, got {value!r}")
        if not any(values.values()):
            raise GateError(f"{source}: {rule} has no budget above {DEFAULT_BUDGET}; remove the entry")
        if not str(entry.get("reason") or "").strip():
            raise GateError(f"{source}: {rule} needs a reason for its budget")
        budget[rule] = values
    return budget


def report_hits(report: dict[str, Any], source: str) -> dict[str, dict[str, int | None]]:
    """Per rule, the hits on each gated baseline (None: not measured). Baseline A must be measured on every recording."""
    recordings = report["baseline_a"]
    if recordings["recordings_present"] != recordings["recordings_total"]:
        raise GateError(
            f"{source}: baseline A measured on {recordings['recordings_present']} of"
            f" {recordings['recordings_total']} recordings; run python scripts/fetch_datasets.py"
        )
    return {rule["rule"]: {key: rule[field] for key, field in BASELINES.items()} for rule in report["rules"]}


def check(
    report: dict[str, Any],
    budget: Budget,
    base_report: dict[str, Any],
    base_budget: Budget,
) -> list[str]:
    """Every budget overrun and unapproved regression, as one message each. Empty means pass."""
    hits = report_hits(report, "measured report")
    base_hits = report_hits(base_report, "base report")
    problems = [
        f"{rule}: has a budget in {BUDGET_NAME} but no rule file" for rule in sorted(set(budget) - set(hits))
    ]
    for rule, counts in hits.items():
        for key, count in counts.items():
            if count is None:
                # Not measured: a Linux rule has no Windows baseline to be counted on.
                continue
            allowed = budget.get(rule, {}).get(key, DEFAULT_BUDGET)
            base_allowed = base_budget.get(rule, {}).get(key, DEFAULT_BUDGET)
            if count > allowed:
                problems.append(f"{rule}: {count} hits on {LABELS[key]}, over its budget of {allowed}")
            base_count = base_hits.get(rule, {}).get(key)
            if base_count is not None and count > base_count and allowed <= base_allowed:
                problems.append(
                    f"{rule}: {count} hits on {LABELS[key]}, up from {base_count} on the base ref;"
                    f" raise its budget in {BUDGET_NAME} to approve the increase"
                )
    return problems


def _git_show(ref: str, path: Path) -> str | None:
    """The file at ``ref``, or None if it does not exist there. Fails if ``ref`` is unknown."""
    relative = f"./{path.relative_to(PROJECT_DIR).as_posix()}"
    resolved = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        cwd=PROJECT_DIR, capture_output=True, text=True, check=False,
    )
    if resolved.returncode != 0:
        raise GateError(f"base ref {ref!r} not found; fetch it first (git fetch origin main)")
    shown = subprocess.run(
        ["git", "show", f"{ref}:{relative}"], cwd=PROJECT_DIR, capture_output=True, text=True, check=False,
    )
    return shown.stdout if shown.returncode == 0 else None


def measure(data_dir: Path) -> dict[str, Any]:
    """A fresh report with the default seed and fleet, the configuration the budgets are for."""
    return fp_report.build_report(fp_report.benign.DEFAULT_SEED, fp_report.benign.Fleet(), data_dir, None)


def run(base_ref: str, data_dir: Path) -> list[str]:
    """Measure, load the budgets and the base ref's report and budgets, and check."""
    budget = parse_budget(BUDGET_FILE.read_text(encoding="utf-8"), BUDGET_NAME)
    base_report_text = _git_show(base_ref, REPORT_FILE)
    if base_report_text is None:
        raise GateError(f"{base_ref} has no {REPORT_FILE.relative_to(PROJECT_DIR)} to compare with")
    base_budget_text = _git_show(base_ref, BUDGET_FILE)
    if base_budget_text is None:
        # Before the budget file existed every budget was the default.
        logger.info("%s has no %s; its budgets count as %d", base_ref, BUDGET_NAME, DEFAULT_BUDGET)
    base_budget = parse_budget(base_budget_text or "", f"{base_ref}:{BUDGET_NAME}")
    return check(measure(data_dir), budget, json.loads(base_report_text), base_budget)


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    logger.setLevel(logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base-ref", default="origin/main", help="git ref whose committed report is the reference")
    parser.add_argument("--data-dir", type=Path, default=fp_report.DATA_DIR, help="where the OTRF recordings are")
    args = parser.parse_args(argv)
    try:
        problems = run(args.base_ref, args.data_dir)
    except GateError as error:
        logger.error("False-positive gate cannot run: %s", error)
        return 1
    if problems:
        for problem in problems:
            logger.error("%s", problem)
        logger.error("False-positive gate failed: %d problem(s)", len(problems))
        return 1
    logger.info("False-positive gate passed: every rule within its budget and no regression versus %s", args.base_ref)
    return 0


if __name__ == "__main__":
    sys.exit(main())
