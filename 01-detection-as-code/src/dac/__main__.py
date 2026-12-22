"""Command line for the project: ``python -m dac build``, ``coverage`` and ``bundle``."""
from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from sigma.exceptions import SigmaError

from dac import coverage, release
from dac.build import TARGETS, NoRulesFoundError, build_rules

logger = logging.getLogger("dac")

PROJECT_DIR = Path(__file__).resolve().parents[2]


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m dac")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser(
        "build", help="write DuckDB SQL, Splunk SPL and Elastic Lucene for every rule"
    )
    build.add_argument("--rules-dir", type=Path, default=PROJECT_DIR / "rules")
    build.add_argument("--out-dir", type=Path, default=PROJECT_DIR / "build")
    matrix = commands.add_parser(
        "coverage", help="write the ATT&CK coverage table and Navigator layer to reports/"
    )
    matrix.add_argument("--rules-dir", type=Path, default=coverage.RULES_DIR)
    matrix.add_argument("--data-dir", type=Path, default=coverage.DATA_DIR,
                        help="where the pinned ATT&CK STIX bundle is")
    matrix.add_argument("--out-dir", type=Path, default=coverage.REPORTS_DIR)
    bundle = commands.add_parser(
        "bundle", help="write the versioned release bundle, checksums and changelog"
    )
    bundle.add_argument("--out-dir", type=Path, default=PROJECT_DIR / "dist",
                        help="empty or missing directory for the bundle")
    bundle.add_argument("--ref", default="HEAD",
                        help="git ref whose reachable dac-v* tags give the previous release")
    return parser.parse_args(argv)


def run_build(args: argparse.Namespace) -> int:
    try:
        written = build_rules(args.rules_dir, args.out_dir)
    except NoRulesFoundError as error:
        logger.error("%s; nothing written or removed", error)
        return 1
    except SigmaError as error:
        logger.error("Conversion failed, nothing written: %s", error)
        return 1
    logger.info(
        "Wrote %d files (%s) to %s",
        len(written),
        ", ".join(target.name for target in TARGETS),
        args.out_dir,
    )
    return 0


def run_coverage(args: argparse.Namespace) -> int:
    try:
        written = coverage.generate(out_dir=args.out_dir, rules_dir=args.rules_dir, data_dir=args.data_dir)
    except (coverage.CoverageError, FileNotFoundError, SigmaError) as error:
        logger.error("%s; nothing written", error)
        return 1
    logger.info("Wrote %s", ", ".join(str(path) for path in written))
    return 0


def run_bundle(args: argparse.Namespace) -> int:
    try:
        info = release.make_bundle(PROJECT_DIR, args.out_dir, args.ref)
    except (release.BundleError, NoRulesFoundError, SigmaError) as error:
        logger.error("Bundle not written: %s", error)
        return 1
    if info["publish"]:
        since = (f"{info['bump']} bump from {info['previous_tag']}" if info["previous_tag"]
                 else "the first release")
        logger.info("Wrote %s to %s; a merge to main publishes %s (%s)",
                    ", ".join(info["assets"]), args.out_dir, info["tag"], since)
    else:
        logger.info("Wrote %s to %s; nothing changed since %s, so no release would be published",
                    ", ".join(info["assets"]), args.out_dir, info["previous_tag"])
    return 0


COMMANDS = {"build": run_build, "coverage": run_coverage, "bundle": run_bundle}


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return the process exit code."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    # Per-rule compile logs would bury the summary line.
    logging.getLogger("dac.compile").setLevel(logging.WARNING)
    args = parse_args(argv)
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
