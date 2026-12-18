"""Command line for the project: ``python -m dac build``."""
from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from sigma.exceptions import SigmaError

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
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return the process exit code."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    # Per-rule compile logs would bury the summary line.
    logging.getLogger("dac.compile").setLevel(logging.WARNING)
    args = parse_args(argv)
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


if __name__ == "__main__":
    sys.exit(main())
