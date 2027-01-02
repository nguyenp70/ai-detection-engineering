"""Command line for the pipeline's code-side steps: ``python -m translator <command>``.

Exit code 0 means pass, 1 means fail. Problems go to stdout one per line; logs go to stderr.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from translator.checks import CHECKS, check_attack, stage_artifacts
from translator.paths import KIRO_WORKFLOWS_DIR, REPO_DIR, RUNS_DIR
from translator.runs import DECISION_FILE, OVERLAP_FILE, SPEC_FILE, freeze, init_run, record_step, write_json
from translator.schemas import SOURCE_LANGUAGES, Decision, Overlap

logger = logging.getLogger("translator")

PASS, FAIL = 0, 1


def _display_path(path: Path) -> str:
    """The path relative to the repository root when it is inside it."""
    resolved = path.resolve()
    return resolved.relative_to(REPO_DIR).as_posix() if resolved.is_relative_to(REPO_DIR) else str(resolved)


def _report(problems: Sequence[str], passed_message: str) -> int:
    for problem in problems:
        print(problem)
    if problems:
        return FAIL
    print(passed_message)
    return PASS


def cmd_init_run(args: argparse.Namespace) -> int:
    run_dir = init_run(
        request_text=args.request,
        request_file=args.request_file,
        rule_file=args.rule_file,
        rule_language=args.rule_language,
        slug=args.slug,
        runs_dir=args.runs_dir,
    )
    print(_display_path(run_dir))
    return PASS


def cmd_record_step(args: argparse.Namespace) -> int:
    record = record_step(args.run_dir, args.workflow, args.step, workflows_dir=args.workflows_dir)
    print(f"recorded {record.workflow}/{record.step} on {record.model}")
    return PASS


def cmd_check(args: argparse.Namespace) -> int:
    check = CHECKS[args.stage]
    if args.partial and args.stage != "spec":
        return _report([f"check {args.stage}: --partial applies only to the spec stage"], "")
    problems = check(args.run_dir, partial=True) if args.partial else check(args.run_dir)
    status = _report(problems, f"check {args.stage}: passed")
    if status == PASS and args.freeze:
        frozen = freeze(args.run_dir, stage_artifacts(args.run_dir, args.stage))
        print(f"froze {', '.join(sorted(frozen))}")
    return status


def cmd_attack_validate(args: argparse.Namespace) -> int:
    spec_path = args.run_dir / SPEC_FILE
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if not isinstance(spec, dict) or "attack" not in spec:
        return _report([f"{SPEC_FILE}: attack: Field required"], "")
    problems = check_attack(args.run_dir, spec["attack"])
    return _report(problems, "attack-validate: passed")


def cmd_decide(args: argparse.Namespace) -> int:
    overlap = Overlap.model_validate_json((args.run_dir / OVERLAP_FILE).read_text(encoding="utf-8"))
    decision = Decision(
        recorded=True,
        verdict=overlap.verdict,
        asked_user=args.answer is not None,
        user_answer=args.answer,
        proceed=args.proceed == "yes",
    )
    write_json(args.run_dir / DECISION_FILE, decision.model_dump(mode="json"))
    print(f"recorded decision: verdict {decision.verdict}, proceed {args.proceed}")
    return PASS


def _add_init_run(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("init-run", help="create a run folder for a request")
    request = parser.add_mutually_exclusive_group(required=True)
    request.add_argument("--request", metavar="TEXT", help="the request text")
    request.add_argument("--request-file", type=Path, metavar="PATH", help="a file holding the request")
    parser.add_argument("--rule-file", type=Path, metavar="PATH", help="a rule to translate")
    parser.add_argument("--rule-language", choices=SOURCE_LANGUAGES, help="the language of --rule-file")
    parser.add_argument("--slug", help="folder name suffix, [a-z0-9-] (default: from the request)")
    parser.add_argument("--runs-dir", type=Path, default=RUNS_DIR, help=argparse.SUPPRESS)
    parser.set_defaults(func=cmd_init_run)


def _add_record_step(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("record-step", help="record a workflow step and its pinned model in run.json")
    parser.add_argument("run_dir", type=Path, metavar="RUN_DIR")
    parser.add_argument("--workflow", required=True, metavar="W", help="recipe name, e.g. dac-spec")
    parser.add_argument("--step", required=True, metavar="S", help="step id in the recipe")
    parser.add_argument("--workflows-dir", type=Path, default=KIRO_WORKFLOWS_DIR, help=argparse.SUPPRESS)
    parser.set_defaults(func=cmd_record_step)


def _add_check(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("check", help="validate a stage's artifacts")
    parser.add_argument("stage", choices=sorted(CHECKS))
    parser.add_argument("run_dir", type=Path, metavar="RUN_DIR")
    parser.add_argument("--partial", action="store_true", help="spec only: allow missing top-level sections")
    parser.add_argument("--freeze", action="store_true", help="after a pass, freeze the stage's artifacts")
    parser.set_defaults(func=cmd_check)


def _add_attack_validate(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("attack-validate", help="check the spec's ATT&CK mapping against the pinned bundle")
    parser.add_argument("run_dir", type=Path, metavar="RUN_DIR")
    parser.set_defaults(func=cmd_attack_validate)


def _add_decide(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("decide", help="record whether to proceed after the overlap check")
    parser.add_argument("run_dir", type=Path, metavar="RUN_DIR")
    parser.add_argument("--proceed", required=True, choices=("yes", "no"))
    parser.add_argument("--answer", metavar="TEXT", help="the user's answer, verbatim (means the user was asked)")
    parser.set_defaults(func=cmd_decide)


# Extension point: each entry adds one subcommand. FEAT-003 adds shortlist, run-events,
# scaffold, check candidate, prepare-validate, harness, apply, report and dry-run here.
COMMANDS: tuple[Callable[[argparse._SubParsersAction], None], ...] = (
    _add_init_run,
    _add_record_step,
    _add_check,
    _add_attack_validate,
    _add_decide,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m translator", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for add in COMMANDS:
        add(commands)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its exit code."""
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as error:
        # Bad input (missing file, invalid JSON, unknown step) is a failed check, not a crash.
        print(f"{args.command}: {error}")
        return FAIL


if __name__ == "__main__":
    sys.exit(main())
