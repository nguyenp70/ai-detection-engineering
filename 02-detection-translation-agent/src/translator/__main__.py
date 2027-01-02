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

from translator.apply import apply_to_project
from translator.checks import CHECKS, check_attack, stage_artifacts
from translator.dryrun import dry_run
from translator.harness import prepare_validate, run_harness
from translator.overlap import run_events, shortlist
from translator.paths import KIRO_WORKFLOWS_DIR, REPO_DIR, RUNS_DIR
from translator.report import report
from translator.runs import DECISION_FILE, OVERLAP_FILE, SPEC_FILE, freeze, init_run, record_step, write_json
from translator.schemas import SOURCE_LANGUAGES, Decision, Overlap
from translator.template import SOURCES, STAGES, check_candidate, scaffold

logger = logging.getLogger("translator")

PASS, FAIL = 0, 1
CANDIDATE = "candidate"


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


def _check_problems(args: argparse.Namespace) -> list[str]:
    if args.stage == CANDIDATE:
        if args.freeze and args.source != "author":
            return [f"check {CANDIDATE}: --freeze applies only to --source author"]
        return check_candidate(args.run_dir, source=args.source, stage=args.candidate_stage)
    if args.source is not None or args.candidate_stage is not None:
        return [f"check {args.stage}: --source and --stage apply only to check {CANDIDATE}"]
    check = CHECKS[args.stage]
    if args.partial and args.stage != "spec":
        return [f"check {args.stage}: --partial applies only to the spec stage"]
    return check(args.run_dir, partial=True) if args.partial else check(args.run_dir)


def cmd_check(args: argparse.Namespace) -> int:
    if args.stage == CANDIDATE and args.source is None:
        args.source = "author"
    status = _report(_check_problems(args), f"check {args.stage}: passed")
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


def cmd_shortlist(args: argparse.Namespace) -> int:
    result = shortlist(args.run_dir)
    for entry in result.rules:
        print(f"{entry.score:3d} {entry.rule}")
    print(f"shortlist: {len(result.rules)} rules written")
    return PASS


def cmd_run_events(args: argparse.Namespace) -> int:
    result = run_events(args.run_dir)
    for hits in result.rules:
        if hits.attack or hits.benign:
            print(f"{hits.rule}: attack {hits.attack}, benign {hits.benign}, matches all attack: {hits.matches_all_attack}")
    print(f"run-events: {len(result.rules)} {result.schema_key} rules run on the spec events")
    return PASS


def cmd_scaffold(args: argparse.Namespace) -> int:
    written = scaffold(args.run_dir)
    print(f"scaffold: wrote {', '.join(written)}")
    return PASS


def cmd_prepare_validate(args: argparse.Namespace) -> int:
    written = prepare_validate(args.run_dir)
    print(f"prepare-validate: wrote {', '.join(written)}")
    return PASS


def _print_gates(run_dir: Path, folder: str) -> None:
    gates = json.loads((run_dir / "04-validate" / folder / "gates.json").read_text(encoding="utf-8"))
    for gate in gates:
        first_line = (gate["detail"].splitlines() or [""])[0]
        print(f"{'pass' if gate['passed'] else 'FAIL'} {gate['name']}: {first_line}")


def cmd_harness(args: argparse.Namespace) -> int:
    status = run_harness(args.run_dir)
    _print_gates(args.run_dir, f"attempt-{status.attempt}")
    result = "passed" if status.passed else f"failed ({', '.join(status.failed_gates)})"
    print(f"harness attempt {status.attempt}: {result}")
    return PASS if status.passed else FAIL


def cmd_apply(args: argparse.Namespace) -> int:
    files = apply_to_project(args.run_dir)
    for name in files:
        print(name)
    print(f"apply: {len(files)} files changed in project 01; review and commit them on a branch")
    return PASS


def cmd_report(args: argparse.Namespace) -> int:
    print(_display_path(report(args.run_dir)))
    return PASS


def cmd_dry_run(args: argparse.Namespace) -> int:
    summary = dry_run(keep=args.keep)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return PASS if summary["passed"] else FAIL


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
    parser.add_argument("stage", choices=sorted([*CHECKS, CANDIDATE]))
    parser.add_argument("run_dir", type=Path, metavar="RUN_DIR")
    parser.add_argument("--partial", action="store_true", help="spec only: allow missing top-level sections")
    parser.add_argument("--source", choices=sorted(SOURCES), help="candidate only: which candidate (default author)")
    parser.add_argument("--stage", dest="candidate_stage", choices=STAGES, help="candidate only: one stage (default all)")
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


def _add_run_dir_command(commands: argparse._SubParsersAction, name: str, help_text: str,
                         func: Callable[[argparse.Namespace], int]) -> None:
    parser = commands.add_parser(name, help=help_text)
    parser.add_argument("run_dir", type=Path, metavar="RUN_DIR")
    parser.set_defaults(func=func)


def _add_shortlist(commands: argparse._SubParsersAction) -> None:
    _add_run_dir_command(commands, "shortlist", "rank existing project 01 rules that may overlap the spec", cmd_shortlist)


def _add_run_events(commands: argparse._SubParsersAction) -> None:
    _add_run_dir_command(commands, "run-events", "run existing rules of the spec's log source on its events", cmd_run_events)


def _add_scaffold(commands: argparse._SubParsersAction) -> None:
    _add_run_dir_command(commands, "scaffold", "write the candidate's code-owned blocks and placeholders", cmd_scaffold)


def _add_prepare_validate(commands: argparse._SubParsersAction) -> None:
    _add_run_dir_command(commands, "prepare-validate", "freeze the author's output and start 04-validate", cmd_prepare_validate)


def _add_harness(commands: argparse._SubParsersAction) -> None:
    _add_run_dir_command(commands, "harness", "run project 01's gates on the candidate in a temporary repo copy", cmd_harness)


def _add_apply(commands: argparse._SubParsersAction) -> None:
    _add_run_dir_command(commands, "apply", "write the passed candidate into project 01 (no git)", cmd_apply)


def _add_report(commands: argparse._SubParsersAction) -> None:
    _add_run_dir_command(commands, "report", "write 04-validate/report.md", cmd_report)


def _add_dry_run(commands: argparse._SubParsersAction) -> None:
    parser = commands.add_parser("dry-run", help="run every code gate on the synthetic examples, offline")
    parser.add_argument("--keep", type=Path, metavar="DIR", help="copy the finished run folder to DIR (must not exist)")
    parser.set_defaults(func=cmd_dry_run)


# Extension point: each entry adds one subcommand.
COMMANDS: tuple[Callable[[argparse._SubParsersAction], None], ...] = (
    _add_init_run,
    _add_record_step,
    _add_check,
    _add_attack_validate,
    _add_decide,
    _add_shortlist,
    _add_run_events,
    _add_scaffold,
    _add_prepare_validate,
    _add_harness,
    _add_apply,
    _add_report,
    _add_dry_run,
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
