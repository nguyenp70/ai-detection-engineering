"""Measure false positives per rule on the two benign baselines, and precision on attack data.

    python scripts/fp_report.py

Writes ``reports/fp_report.md`` and ``reports/fp_report.json``. The output depends only on the
rules, the recordings in ``data/`` and the generator seed, so two runs give identical files.

* Baseline A: the events of the OTRF replay recordings that are not part of the simulated
  attack (``dac.baselines``, labels in ``tests/attack_labels.yml``). Recordings missing from
  ``data/`` are skipped and listed in the report.
* Baseline B: synthetic benign events from ``dac.benign`` with a fixed seed.
* Precision on attack data: over the replay recordings, hits on attack events divided by all
  hits. Hits on benign events of the recordings are the baseline A hits. The split must
  agree with ``tests/replay.yml``, otherwise the script stops with an error.
* Tuning: each ``reports/tuning/<rule>.before.yml`` is measured next to ``rules/<rule>.yml``.
* Linux rules are not measured: both baselines and the recordings hold only Windows events.

Method and limits of both baselines: ``reports/benign_baselines.md``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROJECT_DIR = Path(__file__).resolve().parents[1]
# The script runs from a checkout, not an installed package, so make ``dac`` importable.
sys.path.insert(0, str(PROJECT_DIR / "src"))

import duckdb  # noqa: E402
import yaml  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

from dac import benign  # noqa: E402
from dac.baselines import Split, create_benign_table  # noqa: E402
from dac.compile import compile_rule_file  # noqa: E402
from dac.datasets import load_otrf_dataset  # noqa: E402
from dac.events import is_linux, schema_key  # noqa: E402
from dac.pipelines import OTRF_LOGSOURCES, otrf_pipeline  # noqa: E402

logger = logging.getLogger("fp_report")

RULES_DIR = PROJECT_DIR / "rules"
TESTS_DIR = PROJECT_DIR / "tests"
REPORTS_DIR = PROJECT_DIR / "reports"
TUNING_DIR = REPORTS_DIR / "tuning"
DATA_DIR = PROJECT_DIR / "data"
REPLAY_FILE = TESTS_DIR / "replay.yml"
LABELS_FILE = TESTS_DIR / "attack_labels.yml"
REPORT_NAME = "fp_report"
ALL_TABLE = "events"
BENIGN_TABLE = "benign"


@dataclass
class Recording:
    """One replay recording loaded into tables ``events`` (all) and ``benign`` (baseline A)."""

    name: str
    connection: duckdb.DuckDBPyConnection
    split: Split
    benign_by_logsource: dict[str, int]


def _read_yaml(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _load_rule(path: Path) -> SigmaRule:
    with path.open(encoding="utf-8") as handle:
        return SigmaRule.from_yaml(handle.read())


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def _count(connection: duckdb.DuckDBPyConnection, query: str) -> int:
    [(count,)] = connection.execute(f"SELECT count(*) FROM ({query})").fetchall()
    return count


def _logsource_counts(connection: duckdb.DuckDBPyConnection, table: str) -> dict[str, int]:
    """Events per rule log source, selected with the same conditions as the OTRF pipeline."""
    counts = {}
    for key, (_, conditions) in OTRF_LOGSOURCES.items():
        where = " AND ".join(
            f'"{name}" ILIKE ${name}' if isinstance(value, str) else f'"{name}" = ${name}'
            for name, value in conditions.items()
        )
        [(count,)] = connection.execute(
            f"SELECT count(*) FROM {table} WHERE {where}", conditions
        ).fetchall()
        counts[key] = count
    return counts


def load_recordings(data_dir: Path, replay: dict[str, Any], labels: dict[str, Any]) -> tuple[list[Recording], list[str]]:
    """Load and split every replay recording found in ``data_dir``; return them and the missing ones."""
    recordings, missing = [], []
    for name, entry in replay["datasets"].items():
        path = data_dir / entry["file"]
        if not path.exists():
            missing.append(name)
            continue
        if _sha256(path) != entry["json_sha256"]:
            raise SystemExit(f"{path.name} differs from the recording in {REPLAY_FILE.name}")
        connection = duckdb.connect()
        load_otrf_dataset(connection, path, ALL_TABLE)
        roots = [root["guid"] for root in labels["datasets"][name]["roots"]]
        split = create_benign_table(connection, ALL_TABLE, BENIGN_TABLE, roots)
        recordings.append(
            Recording(name, connection, split, _logsource_counts(connection, BENIGN_TABLE))
        )
        logger.info("Loaded %s: %s", name, split)
    return recordings, missing


def recording_hits(recordings: list[Recording], rule_path: Path) -> dict[str, dict[str, int]]:
    """Per recording, the rule's hits on attack events and on benign (baseline A) events."""
    pipeline = otrf_pipeline()
    [all_query] = compile_rule_file(rule_path, ALL_TABLE, pipeline)
    [benign_query] = compile_rule_file(rule_path, BENIGN_TABLE, pipeline)
    hits = {}
    for recording in recordings:
        total = _count(recording.connection, all_query)
        benign_hits = _count(recording.connection, benign_query)
        hits[recording.name] = {"attack": total - benign_hits, "benign": benign_hits}
    return hits


def replay_mismatches(rule: str, hits: dict[str, dict[str, int]], replay: dict[str, Any]) -> list[str]:
    """Differences between the attack/benign split of a rule's hits and ``tests/replay.yml``."""
    expectations = replay["rules"][rule].get("replay", {})
    problems = []
    for dataset, counts in hits.items():
        entry = expectations.get(dataset, {})
        expected = entry.get("hits", 0)
        housekeeping = entry.get("lab_housekeeping", False)
        want = {"attack": 0, "benign": expected} if housekeeping else {"attack": expected, "benign": 0}
        if counts != want:
            problems.append(f"{rule} on {dataset}: got {counts}, replay.yml implies {want}")
    return problems


def synthetic_hits(connection: duckdb.DuckDBPyConnection, rule_path: Path) -> dict[str, int]:
    """The rule's hits on baseline B, by the behavior that produced each event."""
    table = schema_key(_load_rule(rule_path).logsource)
    [query] = compile_rule_file(rule_path, table)
    rows = connection.execute(
        f'SELECT "{benign.BEHAVIOR_COLUMN}", count(*) FROM ({query}) GROUP BY 1 ORDER BY 2 DESC, 1'
    ).fetchall()
    return dict(rows)


def _precision(attack: int, false_positives: int) -> float | None:
    total = attack + false_positives
    return round(attack / total, 4) if total else None


def measure_rule(
    rule_path: Path,
    synthetic: duckdb.DuckDBPyConnection,
    recordings: list[Recording],
) -> dict[str, Any]:
    """Every number the report shows for one rule file. None means not measured."""
    if is_linux(_load_rule(rule_path).logsource):
        # Both baselines and the replay recordings are Windows data, so a Linux rule has
        # nothing to be measured on, and no replay split to check.
        return {
            "baseline_b_hits": None,
            "baseline_b_hits_by_behavior": {},
            "baseline_a_hits": None,
            "attack_hits": None,
            "precision": None,
            "per_recording": {},
        }
    by_behavior = synthetic_hits(synthetic, rule_path)
    result: dict[str, Any] = {
        "baseline_b_hits": sum(by_behavior.values()),
        "baseline_b_hits_by_behavior": by_behavior,
        "baseline_a_hits": None,
        "attack_hits": None,
        "precision": None,
        "per_recording": {},
    }
    if recordings:
        per_recording = recording_hits(recordings, rule_path)
        attack = sum(counts["attack"] for counts in per_recording.values())
        false_positives = sum(counts["benign"] for counts in per_recording.values())
        result.update(
            baseline_a_hits=false_positives,
            attack_hits=attack,
            precision=_precision(attack, false_positives),
            per_recording={name: counts for name, counts in per_recording.items() if any(counts.values())},
        )
        result["_all_recordings"] = per_recording
    return result


def build_report(seed: int, fleet: benign.Fleet, data_dir: Path, benign_dir: Path | None) -> dict[str, Any]:
    replay = _read_yaml(REPLAY_FILE)
    labels = _read_yaml(LABELS_FILE)
    recordings, missing = load_recordings(data_dir, replay, labels)

    events = benign.generate(seed, fleet)
    synthetic = duckdb.connect()
    with tempfile.TemporaryDirectory() as scratch:
        # Written to disk only to bulk-load them; kept only when --benign-dir is given.
        paths = benign.write_events(events, benign_dir or Path(scratch))
        benign.load_written_events(synthetic, paths)

    problems: list[str] = []
    rules = []
    for path in sorted(RULES_DIR.glob("*.yml")):
        rule = _load_rule(path)
        measured = measure_rule(path, synthetic, recordings)
        problems += replay_mismatches(path.stem, measured.pop("_all_recordings", {}), replay)
        rules.append(
            {
                "rule": path.stem,
                "title": rule.title,
                "level": str(rule.level),
                "logsource": schema_key(rule.logsource),
                "replay_tested": "replay" in replay["rules"][path.stem],
                **measured,
            }
        )

    tuning = []
    for before_path in sorted(TUNING_DIR.glob("*.before.yml")):
        stem = before_path.name.removesuffix(".before.yml")
        before = measure_rule(before_path, synthetic, recordings)
        problems += replay_mismatches(stem, before.pop("_all_recordings", {}), replay)
        after = next(rule for rule in rules if rule["rule"] == stem)
        tuning.append(
            {
                "rule": stem,
                "before_file": before_path.relative_to(PROJECT_DIR).as_posix(),
                "after_file": f"rules/{stem}.yml",
                "before": before,
                "after": {key: after[key] for key in before},
            }
        )

    if problems:
        raise SystemExit("Attack labels disagree with tests/replay.yml:\n  " + "\n  ".join(problems))

    measured_a = bool(recordings)
    attack_total = sum(rule["attack_hits"] or 0 for rule in rules)
    a_total = sum(rule["baseline_a_hits"] or 0 for rule in rules)
    b_total = sum(rule["baseline_b_hits"] or 0 for rule in rules)
    noisiest = max(
        rules, key=lambda rule: ((rule["baseline_a_hits"] or 0) + (rule["baseline_b_hits"] or 0), rule["rule"])
    )
    return {
        "generated_by": "python scripts/fp_report.py",
        "baseline_a": {
            "source": "OTRF Security-Datasets replay recordings (tests/replay.yml), minus attack events (tests/attack_labels.yml)",
            "recordings_present": len(recordings),
            "recordings_total": len(replay["datasets"]),
            "missing": missing,
            "recordings": [
                {
                    "dataset": recording.name,
                    "events": recording.split.total,
                    "attack_events": recording.split.attack,
                    "attack_processes": recording.split.attack_processes,
                    "benign_events": recording.split.benign,
                    "benign_by_logsource": recording.benign_by_logsource,
                }
                for recording in recordings
            ],
        },
        "baseline_b": {
            "source": "dac.benign synthetic generator",
            "seed": seed,
            "fleet": vars(fleet),
            "events": len(events),
            "events_by_logsource": dict(sorted(Counter(event.logsource for event in events).items())),
            "events_by_behavior": dict(sorted(Counter(event.behavior for event in events).items())),
            "sha256": benign.digest(events),
        },
        "rules": rules,
        "totals": {
            "baseline_a_hits": a_total if measured_a else None,
            "baseline_b_hits": b_total,
            "attack_hits": attack_total if measured_a else None,
            "precision": _precision(attack_total, a_total) if measured_a else None,
        },
        "noisiest_rule": noisiest["rule"],
        "tuning": tuning,
    }


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


def _number(value: int | None) -> str:
    return "not measured" if value is None else str(value)


def _precision_text(measure: dict[str, Any]) -> str:
    if measure["attack_hits"] is None:
        return "not measured"
    if measure["precision"] is None:
        return "n/a (no hits)"
    total = measure["attack_hits"] + measure["baseline_a_hits"]
    return f"{measure['precision']:.2f} ({measure['attack_hits']}/{total})"


def _change(before: int | None, after: int | None) -> str:
    if before is None or after is None:
        return "not measured"
    if before == 0:
        return "0" if after == 0 else f"+{after}"
    return f"{after - before:+d} ({(after - before) / before:+.1%})"


def render_markdown(report: dict[str, Any], command: str) -> str:
    a, b = report["baseline_a"], report["baseline_b"]
    fleet = b["fleet"]
    lines = [
        "# False-positive report",
        "",
        f"Generated by `{command}`. Do not edit by hand; rerun the script. Method and limits of both"
        " baselines: [benign_baselines.md](benign_baselines.md).",
        "",
        "## Inputs",
        "",
        f"- **Baseline A** (OTRF, not attack): {a['recordings_present']} of {a['recordings_total']} replay"
        " recordings present in `data/`, each checked against its SHA-256 in `tests/replay.yml`.",
    ]
    if a["missing"]:
        lines.append(f"  Missing, so not measured: {', '.join(f'`{name}`' for name in a['missing'])}.")
    lines += [
        f"- **Baseline B** (synthetic): seed {b['seed']}, {fleet['workstations']} workstations and"
        f" {fleet['servers']} servers over {fleet['days']} working days, {b['events']} events."
        f" SHA-256 of the generated events: `{b['sha256']}`.",
        "",
        "## Hits per rule",
        "",
        "Every hit on a benign baseline is a false positive by construction. Precision on attack data"
        " is hits on attack events divided by all hits over the replay recordings; the non-attack hits"
        " there are the baseline A hits.",
        "",
    ]
    rows = [
        [
            f"`{rule['rule']}`",
            rule["level"],
            rule["logsource"],
            _number(rule["baseline_a_hits"]),
            _number(rule["baseline_b_hits"]),
            _number(rule["attack_hits"]),
            _precision_text(rule),
        ]
        for rule in report["rules"]
    ]
    totals = report["totals"]
    rows.append(
        [
            "**All rules**",
            "",
            "",
            _number(totals["baseline_a_hits"]),
            totals["baseline_b_hits"],
            _number(totals["attack_hits"]),
            _precision_text(totals),
        ]
    )
    lines += _table(
        ["Rule", "Level", "Log source", "A: benign hits", "B: benign hits", "Attack hits", "Precision on attack data"],
        rows,
    )
    lines += [
        "",
        f"Noisiest rule (most hits on A and B together): `{report['noisiest_rule']}`.",
        "",
        "## Baseline B hits by behavior",
        "",
        "Which generated behavior produced each rule's hits on baseline B.",
        "",
    ]
    behavior_rows = [
        [f"`{rule['rule']}`", f"`{behavior}`", count]
        for rule in report["rules"]
        for behavior, count in rule["baseline_b_hits_by_behavior"].items()
    ]
    lines += _table(["Rule", "Behavior", "Hits"], behavior_rows) if behavior_rows else ["No hits."]
    lines += ["", "## Baseline A hits and attack hits by recording", ""]
    recording_rows = [
        [f"`{rule['rule']}`", f"`{name}`", counts["benign"], counts["attack"]]
        for rule in report["rules"]
        for name, counts in rule["per_recording"].items()
    ]
    if a["recordings_present"]:
        lines += _table(["Rule", "Recording", "A: benign hits", "Attack hits"], recording_rows)
    else:
        lines.append("Not measured: no recordings in `data/`.")
    lines += ["", "## Baseline A volume", ""]
    if a["recordings_present"]:
        volume_rows = [
            [
                f"`{recording['dataset']}`",
                recording["events"],
                recording["attack_processes"],
                recording["attack_events"],
                recording["benign_events"],
                *recording["benign_by_logsource"].values(),
            ]
            for recording in a["recordings"]
        ]
        sums = [sum(row[index] for row in volume_rows) for index in range(1, len(volume_rows[0]))]
        volume_rows.append(["**All**", *sums])
        logsources = list(a["recordings"][0]["benign_by_logsource"])
        lines += _table(
            ["Recording", "Events", "Attack processes", "Attack events", "Benign events",
             *(f"Benign {key}" for key in logsources)],
            volume_rows,
        )
        lines += [
            "",
            "Benign per-log-source columns count the events each rule log source searches: Sysmon 1"
            " (process_creation), 10 (process_access), 13 (registry_set) and the Security channel.",
        ]
    else:
        lines.append("Not measured: no recordings in `data/`.")
    lines += ["", "## Baseline B volume", ""]
    lines += _table(["Log source", "Events"], list(b["events_by_logsource"].items()))
    for item in report["tuning"]:
        before, after = item["before"], item["after"]
        lines += [
            "",
            f"## Tuning: `{item['rule']}`",
            "",
            f"Before: `{item['before_file']}`. After: `{item['after_file']}`.",
            "",
        ]
        lines += _table(
            ["Measure", "Before", "After", "Change"],
            [
                ["B: benign hits", _number(before["baseline_b_hits"]), _number(after["baseline_b_hits"]), _change(before["baseline_b_hits"], after["baseline_b_hits"])],
                ["A: benign hits", _number(before["baseline_a_hits"]), _number(after["baseline_a_hits"]), _change(before["baseline_a_hits"], after["baseline_a_hits"])],
                ["Attack hits (replay)", _number(before["attack_hits"]), _number(after["attack_hits"]), _change(before["attack_hits"], after["attack_hits"])],
                ["Precision on attack data", _precision_text(before), _precision_text(after), ""],
            ],
        )
        lines += ["", "B hits by behavior, before and after:", ""]
        behaviors = sorted(set(before["baseline_b_hits_by_behavior"]) | set(after["baseline_b_hits_by_behavior"]))
        lines += _table(
            ["Behavior", "Before", "After"],
            [[f"`{name}`", before["baseline_b_hits_by_behavior"].get(name, 0), after["baseline_b_hits_by_behavior"].get(name, 0)] for name in behaviors],
        )
    return "\n".join(lines) + "\n"


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--seed", type=int, default=benign.DEFAULT_SEED, help="baseline B generator seed")
    parser.add_argument("--workstations", type=int, default=benign.Fleet.workstations)
    parser.add_argument("--servers", type=int, default=benign.Fleet.servers)
    parser.add_argument("--days", type=int, default=benign.Fleet.days)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR, help="where the OTRF recordings are")
    parser.add_argument("--out-dir", type=Path, default=REPORTS_DIR, help="where to write the report")
    parser.add_argument(
        "--benign-dir",
        type=Path,
        help="also keep the generated baseline B events as JSONL here (use a folder under the gitignored data/)",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> dict[str, Any]:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    logger.setLevel(logging.INFO)
    args = parse_args(argv)
    fleet = benign.Fleet(workstations=args.workstations, servers=args.servers, days=args.days)
    report = build_report(args.seed, fleet, args.data_dir, args.benign_dir)
    # Record only the options that change the numbers, so the default command reads plainly.
    options = [
        f"--{name} {getattr(args, name)}"
        for name in ("seed", "workstations", "servers", "days")
        if getattr(args, name) != parse_args([]).__dict__[name]
    ]
    command = " ".join(["python scripts/fp_report.py", *options])
    report["generated_by"] = command
    args.out_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = args.out_dir / f"{REPORT_NAME}.md"
    json_path = args.out_dir / f"{REPORT_NAME}.json"
    markdown_path.write_text(render_markdown(report, command), encoding="utf-8")
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    logger.info("Wrote %s and %s", markdown_path, json_path)
    return report


if __name__ == "__main__":
    main()
