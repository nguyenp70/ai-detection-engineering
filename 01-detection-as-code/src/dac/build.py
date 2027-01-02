"""Convert every Sigma rule into DuckDB SQL, Splunk SPL and Elastic Lucene queries.

Run it as ``python -m dac build``. The output layout is ``<out-dir>/<target>/<rule><ext>``.

Each target fixes its backend and pipelines, so the output for a rule is always the same:

* duckdb: ``dac.compile`` with ``dac.pipelines.otrf_pipeline`` and table ``events``, the form
  the replay tests run against an OTRF recording loaded by ``dac.datasets.load_otrf_dataset``.
  Linux rules use ``dac.pipelines.linux_pipeline`` instead, so their SQL keeps Sigma's field
  names on table ``events`` with no Channel or EventID condition.
* splunk: ``sysmon_pipeline() + splunk_windows_pipeline()``. Splunk's Sysmon add-on keeps the
  Sysmon field names; the pipelines add the ``source=`` channel and ``EventCode`` scoping.
* elastic: Lucene query strings with ``sysmon_pipeline() + ecs_windows()``, for the ECS field
  names that Winlogbeat 7+ and Elastic Agent write, scoped by ``winlog.channel`` and
  ``event.code``.

The Windows pipelines of the splunk and elastic targets leave Linux rules unchanged, so Linux
SPL and Lucene keep Sigma's field names with no source scoping.

pySigma binds pipeline conditions to one pipeline, so every conversion builds fresh pipelines
and a fresh backend. Every rule is converted for every target before anything is written, so
a conversion error leaves the output directory as it was.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConversionError
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline

from dac.compile import compile_rule_file
from dac.events import is_linux
from dac.pipelines import linux_pipeline, otrf_pipeline

logger = logging.getLogger(__name__)

DUCKDB_TABLE = "events"


class NoRulesFoundError(FileNotFoundError):
    """The rules directory is missing or holds no rule files."""


@dataclass(frozen=True)
class Target:
    """One output format: where its files go and how a rule file is converted."""

    name: str
    subdir: str
    extension: str
    convert: Callable[[Path], str]


def _single_query(path: Path, target: str, queries: list[str]) -> str:
    """Return the only query, because each output file holds exactly one."""
    if len(queries) != 1:
        raise SigmaConversionError(
            f"{path.name}: expected 1 {target} query, got {len(queries)}"
        )
    return queries[0]


def _read_rule(path: Path) -> SigmaCollection:
    with path.open(encoding="utf-8") as handle:
        return SigmaCollection.from_yaml(handle.read())


def convert_duckdb(path: Path) -> str:
    """Convert a rule file to DuckDB SQL for a table named ``events``.

    Windows rules are compiled for an OTRF recording, Linux rules for Sigma field names.
    """
    linux = any(is_linux(rule.logsource) for rule in _read_rule(path).rules)
    pipeline = linux_pipeline() if linux else otrf_pipeline()
    return _single_query(path, "duckdb", compile_rule_file(path, DUCKDB_TABLE, pipeline))


def convert_splunk(path: Path) -> str:
    """Convert a rule file to SPL for Windows event logs with Sysmon field names."""
    backend = SplunkBackend(processing_pipeline=sysmon_pipeline() + splunk_windows_pipeline())
    return _single_query(path, "splunk", backend.convert(_read_rule(path)))


def convert_elastic(path: Path) -> str:
    """Convert a rule file to an Elastic Lucene query string with ECS field names."""
    backend = LuceneBackend(processing_pipeline=sysmon_pipeline() + ecs_windows())
    return _single_query(path, "elastic", backend.convert(_read_rule(path)))


TARGETS: tuple[Target, ...] = (
    Target("duckdb", "duckdb", ".sql", convert_duckdb),
    Target("splunk", "splunk", ".spl", convert_splunk),
    Target("elastic", "elastic", ".lucene", convert_elastic),
)


def build_rules(rules_dir: Path, out_dir: Path) -> list[Path]:
    """Write every target's query for every rule in ``rules_dir`` and return the paths.

    Files of a target's extension that no longer belong to a rule are removed, so the output
    always mirrors ``rules_dir``. Raises ``NoRulesFoundError`` when ``rules_dir`` holds no
    ``*.yml`` files, before anything is written or removed.
    """
    rule_paths = sorted(rules_dir.glob("*.yml"))
    if not rule_paths:
        # With zero rules every existing output would count as stale, so a mistyped
        # --rules-dir would wipe the output directory (including tests/golden/).
        raise NoRulesFoundError(f"No rule files (*.yml) found in {rules_dir}")
    outputs = {
        out_dir / target.subdir / f"{path.stem}{target.extension}": target.convert(path)
        for target in TARGETS
        for path in rule_paths
    }

    written: list[Path] = []
    for output_path, query in outputs.items():
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(query + "\n", encoding="utf-8")
        written.append(output_path)

    for target in TARGETS:
        target_dir = out_dir / target.subdir
        for stale in sorted(target_dir.glob(f"*{target.extension}")):
            if stale not in outputs:
                logger.info("Removing stale output %s", stale)
                stale.unlink()
    return written
