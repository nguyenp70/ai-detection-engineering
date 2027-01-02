"""The run folder: one directory per pipeline run, holding every artifact the agents write.

Layout of ``runs/<YYYYMMDD-HHMMSS>-<slug>/``::

    request.md          the user's request, verbatim
    source_rule.txt     the rule to translate, when one was given
    run.json            RunMeta: inputs, recorded steps, frozen artifact hashes
    01-spec/ 02-overlap/ 03-author/ 04-validate/   one folder per agent

The frozen hashes are also kept in ``runs-ledger/<YYYYMMDD-HHMMSS>-<slug>.json``, outside the
folder the agents may write (see ``ledger_file``).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from pydantic import StringConstraints, TypeAdapter

from translator.paths import KIRO_WORKFLOWS_DIR, RUNS_DIR
from translator.schemas import SCHEMA_VERSION, SOURCE_LANGUAGES, RunMeta, StepRecord

logger = logging.getLogger(__name__)

REQUEST_FILE = "request.md"
SOURCE_RULE_FILE = "source_rule.txt"
RUN_FILE = "run.json"
STAGE_DIRS = ("01-spec", "02-overlap", "03-author", "04-validate")
SPEC_FILE = "01-spec/spec.json"
ATTACK_CHECK_FILE = "01-spec/attack_check.json"
OVERLAP_FILE = "02-overlap/overlap.json"
DECISION_FILE = "02-overlap/decision.json"
SHORTLIST_FILE = "02-overlap/shortlist.json"
EVENT_HITS_FILE = "02-overlap/event_hits.json"
SCAFFOLD_FILE = "03-author/scaffold.yml"
CANDIDATE_FILE = "03-author/candidate.yml"
NOTES_FILE = "03-author/notes.json"
# Copies of rulebook.md and templates/sigma_rule.md taken at scaffold time and frozen, so every
# later check of this run uses the rules the author started from.
RULEBOOK_SNAPSHOT_FILE = "03-author/rulebook.md"
TEMPLATE_SNAPSHOT_FILE = "03-author/sigma_rule.md"
VALIDATE_CANDIDATE_FILE = "04-validate/candidate.yml"
ADDED_EVENTS_FILE = "04-validate/added_events.yml"
FP_REASONS_FILE = "04-validate/fp_reasons.json"
STATUS_FILE = "04-validate/status.json"
APPLIED_FILE = "04-validate/applied.json"
REPORT_FILE = "04-validate/report.md"
WORKFLOW_SUFFIX = ".workflow.json"
LEDGER_SUFFIX = "-ledger"
LEDGER = TypeAdapter(dict[str, Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]])
INITIAL_STATUS = "initialized"
SLUG = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SLUG_MAX_LENGTH = 40
DEFAULT_SLUG = "run"
TIMESTAMP_FORMAT = "%Y%m%d-%H%M%S"


def write_json(path: Path, data: Any) -> None:
    """Write ``data`` as JSON with sorted keys, 2-space indent and a trailing newline."""
    path.write_text(json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def slugify(text: str) -> str:
    """Return a ``[a-z0-9-]`` slug of at most SLUG_MAX_LENGTH characters for ``text``."""
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    slug = slug[:SLUG_MAX_LENGTH].rstrip("-")
    return slug or DEFAULT_SLUG


def _utc_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    return now.astimezone(UTC)


def init_run(
    request_text: str | None = None,
    request_file: Path | None = None,
    rule_file: Path | None = None,
    rule_language: str | None = None,
    slug: str | None = None,
    runs_dir: Path = RUNS_DIR,
    now: datetime | None = None,
) -> Path:
    """Create a run folder and return its path.

    Give exactly one of ``request_text`` and ``request_file``. A rule to translate needs its
    language too. The folder name is the UTC time plus a slug (``[a-z0-9-]``, derived from the
    request when not given); an existing folder raises FileExistsError.
    """
    if (request_text is None) == (request_file is None):
        raise ValueError("give exactly one of request_text and request_file")
    if request_file is not None:
        request_text = Path(request_file).read_text(encoding="utf-8")
    if not request_text or not request_text.strip():
        raise ValueError("the request is empty")
    if (rule_file is None) != (rule_language is None):
        raise ValueError("a rule file needs a rule language, and a rule language needs a rule file")
    if rule_language is not None and rule_language not in SOURCE_LANGUAGES:
        raise ValueError(f"rule language must be one of {', '.join(SOURCE_LANGUAGES)}, got {rule_language!r}")
    if slug is None:
        slug = slugify(request_text)
    elif not SLUG.match(slug) or len(slug) > SLUG_MAX_LENGTH:
        raise ValueError(f"slug must be [a-z0-9-], at most {SLUG_MAX_LENGTH} characters, got {slug!r}")
    rule_text = Path(rule_file).read_text(encoding="utf-8") if rule_file is not None else None

    created = _utc_now(now)
    run_id = f"{created.strftime(TIMESTAMP_FORMAT)}-{slug}"
    run_dir = Path(runs_dir) / run_id
    run_dir.parent.mkdir(parents=True, exist_ok=True)
    run_dir.mkdir()  # raises FileExistsError: a run folder is never reused
    (run_dir / REQUEST_FILE).write_text(request_text, encoding="utf-8")
    if rule_text is not None:
        (run_dir / SOURCE_RULE_FILE).write_text(rule_text, encoding="utf-8")
    for stage in STAGE_DIRS:
        (run_dir / stage).mkdir()
    meta = RunMeta(
        schema_version=SCHEMA_VERSION,
        run_id=run_id,
        created=created.isoformat(timespec="seconds"),
        request_file=REQUEST_FILE,
        source_rule_file=SOURCE_RULE_FILE if rule_text is not None else None,
        source_language=rule_language,
        steps=[],
        frozen={},
        status=INITIAL_STATUS,
    )
    save_run(run_dir, meta)
    logger.info("Created run folder %s", run_dir)
    return run_dir


def load_run(run_dir: Path) -> RunMeta:
    """Read and validate ``run.json``."""
    return RunMeta.model_validate_json((Path(run_dir) / RUN_FILE).read_text(encoding="utf-8"))


def save_run(run_dir: Path, meta: RunMeta) -> None:
    """Write ``run.json``."""
    write_json(Path(run_dir) / RUN_FILE, meta.model_dump(mode="json"))


def _recipe_nodes(nodes: Iterable[Any]) -> Iterator[dict[str, Any]]:
    """Yield every node of a recipe's step tree, including those inside sequence/repeat/parallel."""
    for node in nodes:
        if isinstance(node, dict):
            yield node
            yield from _recipe_nodes(node.get("steps", []))


def record_step(run_dir: Path, workflow: str, step: str, workflows_dir: Path = KIRO_WORKFLOWS_DIR) -> StepRecord:
    """Append the step and the model its recipe pins to ``run.json``; return the record.

    Raises ValueError when the recipe has no step ``step`` or pins no model for it. A step's
    own ``modelId`` wins over the recipe's, as in Kiro's model resolution.
    """
    recipe_file = Path(workflows_dir) / f"{workflow}{WORKFLOW_SUFFIX}"
    recipe = json.loads(recipe_file.read_text(encoding="utf-8"))
    node = next((item for item in _recipe_nodes(recipe.get("steps", [])) if item.get("id") == step), None)
    if node is None:
        raise ValueError(f"{recipe_file.name} has no step {step!r}")
    model = node.get("modelId") or recipe.get("modelId")
    if not model:
        raise ValueError(f"{recipe_file.name} pins no modelId for step {step!r}")
    record = StepRecord(
        workflow=workflow,
        step=step,
        model=model,
        recorded_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    meta = load_run(run_dir)
    meta.steps.append(record)
    save_run(run_dir, meta)
    return record


def file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _relative(run_dir: Path, path: Path | str) -> str:
    """Return ``path`` relative to ``run_dir`` as a POSIX string; it must be inside the run."""
    path = Path(path)
    full = path if path.is_absolute() else Path(run_dir) / path
    return full.resolve().relative_to(Path(run_dir).resolve()).as_posix()


def ledger_file(run_dir: Path) -> Path:
    """The run's freeze ledger, ``<runs folder>-ledger/<run folder>.json``.

    run.json sits inside the run folder, which every agent may write, so an agent could edit a
    frozen file and rewrite its hash there. The ledger holds the same hashes one level up,
    outside ``runs/``, where the agents' fs_write rules deny every write.
    """
    run_dir = Path(run_dir).resolve()
    return run_dir.parent.with_name(run_dir.parent.name + LEDGER_SUFFIX) / f"{run_dir.name}.json"


def _read_ledger(run_dir: Path) -> dict[str, str] | None:
    """The ledger's hashes, or None when the run has no ledger (a copied run folder)."""
    path = ledger_file(run_dir)
    if not path.is_file():
        return None
    return dict(LEDGER.validate_json(path.read_text(encoding="utf-8")))


def freeze(run_dir: Path, paths: Iterable[Path | str]) -> dict[str, str]:
    """Record the SHA-256 of each artifact (relative to ``run_dir``) in run.json and the ledger.

    Later checks fail when a frozen artifact changes, so an agent cannot edit an earlier
    agent's output. Raises ValueError when an artifact is already frozen with another hash:
    freezing never replaces a recorded hash. Returns the hashes recorded by this call.
    """
    meta = load_run(run_dir)
    ledger = _read_ledger(run_dir) or {}
    recorded = {}
    for path in paths:
        name = _relative(run_dir, path)
        recorded[name] = file_sha256(Path(run_dir) / name)
        previous = ledger.get(name, meta.frozen.get(name))
        if previous is not None and previous != recorded[name]:
            raise ValueError(f"{name}: already frozen with another hash; a frozen artifact cannot be re-frozen")
    meta.frozen.update(recorded)
    ledger.update(recorded)
    path = ledger_file(run_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json(path, ledger)
    save_run(run_dir, meta)
    return recorded


def verify_frozen(run_dir: Path, require_ledger: bool = False) -> list[str]:
    """Return the frozen artifacts that are missing or whose hash changed, sorted.

    When the run has a ledger, it is the reference: an artifact is also reported when its
    run.json hash differs from the ledger or is missing from one of the two. A run without a
    ledger (a copy of a run folder, such as the committed example) is checked against run.json
    only, unless ``require_ledger``, which reports every artifact of such a run.
    """
    meta = load_run(run_dir)
    ledger = _read_ledger(run_dir)
    if ledger is None:
        if require_ledger:
            return sorted(meta.frozen)
        ledger = meta.frozen
    changed = []
    for name in sorted(set(ledger) | set(meta.frozen)):
        digest = ledger.get(name)
        path = Path(run_dir) / name
        if digest is None or meta.frozen.get(name) != digest or not path.is_file() or file_sha256(path) != digest:
            changed.append(name)
    return changed
