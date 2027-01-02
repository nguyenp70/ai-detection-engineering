"""Run folder layout, slugs, no reuse, step recording and frozen artifacts."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import FIXED_NOW, read_json
from translator.runs import (
    REQUEST_FILE,
    RUN_FILE,
    SOURCE_RULE_FILE,
    STAGE_DIRS,
    freeze,
    init_run,
    load_run,
    record_step,
    slugify,
    verify_frozen,
)


def test_init_run_layout(tmp_path: Path) -> None:
    rule = tmp_path / "rule.spl"
    rule.write_text("index=main sourcetype=sysmon rundll32", encoding="utf-8")
    run_dir = init_run(
        "Translate this rule", rule_file=rule, rule_language="spl", runs_dir=tmp_path / "runs", now=FIXED_NOW
    )
    assert run_dir == tmp_path / "runs" / "20261231-120000-translate-this-rule"
    assert sorted(path.name for path in run_dir.iterdir()) == sorted(
        [REQUEST_FILE, SOURCE_RULE_FILE, RUN_FILE, *STAGE_DIRS]
    )
    assert all(not any((run_dir / stage).iterdir()) for stage in STAGE_DIRS)
    assert (run_dir / REQUEST_FILE).read_text(encoding="utf-8") == "Translate this rule"
    assert (run_dir / SOURCE_RULE_FILE).read_text(encoding="utf-8") == rule.read_text(encoding="utf-8")
    meta = load_run(run_dir)
    assert meta.run_id == run_dir.name
    assert meta.created == "2026-12-31T12:00:00+00:00"
    assert (meta.source_rule_file, meta.source_language) == (SOURCE_RULE_FILE, "spl")
    assert meta.steps == [] and meta.frozen == {}
    text = (run_dir / RUN_FILE).read_text(encoding="utf-8")
    assert text.endswith("}\n") and text == json.dumps(read_json(run_dir / RUN_FILE), sort_keys=True, indent=2) + "\n"


def test_init_run_from_request_file(tmp_path: Path) -> None:
    request = tmp_path / "request.txt"
    request.write_text("Detect whoami /priv", encoding="utf-8")
    run_dir = init_run(request_file=request, runs_dir=tmp_path, now=FIXED_NOW)
    assert (run_dir / REQUEST_FILE).read_text(encoding="utf-8") == "Detect whoami /priv"
    assert load_run(run_dir).source_rule_file is None


@pytest.mark.parametrize(
    ("request_text", "slug"),
    [
        ("Detect rundll32.exe loading C:\\Users\\Public DLLs!", "detect-rundll32-exe-loading-c-users-publ"),
        ("***", "run"),
        ("UPPER  case", "upper-case"),
    ],
)
def test_slug_is_derived_from_the_request(request_text: str, slug: str) -> None:
    assert slugify(request_text) == slug
    assert len(slug) <= 40


@pytest.mark.parametrize("slug", ["Has-Upper", "under_score", "-leading", "a--b", "x" * 41, "../escape"])
def test_invalid_slug_is_refused(tmp_path: Path, slug: str) -> None:
    with pytest.raises(ValueError, match="slug"):
        init_run("request", slug=slug, runs_dir=tmp_path, now=FIXED_NOW)


def test_invalid_inputs_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        init_run(runs_dir=tmp_path)
    with pytest.raises(ValueError, match="empty"):
        init_run("   ", runs_dir=tmp_path)
    with pytest.raises(ValueError, match="rule language"):
        init_run("request", rule_file=tmp_path / "rule.txt", runs_dir=tmp_path)
    with pytest.raises(ValueError, match="rule language must be one of"):
        init_run("request", rule_file=tmp_path / "rule.txt", rule_language="yara", runs_dir=tmp_path)


def test_existing_run_folder_is_not_overwritten(tmp_path: Path) -> None:
    run_dir = init_run("same request", runs_dir=tmp_path, now=FIXED_NOW)
    (run_dir / REQUEST_FILE).write_text("edited", encoding="utf-8")
    with pytest.raises(FileExistsError):
        init_run("same request", runs_dir=tmp_path, now=FIXED_NOW)
    assert (run_dir / REQUEST_FILE).read_text(encoding="utf-8") == "edited"


def _write_recipe(workflows_dir: Path) -> None:
    workflows_dir.mkdir()
    recipe = {
        "name": "dac-spec",
        "modelId": "claude-haiku-5.5",
        "steps": [
            {"id": "intake", "agent": "dac-spec", "prompt": "..."},
            {"id": "loop", "type": "repeat", "steps": [
                {"id": "draft", "agent": "dac-spec", "prompt": "..."},
                {"id": "review", "agent": "dac-spec", "prompt": "...", "modelId": "claude-sonnet-5.6"},
            ]},
        ],
    }
    (workflows_dir / "dac-spec.workflow.json").write_text(json.dumps(recipe), encoding="utf-8")


def test_record_step_records_the_recipe_model(run_dir: Path, tmp_path: Path) -> None:
    workflows_dir = tmp_path / "workflows"
    _write_recipe(workflows_dir)
    record_step(run_dir, "dac-spec", "intake", workflows_dir=workflows_dir)
    record_step(run_dir, "dac-spec", "draft", workflows_dir=workflows_dir)
    record_step(run_dir, "dac-spec", "review", workflows_dir=workflows_dir)
    steps = load_run(run_dir).steps
    assert [(item.workflow, item.step, item.model) for item in steps] == [
        ("dac-spec", "intake", "claude-haiku-5.5"),
        ("dac-spec", "draft", "claude-haiku-5.5"),
        ("dac-spec", "review", "claude-sonnet-5.6"),
    ]
    assert all(item.recorded_at.endswith("+00:00") for item in steps)


def test_record_step_refuses_an_unknown_step_or_recipe(run_dir: Path, tmp_path: Path) -> None:
    workflows_dir = tmp_path / "workflows"
    _write_recipe(workflows_dir)
    with pytest.raises(ValueError, match="has no step 'publish'"):
        record_step(run_dir, "dac-spec", "publish", workflows_dir=workflows_dir)
    with pytest.raises(FileNotFoundError):
        record_step(run_dir, "dac-author", "intake", workflows_dir=workflows_dir)
    assert load_run(run_dir).steps == []


def test_freeze_and_verify_frozen(run_dir: Path) -> None:
    spec = run_dir / "01-spec" / "spec.json"
    spec.write_text("{}\n", encoding="utf-8")
    recorded = freeze(run_dir, [REQUEST_FILE, spec])
    assert sorted(recorded) == ["01-spec/spec.json", REQUEST_FILE]
    assert load_run(run_dir).frozen == recorded
    assert verify_frozen(run_dir) == []

    spec.write_text('{"edited": true}\n', encoding="utf-8")
    assert verify_frozen(run_dir) == ["01-spec/spec.json"]
    (run_dir / REQUEST_FILE).unlink()
    assert verify_frozen(run_dir) == ["01-spec/spec.json", REQUEST_FILE]


def test_freeze_refuses_a_path_outside_the_run(run_dir: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        freeze(run_dir, [outside])
