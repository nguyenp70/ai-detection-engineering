"""The CI and nightly workflows keep their security settings and the documented job names.

Checks: actions pinned to full commit SHAs with a release-tag comment, no
``pull_request_target``, no stored secrets, read-only tokens except the release and issue jobs,
and the job names that the ruleset's required checks and the README refer to.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

PROJECT_DIR = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = PROJECT_DIR.parent / ".github" / "workflows"
WORKFLOW_FILES = ("ci.yml", "nightly.yml")
PINNED_USES = re.compile(r"^\s*(- )?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d")
CI_JOB_NAMES = {"Rules, build and tests", "Dependency audit", "Secret scan", "Release bundle", "Publish release"}
WRITE = "write"


def load(name: str) -> dict[str, Any]:
    with (WORKFLOWS_DIR / name).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    # PyYAML reads the bare key `on` as the boolean True.
    return workflow.get("on", workflow.get(True))


@pytest.mark.parametrize("name", WORKFLOW_FILES)
def test_actions_are_pinned_to_commit_shas(name: str) -> None:
    lines = [line for line in (WORKFLOWS_DIR / name).read_text(encoding="utf-8").splitlines()
             if re.match(r"^\s*(- )?uses:", line)]
    assert lines
    assert [line for line in lines if not PINNED_USES.match(line)] == []


@pytest.mark.parametrize("name", WORKFLOW_FILES)
def test_no_pull_request_target_and_no_stored_secrets(name: str) -> None:
    text = (WORKFLOWS_DIR / name).read_text(encoding="utf-8")
    assert "pull_request_target" not in text
    assert set(re.findall(r"secrets\.\w+", text)) <= {"secrets.GITHUB_TOKEN"}


def test_ci_permissions() -> None:
    workflow = load("ci.yml")
    jobs = workflow["jobs"]
    assert workflow["permissions"] == {"contents": "read"}
    assert jobs["release"]["permissions"] == {"contents": WRITE, "id-token": WRITE, "attestations": WRITE}
    assert jobs["secrets"]["permissions"] == {"contents": "read", "pull-requests": "read"}
    for job_id, job in jobs.items():
        if job_id != "release":
            assert WRITE not in (job.get("permissions") or {}).values(), job_id


def test_ci_release_runs_only_on_main_after_every_gate() -> None:
    release = load("ci.yml")["jobs"]["release"]
    assert set(release["needs"]) >= {"test", "audit", "secrets", "bundle"}
    for condition in ("github.event_name == 'push'", "refs/heads/main", "needs.bundle.outputs.publish == 'true'"):
        assert condition in release["if"]
    assert not any("actions/checkout" in step.get("uses", "") for step in release["steps"])


def test_ci_bundle_dry_run_uploads_the_artifact() -> None:
    workflow = load("ci.yml")
    assert set(triggers(workflow)) == {"push", "pull_request"}
    bundle = workflow["jobs"]["bundle"]
    assert "if" not in bundle
    uploads = [step for step in bundle["steps"] if "upload-artifact" in step.get("uses", "")]
    assert [step["with"]["name"] for step in uploads] == ["dac-release-bundle"]


def test_ci_job_names_match_the_documented_checks() -> None:
    assert {job["name"] for job in load("ci.yml")["jobs"].values()} == CI_JOB_NAMES


def test_nightly_triggers_and_permissions() -> None:
    workflow = load("nightly.yml")
    assert set(triggers(workflow)) == {"schedule", "workflow_dispatch"}
    assert workflow["permissions"] == {}
    jobs = workflow["jobs"]
    assert set(jobs) == {"replay", "report"}
    assert jobs["replay"]["permissions"] == {"contents": "read"}
    assert jobs["report"]["permissions"] == {"issues": WRITE}


def test_nightly_uses_no_cache() -> None:
    steps = load("nightly.yml")["jobs"]["replay"]["steps"]
    assert not any("actions/cache" in step.get("uses", "") for step in steps)
    setup = [step for step in steps if "actions/setup-python" in step.get("uses", "")]
    assert setup and all("cache" not in step.get("with", {}) for step in setup)
