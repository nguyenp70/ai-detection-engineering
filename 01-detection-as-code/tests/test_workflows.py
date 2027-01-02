"""The CI, nightly and secret scan workflows keep their security settings and job names.

Checks: actions pinned to full commit SHAs with a release-tag comment, no
``pull_request_target``, no stored secrets, no checkout that keeps credentials, read-only tokens
except the release and issue jobs, hash-checked installs, the pinned and checksum-verified
gitleaks download, and the job names that the ruleset's required checks and the README refer to.
Project 02's CI job ("Project 02 pipeline tests") is checked the same way and must stay out of
the required checks and the release job's needs.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

PROJECT_DIR = Path(__file__).resolve().parents[1]
GITHUB_DIR = PROJECT_DIR.parent / ".github"
WORKFLOWS_DIR = GITHUB_DIR / "workflows"
WORKFLOW_FILES = ("ci.yml", "nightly.yml", "secret-scan.yml")
GITLEAKS_VERSION = "8.30.1"
PINNED_USES = re.compile(r"^\s*(- )?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d")
# The status checks the protect-main ruleset requires (README, "Required checks").
REQUIRED_CHECKS = {"Rules, build and tests", "Dependency audit", "Secret scan", "Release bundle"}
CI_JOB_NAMES = REQUIRED_CHECKS | {"Publish release", "Project 02 pipeline tests"}
PROJECT_02_JOB = "pipeline"
# Editable installs of a project after its lock: each job installs its own project, and only
# project 02's job also installs project 01 (decision D6).
PROJECT_INSTALL_SUFFIX = "--no-deps --no-build-isolation -e ."
PROJECT_01_FROM_02_SUFFIX = "--no-deps --no-build-isolation -e ../01-detection-as-code"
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
    for job_id, job in jobs.items():
        if job_id != "release":
            assert WRITE not in (job.get("permissions") or {}).values(), job_id


@pytest.mark.parametrize("name", WORKFLOW_FILES)
def test_checkouts_do_not_keep_credentials(name: str) -> None:
    steps = [step for job in load(name)["jobs"].values() for step in job.get("steps", [])
             if "actions/checkout" in step.get("uses", "")]
    assert steps
    assert all(step["with"]["persist-credentials"] is False for step in steps)


def install_commands(name: str) -> list[tuple[str, str]]:
    """(job id, command) for every `pip install` line of the workflow."""
    return [(job_id, line.strip()) for job_id, job in load(name)["jobs"].items() for step in job.get("steps", [])
            for line in step.get("run", "").splitlines() if "pip install" in line]


@pytest.mark.parametrize("name", ("ci.yml", "nightly.yml"))
def test_requirements_are_installed_with_hash_checking(name: str) -> None:
    commands = install_commands(name)
    locked = [command for _, command in commands if "-r requirements.txt" in command]
    assert locked and all("--require-hashes" in command for command in locked)
    project = [(job_id, command) for job_id, command in commands if "-r requirements.txt" not in command]
    for job_id, command in project:
        allowed = (PROJECT_INSTALL_SUFFIX, PROJECT_01_FROM_02_SUFFIX) if job_id == PROJECT_02_JOB else (PROJECT_INSTALL_SUFFIX,)
        assert command.endswith(allowed), (job_id, command)


def test_ci_secret_scan_uses_the_verified_gitleaks_release() -> None:
    secrets = load("ci.yml")["jobs"]["secrets"]
    assert "permissions" not in secrets
    assert not any("gitleaks-action" in step.get("uses", "") for step in secrets["steps"])
    checkout = secrets["steps"][0]
    assert "actions/checkout" in checkout["uses"] and checkout["with"]["fetch-depth"] == 0
    runs = [step.get("run") for step in secrets["steps"][1:]]
    assert runs == ["bash .github/scripts/install-gitleaks.sh", "bash .github/scripts/gitleaks-scan.sh"]


def test_gitleaks_install_pins_the_version_and_checks_both_checksums() -> None:
    script = (GITHUB_DIR / "scripts" / "install-gitleaks.sh").read_text(encoding="utf-8")
    assert f'GITLEAKS_VERSION="{GITLEAKS_VERSION}"' in script
    assert re.search(r'^GITLEAKS_SHA256="[0-9a-f]{64}"$', script, re.M)
    assert "--proto '=https'" in script
    assert 'grep -qxF "$GITLEAKS_SHA256  $tarball" "$checksums"' in script
    assert "sha256sum --check --strict" in script


def test_gitleaks_scan_covers_merges_and_has_no_first_parent_walk() -> None:
    script = (GITHUB_DIR / "scripts" / "gitleaks-scan.sh").read_text(encoding="utf-8")
    assert "--diff-merges=first-parent" in script
    assert "--no-merges" not in script
    assert "--first-parent " not in script


def test_secret_scan_workflow_triggers_and_permissions() -> None:
    workflow = load("secret-scan.yml")
    assert set(triggers(workflow)) == {"schedule", "workflow_dispatch"}
    assert workflow["permissions"] == {}
    jobs = workflow["jobs"]
    assert set(jobs) == {"scan", "report"}
    assert jobs["scan"]["permissions"] == {"contents": "read"}
    assert jobs["report"]["permissions"] == {"issues": WRITE}
    assert "refs/heads/main" in jobs["report"]["if"]
    assert not any("uses" in step for step in jobs["report"]["steps"])
    runs = [step.get("run", "") for step in jobs["scan"]["steps"]]
    assert "bash .github/scripts/gitleaks-scan.sh" in runs
    assert any("+refs/pull/*/head" in run for run in runs)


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


def test_project_02_job_is_not_a_required_check() -> None:
    jobs = load("ci.yml")["jobs"]
    job = jobs[PROJECT_02_JOB]
    assert job["name"] == "Project 02 pipeline tests"
    assert job["name"] not in REQUIRED_CHECKS
    assert PROJECT_02_JOB not in jobs["release"]["needs"]
    assert WRITE not in (job.get("permissions") or {}).values()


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
