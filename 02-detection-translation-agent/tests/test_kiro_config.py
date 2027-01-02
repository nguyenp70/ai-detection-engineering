"""Offline lint of the pipeline's Kiro files: the four recipes, the four custom agents and .gitignore.

The models list only the fields documented on kiro.dev (workflows/authoring and
custom-agents/configuration-reference) that this project uses, with extra="forbid", so a
misspelled or invented field fails here instead of being ignored by Kiro. ``validate_workflow``
inside Kiro checks more, but it cannot run in CI and does not know custom agent names.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any, Literal

import pytest
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, model_validator

from translator.__main__ import build_parser
from translator.models import AGENTS, MODEL_PINS
from translator.paths import AGENTS_DOC_DIR, KIRO_AGENTS_DIR, KIRO_WORKFLOWS_DIR, REPO_DIR

RECIPE_SUFFIX = ".workflow.json"
# The instruction-file folder of each agent under 02-detection-translation-agent/agents/.
ROLE_DIRS = {"dac-spec": "spec", "dac-overlap": "overlap", "dac-author": "author", "dac-validate": "validator"}
INSTRUCTION_FILES = ("ROLE.md", "OUTPUT.md", "GUARDRAILS.md")
STEERING_FILE = REPO_DIR / ".kiro" / "steering" / "detection-pipeline.md"
INPUTS = {"run_dir"}
RUN_DIR_PREFIX = "{{run_dir}}/"
MAX_STATIC_STEPS = 8  # this project's limit per recipe (decision D12)
MAX_NODES = 50  # Kiro: at most 50 step nodes per recipe
MAX_DEPTH = 8  # Kiro: nesting depth at most 8
MAX_LOOP_ITERATIONS = 2
# Kiro IDE limits for an agent's file:// resources.
MAX_RESOURCE_FILES = 32
MAX_RESOURCE_FILE_CHARS = 50_000
MAX_RESOURCE_TOTAL_CHARS = 100_000
# Tool selectors and permission capability names as listed on
# kiro.dev/docs/custom-agents/configuration-reference (tools: read, write, shell, web, @builtin, *;
# capability: the list below). Kiro itself confirms them only when it loads the agent.
ALLOWED_TOOLS = {"read", "write", "shell"}
CAPABILITIES = (
    "fs_read", "fs_write", "shell", "web_fetch", "web_search", "mcp", "subagent", "skill", "power",
    "context", "diagnostics", "sandbox_network", "all", "builtin", "filesystem",
)
TEMPLATE = re.compile(r"\{\{\s*([^}]*?)\s*\}\}")
SUBCOMMAND = re.compile(r"\btranslator ([a-z][a-z-]*)")
UNSUPPORTED_JSON_PATH = ("[", "]", "*", "..")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- recipe format (kiro.dev/docs/workflows/authoring) ----------------------------------------


class FileCheck(Strict):
    path: StrictStr
    jsonPath: StrictStr
    value: Any


class StopCondition(Strict):
    containsText: StrictStr | None = None
    completionSignal: Literal["success", "need_input", "error"] | None = None
    fileCheck: FileCheck | None = None

    @model_validator(mode="after")
    def _one_condition(self) -> StopCondition:
        if self.containsText is None and self.completionSignal is None and self.fileCheck is None:
            raise ValueError("a stop condition needs containsText, completionSignal or fileCheck")
        return self


class Step(Strict):
    type: Literal["step"]
    id: StrictStr
    agent: StrictStr
    prompt: StrictStr
    artifacts: dict[StrictStr, StrictStr] | None = None
    captureOutput: StrictBool | None = None
    completion: StopCondition | None = None
    modelId: StrictStr | None = None
    effortLevel: StrictStr | None = None


class Repeat(Strict):
    type: Literal["repeat"]
    id: StrictStr
    steps: list[Node] = Field(min_length=1)
    maxIterations: Annotated[StrictInt, Field(gt=0)]
    onMaxIterations: Literal["abort", "continue", "pause"]
    stopCondition: StopCondition | None = None
    stopWhen: StrictStr | None = None

    @model_validator(mode="after")
    def _one_stop_form(self) -> Repeat:
        if self.stopCondition is not None and self.stopWhen is not None:
            raise ValueError("set stopCondition or stopWhen, not both")
        return self


Node = Annotated[Step | Repeat, Field(discriminator="type")]
Repeat.model_rebuild()


class Recipe(Strict):
    name: StrictStr
    description: StrictStr | None = None
    inputs: dict[StrictStr, StrictStr] = {}
    modelId: StrictStr | None = None
    effortLevel: StrictStr | None = None
    steps: list[Node] = Field(min_length=1)


# --- agent format (kiro.dev/docs/custom-agents/configuration-reference) -----------------------


class PermissionRule(Strict):
    capability: Literal[CAPABILITIES]  # type: ignore[valid-type]
    match: list[StrictStr] = Field(min_length=1)
    effect: Literal["allow", "ask", "deny"]
    exclude: list[StrictStr] | None = None


class Permissions(Strict):
    rules: list[PermissionRule]


class Agent(Strict):
    name: StrictStr
    description: StrictStr
    prompt: StrictStr
    model: StrictStr
    tools: list[StrictStr]
    includeMcpJson: StrictBool
    includePowers: StrictBool
    resources: list[StrictStr]
    permissions: Permissions


# --- helpers ----------------------------------------------------------------------------------


def _recipe_files() -> list[Path]:
    return sorted(KIRO_WORKFLOWS_DIR.glob("dac-*.workflow.*"))


def _agent_files() -> list[Path]:
    return sorted(KIRO_AGENTS_DIR.glob("dac-*.*"))


def _recipe_path(name: str) -> Path:
    return KIRO_WORKFLOWS_DIR / f"{name}{RECIPE_SUFFIX}"


def load_recipe(name: str) -> Recipe:
    return Recipe.model_validate_json(_recipe_path(name).read_text(encoding="utf-8"))


def load_agent(name: str) -> Agent:
    return Agent.model_validate_json((KIRO_AGENTS_DIR / f"{name}.json").read_text(encoding="utf-8"))


def walk(nodes: list[Step | Repeat], depth: int = 1) -> Iterator[tuple[Step | Repeat, int]]:
    """Every node of a recipe tree with its depth (top-level nodes are depth 1)."""
    for node in nodes:
        yield node, depth
        if isinstance(node, Repeat):
            yield from walk(node.steps, depth + 1)


def steps_of(recipe: Recipe) -> list[Step]:
    return [node for node, _ in walk(recipe.steps) if isinstance(node, Step)]


def file_checks(recipe: Recipe) -> list[FileCheck]:
    conditions = [node.completion if isinstance(node, Step) else node.stopCondition for node, _ in walk(recipe.steps)]
    return [condition.fileCheck for condition in conditions if condition is not None and condition.fileCheck is not None]


def templated_strings(recipe: Recipe) -> list[str]:
    """Every string Kiro expands templates in: prompts, artifact paths and fileCheck paths."""
    strings = []
    for step in steps_of(recipe):
        strings.append(step.prompt)
        strings += list((step.artifacts or {}).values())
    strings += [check.path for check in file_checks(recipe)]
    return strings


def subcommands() -> set[str]:
    parser = build_parser()
    actions = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]
    return set(actions[0].choices)


def resource_path(uri: str) -> Path:
    assert uri.startswith("file://"), uri
    return REPO_DIR / uri.removeprefix("file://")


recipes = pytest.mark.parametrize("name", AGENTS)


# --- recipes ----------------------------------------------------------------------------------


def test_exactly_the_four_recipes_and_agents_exist() -> None:
    assert [path.name for path in _recipe_files()] == sorted(f"{name}{RECIPE_SUFFIX}" for name in AGENTS)
    assert [path.name for path in _agent_files()] == sorted(f"{name}.json" for name in AGENTS)


@recipes
def test_recipe_fields_are_documented(name: str) -> None:
    load_recipe(name)


@recipes
def test_recipe_name_is_the_file_stem(name: str) -> None:
    assert load_recipe(name).name == name


@recipes
def test_recipe_pins_the_agent_model_and_no_effort(name: str) -> None:
    recipe = load_recipe(name)
    assert recipe.modelId == MODEL_PINS[name] == load_agent(name).model
    assert recipe.effortLevel is None
    for step in steps_of(recipe):
        assert step.modelId in (None, MODEL_PINS[name]), step.id
        assert step.effortLevel is None, step.id


@recipes
def test_node_ids_are_unique(name: str) -> None:
    ids = [node.id for node, _ in walk(load_recipe(name).steps)]
    assert len(ids) == len(set(ids)), ids


@recipes
def test_recipe_size_and_depth(name: str) -> None:
    recipe = load_recipe(name)
    nodes = list(walk(recipe.steps))
    assert len(steps_of(recipe)) <= MAX_STATIC_STEPS
    assert len(nodes) <= MAX_NODES
    assert max(depth for _, depth in nodes) <= MAX_DEPTH


@recipes
def test_every_loop_is_capped(name: str) -> None:
    for node, _ in walk(load_recipe(name).steps):
        if isinstance(node, Repeat):
            assert node.maxIterations <= MAX_LOOP_ITERATIONS, node.id
            assert node.stopCondition is not None or node.stopWhen is not None, node.id


def test_the_validate_loop_stops_on_the_harness_status() -> None:
    loops = [node for node, _ in walk(load_recipe("dac-validate").steps) if isinstance(node, Repeat)]
    assert len(loops) == 1
    loop = loops[0]
    assert (loop.id, loop.maxIterations, loop.onMaxIterations) == ("validate-loop", 2, "continue")
    assert loop.stopCondition is not None and loop.stopCondition.fileCheck is not None
    check = loop.stopCondition.fileCheck
    assert (check.path, check.jsonPath, check.value) == ("{{run_dir}}/04-validate/status.json", "passed", True)


def test_the_decide_step_completes_on_the_recorded_decision() -> None:
    decide = next(step for step in steps_of(load_recipe("dac-overlap")) if step.id == "decide")
    assert decide.completion is not None and decide.completion.fileCheck is not None
    check = decide.completion.fileCheck
    assert (check.path, check.jsonPath, check.value) == ("{{run_dir}}/02-overlap/decision.json", "recorded", True)


@recipes
def test_every_step_runs_on_the_recipe_agent(name: str) -> None:
    for step in steps_of(load_recipe(name)):
        assert step.agent == name, step.id


@recipes
def test_inputs_and_bare_templates(name: str) -> None:
    recipe = load_recipe(name)
    assert set(recipe.inputs) == INPUTS
    bare = {ref for text in templated_strings(recipe) for ref in TEMPLATE.findall(text) if "." not in ref}
    assert bare <= set(recipe.inputs), bare - set(recipe.inputs)


@recipes
def test_previous_output_is_not_used_first_in_a_container(name: str) -> None:
    containers = [load_recipe(name).steps] + [node.steps for node, _ in walk(load_recipe(name).steps) if isinstance(node, Repeat)]
    for nodes in containers:
        first = nodes[0]
        if isinstance(first, Step):
            assert "previous.output" not in "".join(TEMPLATE.findall(first.prompt)), first.id


@recipes
def test_file_checks_use_supported_json_paths(name: str) -> None:
    for check in file_checks(load_recipe(name)):
        assert not any(token in check.jsonPath for token in UNSUPPORTED_JSON_PATH), check.jsonPath
        assert check.jsonPath.count("$") <= 1 and "$" not in check.jsonPath[1:], check.jsonPath


@recipes
def test_artifact_and_file_check_paths_are_in_the_run_folder(name: str) -> None:
    recipe = load_recipe(name)
    paths = [path for step in steps_of(recipe) for path in (step.artifacts or {}).values()]
    paths += [check.path for check in file_checks(recipe)]
    assert paths
    for path in paths:
        assert path.startswith(RUN_DIR_PREFIX) and ".." not in path, path


@recipes
def test_every_step_records_itself(name: str) -> None:
    for step in steps_of(load_recipe(name)):
        expected = f'translator record-step "{{{{run_dir}}}}" --workflow {name} --step {step.id}`'
        assert expected in step.prompt, step.id


@recipes
def test_prompts_use_real_subcommands(name: str) -> None:
    known = subcommands()
    used = {command for step in steps_of(load_recipe(name)) for command in SUBCOMMAND.findall(step.prompt)}
    assert used and used <= known, used - known


def test_instruction_files_and_steering_use_real_subcommands() -> None:
    known = subcommands()
    files = [AGENTS_DOC_DIR / role / name for role in ROLE_DIRS.values() for name in INSTRUCTION_FILES] + [STEERING_FILE]
    for path in files:
        used = set(SUBCOMMAND.findall(path.read_text(encoding="utf-8")))
        assert used <= known, f"{path.name}: {sorted(used - known)}"


# --- agents -----------------------------------------------------------------------------------


@recipes
def test_agent_fields_are_documented(name: str) -> None:
    agent = load_agent(name)
    assert agent.name == name
    assert agent.model == MODEL_PINS[name]


@recipes
def test_agent_has_no_web_or_mcp_tools(name: str) -> None:
    agent = load_agent(name)
    assert set(agent.tools) <= ALLOWED_TOOLS, agent.tools
    assert agent.includeMcpJson is False
    assert agent.includePowers is False


@recipes
def test_agent_resources_exist_and_fit_the_ide_limits(name: str) -> None:
    paths = [resource_path(uri) for uri in load_agent(name).resources]
    assert len(paths) <= MAX_RESOURCE_FILES
    sizes = {}
    for path in paths:
        assert not any(char in str(path) for char in "*?["), path
        assert path.is_file(), path
        sizes[path.name] = len(path.read_text(encoding="utf-8"))
        assert sizes[path.name] <= MAX_RESOURCE_FILE_CHARS, path
    assert sum(sizes.values()) <= MAX_RESOURCE_TOTAL_CHARS, sizes


@recipes
def test_agent_loads_its_instruction_files_and_the_project_rules(name: str) -> None:
    resources = set(load_agent(name).resources)
    role_dir = f"file://02-detection-translation-agent/agents/{ROLE_DIRS[name]}/"
    assert {role_dir + file for file in INSTRUCTION_FILES} <= resources
    assert "file://.kiro/steering/project-rules.md" in resources


@recipes
def test_agent_permission_rules_are_documented(name: str) -> None:
    # The Literal types already restrict capability and effect; this pins the rules that matter.
    rules = load_agent(name).permissions.rules
    denied = {(rule.capability, pattern) for rule in rules if rule.effect == "deny" for pattern in rule.match}
    assert {("shell", "git *"), ("fs_write", ".kiro/**"), ("fs_write", "01-detection-as-code/**")} <= denied
    assert not any(rule.effect == "allow" and pattern.startswith("git") for rule in rules for pattern in rule.match)
    # Project 02's code, tests, template and rulebook are read-only for agents; only runs/ is writable.
    project02 = [rule for rule in rules if rule.effect == "deny" and "02-detection-translation-agent/**" in rule.match]
    assert [(rule.capability, rule.exclude) for rule in project02] == [("fs_write", ["02-detection-translation-agent/runs/**"])]


# --- .gitignore -------------------------------------------------------------------------------


def _ignored(path: str) -> bool:
    # --no-index tests the ignore rules themselves, whether or not the file is tracked yet.
    result = subprocess.run(
        ["git", "-C", str(REPO_DIR), "check-ignore", "--no-index", "-q", path], capture_output=True, check=False
    )
    assert result.returncode in (0, 1), result.stderr
    return result.returncode == 0


def test_gitignore_keeps_the_pipeline_files_and_hides_local_settings() -> None:
    tracked = [f".kiro/workflows/{name}{RECIPE_SUFFIX}" for name in AGENTS] + [f".kiro/agents/{name}.json" for name in AGENTS]
    assert [path for path in tracked + [".kiro/steering/detection-pipeline.md"] if _ignored(path)] == []
    for local in (".kiro/settings/mcp.json", ".kiro/workflows/other.workflow.json", ".kiro/agents/other.json"):
        assert _ignored(local), local
