# Detection Engineering Portfolio: project rules

This folder is a set of portfolio projects. Each numbered subfolder (`01-...`, `02-...`) is its own project.

## Virtual environments (required)

- Do all work inside the project's own virtual environment: `<project>/.venv`, Python 3.12.
- Before running any code, tests or `pip`, `cd` into the project folder and run `source .venv/bin/activate`.
- Install packages only into that project's venv. Never install globally, with the system Python, or into another project's venv.
- Never share a venv between projects. A new project gets a new venv, created before any package is installed.
- Record every dependency in that project's `requirements.txt` with a pinned version (for example `duckdb==1.4.5`). Update it in the same change that adds or upgrades a package.
- After changing dependencies, run `pip-audit` in that venv and fix flagged packages.
- `.venv/` must stay in each project's `.gitignore`.
- If a project has no venv, create one first and tell the user.

Create a new venv with `uv venv --python 3.12 --seed .venv` (see the root README for installing `uv`), or `python3.12 -m venv .venv` if Python 3.12 is installed.

## Data and secrets

- Use public or synthetic data only. Never use employer detections, data, thresholds or internal tool names.
- Never commit secrets or keys. Requests to the detection pipeline and entries in project 02's `rulebook.md` must contain only public rules and synthetic events.
- Raw datasets go in each project's `data/` folder, which git ignores.

## LLM work

- Agent 1 (spec): `claude-haiku-5.5`.
- Agents 2 (overlap) and 3 (author): `claude-sonnet-5.5`.
- Agent 4 (validator): `claude-opus-5.5`.

LLM work runs through Kiro workflows with the per-agent models above; requests and the rulebook must contain only public or synthetic content.

## Working style

- Keep responses short. Ask before deleting or overwriting files.
- Verify code runs (tests pass) before calling work done.
- Follow the milestones in each project's README. Tick checkboxes as work completes.
