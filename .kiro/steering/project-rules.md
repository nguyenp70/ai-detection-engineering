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
- Keep secrets in `.env` (gitignored). Never commit keys. Prompts sent to the API must contain only public rules and synthetic events.
- Raw datasets go in each project's `data/` folder, which git ignores.

## Cost

- LLM calls use Claude Haiku. Every run goes through `BudgetGuard` in project 02. Keep the console spend limit at $10 per month.

## Working style

- Keep responses short. Ask before deleting or overwriting files.
- Verify code runs (tests pass) before calling work done.
- Follow the milestones in each project's README. Tick checkboxes as work completes.
