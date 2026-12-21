# Detection Engineering Portfolio

[![CI](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml)

Goal: public, reproducible detection engineering projects. Detections are written as code and tested against attack and benign data, and every AI step is checked by tests and measured for accuracy and cost.

Rule for everything here: use public or synthetic data only. Do not reuse employer detections, data, or internal tooling.

About the name: the repo is called `ai-detection-engineering` after the planned AI detection-authoring pipeline (project 08). That pipeline is not built yet. Today project 01 is a working detection-as-code pipeline with no AI step, and project 02 is a scaffold with a tested budget guard.

## Projects

| # | Project | Status | Goal |
|---|---|---|---|
| 01 | [Detection-as-code on DuckDB](01-detection-as-code/README.md) | M7 done: a merge to `main` that changes compiled queries or rule metadata publishes a `dac-vX.Y.Z` GitHub Release with SHA-256 checksums and build provenance (pull requests build the same bundle as a dry run); rules have `experimental`/`test`/`stable` statuses with a promotion script (7 clean nightly runs); a nightly replay opens an issue on drift or failure; [runbook](01-detection-as-code/RUNBOOK.md). M8 (AI review) waits on project 03, and M10 (write-up) is left. M9 done: [ATT&CK coverage matrix](01-detection-as-code/reports/attack_coverage.md) (table plus Navigator layer, tags checked against Enterprise ATT&CK 20.1): 24 techniques covered, 11 replay-tested and 13 unit-tested only, 0 untested. M6 CI gates in place, and a ruleset protects `main` (pull request required, the three CI checks, up to date with `main`, no force push, 0 approvals, so the human-approval box stays open); GitHub Actions CI validates the rules (own checks plus all 32 pySigma validators, ATT&CK tags against the pinned 20.1 bundle), diffs `python -m dac build` against the golden files, runs the full test suite with all 14 OTRF recordings downloaded and hash-checked (the run fails if any test skips), fails any rule over its false-positive budget on either benign baseline or above its hits on `main`, and runs `pip-audit` and a gitleaks secret scan; Dependabot updates the pip requirements and the pinned Actions. M5 done: 16 rules, 12 replay-tested against 14 OTRF recordings and 4 unit-tested only; false positives measured on two benign baselines (OTRF non-attack events and a synthetic generator); noisiest rule (whoami) tuned from 559 to 67 hits on the synthetic baseline with replay counts unchanged; `python -m dac build` writes DuckDB SQL, Splunk SPL and Elastic Lucene for all 16 rules, checked by golden-file tests; 627 tests passing (293 skip without the downloaded recordings and ATT&CK bundle) | Version-controlled Sigma rules with unit, replay and false-positive tests, built for several query backends. |
| 02 | [Detection translation agent](02-detection-translation-agent/README.md) | Scaffolded, budget guard tested; no LLM calls yet | Translate detections from SPL and Athena-style SQL to DuckDB SQL, with measured accuracy and cost. |
| 03 | Detection review agent (CI subagent) | Planned, not started. See [docs/roadmap.md](docs/roadmap.md) | Reviews rule changes in the pipeline, with an eval of how well it catches flaws. |
| 04-07 | See [docs/roadmap.md](docs/roadmap.md) | Not started | Triage agent with evals, insider-threat analytics, detections for AI agents, AWS identity lab. |
| 08 | AI detection-authoring pipeline | Planned, not started. See [docs/roadmap.md](docs/roadmap.md#08-ai-detection-authoring-pipeline-planned-not-started) | Plain-text request in; specialized agents design, test and review a rule until it passes project 01's gates. |

Build 01 first. Project 02 reuses its test events and rules.

## Docs

- [docs/llm-setup.md](docs/llm-setup.md): Haiku setup, cost, budget cap, local-model option.
- [docs/data-sources.md](docs/data-sources.md): datasets and rule sources, with licensing notes.
- [docs/pipeline-design.md](docs/pipeline-design.md): CI/CD stages, security settings and the review subagent.
- [docs/roadmap.md](docs/roadmap.md): projects 03-08.

## LLM setup (projects 02 and later)

Project 01 needs no API key. The LLM projects need:

1. An Anthropic API key, with a hard monthly spend limit set in the console ($10). See `docs/llm-setup.md`.
2. A `.env` file copied from `02-detection-translation-agent/.env.example` and filled in, including the current Haiku model ID from Anthropic's models page.

## Virtual environment rule (applies to everything here)

**Do all work inside the project's own venv.** Each project keeps its dependencies separate so versions never collide.

- Activate before running anything: `cd <project> && source .venv/bin/activate`.
- Install packages only into the active project venv, never globally and never into another project's venv.
- Record dependencies in that project's `requirements.txt` with pinned versions, and run `pip-audit` after changing them.
- A new project gets its own new venv before any package is installed.

The same rule is in `.kiro/steering/project-rules.md`, so a session opened on this folder follows it automatically.

## Setup state

Both projects run on **Python 3.12.16** in their own `.venv`, with pinned `requirements.txt` and `pip-audit` clean (no known vulnerabilities).

```bash
cd 01-detection-as-code            # or 02-detection-translation-agent
source .venv/bin/activate
python -m pytest -q
```

### Rebuilding a venv

The projects need Python 3.12. If it is not installed, `uv` can download a standalone Python 3.12 into the user's data folder (`~/.local/share/uv/python`) with no system-wide install. Each `.venv` then points at that interpreter, so keep that folder.

To rebuild a venv (for example on a new machine), bootstrap `uv` in a throwaway venv and create the project venv with it:

```bash
python3 -m venv /tmp/uv-bootstrap && /tmp/uv-bootstrap/bin/pip install uv
cd <project>
/tmp/uv-bootstrap/bin/uv venv --python 3.12 --seed --clear .venv
source .venv/bin/activate && pip install -r requirements.txt
```

## Repository

Source: https://github.com/nguyenp70/ai-detection-engineering. `.gitignore` files exclude `.venv/`, `.env`, raw datasets, generated `build/` output and workflow scratch files (`.agents/`).
