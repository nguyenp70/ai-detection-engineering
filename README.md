# Detection Engineering Portfolio

[![CI](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml)

Goal: public, reproducible detection engineering projects. Detections are written as code and tested against attack and benign data, and every AI step is checked by tests and measured for accuracy.

Rule for everything here: use public or synthetic data only. Do not reuse employer detections, data, or internal tooling.

About the name: the repo is called `ai-detection-engineering` after the AI detection-authoring pipeline, which is now project 02. Its code tools, schemas, Kiro workflow recipes and agents exist and pass offline tests; it counts as built only after the post-merge smoke test runs the four workflows in Kiro. Project 01 is a working detection-as-code pipeline with no AI step.

## Projects

| # | Project | Status | Goal |
|---|---|---|---|
| 01 | [Detection-as-code on DuckDB](01-detection-as-code/README.md) | M0-M7, M9 and M10 done. The ruleset on `main` requires a pull request, the four CI checks (`Rules, build and tests`, `Dependency audit`, `Secret scan`, `Release bundle`) and an up-to-date branch, with 0 required approvals, because GitHub does not let a single maintainer approve their own pull request; the human step is the maintainer's merge. 16 Sigma rules, all promoted to `test` after 8 clean scheduled nightly runs (none `stable` yet), tag 24 Enterprise ATT&CK 20.1 techniques: 11 replay-tested, 13 unit-tested only, 0 untested ([coverage matrix](01-detection-as-code/reports/attack_coverage.md)). 11 rules fire on a public OTRF recording of their attack, 4 have no public recording, and the log-clear rule has only lab-housekeeping hits; all 224 replay hit-count checks (16 rules × 14 recordings) pass. False positives are measured on two benign baselines, OTRF non-attack events and a synthetic generator written for this project; the noisiest rule (whoami) was tuned from 559 to 67 hits on the synthetic baseline, with its replay hits unchanged. `python -m dac build` writes DuckDB SQL, Splunk SPL and Elastic Lucene, checked by golden files; only the SQL is executed. CI validates the rules, diffs the build with the golden files, runs the test suite with no skipped test, enforces per-rule false-positive budgets, and runs `pip-audit`, a gitleaks scan and a release dry run. A merge that changes the bundle publishes a `dac-vX.Y.Z` release with checksums and build provenance, and a nightly replay opens an issue on drift or failure ([runbook](01-detection-as-code/RUNBOOK.md)). 695 tests pass (293 skip without the downloaded recordings and ATT&CK bundle). Measured results and limitations: [write-up](01-detection-as-code/README.md#results) | Version-controlled Sigma rules with unit, replay and false-positive tests, built for several query backends. |
| 02 | [Detection authoring pipeline (four Kiro agents)](02-detection-translation-agent/README.md) | Code tools, schemas, recipes and agents done and tested offline; not yet run in Kiro (smoke test pending) | A plain-text request or an existing rule goes in; four Kiro agents write the spec and ATT&CK mapping, check overlap with project 01's rules, write a Sigma rule from the template and rulebook, and test and tighten it until it passes project 01's gates. |
| 03 | Detection review agent | Merged into project 02. See [docs/roadmap.md](docs/roadmap.md#03-merged-into-project-02) | - |
| 04-07 | See [docs/roadmap.md](docs/roadmap.md) | Not started | Triage agent with evals, insider-threat analytics, detections for AI agents, AWS identity lab. |
| 08 | AI detection-authoring pipeline | Merged into project 02. See [docs/roadmap.md](docs/roadmap.md#08-merged-into-project-02) | - |

Build 01 first. Project 02 reuses its rules, test events and gates.

## Docs
- [CHANGELOG.md](CHANGELOG.md): history of the whole repository by merge date, with links to each pull request and `dac-v*` release.

- [docs/llm-setup.md](docs/llm-setup.md): Kiro model selection for the four pipeline agents.
- [docs/data-sources.md](docs/data-sources.md): datasets and rule sources, with licensing notes.
- [docs/pipeline-design.md](docs/pipeline-design.md): CI/CD stages, security settings and how the authoring pipeline fits before a pull request.
- [docs/roadmap.md](docs/roadmap.md): projects 04-07.

## LLM work

No API key or `.env` file is needed. The LLM steps run as Kiro workflows, each pinned to its agent's model; see [docs/llm-setup.md](docs/llm-setup.md). [.kiro/steering/detection-pipeline.md](.kiro/steering/detection-pipeline.md) is the launch procedure. Requests and the rulebook must contain only public or synthetic content.

## Virtual environment rule (applies to everything here)

**Do all work inside the project's own venv.** Each project keeps its dependencies separate so versions never collide.

- Activate before running anything: `cd <project> && source .venv/bin/activate`.
- Install packages only into the active project venv, never globally and never into another project's venv.
- Record dependencies in that project's `requirements.txt` with pinned versions, and run `pip-audit` after changing them.
- A new project gets its own new venv before any package is installed.

The same rule is in `.kiro/steering/project-rules.md`, so a session opened on this folder follows it automatically.

## Setup state

Both projects run on **Python 3.12.16** in their own `.venv`, with hash-pinned `requirements.txt` and `pip-audit` clean (no known vulnerabilities). Project 02's venv also installs project 01 editable, so the pipeline calls project 01's code directly.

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
source .venv/bin/activate && pip install --require-hashes -r requirements.txt
```

Then install the project itself (and, for project 02, project 01) as the project README's "Run it" section shows.

## Repository

Source: https://github.com/nguyenp70/ai-detection-engineering. `.gitignore` files exclude `.venv/`, `.env`, raw datasets, generated `build/` output and workflow scratch files (`.agents/`).
