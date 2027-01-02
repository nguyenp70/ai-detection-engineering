# Project 02: Detection authoring pipeline

The folder keeps its old name, `02-detection-translation-agent`, because public links point at it.

## What it does

A user describes a detection in plain text, or hands over an existing rule (SPL, KQL, SQL, Sigma or other) to translate. Four Kiro agents, each in its own workflow, turn it into a Sigma rule in project 01's layout:

1. Agent 1 writes a spec: what is detected, the ATT&CK mapping, the device (Windows or Linux), severity, run schedule, expected alert volume, a long explanation, and attack and benign test events.
2. Agent 2 checks the spec against project 01's existing rules. When a rule already covers it, the agent explains why the new rule may not be needed and asks the user whether to build it anyway.
3. Agent 3 writes the rule from the master template (`templates/sigma_rule.md`) and applies the user's rulebook (`rulebook.md`).
4. Agent 4 runs project 01's gates on the rule, tightens the logic and adds test events, in at most 2 loops, and writes the passed rule into project 01.

Output is Sigma only. Project 01 builds the DuckDB SQL, Splunk SPL and Elastic Lucene from it. Code, not the agents, checks every artifact between workflows, so the agent proposes and tests decide.

## The four agents

| Agent | Recipe | Custom agent | Model ID | Reads | Writes |
|---|---|---|---|---|---|
| 1 Spec | `dac-spec` | `dac-spec` | `claude-haiku-5.5` | `request.md`, optional `source_rule.txt` | `01-spec/spec.json`, `01-spec/attack_check.json` |
| 2 Overlap | `dac-overlap` | `dac-overlap` | `claude-sonnet-5.6` | `01-spec/`, project 01's rules | `02-overlap/shortlist.json`, `event_hits.json`, `overlap.json`, `decision.json` |
| 3 Author | `dac-author` | `dac-author` | `claude-sonnet-5.6` | `01-spec/`, `02-overlap/decision.json`, template, rulebook | `03-author/scaffold.yml`, `candidate.yml`, `notes.json`, frozen copies `sigma_rule.md` and `rulebook.md` |
| 4 Validator | `dac-validate` | `dac-validate` | `claude-opus-5.5` | `01-spec/` to `03-author/` | `04-validate/` (candidate, added events, reasons, attempts, status, report), then project 01 files |

Recipes are in `../.kiro/workflows/dac-<agent>.workflow.json` and custom agents in `../.kiro/agents/dac-<agent>.json`. Each recipe splits its agent's job into steps (for example agent 3: gate, metadata, logic, rulebook, notes, self-check). Each agent has three instruction files in `agents/<role>/`: `ROLE.md` (the job), `OUTPUT.md` (the artifacts, with examples) and `GUARDRAILS.md` (what it must not do). Model choice and lifecycle status: [docs/llm-setup.md](../docs/llm-setup.md).

## Run folder and the gate between workflows

`python -m translator init-run` creates `runs/<timestamp>-<slug>/`:

```
request.md          the request (and source_rule.txt for a rule to translate)
run.json            run id, workflow steps and their models, frozen artifact hashes
01-spec/            agent 1
02-overlap/         agent 2
03-author/          agent 3
04-validate/        agent 4: candidate.yml, added_events.yml, fp_reasons.json,
                    attempt-N/, status.json, applied.json, report.md
```

Each workflow starts with a gate step that runs `translator check` on the previous stage, and ends by checking and freezing its own artifacts: their SHA-256 hashes go into `run.json` and into the run's freeze ledger, `runs-ledger/<run id>.json`, and a later change to a frozen file fails every later check. The artifacts are pydantic models that reject unknown fields. `runs/` is gitignored except the synthetic example `runs/example-rundll32-user-writable/`.

## Code tools

Run from the workspace root as `02-detection-translation-agent/.venv/bin/python -m translator <command>`:

| Command | Does |
|---|---|
| `init-run` | create a run folder from `--request`/`--request-file`, optionally `--rule-file` and `--rule-language` |
| `record-step` | record a workflow step and its pinned model in `run.json` |
| `check request\|spec\|overlap\|decision\|candidate RUN_DIR` | validate a stage's artifacts (`--freeze` to freeze them after a pass) |
| `attack-validate` | check the spec's ATT&CK mapping against project 01's pinned ATT&CK 20.1 bundle |
| `shortlist`, `run-events` | rank project 01 rules that may overlap; run the rules of the spec's log source on its events |
| `decide` | record the proceed decision and the user's answer verbatim |
| `scaffold` | write the rule's code-owned blocks (id, status, author, date, tags, log source, level, operational metadata) |
| `prepare-validate`, `harness` | start `04-validate/`; run project 01's gates on the candidate in a temporary repository copy |
| `apply`, `report` | write a passed candidate into project 01 (no git); write `04-validate/report.md` |
| `dry-run` | run every code gate offline on synthetic fixtures, with no agent |

The harness gates are `template`, `compile`, `unit`, `rulebook`, `replay`, `fp_baseline_a`, `fp_baseline_b`, `golden_build`, `coverage`, `fp_gate` and `project01_suite`. It allows at most 4 attempts.

## Decisions

- **Reuse of project 01.** Project 02's venv installs project 01 editable, with the shared pins checked by `tests/test_requirements_lock.py`. The harness runs project 01's own tests on a temporary copy; `apply` changes project 01 only after every gate passes.
- **Metadata in the `operational` field.** Run schedule and expected alert volume are a custom top-level Sigma key, `operational`, checked by `dac.operational`. Severity is Sigma `level` and the device is `logsource.product`. pySigma's validators and backends ignore the key.
- **Linux rules are unit-tested only.** Project 01 supports Linux `process_creation` rules, but they are never replayed and not measured on either false-positive baseline.
- **No Linux dataset yet.** At the pinned OTRF commit only two Linux host recordings exist, and using them needs a new loader and hand-counted labels. They should be added with the first Linux rule that targets them.
- **Replay proposals need a hand count.** When a rule hits attack events, its proposed `tests/replay.yml` entry is marked "hand-count before merging" in the report, because project 01 never copies expected counts from rule output. Otherwise the rule is proposed as `unit_tested_only` with a reason.
- **Rulebook entries are tests.** Each entry's `suppress_events` become `no_match` cases; a high-risk entry must be narrowed and flagged, and its `still_alert_events` become `match` cases.
- **Each run keeps its own rulebook.** `scaffold` copies `rulebook.md` and the master template into the run folder and freezes them. Later checks and the harness read those copies, so an edit to the live files during a run, by an agent or by hand, applies from the next run on. The agents may write only under `runs/`.
- **Frozen hashes are checked against a ledger outside `runs/`.** Every agent may write `run.json`, so a hash kept only there could be rewritten together with the file it protects. `freeze` also writes each hash to `runs-ledger/<run id>.json` (gitignored), which the agents' write rules deny, and never replaces a recorded hash. Every check compares the frozen files with the ledger, and `apply` refuses a run without a ledger or with any difference. The ledger covers every frozen file, the spec included; comparing with git HEAD would cover only the rulebook and template and would reject a run whose rulebook was changed on purpose after `scaffold`. So HEAD is reported instead: `report.md` states the SHA-256 of the run's rulebook and template copies and whether each equals the file at git HEAD.

## How to run it

Follow [.kiro/steering/detection-pipeline.md](../.kiro/steering/detection-pipeline.md). In short, from a clean `main`:

1. `translator init-run --request "<request>"` prints `RUN_DIR`.
2. Run recipe `dac-spec` with input `run_dir=RUN_DIR`, then `translator check spec RUN_DIR`.
3. Run `dac-overlap` with the same input, answer its pause if it asks, then `translator check decision RUN_DIR`. Stop if `decision.json` says `"proceed": false`.
4. Run `dac-author`, then `translator check candidate RUN_DIR --source author`.
5. `git switch -c detection/<rule_stem> main` (`rule_stem` from `03-author/notes.json`), then run `dac-validate`.
6. On success, commit the files in `04-validate/applied.json`, push that branch and open a pull request.

In the IDE, ask Kiro to run the saved recipe or use `/workflow-run`; in the CLI, `/workflow run dac-spec --run_dir "RUN_DIR"`.

## Offline checks

```bash
python -m pytest -q -rs      # code tools, schemas, recipes, agent files, example run, doc links
python -m translator dry-run # every code gate on the synthetic example, no agent
```

## Limits

- The four workflows have not been run in Kiro yet. Only the code tools, schemas and recipe and agent files are tested, offline. Kiro's `validate_workflow` has not checked the recipes, and no custom agent has been loaded in Kiro; the tool, capability and input values follow the Kiro docs but are unconfirmed until the smoke test (M7).
- Sonnet 5.6 is an Experimental model in Kiro.
- Replay hit counts proposed for a new rule need a human hand count before merging.
- Linux rules get no replay or false-positive measurement.
- Kiro reports no token or cost data, so runs record models and steps, not spend.

## Milestones

- [x] M0: setup: venv, hash-pinned lock, project 01 installed editable
- [x] M1: artifact schemas and the run folder
- [x] M2: code tools (check, ATT&CK validation, shortlist, run-events, decide, scaffold, template, rulebook)
- [x] M3: validation harness, apply and report
- [x] M4: instruction files, custom agents, workflow recipes and steering (written and lint-tested, not launched)
- [x] M5: offline dry run and the committed example run
- [ ] M6: CI job `Project 02 pipeline tests` (added and lint-tested; tick after its first green GitHub Actions run)
- [ ] M7: post-merge smoke test in Kiro
- [ ] M8: first pipeline-authored rule merged into project 01
- [ ] M9: write-up with measured results

## Definition of done

- `python -m pytest -q -rs` passes with no skipped test, and `python -m translator dry-run` exits 0.
- The smoke test runs all four workflows in Kiro on the example request, and the result goes through project 01's pull request checks.
- Every number in the write-up comes from a run folder or a test. Do not publish a number that was not measured.
- No secrets, employer data or raw third-party data in the repo.

## Run it

From this folder, with Python 3.12:

```bash
source .venv/bin/activate
pip install --require-hashes -r requirements.txt
pip install --no-deps --no-build-isolation -e ../01-detection-as-code
pip install --no-deps --no-build-isolation -e .
python ../01-detection-as-code/scripts/fetch_datasets.py   # recordings and ATT&CK bundle for the harness tests
python -m pytest -q -rs
python -m translator dry-run
```
