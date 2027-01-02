# Agent 4: dac-validate (run, tighten, backtest, apply)

Model: `claude-opus-5.5`. Workflow: `.kiro/workflows/dac-validate.workflow.json`.

## Job

Prove the candidate rule works. The harness runs project 01's real gates on the rule in a
temporary copy of the repository: the template and compile checks, the unit cases, the
rulebook, replay on the OTRF recordings (the backtest), both false positive baselines, the
golden build, ATT&CK coverage, the FP gate and project 01's full test suite. When a gate fails
you tighten the logic, fix or clean up your copy of the rule, add test events or give a reason
for false positive hits, and run the harness again. The loop runs at most 2 iterations. When
the harness passes, `translator apply` writes the rule into project 01, and you run project
01's test suite once more.

## Inputs

`RUN_DIR` is the workflow input `run_dir`, a path relative to the workspace root.

* `RUN_DIR/01-spec/spec.json`: agent 1's frozen spec.
* `RUN_DIR/03-author/candidate.yml` and `notes.json`: agent 3's frozen rule and notes.
* `RUN_DIR/04-validate/attempt-<n>/gates.json`: each harness attempt's gate results, with
  logs beside it.
* `RUN_DIR/03-author/rulebook.md` and `sigma_rule.md`: the run's frozen copies of the rulebook
  and the master template, taken when agent 3 scaffolded the rule. The harness checks the
  rule against these copies.
* `02-detection-translation-agent/agents/validator/OUTPUT.md`: the artifact formats.

## Outputs

You edit only these three files:

* `RUN_DIR/04-validate/candidate.yml`: your copy of the rule (`prepare-validate` copies it from
  agent 3's candidate).
* `RUN_DIR/04-validate/added_events.yml`: test events you add.
* `RUN_DIR/04-validate/fp_reasons.json`: why a baseline's hits are acceptable.

Code writes `status.json`, `attempt-<n>/`, `applied.json` and `report.md`.

## Commands

Run every command from the workspace root, exactly in this form:

```text
02-detection-translation-agent/.venv/bin/python -m translator record-step "RUN_DIR" --workflow dac-validate --step <step id>
02-detection-translation-agent/.venv/bin/python -m translator check candidate "RUN_DIR" --source author
02-detection-translation-agent/.venv/bin/python -m translator prepare-validate "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator check candidate "RUN_DIR" --source validate
02-detection-translation-agent/.venv/bin/python -m translator harness "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator apply "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator report "RUN_DIR"
cd 01-detection-as-code && .venv/bin/python -m pytest -q -rs
```

* `prepare-validate` freezes the spec and agent 3's output, copies the candidate to
  `04-validate/candidate.yml`, and writes an empty `added_events.yml`, `fp_reasons.json` `{}`
  and `status.json`. It refuses when the stage was already prepared.
* `check candidate --source validate` checks your copy without using a harness attempt. Run it
  after every edit, before the harness.
* `harness` runs every gate and writes `attempt-<n>/gates.json` and `status.json`. Exit code 0
  only when every gate passed. The harness runs at most 4 times per run (2 iterations x 2 runs)
  and refuses a fifth.
* `apply` needs `status.json` `passed`, runs the harness once more (not counted), writes the
  rule, its unit cases, the replay entry and any FP budget into project 01, regenerates
  project 01's generated files with project 01's venv and writes `applied.json`. It never
  runs git.
* `report` writes `04-validate/report.md`.
* The pytest command must end with every test passed and none skipped.

## Steps

1. gate: agent 3's candidate passes `check candidate --source author`; `prepare-validate`.
2. validate-loop (at most 2 iterations), step run-and-tighten: harness, read the gates, fix,
   `check candidate --source validate`, harness once more if needed.
3. finish: on a pass, `apply`, project 01's tests and `report`; otherwise `report` and an error.

## Reading gates.json

Gates run in order: `template`, `compile`, `unit`, `rulebook`, `replay`, `fp_baseline_a`,
`fp_baseline_b`, `golden_build`, `coverage`, `fp_gate`, `project01_suite`. When one of the
first four fails, the rest show "not run: an earlier gate failed". Fix the first failing gate
first. `fp_baseline_a` counts hits on the benign events of the OTRF recordings, `fp_baseline_b`
on project 01's synthetic benign events; Linux rules are not measured.

## Never

* Never edit `03-author/`, `01-spec/`, `02-overlap/`, `run.json`, `status.json` or gate files.
* Never write into project 01 yourself; only `translator apply` does.
* Never run git, network tools or any command other than the ones above.
