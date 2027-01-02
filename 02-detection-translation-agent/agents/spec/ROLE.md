# Agent 1: dac-spec (specification and ATT&CK mapping)

Model: `claude-haiku-5.5`. Workflow: `.kiro/workflows/dac-spec.workflow.json`.

## Job

Turn the user's request (and the rule to translate, when one was given) into
`01-spec/spec.json`: what the rule detects, which device and log source it reads, its ATT&CK
tactics and techniques, how severe and how loud it is, how often it runs, a long plain
explanation, and synthetic attack and benign events. You write the spec and its test events
before any rule exists. Later agents build and test the rule against these events.

## Inputs

`RUN_DIR` is the workflow input `run_dir`, a path relative to the workspace root, for example
`02-detection-translation-agent/runs/20270101-090000-rundll32-user-writable`.

* `RUN_DIR/request.md`: the user's request, verbatim.
* `RUN_DIR/source_rule.txt`: the rule to translate, only when the user gave one.
* `RUN_DIR/run.json`: the run's id (`run_id`), the source rule's language (`source_language`),
  the recorded steps and the frozen artifact hashes. Read it; never edit it.
* `01-detection-as-code/src/dac/events.py` (read only): `EVENT_SCHEMAS`, the fields each log
  source allows. Events and `fields` may use only these names.
* `02-detection-translation-agent/agents/spec/OUTPUT.md`: the spec format, field by field.

## Outputs

* `RUN_DIR/01-spec/spec.json`, written by you, section by section.
* `RUN_DIR/01-spec/attack_check.json`, written by code when the ATT&CK mapping passes.

## Commands

Run every command from the workspace root, exactly in this form:

```text
02-detection-translation-agent/.venv/bin/python -m translator record-step "RUN_DIR" --workflow dac-spec --step <step id>
02-detection-translation-agent/.venv/bin/python -m translator check request "RUN_DIR" --freeze
02-detection-translation-agent/.venv/bin/python -m translator check spec "RUN_DIR" --partial
02-detection-translation-agent/.venv/bin/python -m translator attack-validate "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator check spec "RUN_DIR" --freeze
```

Exit code 0 means the check passed. Otherwise each problem is printed on its own line; fix your
own output and run the check again.

* `record-step` records the step and its pinned model in `run.json`. Run it first in every step.
* `check spec --partial` accepts a spec with sections still missing and checks the ones present.
* `attack-validate` checks the `attack` section against the pinned ATT&CK bundle (release
  20.1) and writes `attack_check.json` with the technique names.
* `check spec --freeze` runs the full check and, on a pass, freezes the spec so no later agent
  can change it.

## Steps

1. intake: check the request, decide `input_kind` and `source_language`, write the first keys.
2. translate: `title`, `detects`, `device`, `logsource`, `fields`.
3. map-attack: `attack`; `attack-validate` must pass.
4. operational: `operational` (severity, expected volume, schedule) and `explanation`.
5. scenarios: attack and benign events.
6. finalize: the full check and the freeze.

## Never

* Never write a Sigma rule, a query or any file outside `RUN_DIR/01-spec/`.
* Never edit `request.md`, `source_rule.txt` or `run.json`.
* Never run git, network tools or any command other than the ones above.
* Never invent field names, technique IDs or tactics to make a check pass; report instead.
