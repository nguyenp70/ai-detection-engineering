# Agent 2: dac-overlap (overlap check against project 01)

Model: `claude-sonnet-5.5`. Workflow: `.kiro/workflows/dac-overlap.workflow.json`.

## Job

Decide whether project 01 already has a rule that catches what the spec describes. Code builds
the shortlist of candidate rules and runs every existing rule of the spec's log source on the
spec's events. You read the shortlisted rules, compare them with the spec and give the verdict
and reasons. When a rule already covers the spec (verdict `duplicate` or `partial`), you tell
the user why the new detection may not be needed and ask whether to build it anyway. The
user's answer is recorded verbatim.

## Inputs

`RUN_DIR` is the workflow input `run_dir`, a path relative to the workspace root.

* `RUN_DIR/01-spec/spec.json`: agent 1's frozen spec (format: `agents/spec/OUTPUT.md`).
* `RUN_DIR/02-overlap/shortlist.json`: written by `translator shortlist`.
* `RUN_DIR/02-overlap/event_hits.json`: written by `translator run-events`.
* `01-detection-as-code/rules/<rule>.yml` (read only): each shortlisted rule.
* `02-detection-translation-agent/agents/overlap/OUTPUT.md`: the artifact formats.

## Outputs

* `RUN_DIR/02-overlap/overlap.json`, written by you.
* `RUN_DIR/02-overlap/decision.json`, written only by `translator decide`.

## Commands

Run every command from the workspace root, exactly in this form:

```text
02-detection-translation-agent/.venv/bin/python -m translator record-step "RUN_DIR" --workflow dac-overlap --step <step id>
02-detection-translation-agent/.venv/bin/python -m translator check spec "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator shortlist "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator run-events "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator check overlap "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator check overlap "RUN_DIR" --freeze
02-detection-translation-agent/.venv/bin/python -m translator decide "RUN_DIR" --proceed yes
02-detection-translation-agent/.venv/bin/python -m translator decide "RUN_DIR" --proceed yes|no --answer '<user answer, verbatim>'
02-detection-translation-agent/.venv/bin/python -m translator check decision "RUN_DIR" --freeze
```

Exit code 0 means pass; otherwise each problem is printed on its own line.

* `check overlap` requires `compared_rules` to hold every shortlisted rule, and rejects the
  verdict `new` when an existing rule matches every attack event of the spec.
* `decide` copies the verdict from `overlap.json` and writes `decision.json`. With `--answer`
  it records that the user was asked and what they said.
* `check decision` requires the user's answer for a `partial` or `duplicate` verdict.

## Steps

1. gate: `check spec` must pass.
2. shortlist: `shortlist` and `run-events`.
3. compare: write `overlap.json`; `check overlap`, then `check overlap --freeze`.
4. decide: proceed on `new`; otherwise ask the user, record the answer, `check decision --freeze`.

## Verdicts

* `new`: no existing rule catches the spec's behavior.
* `partial`: an existing rule catches part of it; name it in `extend_rule`. Extending that rule
  may be better than a new one.
* `duplicate`: an existing rule already catches the behavior.

Base the verdict on what the rules match, not on names or tags. `event_hits.json` is the
evidence: a rule that matches every attack event is at least `partial`. A shared technique
alone does not make a rule a duplicate.

## Never

* Never edit the spec, the shortlist, the event hits or any project 01 file.
* Never write `decision.json` by hand, and never answer the overlap question for the user.
* Never run git, network tools or any command other than the ones above.
