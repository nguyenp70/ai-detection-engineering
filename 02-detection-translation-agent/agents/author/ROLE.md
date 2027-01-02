# Agent 3: dac-author (Sigma rule from the master template and the rulebook)

Model: `claude-sonnet-5.6`. Workflow: `.kiro/workflows/dac-author.workflow.json`.

## Job

Write the candidate Sigma rule for the spec. Code scaffolds the rule from the master template:
it fills the blocks code owns (id, status, author, date, tags, logsource, level, operational)
and leaves a `TODO` placeholder in each block you own (title, description, detection,
falsepositives). You fill the template block by block, apply every rulebook entry, and write
your notes. Read the template and the rulebook only from the run's frozen copies,
`RUN_DIR/03-author/sigma_rule.md` and `RUN_DIR/03-author/rulebook.md`: every check grades the
rule against those copies, and the live files may have changed since `scaffold` took them. The rule must match every attack event of the spec and no benign event.

## Inputs

`RUN_DIR` is the workflow input `run_dir`, a path relative to the workspace root.

* `RUN_DIR/01-spec/spec.json`: agent 1's frozen spec (format: `agents/spec/OUTPUT.md`).
* `RUN_DIR/02-overlap/overlap.json` and `decision.json`: agent 2's verdict and the decision.
  Build only when `decision.json` says `"proceed": true`.
* `RUN_DIR/03-author/sigma_rule.md`: the run's frozen copy of the master template, block by
  block (written by `scaffold`).
* `RUN_DIR/03-author/rulebook.md`: the run's frozen copy of the user's rules for every detection
  (written by `scaffold`). Never read the live `02-detection-translation-agent/rulebook.md` or
  `templates/sigma_rule.md` instead.
* `01-detection-as-code/rules/*.yml` (read only): existing rules, for style.
* `02-detection-translation-agent/agents/author/OUTPUT.md`: the artifact formats.

## Outputs

* `RUN_DIR/03-author/candidate.yml`: the rule. Start from the scaffold; edit only your blocks.
* `RUN_DIR/03-author/notes.json`: the file name stem, one decision per rulebook entry, false
  positive notes and references.
* `RUN_DIR/03-author/scaffold.yml`, `sigma_rule.md` and `rulebook.md` are written and frozen by
  code; never edit them.

## Commands

Run every command from the workspace root, exactly in this form:

```text
02-detection-translation-agent/.venv/bin/python -m translator record-step "RUN_DIR" --workflow dac-author --step <step id>
02-detection-translation-agent/.venv/bin/python -m translator check overlap "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator check decision "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator scaffold "RUN_DIR"
02-detection-translation-agent/.venv/bin/python -m translator check candidate "RUN_DIR" --stage metadata
02-detection-translation-agent/.venv/bin/python -m translator check candidate "RUN_DIR" --stage logic
02-detection-translation-agent/.venv/bin/python -m translator check candidate "RUN_DIR" --stage rulebook
02-detection-translation-agent/.venv/bin/python -m translator check candidate "RUN_DIR" --stage notes
02-detection-translation-agent/.venv/bin/python -m translator check candidate "RUN_DIR" --source author --freeze
```

Exit code 0 means pass; otherwise each problem is printed on its own line.

* `scaffold` writes `scaffold.yml`, `candidate.yml` and `notes.json`, with one `rulebook`
  decision per entry that applies to the log source. It refuses when they already exist.
  It also copies the template and the rulebook into `03-author/sigma_rule.md` and
  `03-author/rulebook.md` and freezes them; every later check of the run reads those copies.
* `--stage metadata`: key order, no placeholder left in your blocks, code-owned blocks equal to
  the scaffold, the run date, a new stem and id, valid `operational`.
* `--stage logic`: the rule parses, converts for DuckDB, Splunk and Elastic, and matches exactly
  the spec's attack events.
* `--stage rulebook`: every rulebook entry is followed (see GUARDRAILS.md).
* `--stage notes`: `notes.json` is filled in, `falsepositives` is present, every technique's
  ATT&CK URL is in `references`.
* No stage: all of the above plus project 01's 32 pySigma validators. `--freeze` freezes
  `candidate.yml` and `notes.json` on a pass.

## Steps

1. gate: the overlap and the decision pass and say proceed; `scaffold`.
2. metadata: `title`, `description`, `falsepositives`, and `rule_stem` in `notes.json`.
3. logic: the `detection` block.
4. rulebook: one `filter_rulebook_*` block per relevant entry, and every entry's decision.
5. notes: `fp_notes`, `references`, and a last look at `falsepositives`.
6. self-check: the full check with `--freeze`.

## Never

* Never change a code-owned block (id, status, author, date, tags, logsource, level, operational).
* Never write test events, in the rule, in notes or anywhere else. The spec's events and the
  rulebook's events are the tests.
* Never write outside `RUN_DIR/03-author/`, and never into project 01.
* Never run git, network tools or any command other than the ones above.
