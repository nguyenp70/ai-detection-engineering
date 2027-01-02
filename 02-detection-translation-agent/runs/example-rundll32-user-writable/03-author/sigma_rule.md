# Master template: a project 01 Sigma rule

Agent 3 (dac-author) fills this template block by block to write `03-author/candidate.yml`.
`python -m translator scaffold RUN_DIR` writes the blocks that code owns from `01-spec/spec.json`
and leaves a `TODO` placeholder in each block agent 3 owns. `python -m translator check candidate
RUN_DIR` fails while any placeholder is left, and fails when a code-owned block differs from the
scaffold.

The rule follows the conventions of the 16 rules in `01-detection-as-code/rules/`. The blocks
appear in the order below, and no other top-level key is allowed.

## Blocks

### title (agent 3)

A short name for what the rule detects, in title case, at most 100 characters. Start from the
spec's `title`.

### id (code scaffold)

A random UUID (uuid4). It must not be the id of an existing project 01 rule. Agent 3 and agent 4
never change it.

### status (code scaffold)

Always `experimental`. Project 01's `scripts/promote.py` moves rules to `test` and `stable` later.

### description (agent 3)

What the rule detects and why it matters, in plain words, then each filter and why it is safe.
Use a folded block (`>`). Start from the spec's `detects` and `explanation`.

### references (code scaffold, agent 3 may add)

The scaffold writes one ATT&CK URL per technique in the spec, in the form
`https://attack.mitre.org/techniques/T1218/011/` (a sub-technique's dot becomes a slash). Agent 3
may add public references after them. Every technique URL must stay.

### author (code scaffold)

Always `Phillip Nguyen (AI-assisted, project 02 pipeline)`.

### date (code scaffold)

The run's creation date from `run.json` `created`, as `YYYY-MM-DD`. Sigma's `date` field holds a
date only; `run.json` keeps the full timestamp.

### tags (code scaffold)

`attack.<tactic>` for each tactic of the spec, then `attack.<technique id in lower case>` for
each technique (for example `attack.stealth`, `attack.t1218.011`). The tags come from the spec
after `python -m translator check spec` validated them against the pinned ATT&CK bundle.

### logsource (code scaffold)

The spec's `logsource`: `product` (`windows` or `linux`) and `category`.

### detection (agent 3)

Named blocks and a `condition`:

* `selection_*` blocks say what to match. Prefer one block per idea (`selection_img`,
  `selection_cli`) and `condition: all of selection_*`.
* `filter_*` blocks say what to exclude, each with a comment saying why it is safe.
* A rulebook entry that the rule must follow gets its own block named
  `filter_rulebook_<entry id in lower case, dash as underscore>`, for example
  `filter_rulebook_rb_001`. Narrow it as the rulebook says; never exclude by file name alone.
* Match a Windows program by `Image|endswith` and by `OriginalFileName`, so renaming the binary
  does not hide it.
* Use only fields of project 01's event schema for the log source (`dac.events.EVENT_SCHEMAS`).

The rule must match every attack event of the spec and no benign event.

### falsepositives (agent 3)

At least one legitimate activity that can still match, as a list.

### level (code scaffold)

The spec's `operational.severity`.

### operational (code scaffold)

Project 01's custom key for the run schedule and the expected alert volume
(`dac.operational.validate_operational`):

```text
operational:
  schedule:
    interval_minutes: <spec operational.schedule.interval_minutes>
    lookback_minutes: <spec operational.schedule.lookback_minutes>
  expected_volume:
    alerts_per_day_min: <spec value>
    alerts_per_day_max: <spec value>
    basis: <spec value>
```

## File name

The rule's file name stem goes in `03-author/notes.json` `rule_stem`. It must not be the stem of
an existing project 01 rule, and it must match the pattern for the log source:

* Windows: `^(proc_creation|proc_access|registry_set|win_security)_[a-z0-9_]+$`, with the prefix
  of the rule's log source (`process_creation` is `proc_creation_`, `process_access` is
  `proc_access_`, `registry_set` is `registry_set_`, the Security log is `win_security_`).
* Linux: `^proc_creation_lnx_[a-z0-9_]+$`.

## Validators

The finished rule must pass all 32 pySigma validators that project 01 runs
(`01-detection-as-code/tests/sigma_validators.yml`), with the `attacktag` validator reading the
pinned ATT&CK bundle.

## Machine-readable spec

Code reads this block (`translator.template.load_template`). Change the prose above and this
block together.

```yaml
template:
  key_order:
    - title
    - id
    - status
    - description
    - references
    - author
    - date
    - tags
    - logsource
    - detection
    - falsepositives
    - level
    - operational
  required:
    - title
    - id
    - status
    - description
    - references
    - author
    - date
    - tags
    - logsource
    - detection
    - falsepositives
    - level
    - operational
  code_owned:
    - id
    - status
    - author
    - date
    - tags
    - logsource
    - level
    - operational
  author_owned:
    - title
    - description
    - detection
    - falsepositives
  placeholder: "TODO"
  status: experimental
  author: "Phillip Nguyen (AI-assisted, project 02 pipeline)"
  date_format: "%Y-%m-%d"
  stem_patterns:
    process_creation: "^proc_creation_(?!lnx_)[a-z0-9_]+$"
    process_access: "^proc_access_[a-z0-9_]+$"
    registry_set: "^registry_set_[a-z0-9_]+$"
    security: "^win_security_[a-z0-9_]+$"
    linux_process_creation: "^proc_creation_lnx_[a-z0-9_]+$"
  detection_block_pattern: "^(selection|filter)(_[a-z0-9_]+)?$"
  rulebook_filter_prefix: "filter_rulebook_"
  reference_url: "https://attack.mitre.org/techniques/{path}/"
  validators: all
```
