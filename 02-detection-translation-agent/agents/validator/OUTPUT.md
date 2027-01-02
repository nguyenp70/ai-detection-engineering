# Output: 04-validate/

The formats are models in `02-detection-translation-agent/src/translator/schemas.py` (and
`translator.apply` for `fp_reasons.json`). Unknown keys are errors.

## candidate.yml (you edit it)

Your copy of agent 3's rule, in the same template format (`agents/author/OUTPUT.md`). The
code-owned blocks must stay equal to the scaffold. You may change `title`, `description`,
`detection`, `falsepositives` and add public `references`.

## added_events.yml (you add to it; model `AddedEvents`)

| Key | Type | Rule |
|---|---|---|
| `match` | list | Events the rule must match, added on top of the spec's attack events and the rulebook's still-alert events. |
| `no_match` | list | Events the rule must not match, added on top of the spec's benign events and the rulebook's suppress events. |

Each item (`AddedEvent`) is `{event: {<field>: <value>, ...}, why: <string>}`. Fields must be in
the log source's schema (`dac.events.EVENT_SCHEMAS`); values are strings (integers for integer
columns). Both lists become permanent project 01 unit cases.

## fp_reasons.json (you write it)

A JSON object with at most two keys, `baseline_a` and `baseline_b`, each a non-empty string
naming the benign behavior behind that baseline's hits. A baseline with hits and no reason
fails its `fp_baseline_*` gate. The budget written to project 01's `tests/fp_budget.yml` equals
the measured hits, with your reason.

## status.json (written by code; model `ValidationStatus`)

| Key | Type | Meaning |
|---|---|---|
| `passed` | boolean | Every gate of the latest attempt passed. The loop stops when this is `true`. |
| `attempt` | integer | The latest attempt number (0 after `prepare-validate`). |
| `failed_gates` | list of strings | The gates that failed in the latest attempt. |

## attempt-<n>/gates.json (written by code; list of `GateResult`)

Each gate: `name`, `passed`, `detail` (the reason or the counts), `command` (the command run on
the temporary repository, or `null` for in-process gates) and `returncode`. The logs
(`*.log`) and `proposed.json` (the proposed replay and FP budget entries and the measurement)
sit beside it.

## applied.json and report.md (written by code)

`applied.json`: `files` (every project 01 file `apply` changed, relative to the workspace root;
the orchestrator commits exactly these) and `failed_commands`. `report.md`: the run report.

## Complete example

Copied from `02-detection-translation-agent/runs/example-rundll32-user-writable/04-validate/`
(synthetic). The first harness attempt passed, so nothing was added. `added_events.yml`:

```yaml
match: []
no_match: []
```

`fp_reasons.json`:

```json
{}
```

`status.json`:

```json
{
  "attempt": 1,
  "failed_gates": [],
  "passed": true
}
```

`attempt-1/gates.json`:

```json
[
  {
    "name": "template",
    "passed": true,
    "detail": "metadata, notes and all pySigma validators pass",
    "command": null,
    "returncode": null
  },
  {
    "name": "compile",
    "passed": true,
    "detail": "parses and converts for duckdb, splunk and elastic",
    "command": null,
    "returncode": null
  },
  {
    "name": "unit",
    "passed": true,
    "detail": "matches all 3 match cases and none of 5 no_match cases",
    "command": null,
    "returncode": null
  },
  {
    "name": "rulebook",
    "passed": true,
    "detail": "follows every applicable rulebook entry",
    "command": null,
    "returncode": null
  },
  {
    "name": "replay",
    "passed": true,
    "detail": "the attack/benign split agrees with tests/replay.yml",
    "command": "python scripts/fp_report.py",
    "returncode": 0
  },
  {
    "name": "fp_baseline_a",
    "passed": true,
    "detail": "0 hits",
    "command": null,
    "returncode": null
  },
  {
    "name": "fp_baseline_b",
    "passed": true,
    "detail": "0 hits",
    "command": null,
    "returncode": null
  },
  {
    "name": "golden_build",
    "passed": true,
    "detail": "python -m dac build output equals tests/golden",
    "command": "python -m dac build",
    "returncode": 0
  },
  {
    "name": "coverage",
    "passed": true,
    "detail": "reports/attack_coverage.md and the layer regenerated",
    "command": "python -m dac coverage",
    "returncode": 0
  },
  {
    "name": "fp_gate",
    "passed": true,
    "detail": "no rule over its budget or above its base-ref hits",
    "command": "python scripts/fp_gate.py --base-ref main",
    "returncode": 0
  },
  {
    "name": "project01_suite",
    "passed": true,
    "detail": "718 tests: 0 failed, 0 errors, 0 skipped",
    "command": "python -m pytest -q -rs -p no:cacheprovider --junitxml=<run>/04-validate/attempt-1/pytest.xml",
    "returncode": 0
  }
]
```

A filled-in `added_events.yml` (illustration, not from the example run):

```yaml
match:
  - event:
      Image: 'C:\Windows\System32\rundll32.exe'
      OriginalFileName: 'RUNDLL32.EXE'
      CommandLine: 'rundll32.exe C:\Users\alice\AppData\Roaming\cache.dll,Run'
      ParentImage: 'C:\Windows\System32\cmd.exe'
      User: 'EXAMPLE\alice'
    why: AppData\Roaming is user-writable too; pins the widened folder match.
no_match: []
```

And a `fp_reasons.json` with a reason (illustration): `{"baseline_a": "The OTRF lab clears the Security log before each recording; this is the recording setup, not an attack."}`.
