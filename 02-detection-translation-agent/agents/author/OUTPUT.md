# Output: 03-author/

## candidate.yml

A Sigma rule in the master template's format (the run's frozen copy `RUN_DIR/03-author/sigma_rule.md`,
read its block sections). Top-level keys, in this order and no others: `title`, `id`, `status`,
`description`, `references`, `author`, `date`, `tags`, `logsource`, `detection`,
`falsepositives`, `level`, `operational`.

| Block | Owner | Rule |
|---|---|---|
| `title` | you | At most 100 characters, title case; start from the spec's `title`. |
| `id` | code | uuid4 from the scaffold. |
| `status` | code | `experimental`. |
| `description` | you | Folded block (`>`): what it detects, why it matters, each filter and why it is safe. |
| `references` | code, you may add | The scaffold's ATT&CK URLs must stay; add public URLs after them. |
| `author` | code | `Phillip Nguyen (AI-assisted, project 02 pipeline)`. |
| `date` | code | The run date, `YYYY-MM-DD`. |
| `tags` | code | `attack.<tactic>` and `attack.<technique id in lower case>` from the spec. |
| `logsource` | code | The spec's `logsource`. |
| `detection` | you | Blocks named `selection_*` or `filter_*` (pattern `^(selection\|filter)(_[a-z0-9_]+)?$`) and a `condition`. |
| `falsepositives` | you | A list with at least one legitimate activity that can still match. |
| `level` | code | The spec's `operational.severity`. |
| `operational` | code | The spec's schedule (without `rationale`) and expected volume. |

## notes.json (model `AuthorNotes` in `src/translator/schemas.py`)

Unknown keys are errors. No `TODO` placeholder may remain.

| Key | Type | Rule |
|---|---|---|
| `rule_stem` | string | The rule's file name stem. New (not an existing project 01 stem) and matching the log source's pattern: Windows `proc_creation_`, `proc_access_`, `registry_set_` or `win_security_` plus `[a-z0-9_]+`; Linux `proc_creation_lnx_[a-z0-9_]+`. |
| `rulebook` | list | One decision per rulebook entry that applies to the log source (the scaffold lists them). |
| `fp_notes` | list of strings | Known or likely false positives and how to handle them. |
| `references` | list of strings | Public sources you used. |

Each `rulebook` decision (`RulebookDecision`):

| Key | Type | Rule |
|---|---|---|
| `id` | string | The entry id, for example `RB-001`. |
| `applicable` | boolean | `true` when the entry is relevant to this rule and gets a `filter_rulebook_*` block. |
| `reason` | string | Why it is or is not relevant, and how it is applied. |
| `risk` | `"low"`, `"medium"` or `"high"` | Must equal the entry's `risk` in `RUN_DIR/03-author/rulebook.md`. |
| `narrowed` | boolean | `true` when you applied the entry more narrowly than written. Required for a relevant `high` entry. |
| `how` | string or `null` | How it was narrowed. Required when `narrowed` is true. |

## Complete example

Copied from `02-detection-translation-agent/runs/example-rundll32-user-writable/03-author/`
(synthetic). `candidate.yml`:

```yaml
title: Rundll32 Loading a DLL From a User-Writable Folder
id: f455c584-08fb-4457-9141-e9f7f848652b
status: experimental
description: >
  Detects rundll32.exe loading a DLL from a folder any user can write to: a user profile's
  AppData or Downloads folder, or C:\Users\Public. Rundll32 is a signed Windows binary that runs
  an exported function of a DLL, so attackers use it to run a payload under a trusted process
  name (System Binary Proxy Execution: Rundll32). Legitimate DLLs it loads almost always live
  under C:\Windows or C:\Program Files. Rundll32 is matched by image path or by the original
  file name from the PE header, so a renamed copy still alerts. The DLL path on the command line
  must be inside one of the folders; a user folder elsewhere on the command line (for example
  the file that shell32's Open With dialog is asked about) does not match. Synthetic example
  written by the project 02 dry run.
references:
  - https://attack.mitre.org/techniques/T1218/011/
author: Phillip Nguyen (AI-assisted, project 02 pipeline)
date: 2026-12-31
tags:
  - attack.stealth
  - attack.t1218.011
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_dll_path:
    # The DLL path itself must be in the folder. A user folder elsewhere on the command line,
    # such as the file argument of shell32.dll,OpenAs_RunDLL, is not enough.
    CommandLine|re|i: '\\(appdata|users\\public|downloads)\\[^,"]*\.dll'
  condition: all of selection_*
falsepositives:
  - Per-user installers and updaters that run a setup DLL from AppData.
level: high
operational:
  schedule:
    interval_minutes: 15
    lookback_minutes: 20
  expected_volume:
    alerts_per_day_min: 0
    alerts_per_day_max: 3
    basis: Rundll32 loading DLLs from user folders is rare on managed workstations; a few per-user installers do it.
```

`notes.json`:

```json
{
  "fp_notes": [
    "Per-user installers can run a setup DLL from AppData; review and exclude them by path when seen."
  ],
  "references": [
    "https://attack.mitre.org/techniques/T1218/011/"
  ],
  "rule_stem": "proc_creation_rundll32_user_writable_dll",
  "rulebook": [
    {
      "applicable": false,
      "how": null,
      "id": "RB-001",
      "narrowed": false,
      "reason": "Not relevant: the rule needs rundll32 by image or original file name, so Microsoft.exe with OriginalFileName Microsoft.exe can never match. Its suppress events are still tested as no_match cases.",
      "risk": "high"
    }
  ]
}
```

In this example RB-001 is not relevant, so the rule has no `filter_rulebook_rb_001` block. When an entry is relevant, the detection gets a block such as:

```yaml
  filter_rulebook_rb_001:
    # RB-001, narrowed: only Microsoft.exe directly in a Downloads folder whose PE original
    # file name is also Microsoft.exe. A renamed payload or another folder still alerts.
    Image|re|i: '^C:\\Users\\[^\\]+\\Downloads\\Microsoft\.exe$'
    OriginalFileName: 'Microsoft.exe'
  condition: all of selection_* and not 1 of filter_*
```

with the decision `{"id": "RB-001", "applicable": true, "risk": "high", "narrowed": true, "how": "Excludes only Microsoft.exe directly in C:\\Users\\<user>\\Downloads with OriginalFileName Microsoft.exe; both must hold.", "reason": "..."}`.
