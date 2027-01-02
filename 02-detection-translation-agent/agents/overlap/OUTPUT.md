# Output: 02-overlap/

The formats are models in `02-detection-translation-agent/src/translator/schemas.py`. Unknown
keys are errors. Strings must not be empty.

## overlap.json (you write it; model `Overlap`)

| Key | Type | Rule |
|---|---|---|
| `verdict` | `"new"`, `"partial"` or `"duplicate"` | See ROLE.md. Cannot be `new` when `event_hits.json` shows a rule with `matches_all_attack: true`. |
| `compared_rules` | list of strings | Rule stems you compared. Must include every rule in `shortlist.json`; you may add others. |
| `reasons` | list of strings, at least 1 | One reason per compared rule or group of rules: what it matches, and the evidence. |
| `extend_rule` | string or `null` | The rule to extend instead. Required when the verdict is `partial`. |
| `why_not_needed` | list of strings | Why the new rule may not be needed. Must not be empty when the verdict is `partial` or `duplicate`; `[]` for `new`. |

## decision.json (written by `translator decide`; model `Decision`)

| Key | Type | Meaning |
|---|---|---|
| `recorded` | `true` | The decision was recorded. The decide step completes when this is true. |
| `verdict` | verdict | Copied from `overlap.json`. |
| `asked_user` | boolean | `true` when `--answer` was given. Must be `true` for `partial` and `duplicate`. |
| `user_answer` | string or `null` | The user's answer, verbatim. Required for `partial` and `duplicate`. |
| `proceed` | boolean | `--proceed yes` is `true`. When `false`, the pipeline stops. |

## shortlist.json and event_hits.json (written by code; read them)

`shortlist.json` (`Shortlist`): `schema_version` and `rules`, each with `rule` (stem), `score`,
`shared_techniques`, `same_logsource` and `shared_fields`, highest score first.

`event_hits.json` (`EventHits`): `schema_version`, `schema_key` (the log source's schema) and
`rules`, one per existing rule of that log source, each with `rule`, `attack` and `benign` (the
indexes of the spec's attack and benign events it matches) and `matches_all_attack`.

## Complete example

Copied from `02-detection-translation-agent/runs/example-rundll32-user-writable/02-overlap/`
(synthetic). `overlap.json`:

```json
{
  "compared_rules": [
    "proc_creation_comsvcs_minidump",
    "proc_creation_office_spawn_script_host",
    "proc_creation_whoami_privilege_discovery",
    "proc_creation_certutil_download_decode",
    "proc_creation_mshta_remote_or_inline_script"
  ],
  "extend_rule": null,
  "reasons": [
    "proc_creation_comsvcs_minidump shares T1218.011 but only matches rundll32 calling the MiniDump export of comsvcs.dll; it matches none of the spec's attack events (event_hits.json).",
    "proc_creation_office_spawn_script_host matches Office starting a shell or script host; rundll32 appears there only as a child of Office, and it matches no spec event.",
    "proc_creation_whoami_privilege_discovery, proc_creation_certutil_download_decode and proc_creation_mshta_remote_or_inline_script share only the process_creation fields and detect other programs."
  ],
  "verdict": "new",
  "why_not_needed": []
}
```

`decision.json` for that `new` verdict (no question was needed):

```json
{
  "asked_user": false,
  "proceed": true,
  "recorded": true,
  "user_answer": null,
  "verdict": "new"
}
```

The first entry of `shortlist.json`:

```json
{
  "rule": "proc_creation_comsvcs_minidump",
  "same_logsource": true,
  "score": 8,
  "shared_fields": [
    "CommandLine",
    "Image",
    "OriginalFileName"
  ],
  "shared_techniques": [
    "T1218.011"
  ]
}
```

For a `duplicate` or `partial` verdict, `decide --proceed yes --answer 'Yes, build it: it also covers renamed copies.'` writes `asked_user: true` and that `user_answer`.
