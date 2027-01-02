# Output: 01-spec/spec.json

The format is the `Spec` model in `02-detection-translation-agent/src/translator/schemas.py`.
Unknown keys are errors. Strings must not be empty. Counts are JSON integers, never strings.

## Top-level keys

| Key | Type | Rule |
|---|---|---|
| `schema_version` | integer | Always `1`. |
| `run_id` | string | Copy `run_id` from `run.json`. |
| `input_kind` | `"request"`, `"rule"` or `"both"` | `request`: only a description. `rule`: only a rule to translate (`source_rule.txt`). `both`: a rule and a description. |
| `source_language` | `"spl"`, `"kql"`, `"sql"`, `"sigma"`, `"other"` or `null` | The source rule's language, from `run.json` `source_language`; `null` when there is no rule. |
| `title` | string, at most 100 characters | A short name, in title case. |
| `detects` | string | One or two sentences: the behavior that should alert. |
| `attack` | object | See below. |
| `device` | object | `{"os": "windows"}` or `{"os": "linux"}`. Must equal `logsource.product`. |
| `logsource` | object | `product` (`windows` or `linux`) and `category` (a Sigma category). The pair must have a schema in `EVENT_SCHEMAS`: Windows `process_creation`, `process_access`, `registry_set`, or Linux `process_creation`. |
| `fields` | list of strings, at least 1 | The event fields the rule needs, all from the log source's schema. |
| `operational` | object | See below. |
| `explanation` | string, at least 300 characters | The in-depth explanation: what the technique is, why it matters, how the rule recognizes it, what it cannot see, and the expected false positives. |
| `scenarios` | object | See below. |

## attack

| Key | Type | Rule |
|---|---|---|
| `tactics` | list of strings, at least 1 | ATT&CK tactic shortnames of the pinned release 20.1, for example `stealth`, `execution`, `discovery`, `credential-access`. |
| `techniques` | list of strings, at least 1 | Technique IDs `T1234` or `T1234.001`. Each must be active in the pinned release and belong to one of the tactics. |

## operational

| Key | Type | Rule |
|---|---|---|
| `severity` | `"informational"`, `"low"`, `"medium"`, `"high"` or `"critical"` | Becomes the rule's Sigma `level`. |
| `expected_volume.alerts_per_day_min` | integer, at least 0 | Expected alerts per day across the environment, low end. |
| `expected_volume.alerts_per_day_max` | integer, at least 0 | High end; not below the minimum. |
| `expected_volume.basis` | string | Why you expect that volume. |
| `schedule.interval_minutes` | integer, above 0 | How often the rule runs. |
| `schedule.lookback_minutes` | integer, above 0 | How far back each run looks; at least the interval, so no event falls between runs. |
| `schedule.rationale` | string | Why this schedule: how fast the alert matters, ingestion delay. |

Project 01's `dac.operational.validate_operational` checks the schedule and volume values, and
`check spec` runs it.

## scenarios

| Key | Type | Rule |
|---|---|---|
| `attack` | list, at least 2 | Events the rule must match. |
| `benign` | list, at least 2 | Events the rule must not match. |

Each scenario is `{"description": <string>, "event": {<field>: <value>, ...}}`. An event has at
least one field; every field is in the log source's schema; values are strings (or integers for
integer columns). No two events in the spec may be the same.

## Complete example

Copied from `02-detection-translation-agent/runs/example-rundll32-user-writable/01-spec/spec.json`
(synthetic; its `run_id` is a fixed example name, a real run copies `run.json` `run_id`):

```json
{
  "attack": {
    "tactics": [
      "stealth"
    ],
    "techniques": [
      "T1218.011"
    ]
  },
  "detects": "rundll32.exe loading a DLL from a user-writable folder (a user profile's AppData or Downloads folder, or C:\\Users\\Public).",
  "device": {
    "os": "windows"
  },
  "explanation": "Rundll32.exe is a signed Windows binary that loads a DLL and calls one of its exported functions. Attackers use it to run a malicious DLL under a trusted process name, which is why ATT&CK lists it as System Binary Proxy Execution: Rundll32 (T1218.011). Legitimate DLLs that rundll32 loads almost always live under C:\\Windows or C:\\Program Files, which standard users cannot write to. A DLL in a user profile's AppData or Downloads folder, or in C:\\Users\\Public, can be dropped by any process running as that user, so rundll32 loading one is a strong sign of a payload. The rule matches rundll32 by image path or by the original file name from the PE header, so renaming the binary does not hide it, and looks for those folders on the command line. Some per-user installers do run DLLs from AppData; those are the expected false positives and should be reviewed and excluded by path when seen.",
  "fields": [
    "Image",
    "OriginalFileName",
    "CommandLine",
    "ParentImage",
    "User"
  ],
  "input_kind": "request",
  "logsource": {
    "category": "process_creation",
    "product": "windows"
  },
  "operational": {
    "expected_volume": {
      "alerts_per_day_max": 3,
      "alerts_per_day_min": 0,
      "basis": "Rundll32 loading DLLs from user folders is rare on managed workstations; a few per-user installers do it."
    },
    "schedule": {
      "interval_minutes": 15,
      "lookback_minutes": 20,
      "rationale": "Proxy execution usually precedes further payload activity, so alerts should arrive within minutes; the 5-minute overlap covers ingestion delay."
    },
    "severity": "high"
  },
  "run_id": "example-rundll32-user-writable",
  "scenarios": {
    "attack": [
      {
        "description": "A DLL dropped in the user's AppData\\Local\\Temp folder run through rundll32 from a script host.",
        "event": {
          "CommandLine": "rundll32.exe C:\\Users\\alice\\AppData\\Local\\Temp\\update.dll,DllRegisterServer",
          "Image": "C:\\Windows\\System32\\rundll32.exe",
          "OriginalFileName": "RUNDLL32.EXE",
          "ParentImage": "C:\\Windows\\System32\\wscript.exe",
          "User": "EXAMPLE\\alice"
        }
      },
      {
        "description": "A renamed copy of rundll32 loading a DLL from C:\\Users\\Public.",
        "event": {
          "CommandLine": "svchelper.exe C:\\Users\\Public\\lib.dll,Start",
          "Image": "C:\\Users\\Public\\svchelper.exe",
          "OriginalFileName": "RUNDLL32.EXE",
          "ParentImage": "C:\\Windows\\System32\\cmd.exe",
          "User": "EXAMPLE\\bob"
        }
      },
      {
        "description": "A DLL downloaded into the user's Downloads folder loaded by rundll32 from Explorer.",
        "event": {
          "CommandLine": "\"C:\\Windows\\SysWOW64\\rundll32.exe\" \"C:\\Users\\carol\\Downloads\\invoice.dll\",#1",
          "Image": "C:\\Windows\\SysWOW64\\rundll32.exe",
          "OriginalFileName": "RUNDLL32.EXE",
          "ParentImage": "C:\\Windows\\explorer.exe",
          "User": "EXAMPLE\\carol"
        }
      }
    ],
    "benign": [
      {
        "description": "The Control Panel opening an applet from System32.",
        "event": {
          "CommandLine": "rundll32.exe C:\\Windows\\System32\\shell32.dll,Control_RunDLL desk.cpl",
          "Image": "C:\\Windows\\System32\\rundll32.exe",
          "OriginalFileName": "RUNDLL32.EXE",
          "ParentImage": "C:\\Windows\\explorer.exe",
          "User": "EXAMPLE\\alice"
        }
      },
      {
        "description": "A vendor DLL under Program Files run through rundll32.",
        "event": {
          "CommandLine": "rundll32.exe \"C:\\Program Files\\Contoso\\helper.dll\",Setup",
          "Image": "C:\\Windows\\System32\\rundll32.exe",
          "OriginalFileName": "RUNDLL32.EXE",
          "ParentImage": "C:\\Program Files\\Contoso\\setup.exe",
          "User": "EXAMPLE\\bob"
        }
      },
      {
        "description": "Another program opening a file from the user's Downloads folder.",
        "event": {
          "CommandLine": "notepad.exe C:\\Users\\carol\\Downloads\\readme.txt",
          "Image": "C:\\Windows\\System32\\notepad.exe",
          "OriginalFileName": "NOTEPAD.EXE",
          "ParentImage": "C:\\Windows\\explorer.exe",
          "User": "EXAMPLE\\carol"
        }
      }
    ]
  },
  "schema_version": 1,
  "source_language": null,
  "title": "Rundll32 Loading a DLL From a User-Writable Folder"
}
```

`attack_check.json`, written by `attack-validate` and `check spec` on a pass:

```json
{
  "attack_version": "20.1",
  "tactics": [
    "stealth"
  ],
  "techniques": {
    "T1218.011": "Rundll32"
  }
}
```
