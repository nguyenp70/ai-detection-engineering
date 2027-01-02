# Run report: 20261231-120000-rundll32-user-writable

Created 2026-12-31T12:00:00+00:00.

## Request

> Alert when rundll32 loads a DLL from a user-writable folder (synthetic dry-run request).

## Models and steps

No workflow steps recorded in run.json (a dry run plays the agents with fixtures).

## Spec

* Title: Rundll32 Loading a DLL From a User-Writable Folder
* Detects: rundll32.exe loading a DLL from a user-writable folder (a user profile's AppData or Downloads folder, or C:\Users\Public).
* Device: windows (windows / process_creation)
* ATT&CK 20.1 (validated by code): tactics stealth; techniques T1218.011 Rundll32
* Severity: high
* Schedule: every 15 minutes, looking back 20 minutes
* Expected alerts per day: 0 to 3 (Rundll32 loading DLLs from user folders is rare on managed workstations; a few per-user installers do it.)
* Scenarios: 3 attack, 3 benign

## Overlap with existing rules

* Verdict: new
* Compared: proc_creation_comsvcs_minidump, proc_creation_office_spawn_script_host, proc_creation_whoami_privilege_discovery, proc_creation_certutil_download_decode, proc_creation_mshta_remote_or_inline_script
* Reason: proc_creation_comsvcs_minidump shares T1218.011 but only matches rundll32 calling the MiniDump export of comsvcs.dll; it matches none of the spec's attack events (event_hits.json).
* Reason: proc_creation_office_spawn_script_host matches Office starting a shell or script host; rundll32 appears there only as a child of Office, and it matches no spec event.
* Reason: proc_creation_whoami_privilege_discovery, proc_creation_certutil_download_decode and proc_creation_mshta_remote_or_inline_script share only the process_creation fields and detect other programs.
* Decision: proceed yes; user's answer: not asked (verdict new)

## Rulebook decisions

| Entry | Risk | Relevant | Narrowed | How / reason |
|---|---|---|---|---|
| RB-001 | high | no | no | Not relevant: the rule needs rundll32 by image or original file name, so Microsoft.exe with OriginalFileName Microsoft.exe can never match. Its suppress events are still tested as no_match cases. |

## Frozen rulebook and template

| Copy | SHA-256 of the copy | SHA-256 at git HEAD | Same as HEAD |
|---|---|---|---|
| 03-author/rulebook.md | edda3c34cd478f4624b8f48a7a5e09ecd0f7927c7b88cd6c009c90fe10a7c527 | edda3c34cd478f4624b8f48a7a5e09ecd0f7927c7b88cd6c009c90fe10a7c527 | yes |
| 03-author/sigma_rule.md | 81d9ab17f002786db513c34b774cb300a2d65648024295b06efd11bf2973a218 | 81d9ab17f002786db513c34b774cb300a2d65648024295b06efd11bf2973a218 | yes |

## Validation harness

### attempt-1

| Gate | Result | Detail |
|---|---|---|
| template | pass | metadata, notes and all pySigma validators pass |
| compile | pass | parses and converts for duckdb, splunk and elastic |
| unit | pass | matches all 3 match cases and none of 5 no_match cases |
| rulebook | pass | follows every applicable rulebook entry |
| replay | pass | the attack/benign split agrees with tests/replay.yml |
| fp_baseline_a | pass | 0 hits |
| fp_baseline_b | pass | 0 hits |
| golden_build | pass | python -m dac build output equals tests/golden |
| coverage | pass | reports/attack_coverage.md and the layer regenerated |
| fp_gate | pass | no rule over its budget or above its base-ref hits |
| project01_suite | pass | 718 tests: 0 failed, 0 errors, 0 skipped |

Final status: passed after 1 attempt(s).

## Files applied to project 01

Not applied: `python -m translator apply RUN_DIR` writes them after the harness passes.

## Human checks still needed

* Replay: unit_tested_only. Check the reason: Proposed by project 02 run 20261231-120000-rundll32-user-writable: the rule has no attack-event hit on the pinned OTRF recordings (attack/benign split), so only its unit cases test it.
* FP budget: none needed (0 hits on the measured baselines).
* Update the rule and test counts in 01-detection-as-code/README.md by hand.
