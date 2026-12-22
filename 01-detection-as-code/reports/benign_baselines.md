# Benign baselines and false-positive measurement (M4)

This page explains how false positives are measured and what the numbers can and cannot tell you. The numbers themselves are in [fp_report.md](fp_report.md) (and [fp_report.json](fp_report.json) for scripts). Both are written by:

```bash
source .venv/bin/activate
python scripts/fp_report.py
```

The run takes about 2 seconds. Its output depends only on the rules, the recordings in `data/` and the generator seed, so two runs give byte-identical files. `tests/test_fp_report.py` regenerates the report and fails if the committed copy differs.

There are two benign baselines, reported separately, because they fail in different ways. Baseline A is real Windows telemetry but tiny and from a lab. Baseline B is large but contains only what the generator was written to produce.

## Baseline A: OTRF recordings minus the attack

**Source.** The 14 OTRF Security-Datasets recordings used by the replay tests (`tests/replay.yml`, pinned and hash-checked). The script checks each file's SHA-256 before using it and skips recordings that are not downloaded.

**How benign events are told apart from attack events.** Each recording is split by process lineage:

1. `tests/attack_labels.yml` names, for each recording, the processes that ran the attack (the roots), with the reason for each. The roots come from the OTRF metadata (the tool used and the operator commands in `simulation.adversary_view`) and from the attack evidence in `tests/replay.yml`: each attack event was traced up its Sysmon 1 parent chain to the process that issued the operator's command. That is the Empire agent, the operator's cmd or PowerShell window, or the first attack process when its parent is a shared system process (the user's `explorer.exe` for the VBS launcher, a DCOM-started `WmiPrvSE.exe` for the remote WMIC call). Where the metadata lists an Empire agent PID that also appears in the recording, it matches the root (3 recordings) or the root's child (the VBS launcher's PowerShell).
2. `dac.baselines` adds every process the roots started, at any depth, using the Sysmon 1 `ParentProcessGuid` links.
3. A Sysmon event is attack when its acting process is in that set: `SourceProcessGUID` for Sysmon 8 and 10, `ProcessGuid` for the others. Every other event, including all non-Sysmon events, is baseline A.

**Checks.** `tests/test_baselines.py` checks that every root appears in its recording and that the split agrees with `tests/replay.yml` for every rule and recording: each expected attack hit lands on an attack event, and every other hit lands on a benign event. The script also refuses to write a report if they disagree. The Security 1102 log clears are marked `lab_housekeeping: true` in `tests/replay.yml`, so they are expected on the benign side.

**Volume (2026-12-07 run).** 28,063 events, of which 3,139 are attack and 24,924 benign. Of the benign events, the rules' log sources see 42 Sysmon 1 (process creation), 6,585 Sysmon 10 (process access), 1,642 Sysmon 13 (registry value set) and 9,271 Security events. Per-recording counts are in the report.

**Limits.**

- **Lab hosts.** All events come from two or three lab VMs (`WORKSTATION5`, `WORKSTATION6`, `MORDORDC`) with no real users and few applications. They have none of the management agents, updaters, logon scripts or help-desk activity that cause most false positives in a real network.
- **Small volume.** Each recording covers seconds to about two minutes. Only 42 benign process-creation events exist across all 14 recordings, so 13 of the 16 rules search almost nothing. A count of 0 here is weak evidence.
- **Lab housekeeping.** The lab clears the Security log before 4 of the 14 recordings (one Security 1102 event each) and runs its own tools (a Wireshark capture, Microsoft Monitoring Agent scripts). These are counted as benign. The 4 baseline A hits of `win_security_audit_log_cleared` are these clears: correct detections of a benign action.
- **Lineage misses brokered activity.** Attack side effects started through a Windows service are not linked to the attack and stay in baseline A. Examples: the UWP Calculator that svchost starts after the mshta payload runs `calc.exe`, the UAC `consent.exe` during the fodhelper bypass, and whatever the Task Scheduler service on WORKSTATION6 does for the remote `schtasks /S WORKSTATION6`. No rule matched any of these, but a future rule could, and would then show a false positive that is really attack activity.
- **Security events are not split.** The Security channel has no process GUID in the fields the pipeline reads, so all Security events, including 4688 events for attack processes, count as benign. The only Security rule matches event 1102, and every 1102 in the recordings is a lab log clear.
- **Not independent of precision.** Baseline A hits are the same events as the false positives in "precision on attack data" below. They are two views of one dataset, not two measurements.
- **Hand labels.** The roots are a judgment from the metadata and the process trees. The checks above confirm they are consistent with the replay expectations, not that every attack event was found.

## Baseline B: synthetic benign generator

**Source.** `dac.benign` simulates a fictional office network (Contoso, the usual Microsoft example company) for 5 working days: 40 workstations (3 IT staff, 5 finance, 8 users of a legacy intranet HTA app, every third one with a Group Policy printer logon script) and 5 servers. It writes 45,954 events with the field names of `dac.events.SCHEMAS`: 17,167 process creation, 4,674 process access, 3,395 registry value set and 20,718 Security.

**What it generates.** Everyday activity: logons, Office, browsers, Windows background processes, updaters, Defender, everyday admin commands that use the same binaries as the rules but not the flags they look for (`net use`, `certutil -hashfile`, `wmic qfe`, `reg export` of a non-credential key, `schtasks /query`, `whoami /upn`). On top of that, the behavior that each rule's `falsepositives` note predicts:

| Rule | Behavior generated (rate per host per day) |
|---|---|
| `proc_creation_whoami_privilege_discovery` | Domain logon script runs `whoami /groups` at each logon (1 to 3 logons); a Group Policy SYSVOL logon script does the same on a third of workstations; the finance script runs it inside a `for /f` loop; IT staff run `whoami /all`, `/priv` or `/groups` (1.0) |
| `proc_access_lsass_memory_read` | Daily software inventory reads every process's modules, lsass included, with 0x1410 (1.0); server backup agent opens lsass with 0x1fffff (1.0) |
| `proc_creation_net_domain_account_discovery` | Help desk looks up a colleague with `net user <name> /domain` (6.0 on IT workstations) |
| `proc_creation_powershell_encoded_command` | Server management agent runs encoded health checks as SYSTEM (4.0 on servers) |
| `registry_set_run_key_suspicious_value` | Per-user apps in AppData (Teams, Spotify, Zoom, Slack, Discord, OneDrive) rewrite their Run value on install or update (0.4); an agent in ProgramData adds a Run value (0.02) |
| `proc_creation_mshta_remote_or_inline_script` | Legacy intranet HTA apps from a URL or a file share (1.0 for 8 users) |
| `proc_creation_reg_save_credential_hives` | Nightly system-state backup saves the SYSTEM and SOFTWARE hives (1.0 on servers) |
| `proc_creation_office_spawn_script_host` | Finance Excel macro copies an export with `cmd.exe /c copy` (1.0 on finance workstations) |
| `proc_creation_schtasks_create_suspicious` | Per-user updater task in AppData (0.05); admin maintenance task wrapping PowerShell (0.1 on servers) |
| `proc_creation_certutil_download_decode` | Admin fetches a CRL with `-urlcache` (0.2 on IT workstations); installer decodes a Base64 payload (0.02) |
| `proc_creation_net_group_member_add` | Admin grants Remote Desktop Users membership (0.2 on IT workstations) |
| `proc_creation_wmic_process_create` | Legacy server script starts a process through WMIC (0.2 on servers) |
| `proc_creation_net_user_add` | Provisioning script creates a local service account (0.05 on servers) |
| `proc_creation_wevtutil_clear_log`, `win_security_audit_log_cleared` | One workstation is re-imaged and its setup script clears the logs |
| `proc_creation_comsvcs_minidump` | Nothing: its note says "rare", and no benign generator would be credible |

All rates are in `WORKSTATION_RATES`, `IT_WORKSTATION_RATES`, `FINANCE_WORKSTATION_RATES`, `TIMESHEET_USER_RATES` and `SERVER_RATES`. Daily counts are drawn from a Poisson distribution with those means.

**Determinism.** All randomness comes from one `random.Random(seed)` (seed 1337 by default), and nothing depends on the clock, the machine or set ordering. The report prints the SHA-256 of the generated events; `tests/test_benign_generator.py` checks that the same seed gives the same events and a different seed does not, and that every event has exactly its log source's fields with the right types.

**Output location.** The events are regenerated on every run (about 0.05 s) and never committed. The script writes them to a temporary folder only to bulk-load them into DuckDB (row-by-row inserts took 18 s) and deletes it afterwards. `--benign-dir data/benign` keeps them as JSONL for inspection, under the gitignored `data/`. What is committed is small: the generator code, the seed, and the report with the digest (about 9 KB of markdown and 18 KB of JSON).

**Limits.** The generator measures only what it was written to generate.

- **The rates are assumptions, not observations.** They are a plausible small office, chosen by hand. The ranking of rules by noise follows from them. With no logon scripts that call `whoami`, the lsass inventory scans would be the noisiest behavior; with apps that rewrite their Run value at every start, the run-key rule would climb.
- **Unknown false positives are missing by definition.** Any benign behavior nobody wrote down is not there, so a rule's real false positives can only be higher than baseline B shows, never lower.
- **Fields are limited to the rule schemas.** No host name, time, signer, hash or grandparent process, so the baseline cannot evaluate tuning that would use them.
- **Products and paths.** Contoso products are invented. Per-user apps use their usual public install paths, but when they write their Run value is an approximation.
- Every event is benign by construction, so baseline B gives false-positive counts only, not precision.

## Precision on attack data

Over the 14 replay recordings, precision is hits on attack events divided by all hits. The false positives are the baseline A hits. Result: 23 of 27 hits are attack, 0.85 overall. The 11 replay-tested rules score 1.00. `win_security_audit_log_cleared` scores 0.00 (0 of 4), because its 4 hits are the lab's own log clears (marked `lab_housekeeping`, so the coverage matrix counts it as unit-tested). The 4 rules with no public recording have no hits and no precision.

This is thin evidence. M3 already asserted that each rule returns exactly the hand-counted attack hits and 0 everywhere else, and baseline A is small and from a lab. So a precision of 1.00 here means "no false positives in a few minutes of lab telemetry", not "no false positives".

## Tuning: `proc_creation_whoami_privilege_discovery`

**Why this rule.** It is the noisiest rule across both baselines: 559 hits on baseline B and 0 on baseline A. The noisiest rule on baseline A alone is `win_security_audit_log_cleared` (4 hits), but those 4 hits are the same events as its 4 replay hits in `tests/replay.yml` (real log clears, marked `lab_housekeeping`). Any filter that removed them would change its replay counts, so it was not tuned. A Security 1102 event does not say who cleared the log or why.

**The filter.** `filter_logon_script` excludes whoami when its parent is the Windows `cmd.exe` (System32 or SysWOW64) and the parent's command line is exactly `cmd /c` followed by one `.bat` or `.cmd` file on a `NETLOGON` or `SYSVOL` share, with nothing else:

```yaml
filter_logon_script:
  ParentImage:
    - 'C:\Windows\System32\cmd.exe'
    - 'C:\Windows\SysWOW64\cmd.exe'
  ParentCommandLine|re|i: '^"?([a-z]:\\windows\\(system32|syswow64)\\)?cmd(\.exe)?"?\s+/c\s+("+\\\\[^\\"\s]+\\(netlogon|sysvol)\\[^"&|<>^]*\.(bat|cmd)"[\s"]*|\\\\[^\\"\s]+\\(netlogon|sysvol)\\[^"&|<>^\s]*\.(bat|cmd)\s*)$'
condition: all of selection_* and not filter_logon_script
```

**Why it generalizes.**

- It describes a Windows mechanism, not the baseline's events. Domain logon scripts, both the user's script path and Group Policy logon scripts, are served from the domain controllers' `NETLOGON` and `SYSVOL` shares, and Windows starts `.bat` and `.cmd` scripts through `cmd /c`. The filter names no domain, server, script name, user, host or group. The new unit cases use a different domain (`fabrikam.com`), a DC host name instead of the domain name, the SysWOW64 `cmd.exe`, a space in the file name and an upper-case `/C`, none of which the generator produces.
- Changing those scripts takes domain-admin rights. An attacker who can do that already controls the domain, so a whoami alert from a logon script adds little.
- It is strict about shape. A quoted script path may contain spaces; an unquoted one ends at the first space. A command chained after the script (`&`, `|`, `<`, `>`), an argument after the script path (quoted or not), a share that is not NETLOGON or SYSVOL, a local script, a renamed or relocated `cmd.exe`, and `NETLOGON` appearing elsewhere on the command line all still alert. These are the new `match` cases in `tests/cases/proc_creation_whoami_privilege_discovery.yml`. Three `no_match` cases cover the filtered side, including an unquoted single script path.
- It leaves the attack behavior alone. Both replay hits (`whoami /groups` started by the Empire agent's PowerShell) still fire, and no unit case changed.

**What it does not cover.** Logon scripts written in PowerShell or VBScript, scripts started with arguments, and scripts that run whoami through a child `cmd.exe` (a `for /f` loop) still alert. This is why 43 logon-script hits remain on baseline B. The rule's `falsepositives` note now says so.

**Residual risk.** The filter cannot check that the share's host is a domain controller, so an attacker could host their own share named `NETLOGON` and start whoami from a script on it. Parent-process spoofing could also fake the parent. Both take more effort than running whoami directly, and the rule is level `low`. A deployment can pin the host part of the path to its own domain name. Text inside a single pair of quotes counts as one path, so a quoted `"\\host\NETLOGON\a.cmd x.bat"` is still excluded; this is what keeps quoted paths with spaces excluded.

**Before and after** (from [fp_report.md](fp_report.md); the pre-tuning rule is kept at `reports/tuning/proc_creation_whoami_privilege_discovery.before.yml` so every run measures both):

| Measure | Before | After |
|---|---|---|
| Baseline B hits | 559 | 67 (-492, -88.0%) |
| Baseline A hits | 0 | 0 |
| Replay attack hits | 2 | 2 |
| Unit cases | 5 match, 4 no_match, pass | 15 match, 7 no_match, pass |

Of the 67 remaining baseline B hits, 43 are the finance `for /f` logon script and 24 are IT staff troubleshooting. Because baseline B's rates are assumptions, the 88% is the reduction on this synthetic baseline, not a forecast for a real network. Any summary that quotes it should say "on a synthetic benign baseline".
