# OTRF dataset schema

This file describes the OTRF Security-Datasets recordings used by the tests, how to get them, how they load into DuckDB, and how Sigma field names map to their columns. The first sections cover `empire_shell_reg_dump_sam`, the M2 recording. [Replay recordings](#replay-recordings-m3) lists the 13 recordings added for the M3 replay tests (`tests/replay.yml`, `tests/test_replay.py`) and how they differ from it.

## Dataset

| | |
|---|---|
| Recording | Empire `shell reg save HKLM\sam` (ATT&CK T1003.002, SAM credential dump) |
| Source | [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets), `datasets/atomic/windows/credential_access/host/empire_shell_reg_dump_sam.zip` |
| Pinned URL | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/empire_shell_reg_dump_sam.zip` |
| License | MIT ([LICENSE](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE)) |
| Zip SHA-256 | `5a8ee19860f35da6d4bcadf15178a085b469086c461d3d873d0f4adedba41f0a` |
| JSON file | `empire_shell_reg_dump_sam_2020-09-22042823.json`, 2,784,807 bytes, SHA-256 `8ff701f4a11a0b1e79bc614caa2d641e0d595e3fccba0e9fbef8610f1f934b7a` |
| Events | 738, from 2020-09-22 08:28:23 to 08:29:29 UTC |
| Hosts | `WORKSTATION5.theshire.local` (where the attack runs), `WORKSTATION6.theshire.local`, `MORDORDC.theshire.local` (OTRF lab names) |

The data is not in git (`data/*` is ignored). Download it over HTTPS and check the hash:

```bash
cd data
curl -sSfL --proto '=https' --proto-redir '=https' -o empire_shell_reg_dump_sam.zip \
  https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/empire_shell_reg_dump_sam.zip
echo "5a8ee19860f35da6d4bcadf15178a085b469086c461d3d873d0f4adedba41f0a  empire_shell_reg_dump_sam.zip" | shasum -a 256 -c
unzip empire_shell_reg_dump_sam.zip
```

Tests in `tests/test_otrf_dataset.py` skip when the JSON file is missing. The replay tests for this recording skip too.

## Loading

`dac.datasets.load_otrf_dataset` runs:

```sql
CREATE TABLE events AS SELECT * FROM read_json_auto($path, timestampformat='ISO')
```

The file is newline-delimited JSON with one flat object per event. Each event has only the keys of its own event type, so the table has the union of all keys (126 columns) and most columns are NULL for most rows.

`timestampformat='ISO'` is required. DuckDB detects one timestamp format for the whole file. This file mixes `2020-09-22 04:28:20` (`EventTime`, `EventReceivedTime`) with `2020-09-22 08:28:20.866` (`UtcTime`, `CreationUtcTime`), so with auto-detection the load fails with "Could not parse string ... according to format specifier". With `ISO`, only `@timestamp` becomes a TIMESTAMP and the other time columns stay VARCHAR.

After loading, the function adds any column that a rule compiled with the OTRF pipeline can reference but the file lacks, as NULL. A missing field then matches nothing, as in Sigma, instead of failing the query. This recording has all of them, so nothing is added (checked by `test_dataset_has_every_column_the_pipeline_uses`).

## Event sources

| Channel | `SourceName` | EventID | Events |
|---|---|---|---|
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon` | 1 (process create) | 1 |
| | | 5 (process end) | 1 |
| | | 7 (image load) | 9 |
| | | 9 (raw disk access) | 3 |
| | | 10 (process access) | 401 |
| | | 11 (file create) | 4 |
| | | 12 (registry key create or delete) | 29 |
| | | 13 (registry value set) | 14 |
| | | 17, 18 (pipe events) | 1 each |
| `Security` or `security` | `Microsoft-Windows-Security-Auditing` | 5156, 5158 (WFP connection, bind) | 65 |
| | | 4688 (process create), 4689, 4624, 4627, 4634, 4672, 4703 | 1 each |
| `Windows PowerShell` | `PowerShell` | 800 | 109 |
| `Microsoft-Windows-PowerShell/Operational` | `Microsoft-Windows-PowerShell` | 4103 | 93 |

## Replay recordings (M3)

All from [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT license) at commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`, under `datasets/atomic/windows/`. The pinned URL of each zip is `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/` followed by the path. `tests/replay.yml` lists the same paths and hashes, and `test_dataset_file_matches_recorded_hash` checks each JSON file against its hash.

| Recording (zip stem) | Path under `datasets/atomic/windows/` | Zip bytes | Zip SHA-256 | JSON bytes | JSON SHA-256 |
|---|---|---|---|---|---|
| `psh_lsass_memory_dump_comsvcs` | `credential_access/host/` | 17,957 | `0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae` | 286,839 | `264d9048698e79bb7dbca12a770edd9ed947ea8a518965af747ed64e57f176e5` |
| `cmd_lsass_memory_dumpert_syscalls` | `credential_access/host/` | 12,915 | `a28dbf708685a80edfb0b3d2a00c9bf196dd394fc1d61a933878841f4872a7ed` | 180,023 | `7657d2456f111a129038376c68d97e1e37e44459e370140745cfe2007916428f` |
| `cmd_mshta_javascript_getobject_sct` | `defense_evasion/host/` | 125,926 | `976a705690dcc296ba132b9cd594c004265911e9e40d402c879dd06eddbbc057` | 2,242,534 | `bc2ee0ae287a8f9bd15a927877a9161e08ab37d2385e3f202f8151c05f300728` |
| `cmd_mshta_vbscript_execute_psh` | `defense_evasion/host/` | 88,544 | `f5f700bc986bbe73edcc209754b28a3e0ad38c56877f7fc5ed6fd04bc036d9f4` | 1,673,900 | `25aa24b5f631f19ac23f64db116c23e632295fb5f59040e966fa47e7758b2a32` |
| `empire_shell_samr_EnumDomainUsers` | `discovery/host/` | 99,564 | `b37c022ce7aa5fed3ad7087e2ec1f37d7b1089ec9bfe7b196f974295d255506b` | 2,085,734 | `14a245af9d4788fbab10df7bf7534bc1fde1a5c5857ce0f164b202b199a11f7e` |
| `empire_shell_rpc_samr_smb_group_domain_admins_standard_user` | `discovery/host/` | 224,198 | `aa5c2a87fc3a38e419e3a3885a886a3f4ea3abb0c2b4e219e06f086c9b54eacb` | 4,936,373 | `b1d3035c36de120a507e963b2ae14f6d4bd14a3a5cceef3502da89e9bdf0537a` |
| `empire_shell_net_localgroup_administrators` | `discovery/host/` | 107,970 | `7331af9e09f7cb457e7b5a44494e4b2612a810ae50254c6a2d996914d66fe663` | 2,426,321 | `ec94dae13d66fbc80cae2226497fad0187b01b1c5a7222346e1c650b91e82129` |
| `empire_wmic_add_user_backdoor` | `lateral_movement/host/` | 1,166,833 | `88502d9a8d90f17aa638d7331120d52e7295480ea5fc4a156463399181d1c6e1` | 27,157,614 | `d921af0b9c158ac57752005d260f0d15672b2621f87702cc6ec46c3e116cf800` |
| `empire_launcher_vbs` | `execution/host/` | 313,016 | `812da270cf8cda6f1948fb6275410f15dc1794d0bd6b623c9c25b2518285019c` | 5,625,164 | `d569bc556907e23acf638b762c0acfbbecba016b6b2e07a86356151a799b661c` |
| `schtask_create` | `lateral_movement/host/` | 126,281 | `74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de` | 2,036,014 | `b206c5200ccbe96eecf99d6f96c2362fa45035df2d3a6417f3ae11a1779473d8` |
| `empire_schtasks_creation_standard_user` | `persistence/host/` | 263,732 | `b073a18420c90394cd2b6ad7589c78d90eba32dc155ed04b12ac824a8fc591b4` | 5,105,815 | `6ba0e877d1e0757ddd7dbe9edc7abc885fa92f9ee01fe8fdfa2f16241eeaff0f` |
| `empire_uac_shellapi_fodhelper` | `privilege_escalation/host/` | 712,457 | `b8cc7aae826f5e4aea3ea47b2b6db69b062c39201de8de9621d5081622d3c504` | 12,633,800 | `437b0cd3b4f34371d0dd2395b419e4ad9e61cadffc81ec5d70a5e82f112cdf52` |
| `empire_persistence_registry_modification_run_keys_elevated_user` | `persistence/host/` | 102,384 | `2809354d679025859d723be3ceb1e2c9f9e5dde2ebec5bbea7c398e165a9b67d` | 2,227,952 | `0dbdf804174d25208341210dbaba6dc0e994e2e5da0a5806540fb543ad42ee6e` |

Each zip holds one JSON file, named like the zip with a recording timestamp appended (the `file` values in `tests/replay.yml`).

The quickest way to get all 14 recordings (these 13 and `empire_shell_reg_dump_sam`) is `python scripts/fetch_datasets.py`, which CI also runs. It reads the pinned `source` URL, paths and hashes from `tests/replay.yml`, downloads each missing zip over HTTPS, checks its SHA-256, unzips the JSON and checks that SHA-256 too. A mismatch fails the run, and files already in `data/` are never overwritten. To do the same by hand, download, check and unzip all of them:

```bash
cd data
base=https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows
for path in \
  credential_access/host/psh_lsass_memory_dump_comsvcs.zip \
  credential_access/host/cmd_lsass_memory_dumpert_syscalls.zip \
  defense_evasion/host/cmd_mshta_javascript_getobject_sct.zip \
  defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip \
  discovery/host/empire_shell_samr_EnumDomainUsers.zip \
  discovery/host/empire_shell_rpc_samr_smb_group_domain_admins_standard_user.zip \
  discovery/host/empire_shell_net_localgroup_administrators.zip \
  lateral_movement/host/empire_wmic_add_user_backdoor.zip \
  execution/host/empire_launcher_vbs.zip \
  lateral_movement/host/schtask_create.zip \
  persistence/host/empire_schtasks_creation_standard_user.zip \
  privilege_escalation/host/empire_uac_shellapi_fodhelper.zip \
  persistence/host/empire_persistence_registry_modification_run_keys_elevated_user.zip
do
  curl -sSfL --proto '=https' --proto-redir '=https' -O "$base/$path"
done
shasum -a 256 -c <<'EOF'
0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae  psh_lsass_memory_dump_comsvcs.zip
a28dbf708685a80edfb0b3d2a00c9bf196dd394fc1d61a933878841f4872a7ed  cmd_lsass_memory_dumpert_syscalls.zip
976a705690dcc296ba132b9cd594c004265911e9e40d402c879dd06eddbbc057  cmd_mshta_javascript_getobject_sct.zip
f5f700bc986bbe73edcc209754b28a3e0ad38c56877f7fc5ed6fd04bc036d9f4  cmd_mshta_vbscript_execute_psh.zip
b37c022ce7aa5fed3ad7087e2ec1f37d7b1089ec9bfe7b196f974295d255506b  empire_shell_samr_EnumDomainUsers.zip
aa5c2a87fc3a38e419e3a3885a886a3f4ea3abb0c2b4e219e06f086c9b54eacb  empire_shell_rpc_samr_smb_group_domain_admins_standard_user.zip
7331af9e09f7cb457e7b5a44494e4b2612a810ae50254c6a2d996914d66fe663  empire_shell_net_localgroup_administrators.zip
88502d9a8d90f17aa638d7331120d52e7295480ea5fc4a156463399181d1c6e1  empire_wmic_add_user_backdoor.zip
812da270cf8cda6f1948fb6275410f15dc1794d0bd6b623c9c25b2518285019c  empire_launcher_vbs.zip
74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de  schtask_create.zip
b073a18420c90394cd2b6ad7589c78d90eba32dc155ed04b12ac824a8fc591b4  empire_schtasks_creation_standard_user.zip
b8cc7aae826f5e4aea3ea47b2b6db69b062c39201de8de9621d5081622d3c504  empire_uac_shellapi_fodhelper.zip
2809354d679025859d723be3ceb1e2c9f9e5dde2ebec5bbea7c398e165a9b67d  empire_persistence_registry_modification_run_keys_elevated_user.zip
EOF
for zip in *.zip; do unzip -o "$zip"; done
```

### Contents

All 13 load with `load_otrf_dataset` and its defaults, like the M2 recording. Time ranges are Sysmon `UtcTime`. Sysmon 1, 10 and 13 are the events the process_creation, process_access and registry_set rules search.

| Recording | Events | UTC range | Hosts | Sysmon 1 / 10 / 13 | Security channel values | Columns | Added as NULL |
|---|---|---|---|---|---|---|---|
| `psh_lsass_memory_dump_comsvcs` | 184 | 2020-10-18 23:49:40 to 23:50:09 | `WORKSTATION5` | 1 / 68 / 15 | `Security` (36) | 88 | none |
| `cmd_lsass_memory_dumpert_syscalls` | 118 | 2020-10-19 02:56:05 to 02:56:18 | `WORKSTATION5` | 1 / 44 / 23 | `Security` (23) | 90 | none |
| `cmd_mshta_javascript_getobject_sct` | 1,151 | 2020-10-22 06:21:34 to 06:21:44 | `WORKSTATION5` | 5 / 420 / 65 | `Security` (94) | 131 | none |
| `cmd_mshta_vbscript_execute_psh` | 1,127 | 2020-10-22 06:57:55 to 06:58:08 | `WORKSTATION5` | 3 / 184 / 48 | `Security` (233) | 100 | none |
| `empire_shell_samr_EnumDomainUsers` | 633 | 2020-09-21 23:35:26 to 23:36:09 | `WORKSTATION5`, `WORKSTATION6`, `MORDORDC` (`.theshire.local`) | 2 / 179 / 60 | `Security`, `security` (90) | 162 | none |
| `empire_shell_rpc_samr_smb_group_domain_admins_standard_user` | 1,749 | 2020-09-21 08:08:49 to 08:10:19 | same three, plus `WORKSTATION6` without the domain on some events | 2 / 997 / 49 | `Security`, `security` (276) | 158 | none |
| `empire_shell_net_localgroup_administrators` | 884 | 2020-09-21 23:18:41 to 23:19:17 | same three | 2 / 400 / 13 | `Security`, `security` (229) | 155 | none |
| `empire_wmic_add_user_backdoor` | 12,278 | 2020-09-14 12:05:44 to 12:06:47 | same three | 25 / 1,655 / 1,143 | `Security` (6,138) | 231 | none |
| `empire_launcher_vbs` | 2,067 | 2020-09-04 20:09:38 to 20:10:48 | same three | 5 / 324 / 63 | `Security` (652) | 162 | none |
| `schtask_create` | 1,041 | 2020-12-19 11:59:21 to 12:00:30 | `WORKSTATION5`, `WORKSTATION6` (`.theshire.local`) | 10 / 404 / 39 | `Security` (133) | 145 | none |
| `empire_schtasks_creation_standard_user` | 1,297 | 2020-09-21 07:15:25 to 07:17:36 | same three as the Empire recordings | 1 / 584 / 24 | `Security`, `security` (233) | 149 | none |
| `empire_uac_shellapi_fodhelper` | 4,139 | 2020-09-04 07:29:45 to 07:31:11 | same three | 18 / 948 / 146 | `Security`, `security` (669) | 175 | none |
| `empire_persistence_registry_modification_run_keys_elevated_user` | 657 | 2020-07-22 04:18:46 to 04:19:34 | `WORKSTATION5`, `WORKSTATION6`, `MORDORDC` (`.mordor.local`) | 0 / 30 / 13 | `Security` (393) | 140 | `CommandLine`, `ParentImage`, `ParentCommandLine`, `IntegrityLevel` |

### Differences from the M2 recording

- **Two export formats.** The Empire recordings (2020-07 to 2020-09, "Mordor shire" lab) were shipped by NXLog like the M2 one: they have `EventTime`, `EventReceivedTime` and `@timestamp`. The 2020-10 and 2020-12 recordings (`psh_lsass_memory_dump_comsvcs`, `cmd_lsass_memory_dumpert_syscalls`, both `cmd_mshta_*`, `schtask_create`; OTRF calls their environment "Lab VM") have `TimeCreated` and no `EventTime`. The comsvcs and dumpert files also have no `@timestamp`. Both formats use the same `Channel`, `EventID`, `SourceName` and Sysmon field names, so the same pipeline works without changes.
- **`TimeCreated` is local time, without AM/PM.** It is the lab VM's local time (UTC-4), written on a 12-hour clock with the AM/PM marker dropped. In `psh_lsass_memory_dump_comsvcs`, `TimeCreated` 07:49:39.776 is 19:49 local, 23:49 UTC. Use `UtcTime` to order Sysmon events. The Security 1102 events have only `TimeCreated`.
- **Short host names.** The four 2020-10 Lab VM recordings write `Hostname` as `WORKSTATION5`, not the FQDN.
- **No Sysmon 1 in the run-key recording.** `empire_persistence_registry_modification_run_keys_elevated_user` has no process creation events, so it lacks four process_creation columns. The loader adds them as NULL and the process_creation rules return 0 on it.
- **`EventType` on Sysmon 13.** It is `SetValue` in the run-key, wmic, launcher_vbs and fodhelper recordings and in the Lab VM recordings, and missing in the other 2020-09-21 Empire recordings, as in the M2 one. No rule uses it.
- **Security 1102.** The four Lab VM recordings from 2020-10 each start with a Security 1102 (provider `Microsoft-Windows-Eventlog`), and the two mshta ones also with two System 104 events: the lab cleared its logs before recording.
- **Process creation still means Sysmon 1.** Every replay recording except the run-key one also has Security 4688 events, which the pipeline ignores, as for the M2 recording. The run-key recording has neither Sysmon 1 nor 4688.

Not used, for reference: at the pinned commit, `lateral_movement/host/purplesharp_ad_playbook_I` and `defense_evasion/host/cmd_wevtutil_modify_security_eventlog_path` fail to load with the loader's defaults. DuckDB infers the schema from a sample of rows, and a key that first appears after the sample (`MiniportNameLen`, `updateTitle`) raises "unknown key". `sample_size=-1` loads them. The loader was not changed because no replay recording needs it.

## Sigma fields to OTRF columns

These are the fields the rules in `rules/` use, or that `dac.events.SCHEMAS` defines for the synthetic tests.

| Log source | Sigma field | OTRF column | Notes |
|---|---|---|---|
| all | `Provider_Name` | `SourceName` | NXLog writes the event provider as `SourceName`, and so do the Lab VM exports among the replay recordings. The only rename needed. |
| all | `EventID`, `Channel` | same | `EventID` is BIGINT. |
| process_creation (Sysmon 1) | `Image`, `OriginalFileName`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `IntegrityLevel` | same | |
| process_access (Sysmon 10) | `SourceImage`, `TargetImage`, `GrantedAccess`, `CallTrace` | same | `GrantedAccess` is a hex string such as `0x1fffff`. |
| registry_set (Sysmon 13) | `TargetObject`, `Details`, `Image` | same | |
| registry_set (Sysmon 13) | `EventType` (`SetValue`) | not available in this recording | The shipper dropped Sysmon's `EventType` on registry events and kept its own value in `EventTypeOrignal` (`INFO`). On other Sysmon events `EventType` is `INFO`. Some replay recordings do have `SetValue` (see below). No rule here uses it. |
| security | `SubjectUserName`, `SubjectDomainName` | same | |

How the pipeline (`dac.pipelines.otrf_pipeline`) handles the table:

- It renames `Provider_Name` to `SourceName`.
- It adds a condition that selects each log source's events from the mixed table: process_creation is Sysmon event 1, process_access is Sysmon event 10, registry_set is Sysmon event 13, and the security service is `Channel = 'Security'`. String conditions compile to `ILIKE`, so the lower-case `security` channel value in this file matches too.
- A rule for any other log source fails to compile instead of searching every event.

Security event 4688 also records process creation, with `NewProcessName` for `Image`, `ParentProcessName` for `ParentImage`, and no `OriginalFileName`. The pipeline does not use it: the recording has Sysmon event 1 for the same process, and adding 4688 would count each process twice.

## All columns (empire_shell_reg_dump_sam)

Event sources give the channel and EventIDs. Sysmon is `Microsoft-Windows-Sysmon/Operational`, PowerShell is `Microsoft-Windows-PowerShell/Operational`, and PowerShell classic is `Windows PowerShell`. "all" means every row has a value.

| Column | Type | Rows with a value | Event sources |
|---|---|---|---|
| `Keywords` | BIGINT | 738 | all |
| `SeverityValue` | BIGINT | 738 | all |
| `SourceImage` | VARCHAR | 401 | Sysmon 10 |
| `EventID` | BIGINT | 738 | all |
| `ProviderGuid` | VARCHAR | 629 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18; Security 4624, 4627, 4634, 4672, 4688, 4689, 4703, 5156, 5158 |
| `ExecutionProcessID` | BIGINT | 738 | all |
| `Channel` | VARCHAR | 738 | all |
| `host` | VARCHAR | 738 | all |
| `AccountType` | VARCHAR | 557 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18 |
| `UserID` | VARCHAR | 557 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18 |
| `SourceProcessGUID` | VARCHAR | 401 | Sysmon 10 |
| `ThreadID` | BIGINT | 738 | all |
| `TargetImage` | VARCHAR | 401 | Sysmon 10 |
| `GrantedAccess` | VARCHAR | 401 | Sysmon 10 |
| `EventType` | VARCHAR | 693 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11; Security 4624, 4627, 4634, 4672, 4688, 4689, 4703, 5156, 5158; PowerShell classic 800 |
| `Opcode` | VARCHAR | 738 | all |
| `EventTime` | VARCHAR | 738 | all |
| `EventReceivedTime` | VARCHAR | 738 | all |
| `@timestamp` | TIMESTAMP | 738 | all |
| `SourceModuleType` | VARCHAR | 738 | all |
| `port` | BIGINT | 738 | all |
| `AccountName` | VARCHAR | 557 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18 |
| `RecordNumber` | BIGINT | 738 | all |
| `SourceProcessId` | VARCHAR | 401 | Sysmon 10 |
| `SourceThreadId` | VARCHAR | 401 | Sysmon 10 |
| `Task` | BIGINT | 738 | all |
| `Domain` | VARCHAR | 557 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18 |
| `@version` | VARCHAR | 738 | all |
| `OpcodeValue` | BIGINT | 629 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18; Security 4624, 4627, 4634, 4672, 4688, 4689, 4703, 5156, 5158 |
| `SourceModuleName` | VARCHAR | 738 | all |
| `TargetProcessGUID` | VARCHAR | 401 | Sysmon 10 |
| `Severity` | VARCHAR | 738 | all |
| `SourceName` | VARCHAR | 738 | all |
| `Version` | BIGINT | 629 | PowerShell 4103; Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18; Security 4624, 4627, 4634, 4672, 4688, 4689, 4703, 5156, 5158 |
| `TargetProcessId` | VARCHAR | 401 | Sysmon 10 |
| `Category` | VARCHAR | 738 | all |
| `CallTrace` | VARCHAR | 401 | Sysmon 10 |
| `UtcTime` | VARCHAR | 464 | Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18 |
| `Hostname` | VARCHAR | 738 | all |
| `RuleName` | VARCHAR | 464 | Sysmon 1, 5, 7, 9, 10, 11, 12, 13, 17, 18 |
| `tags` | VARCHAR[] | 738 | all |
| `Application` | VARCHAR | 65 | Security 5156, 5158 |
| `ProcessId` | VARCHAR | 69 | Security 4624, 4688, 4689, 4703, 5156, 5158 |
| `Message` | VARCHAR | 181 | Security 4624, 4627, 4634, 4672, 4688, 4689, 4703, 5156, 5158; PowerShell classic 800 |
| `FilterRTID` | VARCHAR | 65 | Security 5156, 5158 |
| `LayerRTID` | VARCHAR | 65 | Security 5156, 5158 |
| `Protocol` | VARCHAR | 65 | Security 5156, 5158 |
| `SourcePort` | VARCHAR | 65 | Security 5156, 5158 |
| `LayerName` | VARCHAR | 65 | Security 5156, 5158 |
| `SourceAddress` | VARCHAR | 65 | Security 5156, 5158 |
| `RemoteUserID` | VARCHAR | 22 | Security 5156 |
| `Direction` | VARCHAR | 22 | Security 5156 |
| `DestPort` | VARCHAR | 22 | Security 5156 |
| `DestAddress` | VARCHAR | 22 | Security 5156 |
| `RemoteMachineID` | VARCHAR | 22 | Security 5156 |
| `ActivityID` | VARCHAR | 93 | PowerShell 4103 |
| `Payload` | VARCHAR | 93 | PowerShell 4103 |
| `ERROR_EVT_UNRESOLVED` | BOOLEAN | 93 | PowerShell 4103 |
| `ContextInfo` | VARCHAR | 93 | PowerShell 4103 |
| `TargetObject` | VARCHAR | 43 | Sysmon 12, 13 |
| `EventTypeOrignal` | VARCHAR | 45 | Sysmon 12, 13, 17, 18 |
| `ProcessGuid` | VARCHAR | 63 | Sysmon 1, 5, 7, 9, 11, 12, 13, 17, 18 |
| `Image` | VARCHAR | 63 | Sysmon 1, 5, 7, 9, 11, 12, 13, 17, 18 |
| `Details` | VARCHAR | 14 | Sysmon 13 |
| `PipeName` | VARCHAR | 2 | Sysmon 17, 18 |
| `ParentImage` | VARCHAR | 1 | Sysmon 1 |
| `LogonGuid` | VARCHAR | 2 | Sysmon 1; Security 4624 |
| `CommandLine` | VARCHAR | 2 | Sysmon 1; Security 4688 |
| `User` | VARCHAR | 1 | Sysmon 1 |
| `Hashes` | VARCHAR | 10 | Sysmon 1, 7 |
| `CurrentDirectory` | VARCHAR | 1 | Sysmon 1 |
| `Description` | VARCHAR | 10 | Sysmon 1, 7 |
| `Company` | VARCHAR | 10 | Sysmon 1, 7 |
| `FileVersion` | VARCHAR | 10 | Sysmon 1, 7 |
| `IntegrityLevel` | VARCHAR | 1 | Sysmon 1 |
| `TerminalSessionId` | VARCHAR | 1 | Sysmon 1 |
| `ParentProcessGuid` | VARCHAR | 1 | Sysmon 1 |
| `ParentCommandLine` | VARCHAR | 1 | Sysmon 1 |
| `ParentProcessId` | VARCHAR | 1 | Sysmon 1 |
| `LogonId` | VARCHAR | 1 | Sysmon 1 |
| `Product` | VARCHAR | 10 | Sysmon 1, 7 |
| `OriginalFileName` | VARCHAR | 10 | Sysmon 1, 7 |
| `ImageLoaded` | VARCHAR | 9 | Sysmon 7 |
| `Signed` | VARCHAR | 9 | Sysmon 7 |
| `SignatureStatus` | VARCHAR | 9 | Sysmon 7 |
| `Signature` | VARCHAR | 9 | Sysmon 7 |
| `Device` | VARCHAR | 3 | Sysmon 9 |
| `TargetFilename` | VARCHAR | 4 | Sysmon 11 |
| `CreationUtcTime` | VARCHAR | 4 | Sysmon 11 |
| `MandatoryLabel` | VARCHAR | 1 | Security 4688 |
| `SubjectDomainName` | VARCHAR | 6 | Security 4624, 4627, 4672, 4688, 4689, 4703 |
| `SubjectUserSid` | VARCHAR | 6 | Security 4624, 4627, 4672, 4688, 4689, 4703 |
| `TargetLogonId` | VARCHAR | 5 | Security 4624, 4627, 4634, 4688, 4703 |
| `ParentProcessName` | VARCHAR | 1 | Security 4688 |
| `SubjectLogonId` | VARCHAR | 6 | Security 4624, 4627, 4672, 4688, 4689, 4703 |
| `SubjectUserName` | VARCHAR | 6 | Security 4624, 4627, 4672, 4688, 4689, 4703 |
| `NewProcessName` | VARCHAR | 1 | Security 4688 |
| `TokenElevationType` | VARCHAR | 1 | Security 4688 |
| `TargetUserName` | VARCHAR | 5 | Security 4624, 4627, 4634, 4688, 4703 |
| `TargetUserSid` | VARCHAR | 5 | Security 4624, 4627, 4634, 4688, 4703 |
| `NewProcessId` | VARCHAR | 1 | Security 4688 |
| `TargetDomainName` | VARCHAR | 5 | Security 4624, 4627, 4634, 4688, 4703 |
| `EnabledPrivilegeList` | VARCHAR | 1 | Security 4703 |
| `ProcessName` | VARCHAR | 3 | Security 4624, 4689, 4703 |
| `DisabledPrivilegeList` | VARCHAR | 1 | Security 4703 |
| `Status` | VARCHAR | 1 | Security 4689 |
| `PrivilegeList` | VARCHAR | 1 | Security 4672 |
| `LogonType` | VARCHAR | 3 | Security 4624, 4627, 4634 |
| `VirtualAccount` | VARCHAR | 1 | Security 4624 |
| `AuthenticationPackageName` | VARCHAR | 1 | Security 4624 |
| `IpAddress` | VARCHAR | 1 | Security 4624 |
| `TransmittedServices` | VARCHAR | 1 | Security 4624 |
| `LmPackageName` | VARCHAR | 1 | Security 4624 |
| `ImpersonationLevel` | VARCHAR | 1 | Security 4624 |
| `ElevatedToken` | VARCHAR | 1 | Security 4624 |
| `WorkstationName` | VARCHAR | 1 | Security 4624 |
| `TargetOutboundUserName` | VARCHAR | 1 | Security 4624 |
| `TargetOutboundDomainName` | VARCHAR | 1 | Security 4624 |
| `LogonProcessName` | VARCHAR | 1 | Security 4624 |
| `KeyLength` | VARCHAR | 1 | Security 4624 |
| `TargetLinkedLogonId` | VARCHAR | 1 | Security 4624 |
| `RestrictedAdminMode` | VARCHAR | 1 | Security 4624 |
| `IpPort` | VARCHAR | 1 | Security 4624 |
| `EventIdx` | VARCHAR | 1 | Security 4627 |
| `GroupMembership` | VARCHAR | 1 | Security 4627 |
| `EventCountTotal` | VARCHAR | 1 | Security 4627 |
