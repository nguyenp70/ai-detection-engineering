# Data and rule sources

Datasets are not stored in git (`data/*` is ignored). Download them into each project's `data/` folder. Check each repository's license before redistributing anything.

| Source | Use | Project |
|---|---|---|
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | Public Sigma rules to adapt or translate. Check the license and keep attribution. | 01, 02 |
| [SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma) | Sigma parsing and backends (already installed). | 01, 02 |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Recorded attack telemetry in JSON, mapped to ATT&CK. Main replay dataset. | 01 |
| [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Windows event logs per ATT&CK technique. Needs conversion from EVTX. | 01 |
| [splunk/attack_data](https://github.com/splunk/attack_data) | Attack logs organized by technique. Files can be large. | 01 |
| [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) | Attack test definitions. Read these to write positive cases. Do not run them on a machine you care about. | 01 |
| [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) | Layer file format for the coverage matrix. | 01 |
| [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | Enterprise ATT&CK STIX bundle, pinned to release 20.1 in `01-detection-as-code/tests/attack_stix.yml` (commit and SHA-256). The coverage matrix checks rule tags against it and takes technique names from it. Downloaded into `data/`, not redistributed. ATT&CK [terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). | 01 |

## Gaps to plan around

- **Benign baseline.** Good public benign Windows telemetry is scarce. Project 01 uses both the non-attack events of its OTRF recordings and a synthetic generator, reported separately. Methods and limits: [01-detection-as-code/reports/benign_baselines.md](../01-detection-as-code/reports/benign_baselines.md).
- **Field names differ by dataset.** Expect to write a pySigma processing pipeline in project 01, milestone 2.
- **Case sensitivity.** Sigma is case-insensitive, DuckDB `LIKE` is not. See the known issue in the root README.
- **Verified so far.** OTRF/Security-Datasets: 14 recordings downloaded and inspected for project 01 (listed below), and all 117 atomic Windows host recordings at the pinned commit scanned for the rules' attacks. The other dataset sources in the table above are not downloaded or inspected yet, so check their file formats and sizes before planning around them.

## Datasets in use

Project 01 uses these OTRF/Security-Datasets recordings, all from the atomic Windows host set at commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`. License: MIT ([LICENSE](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE)), covering the whole repository. The recordings stay in `01-detection-as-code/data/` and are not redistributed. JSON file hashes, event counts and schema notes are in [01-detection-as-code/reports/schema.md](../01-detection-as-code/reports/schema.md). Which rule each recording tests, and the expected hit counts, are in `01-detection-as-code/tests/replay.yml`.

| Recording | Pinned URL | Zip SHA-256 |
|---|---|---|
| `empire_shell_reg_dump_sam` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/empire_shell_reg_dump_sam.zip` | `5a8ee19860f35da6d4bcadf15178a085b469086c461d3d873d0f4adedba41f0a` |
| `psh_lsass_memory_dump_comsvcs` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip` | `0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae` |
| `cmd_lsass_memory_dumpert_syscalls` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/credential_access/host/cmd_lsass_memory_dumpert_syscalls.zip` | `a28dbf708685a80edfb0b3d2a00c9bf196dd394fc1d61a933878841f4872a7ed` |
| `cmd_mshta_javascript_getobject_sct` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/defense_evasion/host/cmd_mshta_javascript_getobject_sct.zip` | `976a705690dcc296ba132b9cd594c004265911e9e40d402c879dd06eddbbc057` |
| `cmd_mshta_vbscript_execute_psh` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip` | `f5f700bc986bbe73edcc209754b28a3e0ad38c56877f7fc5ed6fd04bc036d9f4` |
| `empire_shell_samr_EnumDomainUsers` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/discovery/host/empire_shell_samr_EnumDomainUsers.zip` | `b37c022ce7aa5fed3ad7087e2ec1f37d7b1089ec9bfe7b196f974295d255506b` |
| `empire_shell_rpc_samr_smb_group_domain_admins_standard_user` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/discovery/host/empire_shell_rpc_samr_smb_group_domain_admins_standard_user.zip` | `aa5c2a87fc3a38e419e3a3885a886a3f4ea3abb0c2b4e219e06f086c9b54eacb` |
| `empire_shell_net_localgroup_administrators` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/discovery/host/empire_shell_net_localgroup_administrators.zip` | `7331af9e09f7cb457e7b5a44494e4b2612a810ae50254c6a2d996914d66fe663` |
| `empire_wmic_add_user_backdoor` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/lateral_movement/host/empire_wmic_add_user_backdoor.zip` | `88502d9a8d90f17aa638d7331120d52e7295480ea5fc4a156463399181d1c6e1` |
| `empire_launcher_vbs` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip` | `812da270cf8cda6f1948fb6275410f15dc1794d0bd6b623c9c25b2518285019c` |
| `schtask_create` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/lateral_movement/host/schtask_create.zip` | `74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de` |
| `empire_schtasks_creation_standard_user` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/persistence/host/empire_schtasks_creation_standard_user.zip` | `b073a18420c90394cd2b6ad7589c78d90eba32dc155ed04b12ac824a8fc591b4` |
| `empire_uac_shellapi_fodhelper` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/privilege_escalation/host/empire_uac_shellapi_fodhelper.zip` | `b8cc7aae826f5e4aea3ea47b2b6db69b062c39201de8de9621d5081622d3c504` |
| `empire_persistence_registry_modification_run_keys_elevated_user` | `https://raw.githubusercontent.com/OTRF/Security-Datasets/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/windows/persistence/host/empire_persistence_registry_modification_run_keys_elevated_user.zip` | `2809354d679025859d723be3ceb1e2c9f9e5dde2ebec5bbea7c398e165a9b67d` |
