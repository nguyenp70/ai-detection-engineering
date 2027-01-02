# Project 01: Detection-as-Code on DuckDB

[![CI](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml)

Write detections as Sigma rules in version control, compile them to SQL, test them against attack and benign data, and report coverage and false-positive rates from CI.

## Why this project

Detections are code, so they get the same treatment as other production software: version control, automated tests, review, and measured behavior. This project builds that pipeline end to end. Every rule is unit-tested, replayed against 14 public attack recordings (11 of the 16 rules have a recording of the attack they detect; for the other 5 they are negative tests, apart from the log-clear rule's 4 hits on the lab's own log clears), and measured for false positives on benign data, and CI blocks a change that fails any of these checks.

DuckDB stands in for a cloud SQL warehouse such as Snowflake.

## Architecture

```mermaid
flowchart LR
    subgraph repo ["Version-controlled inputs"]
        rules["rules/*.yml<br>Sigma rules"]
        cases["tests/cases/*.yml<br>positive and negative events"]
        expect["tests/replay.yml<br>tests/fp_budget.yml<br>tests/attack_stix.yml"]
    end
    subgraph public ["Public data, pinned by commit and SHA-256"]
        otrf["OTRF Security-Datasets<br>14 recordings"]
        stix["Enterprise ATT&CK 20.1<br>STIX bundle"]
    end
    fetch["scripts/fetch_datasets.py<br>download and hash check"]
    data["data/<br>gitignored"]
    sql["dac.compile, dac.pipelines<br>Sigma to DuckDB SQL"]
    build["dac.build<br>DuckDB SQL, Splunk SPL, Elastic Lucene"]
    golden["tests/golden/<br>reviewed queries"]
    benign["dac.benign<br>synthetic baseline B"]
    db[("DuckDB, in memory")]
    tests["pytest<br>unit, replay, baselines"]
    fp["scripts/fp_report.py<br>scripts/fp_gate.py"]
    cov["dac.coverage"]
    bundle["dac.release<br>versioned bundle"]
    reports["reports/<br>fp_report, attack_coverage,<br>Navigator layer"]

    otrf --> fetch
    stix --> fetch
    fetch --> data
    rules --> sql
    rules --> build
    build --> golden
    data --> db
    benign --> db
    cases --> db
    sql --> db
    db --> tests
    db --> fp
    expect --> tests
    expect --> fp
    expect --> cov
    rules --> cov
    data --> cov
    fp --> reports
    cov --> reports
    golden --> bundle
```

- `dac.compile` with `dac.duckdb_backend` turns each rule into DuckDB SQL, and `dac.pipelines` maps Sigma field names to the OTRF columns. `dac.datasets` loads a recording's JSON into a DuckDB table, and `dac.runner` runs the query against it.
- `dac.build` writes the same rules for Splunk and Elastic with the public pySigma backends. Only the DuckDB SQL is executed; the SPL and Lucene queries are compared with `tests/golden/`.
- `dac.baselines` splits each recording into attack and benign events by process lineage (baseline A), and `dac.benign` generates synthetic benign events (baseline B). `scripts/fp_report.py` measures both, and `scripts/fp_gate.py` compares the result with `tests/fp_budget.yml` and with `main`.
- `dac.coverage` checks every ATT&CK tag against the pinned bundle and writes the coverage matrix. `dac.release` packs the golden queries into the release bundle.

## Pipeline

Diagrams on this page use [Mermaid](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams), which GitHub renders from the markdown source, so a diagram change is a text diff in review.

```mermaid
flowchart TD
    change["Push or pull request"]
    subgraph ci ["CI: .github/workflows/ci.yml"]
        test["Rules, build and tests<br>fetch and hash-check data, validate rules,<br>build and diff with golden files,<br>pytest with no skipped test, false-positive gate"]
        audit["Dependency audit<br>pip-audit"]
        secrets["Secret scan<br>gitleaks"]
        dry["Release bundle<br>dry run: tarball, SHA256SUMS, changelog"]
    end
    checks{"4 required checks green<br>and branch up to date?"}
    merge["Merge to main<br>pull request only"]
    publish{"On main: bundle differs<br>from the latest release?"}
    release["Publish release<br>tag dac-vX.Y.Z, SHA256SUMS,<br>build provenance attestation"]
    norelease["No release"]
    subgraph nightly ["Nightly: .github/workflows/nightly.yml, 05:23 UTC"]
        replay["Replay all rules<br>fresh downloads, no cache,<br>same build, test and false-positive checks"]
        issue["Open or update the<br>nightly-failure issue"]
    end
    promote["scripts/promote.py<br>7 clean scheduled runs per status step"]
    statuspr["Pull request that changes a rule status"]

    change --> test
    change --> audit
    change --> secrets
    change --> dry
    test --> checks
    audit --> checks
    secrets --> checks
    dry --> checks
    checks -->|yes| merge
    merge --> publish
    publish -->|yes| release
    publish -->|no| norelease
    replay -->|"failed or drifted on main"| issue
    replay -->|"run history"| promote
    promote --> statuspr
    statuspr --> change
```

After a merge, CI runs again on `main` and `Publish release` runs only when the other four jobs pass there. Details: [CI](#ci), [Release](#release), [Nightly replay](#nightly-replay) and [Rule status lifecycle](#rule-status-lifecycle).

## Results

Every number below comes from a committed generated report or from a command run on commit `5352f69` (tag `dac-v1.0.0`, 2026-12-22), except the rule statuses and the Shadow-runs row, which were measured on 2026-12-29 for the promotion to `test`. The reports are regenerated in CI, and CI fails if a committed report differs from a fresh run.

| Metric | Result | How it was measured, and on what data | Source |
|---|---|---|---|
| Rules | 16 Sigma rules, all `status: test` (promoted from `experimental` on 2026-12-29); none is `stable` | Files in `rules/`. CI fails a rule with no case file, a missing ATT&CK tag or a missing false-positive note. | `rules/`, [fp_report.md](reports/fp_report.md) |
| ATT&CK tactics | 9 | Distinct tactics in the coverage table, from the rules' tags, each checked against Enterprise ATT&CK 20.1. | [attack_coverage.md](reports/attack_coverage.md) |
| Technique coverage | 24 techniques: 11 replay-tested, 13 unit-tested only, 0 untested | The coverage matrix's rules: a replay counts only for the technique it records, lab housekeeping hits are not counted, and a parent technique gets no credit from its sub-techniques. | [attack_coverage.md](reports/attack_coverage.md) |
| Rules with a replay of their attack | 11 of 16 | Rules with a `tests/replay.yml` entry not marked `lab_housekeeping`. Of the other 5, 4 have no public recording (certutil, net group member add, Office spawning a script host, wevtutil), and `win_security_audit_log_cleared` has only lab-housekeeping hits. | [tests/replay.yml](tests/replay.yml) |
| Replay pass rate | 224 of 224 checks pass | `test_replay_hit_count` asserts the exact hit count of every rule on every recording (16 rules × 14 recordings): 16 checks expect the hand-counted attack hits, 4 expect the lab's log clears, and 204 expect 0. Data: 14 OTRF recordings, 28,063 events. `python -m pytest -q tests/test_replay.py -k test_replay_hit_count`: 224 passed. | [tests/replay.yml](tests/replay.yml), [schema.md](reports/schema.md) |
| Unit cases | 88 positive and 74 negative events, all passing | Synthetic events written for each rule in `tests/cases/`, run through the compiled DuckDB SQL. | `tests/cases/` |
| Test suite | 694 passed; without the downloaded data, 401 passed and 293 skipped | `python -m pytest -q` with all 14 recordings and the ATT&CK bundle in `data/`, then with them moved aside. | local runs |
| False positives, baseline A | 4 hits, all `win_security_audit_log_cleared`; 0 for the other 15 rules | Hits on the 24,924 non-attack events of the 14 OTRF recordings. The 4 hits are the lab clearing the Security log before recording. | [fp_report.md](reports/fp_report.md) |
| False positives, baseline B | 788 hits over 15 rules; the noisiest is `proc_access_lsass_memory_read` with 221 | Hits on 45,954 synthetic events (seed 1337, 40 workstations and 5 servers, 5 days). The generator and its rates were written by this project. | [fp_report.md](reports/fp_report.md), [benign_baselines.md](reports/benign_baselines.md) |
| Precision on attack data | 0.85 (23 of 27 hits) | Hits on attack events over all hits on the 14 recordings. Each of the 11 rules with attack hits scores 1.00; the log-clear rule scores 0.00 (0 of 4). | [fp_report.md](reports/fp_report.md) |
| Tuning: whoami rule | 559 to 67 hits on baseline B (-88.0%); baseline A 0 to 0; replay attack hits 2 to 2 | The pre-tuning rule is kept in `reports/tuning/` and measured on every run. This is a reduction on the synthetic baseline, whose behaviors and rates this project generated, not a forecast for a real network. | [fp_report.md](reports/fp_report.md#tuning-proc_creation_whoami_privilege_discovery) |
| Backend output | 48 golden queries (16 rules × DuckDB, Splunk, Elastic) | `python -m dac build` diffed with `tests/golden/` in CI. Only DuckDB is executed. | `tests/golden/` |
| Shadow-runs | 8 scheduled nightly runs on `main` (2026-12-22 to 2026-12-29), all `success`; every rule had 8 consecutive clean runs (7 needed) and was promoted to `test`. After the status edit, every rule is at 0 of 7 toward `stable`. | `python scripts/promote.py` on 2026-12-29, which reads the scheduled `nightly.yml` runs from the GitHub API, and the same API without the `event` filter: 8 scheduled runs plus 1 manual run, which succeeded and is not counted. `python scripts/promote.py --ref HEAD` on the promotion commit gives 0 of 7 for all 16 rules. | GitHub Actions run history |

## Limitations

- **The synthetic baseline was written by the author.** Baseline B contains only the benign behaviors this project chose to generate, at rates chosen by hand. Its counts rank rules by those assumptions. Benign behaviors it does not generate are missing, so a real network can see more false positives, and the generated rates are assumptions that can be too high or too low. The 88% whoami reduction is measured on it.
- **The OTRF lab data is small.** The 14 recordings come from one to three lab hosts per recording and last seconds to about two minutes each. Only 42 benign process-creation events exist across them, so 0 hits on baseline A is weak evidence, and precision of 1.00 means no false positives in a few minutes of lab telemetry.
- **SPL and Lucene are never executed.** The Splunk and Elastic queries are checked against golden files, which catches changes, not errors. No Splunk or Elastic instance runs them.
- **Security 4688 events are ignored.** The OTRF pipeline maps `process_creation` to Sysmon event 1 only, so a process start recorded only as Security 4688 is invisible to the process-creation rules. Baseline A also counts every Security event as benign, because the Security fields the pipeline reads have no process GUID to split them by.
- **Four rules are unit-tested only.** No public recording at the pinned OTRF commit runs certutil download or decode, `net group`/`net localgroup /add`, an Office application starting a shell, or `wevtutil cl` (all 117 atomic Windows host recordings were scanned). Their evidence is synthetic unit cases, plus 0 hits on the 14 recordings.
- **Residual risks of the whoami filter.** The filter cannot check that the share's host is a domain controller, so an attacker can host a share named `NETLOGON` and run whoami from a script on it. Parent-process spoofing can fake the `cmd.exe` parent. A quoted path such as `"\\host\NETLOGON\a.cmd x.bat"` counts as one script path and is still excluded. The rule is level `low`, and [benign_baselines.md](reports/benign_baselines.md#tuning-proc_creation_whoami_privilege_discovery) explains the trade-off.
- **Shadow-runs show reproducibility only.** All 16 rules reached `test` after 8 clean scheduled nightly runs (2026-12-22 to 2026-12-29), and none is `stable` yet. A shadow-run replays the same pinned data every night, so it shows reproducibility, not behavior on new traffic.
- **No human approval is enforced.** The ruleset on `main` requires a pull request and the four checks, with 0 approving reviews, because the repository has one maintainer. [pipeline-design.md](../docs/pipeline-design.md) asks for human approval; the M6 branch-protection box is ticked with this note, and the human step is the maintainer's merge.
- **No AI review step yet.** M8 is not built, so stage 7 of the pipeline design does not run.
- **Linux rules are unit-tested only.** A Linux rule is never replayed and not measured on either false-positive baseline, because the pinned recordings and the synthetic generator hold only Windows events (see [Linux rules](#linux-rules)).

## Lessons learned

- Sigma string matching is case-insensitive, but DuckDB's `=` and `LIKE` are not. The DuckDB backend compiles plain string matches (equals, `contains`, `startswith`, `endswith`) to `ILIKE` with special characters escaped, and `tests/test_modifiers.py` checks each modifier (M1).
- DuckDB detects one timestamp format per file, and the OTRF files mix two, so loading them needs `timestampformat='ISO'` ([schema.md](reports/schema.md#loading)).
- A replay hit is evidence only for the technique the recording shows. The log-clear rule fires on real Security 1102 events in 4 recordings, but those clears are lab setup, so they count as false positives and earn no coverage.
- Pinning the ATT&CK bundle turned ATT&CK 19.0's tactic split into a reviewed change: the tag checks rejected `attack.defense-evasion` and T1070.001 until six rules were retagged, and no query changed.

## Next steps

- **M8, AI review in CI:** waiting on project 03, the detection review agent. The job would install the reviewer from a pinned git ref, run it on changed rules, turn its suggested events into test cases, and fail only on findings a test confirms.
- **Project 08, AI detection-authoring pipeline** ([roadmap](../docs/roadmap.md#08-ai-detection-authoring-pipeline-planned-not-started)): agents draft a rule and its tests from a plain-text request and run them through this project's gates before a human sees a pull request.
- Promote the 11 replay-tested rules to `stable` after 7 more clean scheduled nightly runs, counted after the status edit merges. The other five (certutil, net_group_member_add, office_spawn_script_host, wevtutil_clear_log, win_security_audit_log_cleared) are capped at `test` because they are not replay-tested on attack data.
- Find or record public telemetry for the four unit-tested-only rules.
- Run the Elastic queries in a local Elastic container, as [pipeline-design.md](../docs/pipeline-design.md#continuous-delivery-without-a-real-siem) lists for later.
- Map Security 4688 to `process_creation` so the rules also see process starts recorded only by Windows auditing.

## Deliverables

1. A `rules/` directory with at least 15 Sigma rules covering at least 5 ATT&CK tactics, each with ATT&CK tags and a stated false-positive note.
2. A compiler (`src/dac/`) that turns Sigma into DuckDB SQL, with the case-sensitivity gap fixed and tested.
3. Unit tests: each rule has synthetic positive and negative events (`tests/cases/`).
4. Replay tests: each rule is run against a public attack dataset and asserted to fire.
5. A false-positive report: hit counts per rule on a benign baseline, with a before/after tuning example.
6. Multi-backend output: the same rules built for Splunk SPL and Elastic as well as DuckDB SQL, with golden-file tests.
7. A GitHub Actions CI pipeline with fail-closed gates: rule validation, compile check, unit tests, replay tests, false-positive budget, and supply-chain checks. See [../docs/pipeline-design.md](../docs/pipeline-design.md).
8. A CD stage: versioned rule bundle, GitHub Release with checksums, rule status lifecycle (experimental, test, stable), and a nightly replay and drift check.
9. An AI review step wired into CI that calls the detection review agent from project 03.
10. An ATT&CK coverage matrix (Navigator layer JSON plus a markdown table).
11. A README write-up with architecture, metrics, and lessons learned.

## Milestones

One session is about 2-3 hours. Total: 12-17 sessions.

### M0: Setup (done)
- [x] venv, pinned requirements, `.gitignore`, `pytest.ini`
- [x] Sigma to SQL to DuckDB smoke test passes
- [x] Starter rule and tests

### M1: Rule pack and unit tests (2 sessions)
- [x] **First: fix case sensitivity.** In `compile.py`, make string matching case-insensitive (for example, `ILIKE` or `lower()` on both sides). Remove the `xfail` marker from `test_matching_is_case_insensitive` once it passes. Check how `contains`, `startswith`, `endswith`, `re` and `all` modifiers compile, and add a test for each.
- [x] Write 15 rules. Suggested spread: discovery (`whoami`, `net user`), execution (encoded PowerShell, `mshta`, `rundll32` abuse), persistence (scheduled task and run-key creation), credential access (LSASS access, `reg save` of SAM), defense evasion (log clearing, `certutil` download). ATT&CK 19.0 later split defense evasion into stealth and defense impairment; the rules are tagged for ATT&CK 20.1.
- [x] Write each rule yourself or adapt from SigmaHQ with attribution and a license check. Do not bulk-copy.
- [x] Add `tests/cases/<rule-name>.yml` with 2+ positive and 2+ negative events per rule, and one parametrized test that loads all of them.

### M2: Log loading and field mapping (1-2 sessions)
- [x] Download one OTRF dataset (see `docs/data-sources.md`) into `data/`.
- [x] Load its JSON into DuckDB with `read_json_auto` and document the schema in `reports/schema.md`.
- [x] Add a pySigma processing pipeline that maps Sigma field names to the dataset's field names where they differ. Windows Security events usually need mapping. Sysmon fields mostly match.

### M3: Replay tests (1-2 sessions)
- [x] For each rule, record which dataset and ATT&CK technique it should fire on, and the expected hit count, in `tests/replay.yml`.
- [x] Add a replay test that runs the rule against the dataset and asserts the count. Mark tests that need a dataset so they skip cleanly when it is missing.

### M4: False-positive measurement (1-2 sessions)
- [x] Build a benign baseline. Options: normal activity in the OTRF datasets before the attack starts, or a synthetic benign generator. State the limits of the chosen baseline.
- [x] Write `scripts/fp_report.py` to output hits per rule on benign data, and precision on attack data.
- [x] Pick the noisiest rule, tune it, and record before and after counts. This is the headline tuning result.

### M5: Multi-backend output (1 session)
- [x] Add `pysigma-backend-splunk` and an Elastic backend. Update `requirements.txt` with pinned versions and run `pip-audit`.
- [x] Add `python -m dac build` to write SQL, SPL and Elastic queries to `build/`.
- [x] Add golden-file tests so output changes are visible in review.

### M6: CI gates (2 sessions)
- [x] Create the GitHub repo.
- [x] Turn on branch protection for `main`: required status checks, no direct pushes, human approval. The `protect-main` ruleset is active: pull requests required, the four checks under [Required checks](#required-checks) must pass on an up-to-date branch, and force pushes and deletion are blocked. Required approvals are 0, because GitHub does not let a single maintainer approve their own pull request; the human step is the maintainer's merge (see Limitations).
- [x] Add `.github/workflows/ci.yml` with these jobs, each one failing the build when it fails:
  - [x] validate: schema (pySigma parse), unique UUIDs, ATT&CK tags, required fields
  - [x] validate: pySigma's bundled validators. All 32 validators of pySigma 2.5.0 run on every rule, with none disabled, configured or excluded (`tests/sigma_validators.yml`). The `attacktag` validator reads the pinned ATT&CK 20.1 bundle instead of downloading the latest release. No rule had an issue.
  - [x] compile: build all backends and diff against golden files
  - [x] unit tests and replay tests, with all 14 OTRF recordings downloaded and no test skipped
  - [x] false-positive gate: per-rule hit budget on both benign baselines (`tests/fp_budget.yml`), with no regression versus `main` (`scripts/fp_gate.py`). See [False-positive gate](#false-positive-gate).
  - [x] supply chain: `pip-audit`
  - [x] supply chain: a secret scan (gitleaks), Dependabot for project 01's pip requirements and for the Actions
- [x] Rule: a rule with no unit test fails CI.
- [x] Set workflow `permissions:` to read-only by default, pin third-party Actions to commit SHAs, and use `pull_request` (never `pull_request_target`).
- [x] Add a README badge.

### M7: CD and rule lifecycle (2 sessions)
- [x] On merge to `main`, build a versioned bundle of compiled queries plus a changelog, and publish a GitHub Release with checksums and build provenance.
- [x] Add `status: experimental | test | stable` to rules and a promotion script. A rule needs passing gates plus N clean shadow-runs to be promoted.
- [x] Add a scheduled workflow that replays all rules nightly and opens an issue on drift or failure.
- [x] Write a short runbook: how to ship, how to roll back (revert and rebuild), how to retire a rule. See [RUNBOOK.md](RUNBOOK.md) and [CD and rule lifecycle](#cd-and-rule-lifecycle).

### M8: AI review step (1-2 sessions, after project 03 has a working reviewer)
- [ ] Add a CI job that installs the reviewer from a pinned git ref and runs it on changed rules.
- [ ] Post one structured PR comment. Convert the reviewer's suggested test events into test cases and run them. Verified findings fail the job. Opinion findings stay advisory.
- [ ] Skip the job for fork PRs (no secrets). If the API is down or over budget, the AI step fails open and gates 1-6 still apply.

### M9: ATT&CK coverage matrix (1 session)
- [x] Parse `attack.tXXXX` tags and generate a Navigator layer file (see [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)) plus a markdown table.
- [x] Mark each technique as untested, unit-tested, or replay-tested.
- [x] Publish it as a CI artifact on every build.

### M10: Write-up (1 session)
- [x] README with architecture diagram, pipeline diagram, metrics table, limitations, and next steps. See [Architecture](#architecture), [Pipeline](#pipeline), [Results](#results), [Limitations](#limitations) and [Next steps](#next-steps). The diagrams are Mermaid, which GitHub renders from the markdown source.
- [x] Results summary: the measured numbers (rule count, technique coverage, replay pass rate, false positives before and after tuning), each with how and on what data it was measured. See [Results](#results).

## Definition of done

- `python -m pytest -q` passes from a clean clone after following the README.
- CI is green, and a deliberately bad rule (no tests, noisy, or failing replay) is shown failing it.
- The pipeline security settings in `docs/pipeline-design.md` are applied.
- Metrics are real numbers: rule count, technique coverage, replay pass rate, and false positives before and after tuning. Do not publish a number that was not measured.
- No employer data or detections anywhere in the repo.

## Run it

```bash
source .venv/bin/activate
pip install --require-hashes -r requirements.txt
pip install --no-deps --no-build-isolation -e .
python -m pytest -q
python -m dac build
python -m dac coverage    # needs the ATT&CK bundle from scripts/fetch_datasets.py
python -m dac bundle --out-dir dist   # the release bundle; see CD and rule lifecycle
```

Tests that need an OTRF recording skip when it is missing, one recording at a time. To run them, download the recordings into `data/` with `python scripts/fetch_datasets.py`, which checks every file against its SHA-256 in `tests/replay.yml` (manual steps are in [reports/schema.md](reports/schema.md)). The same script downloads the pinned MITRE ATT&CK STIX bundle named in `tests/attack_stix.yml`; the coverage tests that need it skip without it. `tests/replay.yml` lists which recordings each rule is replayed against, and which rules are unit-tested only and why.

To measure false positives, run `python scripts/fp_report.py`. It writes [reports/fp_report.md](reports/fp_report.md) and a JSON copy: hits per rule on the two benign baselines (the non-attack part of the OTRF recordings, and synthetic benign events), precision on the attack recordings, and the before and after counts of the tuned rule. [reports/benign_baselines.md](reports/benign_baselines.md) explains both baselines and their limits.

## ATT&CK coverage matrix

[reports/attack_coverage.md](reports/attack_coverage.md) is the coverage table and [reports/attack_navigator_layer.json](reports/attack_navigator_layer.json) is the same data as an [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer (format 4.5; open it with "Open Existing Layer"). Today the 16 rules tag 24 techniques: 11 replay-tested, 13 unit-tested only, 0 untested.

`python -m dac coverage` writes both files from the `attack.*` tags in `rules/`, `tests/replay.yml` and `tests/cases/`. It first checks every tag against the Enterprise ATT&CK 20.1 STIX bundle pinned in `tests/attack_stix.yml`: technique IDs must exist and not be revoked or deprecated, tactic tags must be tactics of the matrix, and each technique must belong to one of its rule's tactics. Any invalid tag stops it before anything is written. It also checks the bundle's SHA-256 and version against the pin. The output has no timestamps, so `tests/test_coverage.py::test_committed_matrix_matches_a_fresh_run` fails when a rule, its tags, a replay entry or a case file changes without regenerating the matrix.

How statuses are decided, with the reasons (also written at the top of the table):

- A technique is **replay-tested** when a rule tagged with it has a replay entry in `tests/replay.yml` whose `technique` is that technique. It is **unit-tested** when its rules have positive events in `tests/cases/` but no such replay entry, and **untested** otherwise.
- When several rules carry a technique, it takes the best status among them, and the table lists each rule's evidence.
- A replay entry counts only for the technique it records. For example, the comsvcs rule's replay shows T1003.001 (LSASS Memory), so its T1218.011 (Rundll32) tag stays unit-tested. A recording of one technique is not evidence for the rule's other tags.
- A parent technique gets no credit from its sub-techniques. It is listed only when a rule is tagged with the parent ID itself (T1059 and T1098 today). The layer turns off aggregate scores so Navigator does not color parents by their sub-techniques.
- Replay hits marked `lab_housekeeping: true` are not counted. The Security-log-cleared rule's only replay hits are the 1102 events the OTRF lab wrote when it cleared its logs before recording, not a simulated attack, so T1685.005 counts as unit-tested.

ATT&CK 20.1 (the current release when it was pinned) is used. ATT&CK 19.0 split `defense-evasion` into `stealth` and `defense-impairment` and revoked T1070.001 (Clear Windows Event Logs) in favor of T1685.005, so the certutil, comsvcs, mshta and PowerShell rules are tagged `attack.stealth`, and the wevtutil and Security-log-cleared rules `attack.defense-impairment` and `attack.t1685.005`. The retag changed no query, replay count, unit case or false-positive number. Moving to a newer release means updating `tests/attack_stix.yml`; the tag check fails on any tag the new release revokes.

## Multi-backend build

`python -m dac build` converts every rule in `rules/` for three backends and writes one query per file to `build/<target>/<rule>.<ext>`:

| Target | File | Backend and pipelines |
|---|---|---|
| DuckDB | `build/duckdb/<rule>.sql` | `dac.duckdb_backend` with the OTRF pipeline, table `events`. This is the form the replay tests run against an OTRF recording loaded with `dac.datasets.load_otrf_dataset`. |
| Splunk | `build/splunk/<rule>.spl` | `pysigma-backend-splunk` with `sysmon_pipeline() + splunk_windows_pipeline()`. Splunk's Sysmon add-on keeps the Sysmon field names, and the pipelines add `source="WinEventLog:..."` and `EventCode`, so each query is scoped to its log source as the OTRF pipeline does for DuckDB. |
| Elastic | `build/elastic/<rule>.lucene` | `pysigma-backend-elasticsearch` `LuceneBackend` with `sysmon_pipeline() + ecs_windows()`, for the ECS field names written by Winlogbeat 7+ and Elastic Agent, scoped by `winlog.channel` and `event.code`. |

If `--rules-dir` is missing or holds no `*.yml` files, the build exits 1 before writing or removing anything, so a mistyped path cannot wipe `build/` or `tests/golden/`.

Elastic output is Lucene query strings only. Lucene is the backend's default format, and Kibana Discover and Elastic Security custom-query rules accept it. The rules have no correlations or sequences, so EQL and ES|QL would add nothing, and one text query per rule keeps the golden diffs readable.

`build/` is gitignored because it is generated. The reviewed copy is `tests/golden/`, so committing both would duplicate 48 files. The release bundle (`python -m dac bundle`) packs the golden files after checking that a fresh build equals them; see [CD and rule lifecycle](#cd-and-rule-lifecycle).

The SPL and Lucene queries are not run against Splunk or Elastic. The golden-file tests in `tests/test_build.py` catch output changes for every backend, not correctness. Only the DuckDB SQL is executed by the unit and replay tests.

### Linux rules

A rule with `logsource: {category: process_creation, product: linux}` is supported; no rule in `rules/` is one yet. Its synthetic test events use the `linux_process_creation` schema in `dac.events`: `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User` and `CurrentDirectory`. Other Linux log sources fail to build.

- Linux rules are unit-tested only: their `tests/cases/` events run through the DuckDB SQL, and their `tests/replay.yml` entry must be `unit_tested_only`. They are never replayed, because there is no pinned Linux recording.
- `scripts/fp_report.py` reports them as "not measured" on both baselines, because both are Windows data, and `scripts/fp_gate.py` skips them.
- The DuckDB SQL uses `dac.pipelines.linux_pipeline()`: Sigma field names on table `events`, with no Channel or EventID condition.
- The Splunk and Elastic Windows pipelines leave a Linux rule unchanged, so its SPL and Lucene keep Sigma field names with no source scoping.

To change the golden files on purpose (after editing a rule, a pipeline or a backend version):

```bash
python -m dac build --out-dir tests/golden
# review the changes in tests/golden/ before committing them
python -m pytest -q
```

## CI

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs on every push and pull request, on Python 3.12 with the [hash-pinned lock](#hash-pinned-dependencies) and the project installed as in [Run it](#run-it). Any failing step fails the run. Project 02 has its own job, `Project 02 pipeline tests`, which installs project 02's lock and project 01, runs project 02's tests and is not a required check.

Job `Rules, build and tests`:

1. Restore the cached OTRF zips and ATT&CK bundle, then run `python scripts/fetch_datasets.py`. It downloads any missing zip from the pinned commit over HTTPS, checks the SHA-256 of every zip (cached or downloaded) and every unzipped JSON against `tests/replay.yml`, and fails on a mismatch. It does the same for the ATT&CK STIX bundle pinned in `tests/attack_stix.yml` (about 55 MB). The zip cache (about 3.3 MB) is keyed on the hash of `tests/replay.yml`, the bundle cache on the hash of `tests/attack_stix.yml`.
2. Validate rules: the rule checks in `tests/test_rule_cases.py` (pySigma parse, id, unique ids, description, level, false-positive note, ATT&CK tactic and technique tags, a case file for every rule, and [pySigma's bundled validators](#pysigma-validators)), the `tests/replay.yml` entry checks in `tests/test_replay.py`, and the checks of every ATT&CK tag against the pinned bundle in `tests/test_coverage.py` (the project's own check, and pySigma's `attacktag` validator pointed at the same file).
3. `python -m dac build`, then `diff -r build tests/golden`.
4. `python -m pytest -q -rs --junitxml=test-results/pytest.xml`. This includes `test_committed_report_matches_a_fresh_run` and `test_committed_matrix_matches_a_fresh_run`, so a stale `reports/fp_report.*`, `reports/attack_coverage.md` or `reports/attack_navigator_layer.json` fails CI.
5. Fail if any test was skipped: the step reads the JUnit XML and fails when `skipped` is above 0 or no test ran. It prints the counts as a `pytest counts` notice on the run page. The dataset tests are the only ones that skip, so this proves the replay and false-positive tests ran.
6. [False-positive gate](#false-positive-gate): fetch `main`, then `python scripts/fp_gate.py --base-ref origin/main`.
7. Upload the `dac-reports` artifact, also when an earlier step failed: `reports/` (the false-positive and precision report, the ATT&CK coverage table and Navigator layer, schema and baseline notes), `build/` (the compiled queries) and `test-results/pytest.xml`.

Job `Dependency audit`: install the lock with `--require-hashes`, run `pip check`, then `pip-audit --strict`, which audits the packages installed in that environment (exactly the lock's), not a fresh resolution of a requirements file.

Job `Release bundle`: the release dry run. `python -m dac bundle --out-dir dist`, `sha256sum -c SHA256SUMS`, the changelog in the run summary, and the `dac-release-bundle` artifact. It runs on every push and pull request and publishes nothing.

Job `Publish release`: runs only on a push to `main` whose bundle differs from the latest release, after the other four jobs pass. It is skipped on pull requests. See [Release](#release).

Job `Secret scan`: gitleaks 8.30.1 from the official release, downloaded over HTTPS by [`.github/scripts/install-gitleaks.sh`](../.github/scripts/install-gitleaks.sh). The script fails unless the release's `gitleaks_8.30.1_checksums.txt` lists the SHA-256 pinned in the script and the tarball has that SHA-256. [`.github/scripts/gitleaks-scan.sh`](../.github/scripts/gitleaks-scan.sh) then scans the new commits of the event (full-depth checkout), with `--redact`:

- pull request: every commit in the test merge commit that is not in the base commit;
- push: every commit in the new tip that is not in the previous tip. A new branch, or one whose previous tip is no longer in the clone, is scanned against `main`;
- the range is a set of commits, not a first-parent walk, so commits brought in through a merge's second parent are scanned, and `--diff-merges=first-parent` also scans each merge commit's own diff (a secret added while resolving a merge).

The job uses only `contents: read`: the commit range comes from git, not the API. It needs no stored secret and no gitleaks license. It replaced gitleaks-action v3.0.0, which ran gitleaks 8.24.3 without a checksum check, scanned pushes with `--no-merges --first-parent`, and skipped a push with an empty commit list, such as a new branch. Dependabot does not update the gitleaks pin; see the comment at the top of `install-gitleaks.sh` to move to a new release. A [weekly scan](#full-history-secret-scan) covers the full history.

The coverage reports in the artifact are the ATT&CK coverage matrix (`reports/attack_coverage.md` and the Navigator layer) and the replay results: `reports/fp_report.md` lists, per rule, the attack hits on the replay recordings, the benign hits and precision, and `test-results/pytest.xml` shows which rule passed on which recording. Code coverage is not measured.

The workflow token is read-only (`contents: read`) in every job except `Publish release`, which gets `contents`, `id-token` and `attestations` write to publish on `main` (see [Release](#release)). Checkout does not keep credentials, no stored secrets are used, and the trigger is `pull_request`, never `pull_request_target`. Third-party actions are pinned to full commit SHAs with the release tag in a comment.

### pySigma validators

`tests/sigma_validators.yml` is a pySigma validator configuration (the format `sigma check --validation-config` reads). It turns on every validator installed with pySigma 2.5.0 (32 of them) and disables, configures and excludes none, and every rule passes all of them. `test_pysigma_validator_config_runs_every_bundled_validator` fails if one is disabled or excluded, so an exception means changing that test as well as the config, with the reason written in the config and here. `test_pysigma_bundled_validators_catch_a_bad_rule` checks that the validators see the rule files, using a copy of a rule with a duplicate tag and a short file name.

Two validators load MITRE data, which by default is downloaded from the latest release:

- `attacktag` runs against the ATT&CK 20.1 bundle pinned in `tests/attack_stix.yml`, in `tests/test_coverage.py::test_pysigma_attack_tag_validator_accepts_every_rule`, so a new ATT&CK release cannot change the result. It rejected `attack.defense-evasion` and `attack.t1070.001` before the rules were retagged for ATT&CK 20.1.
- `d3_fendtag` downloads MITRE D3FEND only for a rule with a `d3fend.*` tag. No rule has one, and the test makes that download fail rather than fetch unpinned data.

### Operational metadata

A rule may carry an optional top-level `operational` key with its run schedule and expected alert volume, because Sigma has no standard field for either. pySigma keeps the key in `SigmaRule.custom_attributes`, the backends ignore it, and all 32 validators accept it. `dac.operational.validate_operational` checks it in `tests/test_rule_cases.py::test_rule_operational_metadata`:

```yaml
operational:
  schedule:
    interval_minutes: 15        # whole number above 0
    lookback_minutes: 20        # at least interval_minutes
  expected_volume:
    alerts_per_day_min: 0       # whole number, 0 or more
    alerts_per_day_max: 5       # at least alerts_per_day_min
    basis: Where these numbers come from.
```

Both sections and all five keys are required when the key is present, and unknown keys fail. No rule has the key yet.

### False-positive gate

`scripts/fp_gate.py` measures every rule on both benign baselines with `scripts/fp_report.py` (default seed and fleet, nothing written) and fails when, for any rule and baseline:

- the hits are over the rule's budget in `tests/fp_budget.yml`, or
- the hits are above the rule's hits in the committed `reports/fp_report.json` on `main`, and this change did not raise that rule's budget for that baseline.

Decisions:

- **Where the budgets come from.** Each budget is the rule's measured hits in `reports/fp_report.json` at commit `e5f3acd`, the report on `main` when the gate was added. No number was estimated, and there is no headroom. `tests/test_fp_gate.py::test_every_budget_equals_the_measured_hits` checks that each listed budget equals the committed count.
- **How they are stored.** One YAML file, `tests/fp_budget.yml`, next to the other test expectations (`tests/replay.yml`, `tests/attack_labels.yml`), so a budget change is one reviewable diff and the rule files stay plain Sigma. A rule or baseline with no entry has a budget of 0, the default in [pipeline-design.md](../docs/pipeline-design.md). Every entry needs a `reason`, and the gate refuses entries with no reason, negative or fractional numbers, unknown keys, all-zero budgets, or a rule that does not exist.
- **Which baselines are gated.** Both: baseline A (the non-attack events of all 14 OTRF recordings) and baseline B (the synthetic generator). The gate fails if baseline A is not measured on every recording. 15 rules have a baseline B budget above 0, one rule (`win_security_audit_log_cleared`) also has a baseline A budget of 4 (the lab's own log clears), and `proc_creation_comsvcs_minidump` has no entry.
- **How "versus main" is computed.** The reference is the committed `reports/fp_report.json` on `main`, read with `git show origin/main:...` after a shallow fetch of `main`. CI on `main` checks that file against a fresh run (`test_committed_report_matches_a_fresh_run`), so it is main's measured numbers without running main's code. The budgets on `main` are read the same way; before `tests/fp_budget.yml` existed on `main`, they count as 0.
- **How a deliberate increase is approved.** Raise the rule's budget in `tests/fp_budget.yml` in the same pull request and update its reason. The budget change is part of the diff the human reviewer approves. A budget left above the count, for example after tuning lowers the hits, does not allow a later increase: the hits on `main` still apply until the budget is raised again.

The gate was shown failing: replacing the tuned whoami rule with its pre-tuning version (`reports/tuning/proc_creation_whoami_privilege_discovery.before.yml`) gives 559 hits on baseline B against a budget of 67, and `python scripts/fp_gate.py` exits 1. `test_gate_fails_when_a_rule_goes_over_its_budget` runs the same case, and the other tests in `tests/test_fp_gate.py` raise single counts in a copy of the committed report.

### Dependabot

`.github/dependabot.yml` opens weekly update pull requests for project 01's pip dependencies and for the actions in `.github/workflows/` (github-actions). For pip, Dependabot bumps the pin in `requirements.in` and regenerates the lock `requirements.txt` with pip-compile, keeping its `--generate-hashes`, `--allow-unsafe` and `--strip-extras` options (see [Hash-pinned dependencies](#hash-pinned-dependencies)). Dependabot updates a SHA-pinned action's SHA and the release tag in its comment together, so the pins stay current. It does not update the gitleaks version in `.github/scripts/install-gitleaks.sh`. Each update pull request runs CI, so the golden-file, replay, false-positive, lock and audit gates decide whether it can merge. Project 02's requirements are not included: CI does not install or test project 02, so an update pull request for it would pass CI without any of its tests running. It should be added when CI builds project 02.

### Hash-pinned dependencies

| File | Role |
|---|---|
| `requirements.in` | The top-level dependencies, each pinned with `==`. Edit this file. |
| `requirements.txt` | The lock compiled from it by [pip-tools](https://github.com/jazzband/pip-tools) (`pip-compile`, pinned in `requirements.in`): every direct and transitive dependency, pinned, with the SHA-256 of every file PyPI has for that version, and a `# via` note naming what needs it. Do not edit it by hand. |

Every CI and nightly job installs the lock with `pip install --require-hashes -r requirements.txt`, so pip refuses any file whose hash is not in the lock, and then runs `pip check`. The project itself is installed with `--no-deps --no-build-isolation -e .`, so its build backend (setuptools) is the hash-checked one from the lock rather than a separate unhashed download. This covers the `Release bundle` job, whose output is attested and released.

Regenerate the lock after editing `requirements.in`, in the project venv:

```bash
pip-compile --allow-unsafe --generate-hashes --output-file=requirements.txt --strip-extras requirements.in
pip install --require-hashes -r requirements.txt && pip check
pip-audit --skip-editable
```

pip-compile keeps the existing pins of `requirements.txt` where they still fit, so only what the edit needs changes. Add `--upgrade-package <name>` to move one transitive dependency, or `--upgrade` to move them all. `tests/test_requirements_lock.py` fails when the lock is out of date: a pin in `requirements.in` that is missing from the lock or has another version, a lock entry with no hash, or a lock entry that nothing in `requirements.in` needs any more. The header must also show the command above, because Dependabot reads its options from there.

Platforms: the hashes are not platform-specific. pip-compile records every wheel and the sdist of each pinned version, so the same lock installs on Linux (CI: `ubuntu-24.04`, Python 3.12) and macOS. When the lock was generated (on macOS, Python 3.12.16), each of the 51 entries had a hash for a wheel that installs on Linux x86_64 CPython 3.12 and one that installs on macOS arm64, checked against PyPI's file list. The resolution itself is for Python 3.12. The only platform markers in the tree are Windows-only (`colorama` for pytest and click), so Linux and macOS resolve the same set; Windows is not supported.

Why pip-tools and this file layout: Dependabot's `pip` ecosystem supports pip-compile projects, where a `.in` file is compiled into a `.txt` file. Its updater ([`pip_compile_file_updater.rb`](https://github.com/dependabot/dependabot-core/blob/main/python/lib/dependabot/python/file_updater/pip_compile_file_updater.rb)) finds `.in` files, matches each to the `.txt` whose header names it in `--output-file`, and reruns `pip-compile` with `--generate-hashes` when the old file has hashes, `--allow-unsafe` when it pins pip or setuptools, and `--strip-extras` when the header has it. [GitHub's list of supported ecosystems](https://docs.github.com/en/code-security/dependabot/ecosystems-supported-by-dependabot/supported-ecosystems-and-repositories) lists `pip-compile` under the `pip` ecosystem. A lock with another name (for example `requirements.lock`) next to a hand-edited `requirements.txt` would not be recompiled, so every Dependabot pull request would fail the lock test. That updater runs only pip-compile, never `uv pip compile`. Dependabot's separate `uv` ecosystem updates `uv.lock` projects, which would mean restructuring the project around `pyproject.toml`, so uv was not used.

### Full-history secret scan

[`.github/workflows/secret-scan.yml`](../.github/workflows/secret-scan.yml) runs every Monday at 04:41 UTC and on manual dispatch. The top-level token has no permissions.

- Job `Scan all refs` (`contents: read`, `persist-credentials: false`): fetch every branch, tag and pull request head (`refs/pull/N/head` stays public after its branch is deleted), install the same verified gitleaks 8.30.1, and scan every commit reachable from any of them, merge diffs included. A new gitleaks rule therefore also checks old commits.
- Job `Open or update the secret scan issue` (`issues: write` only, no checkout, runs no repository code): runs when the scan did not succeed on `main`. It comments on the oldest open issue labeled `secret-scan-failure`, or opens "Full-history secret scan failed" if none is open, so there are no duplicate issues. The issue holds only the run link; the findings stay in the run log, redacted. See [RUNBOOK.md](RUNBOOK.md#secret-scan-failure-issue).

The workflow is not a required check and does not run on pull requests. Like the nightly, its schedule is disabled after 60 days with no activity in the repository.

### Required checks

A ruleset protects `main`: every change needs a pull request (0 approvals), branches must be up to date, force pushes and deletions are blocked, and these status checks must pass (the job names in the workflow):

- `Rules, build and tests`
- `Dependency audit`
- `Secret scan`
- `Release bundle`

A pull request shows six checks: the four above, `Publish release` and `Project 02 pipeline tests`. Neither of the last two is required: `Publish release` never runs on a pull request (it is always skipped there), and project 01's release does not depend on project 02. `Release bundle` was added to the required checks after M7, so a pull request whose bundle fails to build cannot merge. `tests/test_workflows.py` fails if a job is renamed.

### Run the checks locally

```bash
python scripts/fetch_datasets.py
python -m dac build && diff -r build tests/golden
python -m dac coverage && git diff --exit-code reports/
python -m pytest -q -rs      # the summary must show no "skipped"
python scripts/fp_gate.py --base-ref origin/main
pip-audit --skip-editable    # the installed environment; the editable project is not on PyPI
pytest -q tests/test_requirements_lock.py
rm -rf dist && python -m dac bundle --out-dir dist && (cd dist && sha256sum -c SHA256SUMS)
git fetch origin main && python scripts/promote.py
```

## CD and rule lifecycle

Shipping, rolling back, retiring and promoting a rule step by step: [RUNBOOK.md](RUNBOOK.md).

### Release

`python -m dac bundle --out-dir dist` (`src/dac/release.py`) first checks that a fresh build equals `tests/golden` byte for byte, then compares the bundle with the previous release and writes:

- `dac-rules-X.Y.Z.tar.gz`: `CHANGELOG.md`, `manifest.json` (per rule its id, title, status, level and each query's path and SHA-256) and the queries (`duckdb/*.sql`, `splunk/*.spl`, `elastic/*.lucene`). The tarball is deterministic: sorted members, fixed times and owners, no timestamps in the changelog or manifest. The same commit gives the same checksum.
- `SHA256SUMS`, which `sha256sum -c` reads.
- `CHANGELOG.md`, a copy used as the release notes.
- `release.json`: `publish`, `tag`, `version`, `previous_tag`, `bump` and the asset names.

In CI, the `Release bundle` job runs this on every push and pull request and uploads `dist/` as the `dac-release-bundle` artifact, so the bundle and changelog can be checked before merge. On a push to `main` with `publish: true`, the `Publish release` job downloads that artifact, checks the checksums and that no newer `dac-v*` tag appeared meanwhile, attests the tarball with [actions/attest](https://github.com/actions/attest) (SLSA build provenance, signed through Sigstore with the job's OIDC token), and runs `gh release create` with the tarball and `SHA256SUMS`, targeting the merge commit.

Permissions: the workflow default is `contents: read`. Only `Publish release` has write permissions:

| Permission | Why |
|---|---|
| `contents: write` | create the tag, the release and its assets |
| `id-token: write` | get the OIDC token for the Sigstore signing certificate of the attestation |
| `attestations: write` | store the build provenance attestation |

`artifact-metadata: write` is not given, because actions/attest creates storage records only with `push-to-registry`, which is not used. `Publish release` has no checkout and runs no repository code: only the pinned download-artifact and attest actions and the runner's preinstalled `gh` CLI, so a change in the repository's code cannot use its token. It runs only after `Rules, build and tests`, `Dependency audit`, `Secret scan` and `Release bundle` pass. It uses the automatic `GITHUB_TOKEN` and no stored secret. The ruleset covers branches only, so the job may create tags. The actions it adds are pinned like the others: `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333` (v8.0.2) and `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6` (v4.2.2).

Decisions:

| Point | Decision | Reason |
|---|---|---|
| Versioning | SemVer git tags `dac-vMAJOR.MINOR.PATCH`, computed by comparing the bundle with the previous release, the highest `dac-v*` tag reachable from the commit. **Major**: a rule was removed or its `id` changed. **Minor**: a rule was added or its `status` changed. **Patch**: a query changed in any backend, or a rule's `title` or `level` changed. The first release is `dac-v1.0.0`. | Consumers use the bundle by rule file name and id, so removing a rule breaks them (major), adding one does not (minor), and a query edit is a fix (patch). The `dac-` prefix leaves room for project 02 tags in this monorepo. SemVer 0.x has no bump rules, so it starts at 1.0.0. A computed version means no pull request has to edit a version file, so Dependabot pull requests need no edit. |
| Changelog | Generated by `python -m dac bundle` from the difference between the previous release (its `rules/` and `tests/golden/` read with `git show`) and this commit: sections for added, removed, status changes, query changes (by backend) and metadata changes, then the commit subjects since the previous tag that touched `rules/` or `tests/golden/`. It goes in the bundle and is the release notes. It is never committed. | The release job cannot commit to protected `main`. A hand-written changelog would need an edit in every pull request, which Dependabot cannot make. The generated one lists exactly what changed in the bundle, and the dry run shows it before merge. |
| Which merges publish | Only merges where the bundle differs from the latest release: any compiled query, or a rule's id, title, level or status. Other merges (dependency bumps that change no output, docs, tests) publish nothing; their bundle has `publish: false` and is named `dac-rules-unreleased.tar.gz`. | A release identical to the previous one tells consumers nothing, so a new version always means new content. A dependency bump that does change a query (the golden files change) is released. |
| Retiring a rule | Delete the rule and everything keyed to it in one pull request ([RUNBOOK.md](RUNBOOK.md#retire-a-rule)). The next release bumps major and lists it under "Removed". The `status` field stays `experimental`, `test` or `stable`; there is no `deprecated`. | The lifecycle has three statuses. Git history and the earlier releases keep the retired rule. |

### Rule status lifecycle

Every rule has `status: experimental`, `test` or `stable`; `tests/test_rule_cases.py::test_rule_metadata` rejects any other value. All 16 rules are `test` today, promoted from `experimental` on 2026-12-29 after 8 clean scheduled runs; none is `stable`. The status edit changed every rule file, so `stable` needs 7 more clean scheduled runs counted after that edit merges. `scripts/promote.py` proposes promotions:

- `experimental` -> `test`: at least 7 consecutive clean shadow-runs.
- `test` -> `stable`: at least 7 consecutive clean shadow-runs, and the rule is replay-tested (a `tests/replay.yml` replay entry not marked `lab_housekeeping: true`, the same rule the coverage matrix uses). Today certutil, net_group_member_add, office_spawn_script_host and wevtutil (unit-tested only) and win_security_audit_log_cleared (lab housekeeping hits only) are capped at `test`: they cannot reach `stable`.
- `stable` stays. One step per run of the script.
- A rule with uncommitted changes versus `--ref` is not proposed.

The script reads the history, prints each rule's status, its clean-run count out of 7 and the proposal or the reason for none, and the run URLs behind each proposal. With `--apply` it edits only the `status:` line of each proposed rule and checks that nothing else in the YAML changed. It runs only read-only git commands (`cat-file`, `rev-parse`, `hash-object`) and never commits or pushes, because `main` is protected: the edits go to a branch and a pull request.

| Point | Decision | Reason |
|---|---|---|
| What a shadow-run is | One **scheduled** run of `.github/workflows/nightly.yml` on `main` (see [Nightly replay](#nightly-replay)). A run is **clean for a rule** when it concluded `success` and the rule file at the run's `head_sha` has the same git blob as the rule at `origin/main`. `workflow_dispatch` runs are not counted. | There is no production traffic or fresh public data. The recordings and the ATT&CK bundle are hash-pinned, so a clean run shows the rule's results reproduce on a fresh runner with a fresh, hash-checked install of the locked dependencies. It does not show behavior on new traffic. Counting only scheduled runs stops anyone reaching N by clicking "Run workflow" N times. |
| N | **7** consecutive clean scheduled runs, counted back from the newest and stopping at the first run that is not `success` or whose rule blob differs. It applies to each step. The status edit changes the file, so the count starts again after a promotion. | Seven nightly runs is one week, which spans a weekly Dependabot cycle and the weekly runner-image update. A rule can reach `stable` in two weeks at the earliest. |
| Extra condition for `stable` | The rule must be replay-tested. | `stable` should mean the rule fired on recorded attack telemetry; a week of reproducible synthetic results is not enough on its own. |
| Where the history lives | In the GitHub Actions run history of `nightly.yml`, read from the public REST API without a token (`GET /repos/nguyenp70/ai-detection-engineering/actions/workflows/nightly.yml/runs?branch=main&event=schedule&status=completed&per_page=100`), or from a saved response with `--runs-file`. Nothing is committed. | The nightly workflow has only `contents: read` and `issues: write`, so it cannot commit. GitHub keeps run records and conclusions after their logs expire. The promotion pull request records the evidence: the script prints the run URLs for its description. No past run was invented; until the nightly has run on `main` the history is empty, and before `nightly.yml` is on `main` the API returns 404 and the script exits 1. |

Limit: shadow-runs replay the same pinned recordings and synthetic events every night. They prove the results are reproducible, not that a rule behaves well on new traffic ([pipeline-design.md](../docs/pipeline-design.md) lists this as "simulated").

### Nightly replay

[`.github/workflows/nightly.yml`](../.github/workflows/nightly.yml) runs every day at 05:23 UTC and on manual dispatch (`workflow_dispatch`). The top-level token has no permissions.

- Job `Replay all rules` (`contents: read`): install the hash-pinned lock with `--require-hashes`, download and hash-check every OTRF zip and the ATT&CK bundle with no cache, build and diff against `tests/golden`, run the full pytest suite, fail on any skipped test, and run the false-positive gate. Each check runs even when an earlier one failed. `scripts/nightly_summary.py` writes a summary (each check's outcome, the pytest counts, failed and skipped tests) to the run page and the `nightly-results` artifact.
- Job `Open or update the failure issue` (`issues: write` only, no checkout): runs when the replay job did not succeed on `main`.

| Point | Decision | Reason |
|---|---|---|
| Drift | Any difference between tonight's fresh results and the committed expectations when nothing in the repository changed: (1) a pinned OTRF zip or the ATT&CK bundle fails to download or its SHA-256 differs; (2) `python -m dac build` differs from `tests/golden`; (3) a replay count differs from `tests/replay.yml`; (4) benign hits differ from `reports/fp_report.json`, or the coverage matrix differs from `reports/` (the `test_committed_*_matches_a_fresh_run` tests); (5) any test is skipped. Any other error (install, unit test, timeout) is a failure. Both open the issue. The nightly uses no `actions/cache` and no pip cache, so upstream files and every package in the hash-pinned lock `requirements.txt` are downloaded fresh and hash-checked. `pip-audit` is not run. | The inputs are pinned, so drift can only come from the environment: upstream file availability (the recordings, the bundle and the locked packages on PyPI), the runner image or the Python patch release. Dependency versions change only in a pull request that updates the lock, where CI checks them. CI caches the zips and pip downloads and would miss these. A new advisory says nothing about rule behavior and would reset every rule's shadow-run count; CI's `Dependency audit` and Dependabot cover advisories. |
| Duplicate issues | At most one open issue labeled `nightly-failure`. A failed run creates the label if needed (`gh label create --force`), comments on the oldest open issue with that label, or opens "Nightly replay failed" if none is open. Nothing happens on success. A human closes the issue after the fix, and the next failure opens a new one. Only runs on `main` touch issues. | One issue per incident, with one comment per failed night, keeps the history in one place. A label lookup is exact and not delayed by the search index, unlike a title search. Only users with triage access can add labels, so outsiders cannot redirect the bot's comments. |

GitHub disables a public repository's scheduled workflows after 60 days with no activity; re-enable it in the Actions tab.

### Runbook

[RUNBOOK.md](RUNBOOK.md): how to ship, verify a release, roll back (revert and rebuild), retire a rule, promote or demote a rule, handle the nightly and secret scan failure issues, update dependencies, and the [repository settings checklist](RUNBOOK.md#repository-settings-maintainer) (not yet verified).
