# Project 01: Detection-as-Code on DuckDB

[![CI](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nguyenp70/ai-detection-engineering/actions/workflows/ci.yml)

Write detections as Sigma rules in version control, compile them to SQL, test them against attack and benign data, and report coverage and false-positive rates from CI.

## Why this project

Detections are code, so they get the same treatment as other production software: version control, automated tests, review, and measured behavior. This project builds that pipeline end to end. Every rule is unit-tested, replayed against public attack recordings to prove coverage, and measured for false positives on benign data, and CI blocks a change that fails any of these checks.

DuckDB stands in for a cloud SQL warehouse such as Snowflake.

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
- [ ] Turn on branch protection for `main`: required status checks, no direct pushes, human approval. Done by hand in GitHub settings; the checks to require are listed under [Required checks](#required-checks).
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
- [ ] On merge to `main`, build a versioned bundle of compiled queries plus a changelog, and publish a GitHub Release with checksums and build provenance.
- [ ] Add `status: experimental | test | stable` to rules and a promotion script. A rule needs passing gates plus N clean shadow-runs to be promoted.
- [ ] Add a scheduled workflow that replays all rules nightly and opens an issue on drift or failure.
- [ ] Write a short runbook: how to ship, how to roll back (revert and rebuild), how to retire a rule.

### M8: AI review step (1-2 sessions, after project 03 has a working reviewer)
- [ ] Add a CI job that installs the reviewer from a pinned git ref and runs it on changed rules.
- [ ] Post one structured PR comment. Convert the reviewer's suggested test events into test cases and run them. Verified findings fail the job. Opinion findings stay advisory.
- [ ] Skip the job for fork PRs (no secrets). If the API is down or over budget, the AI step fails open and gates 1-6 still apply.

### M9: ATT&CK coverage matrix (1 session)
- [x] Parse `attack.tXXXX` tags and generate a Navigator layer file (see [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)) plus a markdown table.
- [x] Mark each technique as untested, unit-tested, or replay-tested.
- [x] Publish it as a CI artifact on every build.

### M10: Write-up (1 session)
- [ ] README with architecture diagram, pipeline diagram, metrics table, limitations, and next steps.
- [ ] Results summary: the measured numbers (rule count, technique coverage, replay pass rate, false positives before and after tuning), each with how and on what data it was measured.

## Definition of done

- `python -m pytest -q` passes from a clean clone after following the README.
- CI is green, and a deliberately bad rule (no tests, noisy, or failing replay) is shown failing it.
- The pipeline security settings in `docs/pipeline-design.md` are applied.
- Metrics are real numbers: rule count, technique coverage, replay pass rate, and false positives before and after tuning. Do not publish a number that was not measured.
- No employer data or detections anywhere in the repo.

## Run it

```bash
source .venv/bin/activate
pip install -r requirements.txt
pip install --no-deps -e .
python -m pytest -q
python -m dac build
python -m dac coverage    # needs the ATT&CK bundle from scripts/fetch_datasets.py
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

`build/` is gitignored because it is generated. The reviewed copy is `tests/golden/`, and the M7 CD stage bundles `build/`, so committing both would duplicate 48 files.

The SPL and Lucene queries are not run against Splunk or Elastic. The golden-file tests in `tests/test_build.py` catch output changes for every backend, not correctness. Only the DuckDB SQL is executed by the unit and replay tests.

To change the golden files on purpose (after editing a rule, a pipeline or a backend version):

```bash
python -m dac build --out-dir tests/golden
# review the changes in tests/golden/ before committing them
python -m pytest -q
```

## CI

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs on every push and pull request, on Python 3.12 with `requirements.txt` and the project installed as in [Run it](#run-it). Any failing step fails the run. Project 02 is not built.

Job `Rules, build and tests`:

1. Restore the cached OTRF zips and ATT&CK bundle, then run `python scripts/fetch_datasets.py`. It downloads any missing zip from the pinned commit over HTTPS, checks the SHA-256 of every zip (cached or downloaded) and every unzipped JSON against `tests/replay.yml`, and fails on a mismatch. It does the same for the ATT&CK STIX bundle pinned in `tests/attack_stix.yml` (about 55 MB). The zip cache (about 3.3 MB) is keyed on the hash of `tests/replay.yml`, the bundle cache on the hash of `tests/attack_stix.yml`.
2. Validate rules: the rule checks in `tests/test_rule_cases.py` (pySigma parse, id, unique ids, description, level, false-positive note, ATT&CK tactic and technique tags, a case file for every rule, and [pySigma's bundled validators](#pysigma-validators)), the `tests/replay.yml` entry checks in `tests/test_replay.py`, and the checks of every ATT&CK tag against the pinned bundle in `tests/test_coverage.py` (the project's own check, and pySigma's `attacktag` validator pointed at the same file).
3. `python -m dac build`, then `diff -r build tests/golden`.
4. `python -m pytest -q -rs --junitxml=test-results/pytest.xml`. This includes `test_committed_report_matches_a_fresh_run` and `test_committed_matrix_matches_a_fresh_run`, so a stale `reports/fp_report.*`, `reports/attack_coverage.md` or `reports/attack_navigator_layer.json` fails CI.
5. Fail if any test was skipped: the step reads the JUnit XML and fails when `skipped` is above 0 or no test ran. It prints the counts as a `pytest counts` notice on the run page. The dataset tests are the only ones that skip, so this proves the replay and false-positive tests ran.
6. [False-positive gate](#false-positive-gate): fetch `main`, then `python scripts/fp_gate.py --base-ref origin/main`.
7. Upload the `dac-reports` artifact, also when an earlier step failed: `reports/` (the false-positive and precision report, the ATT&CK coverage table and Navigator layer, schema and baseline notes), `build/` (the compiled queries) and `test-results/pytest.xml`.

Job `Dependency audit`: `pip-audit -r requirements.txt`.

Job `Secret scan`: [gitleaks-action](https://github.com/gitleaks/gitleaks-action) v3.0.0, which runs gitleaks 8.24.3 on the commits of the push or pull request (full-depth checkout). It needs no stored secret: `GITHUB_TOKEN` is the automatic per-run token, used read-only to list a pull request's commits, and PR comments are turned off. The action needs no license key for a repository owned by a personal account, as this one is. If the repository moves to an organization, the action needs a free `GITLEAKS_LICENSE` key from gitleaks.io. The action's own code is under the Gitleaks-Action end-user license, not an open-source one. The full history had no findings with gitleaks 8.24.3 when the job was added.

The coverage reports in the artifact are the ATT&CK coverage matrix (`reports/attack_coverage.md` and the Navigator layer) and the replay results: `reports/fp_report.md` lists, per rule, the attack hits on the replay recordings, the benign hits and precision, and `test-results/pytest.xml` shows which rule passed on which recording. Code coverage is not measured.

The workflow token is read-only (`contents: read`; the secret scan job adds `pull-requests: read`), checkout does not keep credentials, no stored secrets are used, and the trigger is `pull_request`, never `pull_request_target`. Third-party actions are pinned to full commit SHAs with the release tag in a comment.

### pySigma validators

`tests/sigma_validators.yml` is a pySigma validator configuration (the format `sigma check --validation-config` reads). It turns on every validator installed with pySigma 2.5.0 (32 of them) and disables, configures and excludes none, and every rule passes all of them. `test_pysigma_validator_config_runs_every_bundled_validator` fails if one is disabled, configured or excluded, so an exception means changing that test as well as the config, with the reason written in the config and here. `test_pysigma_bundled_validators_catch_a_bad_rule` checks that the validators see the rule files, using a copy of a rule with a duplicate tag and a short file name.

Two validators load MITRE data, which by default is downloaded from the latest release:

- `attacktag` runs against the ATT&CK 20.1 bundle pinned in `tests/attack_stix.yml`, in `tests/test_coverage.py::test_pysigma_attack_tag_validator_accepts_every_rule`, so a new ATT&CK release cannot change the result. It rejected `attack.defense-evasion` and `attack.t1070.001` before the rules were retagged for ATT&CK 20.1.
- `d3_fendtag` downloads MITRE D3FEND only for a rule with a `d3fend.*` tag. No rule has one, and the test makes that download fail rather than fetch unpinned data.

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

`.github/dependabot.yml` opens weekly update pull requests for project 01's `requirements.txt` (pip) and for the actions in `.github/workflows/` (github-actions). Dependabot updates a SHA-pinned action's SHA and the release tag in its comment together, so the pins stay current. Each update pull request runs CI, so the golden-file, replay, false-positive and audit gates decide whether it can merge. Project 02's requirements are not included: CI does not install or test project 02, so an update pull request for it would pass CI without any of its tests running. It should be added when CI builds project 02.

### Required checks

For branch protection on `main`, require these status checks (the job names in the workflow):

- `Rules, build and tests`
- `Dependency audit`
- `Secret scan`

### Run the checks locally

```bash
python scripts/fetch_datasets.py
python -m dac build && diff -r build tests/golden
python -m dac coverage && git diff --exit-code reports/
python -m pytest -q -rs      # the summary must show no "skipped"
python scripts/fp_gate.py --base-ref origin/main
pip-audit -r requirements.txt
```
