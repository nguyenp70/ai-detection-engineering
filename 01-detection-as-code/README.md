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
- [x] Write 15 rules. Suggested spread: discovery (`whoami`, `net user`), execution (encoded PowerShell, `mshta`, `rundll32` abuse), persistence (scheduled task and run-key creation), credential access (LSASS access, `reg save` of SAM), defense evasion (log clearing, `certutil` download).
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
- [ ] Turn on branch protection for `main`: required status checks, no direct pushes, human approval.
- [ ] Add `.github/workflows/ci.yml` with these jobs, each one failing the build when it fails:
  - [x] validate: schema (pySigma parse), unique UUIDs, ATT&CK tags, required fields
  - [ ] validate: pySigma's bundled validators. Not enabled yet: its `attacktag` validator (pySigma 2.5.0) rejects `attack.defense-evasion` and `attack.t1070.001`, which six rules use.
  - [x] compile: build all backends and diff against golden files
  - [x] unit tests and replay tests, with all 14 OTRF recordings downloaded and no test skipped
  - [ ] false-positive gate: per-rule hit budget on the benign baseline, with no regression versus `main`. Today CI only checks that the committed `reports/fp_report.*` matches a fresh run.
  - [x] supply chain: `pip-audit`
  - [ ] supply chain: a secret scan (for example gitleaks), Dependabot for deps and Actions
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
- [ ] Parse `attack.tXXXX` tags and generate a Navigator layer file (see [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)) plus a markdown table.
- [ ] Mark each technique as untested, unit-tested, or replay-tested.
- [ ] Publish it as a CI artifact on every build.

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
```

Tests that need an OTRF recording skip when it is missing, one recording at a time. To run them, download the recordings into `data/` with `python scripts/fetch_datasets.py`, which checks every file against its SHA-256 in `tests/replay.yml` (manual steps are in [reports/schema.md](reports/schema.md)). `tests/replay.yml` lists which recordings each rule is replayed against, and which rules are unit-tested only and why.

To measure false positives, run `python scripts/fp_report.py`. It writes [reports/fp_report.md](reports/fp_report.md) and a JSON copy: hits per rule on the two benign baselines (the non-attack part of the OTRF recordings, and synthetic benign events), precision on the attack recordings, and the before and after counts of the tuned rule. [reports/benign_baselines.md](reports/benign_baselines.md) explains both baselines and their limits.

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

Job `test` (rules, build and tests):

1. Restore the cached OTRF zips, then run `python scripts/fetch_datasets.py`. It downloads any missing zip from the pinned commit over HTTPS, checks the SHA-256 of every zip (cached or downloaded) and every unzipped JSON against `tests/replay.yml`, and fails on a mismatch. The cache holds only the zips (about 3.3 MB), keyed on the hash of `tests/replay.yml`.
2. Validate rules: the rule checks in `tests/test_rule_cases.py` (pySigma parse, id, unique ids, description, level, false-positive note, ATT&CK tactic and technique tags, a case file for every rule) and the `tests/replay.yml` entry checks in `tests/test_replay.py`.
3. `python -m dac build`, then `diff -r build tests/golden`.
4. `python -m pytest -q -rs --junitxml=test-results/pytest.xml`. This includes `test_committed_report_matches_a_fresh_run`, so a stale `reports/fp_report.md` or `.json` fails CI.
5. Fail if any test was skipped: the step reads the JUnit XML and fails when `skipped` is above 0 or no test ran. It prints the counts as a `pytest counts` notice on the run page. The dataset tests are the only ones that skip, so this proves the replay and false-positive tests ran.
6. Upload the `dac-reports` artifact, also when an earlier step failed: `reports/` (the false-positive and precision report, schema and baseline notes), `build/` (the compiled queries) and `test-results/pytest.xml`.

Job `audit`: `pip-audit -r requirements.txt`.

Until the ATT&CK coverage matrix (M9) exists, the coverage report in the artifact is the replay coverage already measured: `reports/fp_report.md` lists, per rule, the attack hits on the replay recordings, the benign hits and precision, and `test-results/pytest.xml` shows which rule passed on which recording. Code coverage is not measured.

The workflow token is read-only (`contents: read`), checkout does not keep credentials, no secrets are used, and the trigger is `pull_request`, never `pull_request_target`. Third-party actions are pinned to full commit SHAs with the release tag in a comment.

To run the same checks locally:

```bash
python scripts/fetch_datasets.py
python -m dac build && diff -r build tests/golden
python -m pytest -q -rs      # the summary must show no "skipped"
pip-audit -r requirements.txt
```
