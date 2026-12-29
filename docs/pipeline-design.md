# Detection pipeline design (CI/CD) and the review subagent

Goal: treat detections like production software. Every change to a rule goes through automated gates, an AI reviewer, and a human approval before it ships.

Platform: GitHub Actions (free for public repos). The same stages map to GitLab CI.

## Principle

**Deterministic checks block. The AI agent proposes, and tests decide.** An LLM finding that can be turned into an executable test gets turned into one and run. A finding that can't be tested is labeled opinion and never blocks a merge alone. A human approves every merge.

## Pipeline

```
pull request touches rules/
        |
        v
 1 VALIDATE     schema, UUID, ATT&CK tags, required fields, pySigma checks
        |
 2 COMPILE      build SQL / SPL / Elastic, diff against golden files
        |
 3 UNIT TESTS   every rule needs >=1 positive and >=1 negative case
        |
 4 REPLAY       rule must fire on its attack dataset
        |
 5 FP GATE      benign-baseline hits within the rule's budget, no regression vs main
        |
 6 SUPPLY CHAIN pip-audit, secret scan, pinned deps, pinned Actions
        |
 7 AI REVIEW    detection-engineering subagent (project 03), advisory comment
        |        + executable evasion tests from its findings (these can block)
        v
 human review + required status checks  --->  merge to main
                                                   |
 CD (on merge)                                     v
 8 BUILD        versioned rule bundle (SQL / SPL / Elastic) + changelog
 9 ATTEST       release with checksums and build provenance
10 PROMOTE      status: experimental -> test -> stable, based on shadow-run metrics
11 MONITOR      nightly scheduled replay and drift report; failures open an issue
```

## Stage table

| # | Stage | Tool | Blocks merge | What it proves |
|---|---|---|---|---|
| 1 | Validate | pySigma validators, yamllint, own schema checks | Yes | Rules are well formed and tagged |
| 2 | Compile | `dac build`, golden files | Yes | Output is stable across backends |
| 3 | Unit tests | pytest | Yes | Rule logic matches intent |
| 4 | Replay | pytest on public datasets | Yes | Rule catches real attack telemetry |
| 5 | FP gate | `scripts/fp_report.py` | Yes | Alert noise is measured and bounded |
| 6 | Supply chain | pip-audit, gitleaks, Dependabot | Yes | Pipeline itself is not a weak point |
| 7 | AI review | Project 03 agent | Verified findings only | Logic gaps, evasions, test gaps found before a human looks |
| 8-9 | Build and attest | Actions artifacts, attestations | n/a | Releases are reproducible and traceable |
| 10 | Promote | Sigma `status` lifecycle | n/a | Rules earn "stable" with data |
| 11 | Monitor | Scheduled workflow | Opens issue | Detections do not silently rot |

### Fail-closed rules
- A rule with no unit test fails stage 3.
- A rule over its false-positive budget fails stage 5. Default budget: 0 hits on each benign baseline unless the budget file (`tests/fp_budget.yml` in project 01) gives a higher number and why. A rule whose hits rise above its hits on `main` also fails, unless the same pull request raises its budget.
- A rule that does not fire on its replay dataset fails stage 4.

### Pipeline security settings
- Workflow `permissions:` default to read-only. The exceptions are scoped to one job each: project 01's release job gets `contents`, `id-token` and `attestations` write, the nightly replay's and the weekly full-history secret scan's issue jobs get `issues: write`, and the future review-comment job gets `pull-requests: write`.
- Pin third-party Actions to a commit SHA.
- Use the `pull_request` trigger, never `pull_request_target`. Fork PRs get no secrets, so the AI review step skips for forks.
- Store `ANTHROPIC_API_KEY` as a repository secret. Keep the $10 console limit as the backstop.
- Branch protection on `main`: required status checks, no direct pushes, human approval required.

## Detection engineering subagent (project 03)

### What it does
On each PR it reviews changed rules like a senior detection engineer would, and posts one structured comment.

### Inputs (all gathered by deterministic code)
- The rule diff and full rule file.
- Compiled SQL and the unit and replay test results.
- The rule's false-positive report.
- The 3 most similar existing rules, by tag and field overlap, to flag duplicates.
- A short style guide: required metadata, naming, what a good test looks like.

### What it checks
| Category | Example finding |
|---|---|
| Logic | Condition is broader than the description says |
| Evasion | Matches `whoami.exe` but not a renamed copy; misses a path variant |
| False-positive risk | Common admin tool with no filter |
| Test gaps | No negative case for the most likely benign lookalike |
| Metadata | ATT&CK technique ID does not match the behavior; level too high or low |
| Overlap | Near-duplicate of an existing rule |

### Output
A pydantic-validated JSON object: verdict (`approve`, `comment`, `request_changes`), and a list of findings, each with category, severity, evidence quoted from the rule, and an optional `suggested_test` (an event that should or should not match). Anything that fails schema validation is discarded, never posted.

### Agent proposes, tests dispose
1. The agent returns `suggested_test` events for evasion and false-positive cases.
2. CI converts them to test cases and runs them through the compiled rule.
3. A finding whose test confirms the problem is marked **verified** and can block the merge.
4. A finding with no test, or whose test passes, is marked **opinion** and stays advisory.

### Guardrails
- Rule text, PR title and PR body are untrusted input. The prompt says so and the agent has no tools beyond returning JSON. It cannot approve, merge or edit files.
- The agent never sees secrets or non-public data.
- Per-PR budget guard (about $0.01 to $0.05 estimated, see below). The run aborts, and the comment says the review was skipped.
- Policy when the API is down or over budget: fail open for the AI stage only. Stages 1-6 stay mandatory.

### Evaluate the reviewer
An AI reviewer is only useful if its catch rate and false-alarm rate are measured, so it gets its own labeled eval set.
- Build 30 rules: 15 sound, 15 with a labeled seeded flaw (too broad, evadable, wrong technique, missing negative test, near-duplicate).
- Measure per-category recall (flaws caught), precision (false alarms on sound rules), and hallucinated evidence (quotes that are not in the rule).
- Compare Haiku and Sonnet on the same set. Haiku is cheaper, and the eval shows whether it is good enough. Decide from the numbers.

### Cost estimate (not measured)
About 10k input and 2k output tokens per PR. Haiku 5.5: about $0.002. Sonnet 5.5: about $0.04. The 30-rule eval sweep with 3 runs each costs under $1 on Haiku.

## Continuous delivery without a real SIEM

There is no production SIEM here, so the CD stages simulate the parts that matter:
- **Artifact:** a versioned bundle of compiled queries plus `CHANGELOG.md`, published as a GitHub Release with checksums.
  In project 01 a merge to `main` publishes only when the bundle changed, with a computed SemVer tag `dac-vX.Y.Z` and build provenance; pull requests build the same bundle as a dry-run artifact.
- **Promotion:** rules start as `status: experimental`. A shadow-run is one scheduled nightly run on `main` that replays every rule over the pinned public recordings and re-runs the gates; GitHub's run history records it. After N = 7 consecutive clean runs, a promotion PR changes `status` to `test`, then `stable`, and `stable` also needs a replay-tested rule. See [project 01's CD and rule lifecycle](../01-detection-as-code/README.md#cd-and-rule-lifecycle).
- **Rollback:** reverting the commit rebuilds the previous bundle. Document this in the runbook.
- **Optional later:** deploy the bundle to a local Elastic container to prove it loads in a real engine.

## Where it lives in the portfolio

- **Project 01** gets the pipeline: milestones 6 (CI gates), 7 (CD and lifecycle).
- **Project 03** (new) is the review subagent, with its own venv, eval set and write-up. Project 01's CI installs it from a pinned git ref.
- Former projects 03-06 become 04-07. See `roadmap.md`.
- **Project 08** (planned) runs AI-authored rules through the same gates before they reach a pull request. See [roadmap.md](roadmap.md#08-ai-detection-authoring-pipeline-planned-not-started).

## Limits to state in the write-up
- Benign baseline data is thin, so the false-positive gate is only as good as that baseline.
- The reviewer eval uses seeded flaws written by the author. It measures the flaws the author thought of, not everything.
- Shadow-run promotion is simulated, not driven by production traffic.
