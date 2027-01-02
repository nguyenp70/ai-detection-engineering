# Detection pipeline design (CI/CD) and the authoring pipeline

Goal: treat detections like production software. Every change to a rule goes through automated gates and a human approval before it ships. CI has no AI reviewer; AI work happens before the pull request, in project 02's authoring pipeline.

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
        v
 human review + required status checks  --->  merge to main
                                                   |
 CD (on merge)                                     v
 7 BUILD        versioned rule bundle (SQL / SPL / Elastic) + changelog
 8 ATTEST       release with checksums and build provenance
 9 PROMOTE      status: experimental -> test -> stable, based on shadow-run metrics
10 MONITOR      nightly scheduled replay and drift report; failures open an issue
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
| 7-8 | Build and attest | Actions artifacts, attestations | n/a | Releases are reproducible and traceable |
| 9 | Promote | Sigma `status` lifecycle | n/a | Rules earn "stable" with data |
| 10 | Monitor | Scheduled workflow | Opens issue | Detections do not silently rot |

### Fail-closed rules
- A rule with no unit test fails stage 3.
- A rule over its false-positive budget fails stage 5. Default budget: 0 hits on each benign baseline unless the budget file (`tests/fp_budget.yml` in project 01) gives a higher number and why. A rule whose hits rise above its hits on `main` also fails, unless the same pull request raises its budget.
- A rule that does not fire on its replay dataset fails stage 4.

### Pipeline security settings
- Workflow `permissions:` default to read-only. The exceptions are scoped to one job each: project 01's release job gets `contents`, `id-token` and `attestations` write, and the nightly replay's and the weekly full-history secret scan's issue jobs get `issues: write`.
- Pin third-party Actions to a commit SHA.
- Use the `pull_request` trigger, never `pull_request_target`.
- Branch protection on `main`: required status checks, no direct pushes, human approval required.

## The authoring pipeline before a pull request (project 02)

[Project 02](../02-detection-translation-agent/README.md) turns a plain-text request into a candidate rule with four Kiro agents. It applies the same principle, the agent proposes and tests decide, before a pull request exists:
- **ATT&CK is checked by code.** Agent 1 maps the request to ATT&CK, and `translator check spec` accepts only tactics and techniques that exist in project 01's pinned ATT&CK bundle.
- **Overlap needs a user decision.** Agent 2 compares the proposal with the existing project 01 rules, using a code-built shortlist and the results of running those rules on the spec's events. When a rule already covers it, the agent says why and asks the user whether to build the rule anyway; the answer is recorded verbatim.
- **Test events are add-only.** Agent 4 may add `match` and `no_match` events but cannot change or remove the spec's events or the rulebook's events, so it cannot make a failing rule pass by deleting the evidence. The rulebook events come from a copy of `rulebook.md` frozen in the run folder when agent 3 starts, and no agent may write to project 02's files outside `runs/`. The frozen hashes are checked against a ledger outside `runs/` (`runs-ledger/`), so rewriting a hash in the agent-writable `run.json` does not hide an edit, and `apply` refuses any difference.
- **Project 01's gates decide.** The validation harness runs project 01's tests, golden build, coverage and false-positive gate on the candidate in a temporary copy of the repository. Only a candidate that passes every gate is written into project 01, and it then goes through the stages above as a normal pull request.

## Continuous delivery without a real SIEM

There is no production SIEM here, so the CD stages simulate the parts that matter:
- **Artifact:** a versioned bundle of compiled queries plus `CHANGELOG.md`, published as a GitHub Release with checksums.
  In project 01 a merge to `main` publishes only when the bundle changed, with a computed SemVer tag `dac-vX.Y.Z` and build provenance; pull requests build the same bundle as a dry-run artifact.
- **Promotion:** rules start as `status: experimental`. A shadow-run is one scheduled nightly run on `main` that replays every rule over the pinned public recordings and re-runs the gates; GitHub's run history records it. After N = 7 consecutive clean runs, a promotion PR changes `status` to `test`, then `stable`, and `stable` also needs a replay-tested rule. See [project 01's CD and rule lifecycle](../01-detection-as-code/README.md#cd-and-rule-lifecycle).
- **Rollback:** reverting the commit rebuilds the previous bundle. Document this in the runbook.
- **Optional later:** deploy the bundle to a local Elastic container to prove it loads in a real engine.

## Where it lives in the portfolio

- **Project 01** gets the pipeline: milestones 6 (CI gates), 7 (CD and lifecycle).
- **Project 02** is the authoring pipeline: it runs AI-authored rules through project 01's gates before they reach a pull request. The planned review agent and authoring pipeline that the [roadmap](roadmap.md) numbered 03 and 08 were merged into it.

## Limits to state in the write-up
- Benign baseline data is thin, so the false-positive gate is only as good as that baseline.
- Shadow-run promotion is simulated, not driven by production traffic.
