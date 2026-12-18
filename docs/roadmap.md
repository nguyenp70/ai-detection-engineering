# Roadmap: projects 03-08

Not started. Each gets its own folder, venv and pinned `requirements.txt` when work on it begins. Scope each one fully before building.

## 03: Detection review agent (the CI subagent)
Full design: [pipeline-design.md](pipeline-design.md). Own folder, venv and pinned `requirements.txt` when work starts (`anthropic`, `pydantic`, `pyyaml`, `pytest`, `pip-audit`).

Milestones (one session is about 2-3 hours, 7-10 sessions total):
- [ ] M0: folder, Python 3.12 venv, pinned requirements, `.env.example`, budget guard (reuse the pattern from project 02).
- [ ] M1: eval set of 30 rules, 15 sound and 15 with a labeled seeded flaw (too broad, evadable, wrong technique, missing negative test, near-duplicate).
- [ ] M2: context builder: rule diff, compiled SQL, test and false-positive results, 3 most similar existing rules.
- [ ] M3: reviewer v1 on Haiku with a pydantic output schema; untrusted-input prompt hardening; invalid output discarded.
- [ ] M4: turn `suggested_test` events into executable tests; mark findings verified or opinion.
- [ ] M5: eval report: per-category recall, precision on sound rules, hallucinated evidence, cost per PR; Haiku versus Sonnet.
- [ ] M6: GitHub Action and PR comment; fork PRs skipped; fail open on API error.
- [ ] M7: write-up with the eval results, cost and limits.

## 04: Triage agent with an eval harness
- Agent takes an alert, calls read-only tools (log lookup, IP reputation stub, asset context), and returns a verdict with cited evidence.
- Labeled set of 100+ alerts. Report accuracy, false-positive and false-negative rates, hallucinated evidence, cost per alert.
- Containment actions need human approval.
- Cost: under $1 per sweep on Haiku (estimate). Optional local-model comparison arm.

## 05: Insider-threat analytics
- CMU CERT insider dataset in DuckDB. Compare simple rules, anomaly detection (isolation forest) and an LLM summarizer on precision and analyst workload.

## 06: Detections for AI agents
- Small tool-calling agent with an MCP server. Log each trajectory as OpenTelemetry traces.
- Detections for prompt-injection-driven tool misuse, data exfiltration through tools, and poisoned tool descriptions. Attack scripts that trigger them.

## 07: AWS identity detection lab
- CloudGoat or public CloudTrail data. Detections for privilege escalation, key theft, persistence. Query with DuckDB or Athena.
- Keep spend near zero. Prefer public datasets over a live account.

## 08: AI detection-authoring pipeline (planned, not started)
**Status: planned, not started.** Nothing here is built yet, and every design point below can change once the open questions are answered.

Idea: describe the detection you want in plain text. A pipeline of specialized AI agents then designs, tests and reviews it in a loop until it passes every project 01 gate, and hands a human a candidate in project 01's layout. This is the project the repo name (`ai-detection-engineering`) points at.

Numbering: it builds on 01 and 02, but it is numbered 08 because projects 03-07 are already referenced by number in [pipeline-design.md](pipeline-design.md), [llm-setup.md](llm-setup.md) and project 01's milestones. Renumbering would break those references. In build order it comes after 02 and 03 (see "Suggested order").

Builds on:
- Project 01: the rule layout, the test gates and the OTRF and benign data. See [01-detection-as-code/README.md](../01-detection-as-code/README.md).
- Project 02: `BudgetGuard` (`src/translator/budget.py`) and the generate, validate, feed-back loop with an attempt limit. See [02-detection-translation-agent/README.md](../02-detection-translation-agent/README.md).
- Project 03 and [pipeline-design.md](pipeline-design.md): the review subagent design and the principle "the AI agent proposes, and tests decide". The CI/CD stages are not repeated here. A candidate from this pipeline goes through the same pull request stages as a hand-written rule, and a human approves every merge.

### Input and data rule
- A plain-text request, for example "alert when rundll32 runs a DLL from a user-writable folder".
- The request is sent to the Anthropic API, so it must contain only public or synthetic content: no employer detections, data, thresholds, hostnames or internal tool names. Same rule as [llm-setup.md](llm-setup.md#data-rules).

### Output: the same layout as project 01
- `rules/<logsource>_<behavior>.yml`: a Sigma rule with the metadata the tests already require (id, description, level, false-positive note, ATT&CK tactic and technique tags), plus `status: experimental`.
- `tests/cases/<rule stem>.yml`: `match` and `no_match` events, at least 2 of each.
- An entry in `tests/replay.yml`: `replay` with expected hit counts per recording, or `unit_tested_only` with the reason and the technique.
- Regenerated golden files in `tests/golden/{duckdb,splunk,elastic}/` from `python -m dac build --out-dir tests/golden`, for a human to review as a diff.
- A run record: the request, each round's gate results and findings, rounds used and cost.

### Specialized agents
Each agent does one job. It has its own instruction file (for example `agents/<role>.md`) and its own test set that measures it at that one job. This answers the concern that one AI writes both the rule and its tests: the agent that writes the rule never writes the events that judge it.

Candidate roles (not decided, see open questions):
| Role | Job | Sees | Never sees |
|---|---|---|---|
| Spec writer | Turns the request into a detection spec: behavior, ATT&CK technique, log source, fields, likely benign lookalikes | Request, conventions, list of existing rules | - |
| Rule author | Writes and revises the Sigma rule | Spec, conventions, gate failures, verified findings | The test-event author's events, except those a gate reports as failing |
| Test-event author | Writes `match` and `no_match` events, including evasion variants and benign lookalikes | Spec, conventions | The rule |
| Reviewer | Reviews the candidate like a pull request: logic, evasion, false-positive risk, test gaps, metadata, overlap | Everything, as in the [project 03 design](pipeline-design.md#detection-engineering-subagent-project-03) | - |

The orchestrator that runs the loop, applies the gates and enforces the limits is deterministic code, not an agent.

### Loop
```
plain-text request (public or synthetic content only)
        |
        v
  spec writer  --->  detection spec
        |                    |
        v                    v
  rule author          test-event author (never sees the rule)
        |                    |
        +---------+----------+
                  v
  EVALUATOR (deterministic, project 01 gates)
        |
        v
  reviewer agent: findings + suggested_test events
        |
  all gates pass and no verified finding?
        | yes                                  | no
        v                                      v
  candidate files + run record         gate failures and verified findings
  for human review                     go back to the rule author
                                       (stop at the round limit or budget)
```

### Evaluator gates (already in project 01)
| Gate | Existing check | Passes when |
|---|---|---|
| Metadata and conventions | `tests/test_rule_cases.py`: metadata, unique ids, every rule has a case file | All pass |
| Unit cases | `tests/test_rule_cases.py`: the rule returns exactly the `match` events | All pass |
| Replay | `tests/test_replay.py` with `tests/replay.yml` on the OTRF recordings | Hit counts equal the expected counts |
| False positives | `scripts/fp_report.py` on baseline A (OTRF non-attack events) and baseline B (synthetic) | Hits within the rule's budget: 0 unless the rule documents more, as in [pipeline-design.md](pipeline-design.md#fail-closed-rules) |
| Multi-backend build | `python -m dac build` and `tests/test_build.py` | Converts for DuckDB, Splunk and Elastic; the golden diff is left for the human |

"High fidelity" here means: every gate passes, the reviewer has no verified finding, and both false-positive baselines stay within budget. A human still reviews the result.

### Independent evidence
- Positive events come from the test-event author or from labeled replay data, never from the rule author.
- Replay expected counts come from labeled events (as in `tests/attack_labels.yml` and the hand counts in `tests/replay.yml`), never from the rule's own output.
- The false-positive baselines judge noise. The rule author cannot edit cases, baselines or labels; the orchestrator only accepts a rule file from it.
- Reviewer findings follow the project 03 rule: a finding is verified only when its `suggested_test` event confirms the problem.

### Conventions as tests
Write the conventions down once (for example `01-detection-as-code/CONVENTIONS.md`) and give every one a test in project 01, so they bind hand-written and generated rules alike. Some are already tests (required metadata, unique ids, case-file pairing, at least 2 events per side). Candidates to add: file name pattern, allowed `status` values, ATT&CK reference URL, log sources limited to those the OTRF pipeline maps (`process_creation`, `process_access`, `registry_set`, Windows Security).

### Cost
- Every agent call goes through `BudgetGuard` from project 02, which records tokens after each call and stops the run when the estimate passes the run budget. Model: Claude Haiku.
- A round limit stops the loop even under budget. The monthly $10 console limit stays the backstop.
- Estimate (not measured, from the Haiku rates in [llm-setup.md](llm-setup.md#pricing)): about 4 agent calls per round at about 8k input and 2k output tokens each is under $0.01 per round, so a 5-round run is under $0.05. The guard reports real usage.

### Open questions (not decided)
1. Agent roles: are the four candidates above right? Is the spec writer a separate agent? Is the reviewer project 03's agent reused as is, or a new one tuned for authoring? Is tuning a separate role?
2. How each agent's own test set is measured, and what score makes its instructions good enough. Options: spec writer scored on technique and log-source accuracy over a labeled request set; test-event author scored on whether its events tell sound rules from seeded-flaw variants; rule author scored on gate pass rate and rounds used on held-out requests; reviewer scored with the project 03 eval.
3. Where replay expected counts come from for a technique no recording is labeled for: a human labels, a separate labeling agent proposes and a human confirms, or the rule ships as `unit_tested_only`.
4. Round limit and per-run budget values.
5. Where candidates are written: a staging folder in project 08, or a branch of the repo that the human turns into a pull request.
6. How project 08 reuses `BudgetGuard`: a copy, a shared package, or installing project 02 from a pinned git ref (as project 01 plans to install project 03).
7. Whether any role may use a model other than Haiku, for example a Sonnet comparison arm as in the project 03 eval.
8. Whether the bar for "high fidelity" should include more than the gates above, for example a minimum number of evasion variants in `match`.
9. How much of a failing case the rule author may see. Showing the failing event helps it fix the rule but lets it fit the rule to the cases. Hiding it keeps the cases independent but makes fixes slower.

### Milestones (not started)
- [ ] M0: folder, Python 3.12 venv, pinned requirements, `.env.example`, `BudgetGuard` wired in.
- [ ] M1: conventions written down and enforced as tests in project 01.
- [ ] M2: evaluator: runs project 01's gates on a candidate in a temporary copy and returns a structured (pydantic) result.
- [ ] M3: agent instruction files and per-agent test sets, with a per-agent eval.
- [ ] M4: orchestrator loop with the round limit and budget guard.
- [ ] M5: end-to-end eval on plain-text requests for techniques project 01 does not cover yet: gate pass rate, rounds, cost, human edits needed.
- [ ] M6: write-up with limits.

## Suggested order

01, then 02, then 03, then 04 and 06. 05 and 07 add breadth and can come later. Project 01's AI review step (milestone 8) waits on project 03. Do 08 after 02 and 03: it reuses project 01's gates, project 02's `BudgetGuard` and loop, and the project 03 reviewer design.
