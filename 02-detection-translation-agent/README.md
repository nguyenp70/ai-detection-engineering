# Project 02: Detection Translation Agent

Translate detection rules between query languages with an LLM, then prove each translation is correct by running it against test events. Report accuracy, attempts and cost.

Migrating detections between query languages is common detection-engineering work. This project does it in public and reproducibly. Use only public rules and synthetic events. Do not reuse employer detections or data.

## Why this project

- Google's SecOps detection engineering agent writes rules from threat intel, and Microsoft's CTI-REALM benchmark measures whether agents produce validated detections. Both stress validation, not just generation.
- Model output needs checking by someone who knows the domain. A validator and a failure taxonomy turn that knowledge into tests.
- Using AI subagents is common now. This project builds one and measures it.

## Design

```
source rule (SPL or Athena-style SQL)
        |
        v
  Haiku translation  --->  candidate DuckDB SQL
        ^                         |
        |                         v
  error feedback  <---  validator: (1) parses?  (2) runs on schema?
        |                         (3) matches labeled test events?
        +---- up to 3 attempts ---+
                                  |
                                  v
                       result record: pass/fail, attempts,
                       tokens, cost, failure category
```

Reference answers come from the Sigma sqlite backend. Treat them as a sanity check only. The pass/fail decision comes from labeled events: a translation is correct if it matches exactly the events labeled as positive.

## Deliverables

1. A corpus of 50 rules with source versions in SPL (generated from Sigma with `pysigma-backend-splunk`) and 10 hand-written Athena-style SQL versions.
2. Labeled positive and negative test events per rule.
3. A validator returning structured results (pydantic models).
4. A single-shot baseline translator and a feedback-loop version, both on Haiku.
5. An evaluation report: syntax pass rate, semantic pass rate, mean attempts, cost per rule, and a failure taxonomy.
6. Budget guard on every run (built, tested).
7. README write-up with limits and a "next steps" section.

## Milestones

One session is about 2-3 hours. Total: 7-10 sessions.

### M0: Setup (done)
- [x] venv, pinned requirements, `.gitignore`, `.env.example`
- [x] `config.py` (settings from environment) and `budget.py` (spend guard) with passing tests
- [ ] API access: an API key with a console spend limit, and a `.env` with the key and the current Haiku model ID. See `../docs/llm-setup.md`.

### M1: Corpus (1-2 sessions)
- [ ] Pick 50 Windows `process_creation` rules from SigmaHQ. Record the rule IDs in `corpus/rules.txt`. Check and respect SigmaHQ's license and keep attribution.
- [ ] Generate SPL for each with `pysigma-backend-splunk` into `corpus/source_rules/`.
- [ ] Hand-write 10 Athena-style SQL versions to cover SQL dialect differences.
- [ ] Mix easy rules (one `endswith`) with hard ones (`contains|all`, regex, multiple selections, `not` filters).

### M2: Labeled test events (1-2 sessions)
- [ ] Write `scripts/make_events.py` that creates positive events from each rule's match values and negative events by mutating them (change a path, a flag, a case).
- [ ] Review a sample by hand. Generated labels are a source of error.
- [ ] Save to `corpus/events/<rule-id>.json`.

### M3: Validator (1 session)
- [ ] `src/translator/validate.py`: check parse (`EXPLAIN`), execution against the event schema, and match set equals labeled positives.
- [ ] Return a pydantic result with an error category: `syntax`, `unknown_column`, `false_negative`, `false_positive`, `timeout`.
- [ ] Only allow `SELECT` statements and run them on an in-memory DuckDB with no file access. Model output is untrusted input.

### M4: Baseline translator (1 session)
- [ ] `src/translator/llm.py`: Anthropic client wrapper that records token usage into `BudgetGuard` after every call.
- [ ] Single-shot prompt: source rule plus table schema, output SQL only.
- [ ] Run all 50 rules. Save results to `reports/baseline.json`.

### M5: Feedback loop (1-2 sessions)
- [ ] On failure, send the validator's error and mismatched events back, up to 3 attempts.
- [ ] Compare with baseline on the same corpus.
- [ ] Optional: switch the loop to Anthropic tool use, where the validator is a tool the model calls.

### M6: Evaluation report (1 session)
- [ ] `scripts/report.py` writes a markdown table: pass rates, attempts, tokens, cost.
- [ ] Failure taxonomy with examples. Expect case sensitivity, wildcard handling, `contains|all` logic, regex dialects, and field-name differences.
- [ ] Optional comparison arm: one local model through Ollama, as a cost and privacy comparison.

### M7: Write-up (1 session)
- [ ] README with the diagram above, results table, limits (generated labels, rule mix, single model), and next steps.
- [ ] Results summary: semantic accuracy single-shot versus with the feedback loop, cost per rule, and the main failure categories, all taken from the M6 report.

## Budget

- Estimate (not measured, from public Haiku-tier rates): about $0.10 to $0.50 for one full 50-rule run.
- Set `RUN_BUDGET_USD=2.00` in `.env` as a per-run stop, and a monthly console cap of $10 as the backstop.
- Prompt caching is not needed at this scale.

## Definition of done

- `python -m pytest -q` passes offline, with no API key.
- The evaluation report reproduces from a clean clone, given your own API key.
- Every number in the write-up comes from the evaluation report. Do not publish a number that was not measured.
- The validator rejects non-`SELECT` output.
- No API key, `.env`, or raw third-party data in the repo.

## Run it

```bash
source .venv/bin/activate
python -m pytest -q
```
