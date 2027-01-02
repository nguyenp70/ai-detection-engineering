---
inclusion: auto
name: detection-pipeline
description: Use when the user asks for a new detection, for example "new detection: alert when rundll32 loads a DLL from a user-writable folder", or asks to run the detection-authoring pipeline (dac-spec, dac-overlap, dac-author, dac-validate).
---

# Detection pipeline: orchestrator procedure

This procedure is for the top-level session only. If you are running as a step of a `dac-*`
workflow, ignore this file and follow your agent's ROLE.md.

The pipeline is four Kiro workflows, one per agent, each with its own recipe in
`.kiro/workflows/` and its own custom agent in `.kiro/agents/`:

| Order | Recipe | Agent and model | Writes |
|---|---|---|---|
| 1 | `dac-spec` | `dac-spec`, `claude-haiku-5.5` | `01-spec/` |
| 2 | `dac-overlap` | `dac-overlap`, `claude-sonnet-5.5` | `02-overlap/` |
| 3 | `dac-author` | `dac-author`, `claude-sonnet-5.5` | `03-author/` |
| 4 | `dac-validate` | `dac-validate`, `claude-opus-5.5` | `04-validate/`, then project 01 through `translator apply` |

Each recipe takes one input, `run_dir`, the run folder that holds every artifact. The next
workflow reads the previous one's artifacts from that folder. Workflows cannot start other
workflows, and steps cannot call `run_workflow`, so you (the top-level session) launch each one
after checking the previous one's gate.

In the commands below, `translator` stands for
`02-detection-translation-agent/.venv/bin/python -m translator`, run from the workspace root.

## Procedure

1. Data rule. The request must be public or synthetic. If it looks like employer data (real
   host names, user names, internal tool names, internal detections or thresholds), stop and
   ask the user.
2. Start from a clean `main`: `git status --short` must be empty; then
   `git switch main && git pull --ff-only`.
3. Create the run folder:
   `translator init-run --request "<request>"` (or `--request-file <path>`; add
   `--rule-file <path> --rule-language spl|kql|sql|sigma|other` to translate a rule). It prints
   the run folder, `02-detection-translation-agent/runs/<timestamp>-<slug>`. That is `RUN_DIR`.
4. Run `dac-spec` with input `run_dir=RUN_DIR`.
   * IDE: ask Kiro to run the saved recipe `dac-spec` with `run_dir=RUN_DIR`, or use
     `/workflow-run`.
   * CLI: `/workflow run dac-spec --run_dir "RUN_DIR"`.
   Then run `translator check spec RUN_DIR`. Stop on failure and report the problems.
5. Run `dac-overlap` the same way. Answer its pause if it asks whether to build the rule
   anyway. Then run `translator check decision RUN_DIR`; stop on failure. Stop if
   `RUN_DIR/02-overlap/decision.json` says `"proceed": false`, and tell the user why.
6. Run `dac-author`. Then run `translator check candidate RUN_DIR --source author`; stop on
   failure.
7. Create the rule's branch from `main` before `dac-validate`, because `translator apply`
   writes into project 01: read `rule_stem` from `RUN_DIR/03-author/notes.json`, then
   `git switch -c detection/<rule_stem> main`.
8. Run `dac-validate`. If it fails, report `RUN_DIR/04-validate/report.md` and stop; do not
   commit.
9. On success, commit exactly the files listed in `RUN_DIR/04-validate/applied.json`
   (`git add -- <each file>`, then `git commit`). Push that branch only:
   `git push -u origin detection/<rule_stem>`. Never force-push, never push `main`.
10. Give the user the compare link,
    `https://github.com/nguyenp70/ai-detection-engineering/compare/main...detection/<rule_stem>?expand=1`,
    with a summary from `report.md`, including every flagged rulebook entry and any replay
    count marked "hand-count before merging". Then `git switch main`.

## Smoke test after a merge that changes the pipeline

1. Run `validate_workflow` on each recipe: `.kiro/workflows/dac-spec.workflow.json`,
   `dac-overlap.workflow.json`, `dac-author.workflow.json` and `dac-validate.workflow.json`.
   Report every error and warning. `validate_workflow` does not check custom agent names.
   Also confirm that Kiro loads each custom agent in `.kiro/agents/` (`dac-spec`, `dac-overlap`,
   `dac-author`, `dac-validate`) without an error, since no offline test can check its tool
   and permission values.
2. Run the chain once on the example request:
   `translator init-run --request "Alert when rundll32 loads a DLL from a user-writable folder" --slug smoke-rundll32`,
   then steps 4 to 10 above.
