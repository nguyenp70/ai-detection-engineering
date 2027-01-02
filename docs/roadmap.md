# Roadmap: projects 04-07

Projects 03 and 08 were merged into project 02. Projects 04-07 keep their numbers, because renumbering would break references to them, and are not started. Each gets its own folder, venv and pinned `requirements.txt` when work on it begins. Scope each one fully before building.

## 03: merged into project 02
The planned detection review agent became part of [project 02](../02-detection-translation-agent/README.md). Its review and overlap checking moved there: agent 2 compares a proposed detection with the existing project 01 rules, and agent 4 tests and tightens the candidate before a pull request.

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

## 08: merged into project 02
The planned AI detection-authoring pipeline is [project 02](../02-detection-translation-agent/README.md): four Kiro agents turn a plain-text request into a Sigma rule with tests, and project 01's gates decide whether it passes.

## Suggested order

01, then 02 (the detection-authoring pipeline, which reuses project 01's rule layout and gates), then 04 and 06. 05 and 07 add breadth and can come later.
