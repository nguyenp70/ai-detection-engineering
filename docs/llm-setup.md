# LLM setup: Kiro model selection

Every LLM step in this repository runs inside Kiro, as a step of one of the four detection-pipeline workflows in [project 02](../02-detection-translation-agent/README.md). There is no API key and no `.env` file to set up. Project 01 uses no LLM at all.

## The four agents and their models

| Agent | Recipe | Custom agent | Model ID | Lifecycle status |
|---|---|---|---|---|
| 1 Spec | `.kiro/workflows/dac-spec.workflow.json` | `.kiro/agents/dac-spec.json` | `claude-haiku-5.5` | Active |
| 2 Overlap | `.kiro/workflows/dac-overlap.workflow.json` | `.kiro/agents/dac-overlap.json` | `claude-sonnet-5.5` | Active |
| 3 Author | `.kiro/workflows/dac-author.workflow.json` | `.kiro/agents/dac-author.json` | `claude-sonnet-5.5` | Active |
| 4 Validator | `.kiro/workflows/dac-validate.workflow.json` | `.kiro/agents/dac-validate.json` | `claude-opus-5.5` | Active |

Models come from Kiro's [available models](https://kiro.dev/docs/models/available-models/) page. Haiku and Opus are the latest of their family. For Sonnet, this project uses `claude-sonnet-5.5`, the latest generally available (Active) Sonnet, over the newer `claude-sonnet-5.6`, which is Experimental and a Kiro Excluded Model (no output indemnity, US-only inference). To change a model, change `modelId` in the recipe, `model` in the agent file and `MODEL_PINS` in `02-detection-translation-agent/src/translator/models.py`.

## How Kiro picks a step's model

Kiro's [workflow authoring](https://kiro.dev/docs/workflows/authoring/) page resolves a step's model in this order: the step's `modelId`, then the workflow's `modelId`, then the parent session's model, then the custom agent's default. A model set only in the agent file therefore loses to whatever model the user's session runs. Each recipe pins `modelId` at the workflow level, and each agent file sets the same `model`, so a run uses the model in the table above whatever the session uses. `tests/test_kiro_config.py` in project 02 checks that the recipe, the agent file and `MODEL_PINS` agree.

The recipes set no `effortLevel`, because the accepted values depend on the model and the docs list none.

## Usage and cost records

Kiro reports no per-call token or cost data to the workflow. So a run records which workflow steps ran and with which model in its `run.json` (written by `translator record-step`), and the loops are bounded instead of budgeted: agent 4 repeats at most 2 times, and the validation harness refuses a fifth attempt.

## Data rule

Kiro sends prompts, and the files an agent reads, to the model provider. Requests, rule files given for translation and `rulebook.md` entries must contain only public or synthetic content: no employer detections, data, thresholds, host names, user names or internal tool names.
