"""The four pipeline agents and the Kiro model each one runs on."""
from __future__ import annotations

AGENTS = ("dac-spec", "dac-overlap", "dac-author", "dac-validate")

# Models from https://kiro.dev/docs/models/available-models/ (decision D1 in the plan). Haiku and
# Opus are the latest of their family. Sonnet is claude-sonnet-5.5, the latest generally available
# (Active) Sonnet, chosen over claude-sonnet-5.6, which is Experimental and a Kiro Excluded Model.
MODEL_PINS = {
    "dac-spec": "claude-haiku-5.5",
    "dac-overlap": "claude-sonnet-5.5",
    "dac-author": "claude-sonnet-5.5",
    "dac-validate": "claude-opus-5.5",
}
