"""The four pipeline agents and the Kiro model each one runs on."""
from __future__ import annotations

AGENTS = ("dac-spec", "dac-overlap", "dac-author", "dac-validate")

# Latest model of each family on https://kiro.dev/docs/models/available-models/ when pinned
# (decision D1 in the plan). claude-sonnet-5.6 is Experimental there; claude-sonnet-5.5 is the
# latest Active Sonnet if a GA model is preferred.
MODEL_PINS = {
    "dac-spec": "claude-haiku-5.5",
    "dac-overlap": "claude-sonnet-5.6",
    "dac-author": "claude-sonnet-5.6",
    "dac-validate": "claude-opus-5.5",
}
