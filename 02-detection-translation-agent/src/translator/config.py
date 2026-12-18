"""Load settings from the environment. Secrets never live in source code."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv

# Haiku-tier rates in USD per million tokens, for prompts up to 100k tokens.
# Verify against Anthropic's pricing page before trusting the cost estimates.
HAIKU_INPUT_USD_PER_MTOK = 0.10
HAIKU_OUTPUT_USD_PER_MTOK = 0.50
DEFAULT_RUN_BUDGET_USD = 2.00


@dataclass(frozen=True)
class Settings:
    api_key: str
    model: str
    run_budget_usd: float


def load_settings() -> Settings:
    """Read settings from `.env` and the process environment, failing loudly if incomplete."""
    load_dotenv()
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    model = os.environ.get("ANTHROPIC_MODEL", "").strip()
    if not api_key or not model:
        raise RuntimeError(
            "Set ANTHROPIC_API_KEY and ANTHROPIC_MODEL in .env (see .env.example)."
        )
    budget = float(os.environ.get("RUN_BUDGET_USD", DEFAULT_RUN_BUDGET_USD))
    return Settings(api_key=api_key, model=model, run_budget_usd=budget)
