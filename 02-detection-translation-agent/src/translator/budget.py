"""Track estimated API spend and stop a run before it exceeds its budget."""

from __future__ import annotations

import logging

from translator.config import HAIKU_INPUT_USD_PER_MTOK, HAIKU_OUTPUT_USD_PER_MTOK

logger = logging.getLogger(__name__)


class BudgetExceededError(RuntimeError):
    """Raised when estimated spend passes the run budget."""


class BudgetGuard:
    """Accumulates token usage and raises once the estimated cost passes the limit."""

    def __init__(
        self,
        limit_usd: float,
        input_usd_per_mtok: float = HAIKU_INPUT_USD_PER_MTOK,
        output_usd_per_mtok: float = HAIKU_OUTPUT_USD_PER_MTOK,
    ) -> None:
        self.limit_usd = limit_usd
        self._input_rate = input_usd_per_mtok
        self._output_rate = output_usd_per_mtok
        self.input_tokens = 0
        self.output_tokens = 0

    @property
    def spent_usd(self) -> float:
        return (
            self.input_tokens * self._input_rate + self.output_tokens * self._output_rate
        ) / 1_000_000

    def record(self, input_tokens: int, output_tokens: int) -> None:
        """Add one API call's usage, then enforce the limit."""
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        logger.info("Estimated spend so far: $%.4f", self.spent_usd)
        if self.spent_usd > self.limit_usd:
            raise BudgetExceededError(
                f"Estimated spend ${self.spent_usd:.4f} passed limit ${self.limit_usd:.2f}"
            )
