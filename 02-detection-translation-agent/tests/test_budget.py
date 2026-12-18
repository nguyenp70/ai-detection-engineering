"""The budget guard must stop a run before it overspends."""

import pytest

from translator.budget import BudgetExceededError, BudgetGuard


def test_cost_estimate_uses_per_million_token_rates() -> None:
    guard = BudgetGuard(limit_usd=1.0)
    guard.record(input_tokens=1_000_000, output_tokens=1_000_000)
    assert guard.spent_usd == pytest.approx(0.60)


def test_guard_raises_when_limit_is_passed() -> None:
    guard = BudgetGuard(limit_usd=0.01)
    with pytest.raises(BudgetExceededError):
        guard.record(input_tokens=1_000_000, output_tokens=0)
