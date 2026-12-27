"""Bounded pacing, retry budgets, and jitter primitives (M2/M3 expansion)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RetryBudget:
    max_attempts: int = 3
    base_delay_seconds: float = 0.5
    max_delay_seconds: float = 8.0

    def backoff_for_attempt(self, attempt: int) -> float:
        if attempt <= 0:
            return 0.0
        delay = self.base_delay_seconds * (2 ** (attempt - 1))
        return float(min(delay, self.max_delay_seconds))
