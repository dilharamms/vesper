"""Fingerprint & Main/Worker parity audit harness (M3 expansion)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class WorkerParitySample(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_agent: str
    platform: str
    timezone: str
    locale: str
    hardware_concurrency: int


class ParityAuditResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    passed: bool
    mismatches: list[str]


def verify_main_worker_parity(
    main_thread: WorkerParitySample,
    worker_thread: WorkerParitySample,
) -> ParityAuditResult:
    """Differential invariant check comparing Main Thread vs. Worker context values."""
    mismatches: list[str] = []
    for field_name in ("user_agent", "platform", "timezone", "locale", "hardware_concurrency"):
        if getattr(main_thread, field_name) != getattr(worker_thread, field_name):
            mismatches.append(field_name)
    return ParityAuditResult(passed=len(mismatches) == 0, mismatches=mismatches)
