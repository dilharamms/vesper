"""Lease-aware workflow orchestrator (M2/M3 expansion)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TypeVar
from uuid import UUID

from browser_sdk.client import ControlPlaneClient, SessionHandle
from browser_sdk.models import SnapshotMode

T = TypeVar("T")


async def run_in_session(
    client: ControlPlaneClient,
    profile_id: UUID,
    workflow: Callable[[SessionHandle], Awaitable[T]],
    *,
    snapshot_mode: SnapshotMode = SnapshotMode.PERSIST,
) -> T:
    """Execute a typed async workflow inside a guaranteed-release session lease."""
    async with client.session(profile_id, snapshot_mode=snapshot_mode) as handle:
        return await workflow(handle)
