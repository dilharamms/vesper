"""Typed async HTTP client for the Vesper Rust control plane."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import UUID

import httpx

from browser_sdk.models import (
    CreateProfileRequest,
    ProfileRecord,
    SessionLease,
    SnapshotMode,
)


@dataclass(frozen=True, slots=True)
class SessionHandle:
    """Active leased session handle bound to a control-plane context manager."""

    lease: SessionLease


class ControlPlaneClient:
    """Async-first, strictly typed client with explicit timeouts on every call."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:7788",
        *,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_seconds),
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> ControlPlaneClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def create_profile(
        self,
        request: CreateProfileRequest,
        *,
        idempotency_key: str | None = None,
    ) -> ProfileRecord:
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else {}
        response = await self._client.post(
            "/v1/profiles",
            json=request.model_dump(mode="json", exclude_none=True),
            headers=headers,
        )
        response.raise_for_status()
        return ProfileRecord.model_validate(response.json())

    async def list_profiles(self) -> list[ProfileRecord]:
        response = await self._client.get("/v1/profiles")
        response.raise_for_status()
        return [ProfileRecord.model_validate(item) for item in response.json()]

    @asynccontextmanager
    async def session(
        self,
        profile_id: UUID,
        *,
        ttl_seconds: int = 600,
        snapshot_mode: SnapshotMode = SnapshotMode.PERSIST,
        idempotency_key: str | None = None,
    ) -> AsyncIterator[SessionHandle]:
        """Guarantees lease release and snapshot policy execution even on exceptions."""
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else {}
        acquire_resp = await self._client.post(
            "/v1/sessions/acquire",
            json={
                "profile_id": str(profile_id),
                "ttl_seconds": ttl_seconds,
                "snapshot_mode": snapshot_mode.value,
            },
            headers=headers,
        )
        acquire_resp.raise_for_status()
        lease = SessionLease.model_validate(acquire_resp.json())
        try:
            yield SessionHandle(lease=lease)
        finally:
            await self._client.post(f"/v1/sessions/{lease.session_id}/release")
