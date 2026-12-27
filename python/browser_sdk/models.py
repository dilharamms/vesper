"""Strict Pydantic v2 domain models aligned with schemas/jsonschema/persona_v1.json."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EngineFamily(StrEnum):
    CHROMIUM = "chromium"
    GECKO = "gecko"


class OsFamily(StrEnum):
    WINDOWS = "windows"
    MACOS = "macos"
    LINUX = "linux"


class CpuArch(StrEnum):
    X86_64 = "x86_64"
    ARM64 = "arm64"


class ProfileState(StrEnum):
    CREATED = "created"
    VALIDATING_PROXY = "validating_proxy"
    PROVISIONING_STORAGE = "provisioning_storage"
    READY = "ready"
    RUNNING = "running"
    DRAINING = "draining"
    SNAPSHOTTING = "snapshotting"
    STOPPED = "stopped"
    FAULTED = "faulted"


class SnapshotMode(StrEnum):
    PERSIST = "persist"
    EPHEMERAL = "ephemeral"
    RESET_TO_CLEAN_BASELINE = "reset_to_clean_baseline"


class WebRtcPolicy(StrEnum):
    DISABLE_NON_PROXIED_UDP = "disable_non_proxied_udp"
    PROXY_ONLY = "proxy_only"
    DEFAULT_PUBLIC_INTERFACE_ONLY = "default_public_interface_only"
    UNRESTRICTED = "unrestricted"


class OsProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: OsFamily
    version: str = Field(min_length=1)
    kernel: str = Field(min_length=1)
    platform: str = Field(min_length=1)
    architecture: CpuArch


class HardwareProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cpu_cores: int = Field(ge=2, le=64)
    device_memory_gb: Literal[4, 8, 16, 32]
    viewport_width: int = Field(ge=800, le=3840)
    viewport_height: int = Field(ge=600, le=2160)
    device_scale_factor: float = Field(ge=1.0, le=3.0)


class GraphicsProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gpu_vendor: str = Field(min_length=1)
    webgl_vendor: str = Field(min_length=1)
    webgl_renderer: str = Field(min_length=1)


class ClientHints(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sec_ch_ua: str = Field(min_length=1)
    sec_ch_ua_platform: str = Field(min_length=1)
    sec_ch_ua_mobile: bool


class BrowserProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    major_version: int = Field(ge=100)
    user_agent: str = Field(min_length=10)
    client_hints: ClientHints | None = None
    extension_manifest_version: Literal[2, 3]
    gecko_extension_id: str | None = None


class LocaleEnv(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timezone: str = Field(min_length=3)
    locale: str = Field(min_length=2)
    accept_language: str = Field(min_length=2)


class NetworkPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    webrtc_policy: WebRtcPolicy


class TlsProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ja4_fingerprint: str = Field(min_length=10)
    alpn: list[str] = Field(min_length=1)


class ProxyGeo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    country_code: str = Field(min_length=2, max_length=2)
    region: str | None = None
    city: str | None = None
    expected_timezone: str = Field(min_length=3)
    expected_locale: str = Field(min_length=2)
    expected_accept_language: str = Field(min_length=2)


class Persona(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    profile_id: UUID
    engine_family: EngineFamily
    persona_seed: int = Field(ge=0)
    os: OsProfile
    hardware: HardwareProfile
    graphics: GraphicsProfile
    fonts: list[str] = Field(min_length=3)
    browser: BrowserProfile
    locale_env: LocaleEnv
    network_policy: NetworkPolicy
    tls_profile: TlsProfile

    @model_validator(mode="after")
    def validate_cross_field_invariants(self) -> Persona:
        if self.engine_family == EngineFamily.GECKO and self.browser.client_hints is not None:
            raise ValueError("Gecko personas must not emit Chromium Sec-CH-UA client_hints")
        if self.engine_family == EngineFamily.CHROMIUM and self.browser.client_hints is None:
            raise ValueError("Chromium personas require Sec-CH-UA client_hints")
        if self.os.family == OsFamily.WINDOWS:
            renderer_lower = self.graphics.webgl_renderer.lower()
            if "apple" in renderer_lower:
                raise ValueError("Windows persona cannot use Apple GPU strings")
            for font in self.fonts:
                if any(
                    bad in font.lower()
                    for bad in ("san francisco", "sf pro", "helvetica neue", "menlo", "coretext")
                ):
                    raise ValueError(f"Windows persona disallows macOS font '{font}'")
        return self


class CreateProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    engine_family: EngineFamily
    os_family: OsFamily
    persona_seed: int | None = Field(default=None, ge=0)
    proxy_geo: ProxyGeo | None = None


class ProfileRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: UUID
    name: str
    schema_version: Literal[1]
    engine_family: EngineFamily
    state: ProfileState
    persona_seed: int
    persona_hash: str
    persona: Persona
    proxy_geo: ProxyGeo | None = None
    created_at: datetime
    updated_at: datetime


class SessionLease(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: UUID
    profile_id: UUID
    engine_family: EngineFamily
    state: ProfileState
    driver_endpoint: str
    expires_at: datetime


class SnapshotManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    snapshot_id: UUID
    profile_id: UUID
    mode: SnapshotMode
    manifest_sha256: str
    file_count: int
    total_bytes: int
    created_at: datetime
