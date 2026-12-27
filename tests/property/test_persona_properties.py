"""Hypothesis property tests for Python SDK invariants & differential worker parity."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from browser_sdk.auditor import WorkerParitySample, verify_main_worker_parity
from browser_sdk.behavior import RetryBudget
from browser_sdk.models import Persona


@given(
    ua=st.text(min_size=5, max_size=60),
    platform=st.sampled_from(["Win32", "MacIntel", "Linux x86_64"]),
    tz=st.sampled_from(["America/New_York", "Europe/Berlin", "Asia/Tokyo", "UTC"]),
    locale=st.sampled_from(["en-US", "de-DE", "ja-JP"]),
    cores=st.sampled_from([4, 8, 12, 16]),
)
def test_main_worker_parity_holds_for_identical_samples_and_flags_drift(
    ua: str,
    platform: str,
    tz: str,
    locale: str,
    cores: int,
) -> None:
    main = WorkerParitySample(
        user_agent=ua,
        platform=platform,
        timezone=tz,
        locale=locale,
        hardware_concurrency=cores,
    )
    same = main.model_copy()
    assert verify_main_worker_parity(main, same).passed

    drifted = main.model_copy(update={"hardware_concurrency": cores + 2})
    result = verify_main_worker_parity(main, drifted)
    assert not result.passed
    assert "hardware_concurrency" in result.mismatches


@given(attempt=st.integers(min_value=1, max_value=20))
def test_retry_budget_is_monotonic_and_bounded(attempt: int) -> None:
    budget = RetryBudget(max_attempts=5, base_delay_seconds=0.5, max_delay_seconds=8.0)
    delay = budget.backoff_for_attempt(attempt)
    assert 0.0 < delay <= budget.max_delay_seconds
    assert delay >= budget.backoff_for_attempt(attempt - 1)


@pytest.mark.parametrize("bad_font", ["SF Pro Display", "San Francisco", "Helvetica Neue", "Menlo"])
def test_windows_persona_rejects_macos_fonts_in_python_sdk(bad_font: str) -> None:
    payload = {
        "schema_version": 1,
        "profile_id": "0193f7a2-7c00-7abc-8def-0123456789ab",
        "engine_family": "chromium",
        "persona_seed": 7,
        "os": {
            "family": "windows",
            "version": "10.0.22631",
            "kernel": "Windows NT 10.0; Win64; x64",
            "platform": "Win32",
            "architecture": "x86_64",
        },
        "hardware": {
            "cpu_cores": 8,
            "device_memory_gb": 16,
            "viewport_width": 1920,
            "viewport_height": 1080,
            "device_scale_factor": 1.0,
        },
        "graphics": {
            "gpu_vendor": "NVIDIA",
            "webgl_vendor": "Google Inc. (NVIDIA)",
            "webgl_renderer": (
                "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
            ),
        },
        "fonts": ["Segoe UI", "Arial", bad_font],
        "browser": {
            "major_version": 131,
            "user_agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "client_hints": {
                "sec_ch_ua": '"Chromium";v="131"',
                "sec_ch_ua_platform": '"Windows"',
                "sec_ch_ua_mobile": False,
            },
            "extension_manifest_version": 3,
            "gecko_extension_id": None,
        },
        "locale_env": {
            "timezone": "UTC",
            "locale": "en-US",
            "accept_language": "en-US,en;q=0.9",
        },
        "network_policy": {"webrtc_policy": "default_public_interface_only"},
        "tls_profile": {
            "ja4_fingerprint": "t13d1516h2_8daaf6152771_b0da82dd1658",
            "alpn": ["h2"],
        },
    }
    with pytest.raises(ValidationError):
        Persona.model_validate(payload)
