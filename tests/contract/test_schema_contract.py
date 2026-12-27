"""Contract tests validating schemas/jsonschema/persona_v1.json and OpenAPI control.yaml."""

from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID

import jsonschema
import yaml

from browser_sdk.models import Persona

REPO_ROOT = Path(__file__).resolve().parents[2]
PERSONA_SCHEMA_PATH = REPO_ROOT / "schemas" / "jsonschema" / "persona_v1.json"
OPENAPI_SPEC_PATH = REPO_ROOT / "schemas" / "openapi" / "v1" / "control.yaml"


def test_persona_json_schema_validates_pydantic_model() -> None:
    schema = json.loads(PERSONA_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)

    sample = {
        "schema_version": 1,
        "profile_id": "0193f7a2-7c00-7abc-8def-0123456789ab",
        "engine_family": "chromium",
        "persona_seed": 42,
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
        "fonts": ["Segoe UI", "Arial", "Calibri", "Consolas"],
        "browser": {
            "major_version": 131,
            "user_agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "client_hints": {
                "sec_ch_ua": '"Chromium";v="131", "Google Chrome";v="131", "Not=A?Brand";v="99"',
                "sec_ch_ua_platform": '"Windows"',
                "sec_ch_ua_mobile": False,
            },
            "extension_manifest_version": 3,
            "gecko_extension_id": None,
        },
        "locale_env": {
            "timezone": "America/New_York",
            "locale": "en-US",
            "accept_language": "en-US,en;q=0.9",
        },
        "network_policy": {
            "webrtc_policy": "disable_non_proxied_udp",
        },
        "tls_profile": {
            "ja4_fingerprint": "t13d1516h2_8daaf6152771_b0da82dd1658",
            "alpn": ["h2", "http/1.1"],
        },
    }

    jsonschema.validate(instance=sample, schema=schema)
    parsed = Persona.model_validate(sample)
    assert parsed.profile_id == UUID(sample["profile_id"])


def test_openapi_control_spec_has_required_v1_endpoints() -> None:
    spec = yaml.safe_load(OPENAPI_SPEC_PATH.read_text(encoding="utf-8"))
    assert spec["openapi"] == "3.1.0"
    paths = spec["paths"]
    for required in ("/v1/health", "/v1/profiles", "/v1/sessions/acquire", "/v1/snapshots"):
        assert required in paths
