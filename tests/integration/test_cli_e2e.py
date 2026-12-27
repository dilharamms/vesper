"""End-to-end integration test exercising the compiled Rust `vesper` CLI against persona_v1.json."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import jsonschema
import pytest

from browser_sdk.models import ProfileRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
PERSONA_SCHEMA_PATH = REPO_ROOT / "schemas" / "jsonschema" / "persona_v1.json"


def _find_cli_binary() -> Path | None:
    candidates = [
        REPO_ROOT / "target" / "debug" / "vesper.exe",
        REPO_ROOT / "target" / "debug" / "vesper",
        REPO_ROOT / "target" / "release" / "vesper.exe",
        REPO_ROOT / "target" / "release" / "vesper",
    ]
    for path in candidates:
        if path.exists():
            return path
    return None


def test_cli_crud_vault_snapshot_and_schema_parity(tmp_path: Path) -> None:
    binary = _find_cli_binary()
    if binary is None:
        pytest.skip("vesper CLI binary not built yet (run cargo build --workspace first)")

    data_dir = tmp_path / "vesper-data"
    schema = json.loads(PERSONA_SCHEMA_PATH.read_text(encoding="utf-8"))

    def run(*args: str) -> dict[str, object] | list[object]:
        proc = subprocess.run(
            [str(binary), "--data-dir", str(data_dir), "--json", *args],
            check=True,
            capture_output=True,
            text=True,
        )
        return json.loads(proc.stdout)

    # 1. Init workspace
    init_res = run("init")
    assert isinstance(init_res, dict)
    assert init_res["sqlite_journal_mode"] == "wal"
    assert init_res["sqlite_foreign_keys"] is True

    # 2. Create Chromium & Gecko profiles and validate Rust output against JSON Schema + Pydantic
    created_raw = run(
        "profile",
        "create",
        "--name",
        "e2e-chromium",
        "--engine",
        "chromium",
        "--os",
        "windows",
        "--seed",
        "2026",
        "--country",
        "US",
        "--timezone",
        "America/New_York",
        "--locale",
        "en-US",
    )
    assert isinstance(created_raw, dict)
    jsonschema.validate(instance=created_raw["persona"], schema=schema)
    profile = ProfileRecord.model_validate(created_raw)
    assert profile.state.value == "created"

    # 3. Validate invariants via CLI
    val_res = run("profile", "validate", "e2e-chromium")
    assert isinstance(val_res, dict)
    assert val_res["valid"] is True
    assert val_res["capability_drift_score"] == 0.0

    # 4. State transition legal vs illegal
    tr_res = run("profile", "transition", "e2e-chromium", "--to", "validating_proxy")
    assert isinstance(tr_res, dict)
    assert tr_res["to"] == "validating_proxy"

    bad_proc = subprocess.run(
        [
            str(binary),
            "--data-dir",
            str(data_dir),
            "profile",
            "transition",
            "e2e-chromium",
            "--to",
            "running",
        ],
        capture_output=True,
        text=True,
    )
    assert bad_proc.returncode != 0

    # 5. Encrypted vault secret round-trip (masked by default, revealed only with --reveal)
    secret_val = "socks5://op:TopSecret999!@127.0.0.1:9050"
    run("secret", "set", "--name", "proxy-main", "--value", secret_val, "--profile", "e2e-chromium")
    masked = run("secret", "get", "--name", "proxy-main")
    assert isinstance(masked, dict)
    assert masked["value"] == "[REDACTED]"

    revealed = run("secret", "get", "--name", "proxy-main", "--reveal")
    assert isinstance(revealed, dict)
    assert revealed["value"] == secret_val

    # 6. Atomic snapshot create + verify
    snap = run("snapshot", "create", "e2e-chromium", "--mode", "persist")
    assert isinstance(snap, dict)
    verify = run("snapshot", "verify", str(snap["snapshot_id"]))
    assert isinstance(verify, dict)
    assert verify["manifest_sha256"] == snap["manifest_sha256"]
