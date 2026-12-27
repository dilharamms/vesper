#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;
use tempfile::TempDir;

#[test]
fn cli_end_to_end_profile_secret_and_snapshot_crud() {
    let dir = TempDir::new().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_vesper");
    let data_dir = dir.path().to_str().expect("utf8 path");

    // 1. Init
    let out = Command::new(bin)
        .args(["--data-dir", data_dir, "--json", "init"])
        .output()
        .expect("run init");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(init_json["sqlite_journal_mode"], "wal");
    assert_eq!(init_json["sqlite_foreign_keys"], true);

    // 2. Create Gecko macOS profile with ProxyGeo
    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "profile",
            "create",
            "--name",
            "gecko-eu-01",
            "--engine",
            "gecko",
            "--os",
            "macos",
            "--seed",
            "999",
            "--country",
            "DE",
            "--timezone",
            "Europe/Berlin",
            "--locale",
            "de-DE",
        ])
        .output()
        .expect("create profile");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let created: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(created["engine_family"], "gecko");
    assert!(created["persona"]["browser"]["client_hints"].is_null());

    // 3. Validate invariants
    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "profile",
            "validate",
            "gecko-eu-01",
        ])
        .output()
        .expect("validate");
    assert!(out.status.success());

    // 4. Reject illegal FSM jump
    let bad = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "profile",
            "transition",
            "gecko-eu-01",
            "--to",
            "running",
        ])
        .output()
        .expect("bad transition");
    assert!(!bad.status.success());

    // 5. Encrypted secret set/get (masked by default)
    let secret_val = "SuperSecretToken_42!";
    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "secret",
            "set",
            "--name",
            "proxy-de",
            "--value",
            secret_val,
            "--profile",
            "gecko-eu-01",
        ])
        .output()
        .expect("secret set");
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret_val));

    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "secret",
            "get",
            "--name",
            "proxy-de",
        ])
        .output()
        .expect("secret get masked");
    assert!(out.status.success());
    let masked: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(masked["value"], "[REDACTED]");

    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "secret",
            "get",
            "--name",
            "proxy-de",
            "--reveal",
        ])
        .output()
        .expect("secret get reveal");
    assert!(out.status.success());
    let revealed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(revealed["value"], secret_val);

    // 6. Snapshot create + verify + restore
    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "snapshot",
            "create",
            "gecko-eu-01",
            "--mode",
            "persist",
        ])
        .output()
        .expect("snapshot create");
    assert!(out.status.success());
    let snap: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let snap_id = snap["snapshot_id"].as_str().expect("snapshot_id");

    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "snapshot",
            "verify",
            snap_id,
        ])
        .output()
        .expect("snapshot verify");
    assert!(out.status.success());

    // 7. Delete profile
    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "--json",
            "profile",
            "delete",
            "gecko-eu-01",
        ])
        .output()
        .expect("delete profile");
    assert!(out.status.success());
}
