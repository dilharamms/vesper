#![deny(unsafe_code)]

//! Operator & AI Agent CLI for the Vesper Control Plane (M1 CRUD: profiles, vault, snapshots).

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use uuid::Uuid;
use vesper_domain::{
    compute_capability_drift, EngineFamily, ObservedCapabilities, OsFamily, Profile, ProfileState,
    ProxyGeo, SnapshotMode,
};
use vesper_storage::{
    ControlPlaneStore, FileOrEnvMasterKeyProvider, ProfileSandbox, RedactingMakeWriter,
    SecretString, SnapshotManager,
};

#[derive(Debug, Parser)]
#[command(
    name = "vesper",
    version,
    about = "Vesper Dual-Engine Anti-Detect Browser Control Plane CLI"
)]
struct Cli {
    /// Root data directory containing control.db, vault.key, profiles/, and snapshots/
    #[arg(long, env = "VESPER_DATA_DIR", default_value = ".vesper")]
    data_dir: PathBuf,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize local SQLite store, vault master key, and sandbox directories
    Init,

    /// Manage browser profiles, deterministic personas, and FSM transitions
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },

    /// Manage AES-256-GCM encrypted vault secrets
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },

    /// Create, verify, list, and restore atomic SHA-256 profile snapshots
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileAction {
    /// Create a constraint-validated profile with a deterministic persona
    Create {
        #[arg(long)]
        name: String,
        #[arg(long, value_parser = clap::value_parser!(EngineFamily))]
        engine: EngineFamily,
        #[arg(long, value_parser = clap::value_parser!(OsFamily))]
        os: OsFamily,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Optional ISO-3166-1 alpha-2 country code (e.g. US, DE, JP)
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        timezone: Option<String>,
        #[arg(long)]
        locale: Option<String>,
        #[arg(long)]
        accept_language: Option<String>,
    },
    /// List all profiles
    List,
    /// Fetch a profile by UUIDv7 or unique name
    Get { id_or_name: String },
    /// Validate persona CSP invariants and compute zero-drift baseline check
    Validate { id_or_name: String },
    /// Transition a profile to a new explicit FSM state
    Transition {
        id_or_name: String,
        #[arg(long, value_parser = clap::value_parser!(ProfileState))]
        to: ProfileState,
        #[arg(long, default_value = "operator_cli")]
        reason: String,
    },
    /// Show event-sourced FSM transition history for a profile
    Events { id_or_name: String },
    /// Delete a stopped, created, or faulted profile and its sandbox directory
    Delete { id_or_name: String },
}

#[derive(Debug, Subcommand)]
enum SecretAction {
    /// Encrypt and store a named secret (never logged in plaintext)
    Set {
        #[arg(long)]
        name: String,
        #[arg(long)]
        value: String,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Verify or reveal a stored secret (masked by default; pass --reveal to output value)
    Get {
        #[arg(long)]
        name: String,
        #[arg(long)]
        reveal: bool,
    },
    /// List stored secret metadata (values are never returned)
    List,
    /// Delete an encrypted secret by name
    Delete {
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotAction {
    /// Create an atomic SHA-256 snapshot of a profile's sandbox directory
    Create {
        id_or_name: String,
        #[arg(long, default_value = "persist", value_parser = clap::value_parser!(SnapshotMode))]
        mode: SnapshotMode,
    },
    /// List snapshots for a profile
    List { id_or_name: String },
    /// Verify SHA-256 integrity of a snapshot on disk
    Verify { snapshot_id: Uuid },
    /// Restore a verified snapshot back into the profile's sandbox directory
    Restore {
        id_or_name: String,
        snapshot_id: Uuid,
    },
}

fn open_runtime(
    data_dir: &std::path::Path,
) -> Result<(ControlPlaneStore, ProfileSandbox, SnapshotManager)> {
    let key_provider = FileOrEnvMasterKeyProvider::new(data_dir.join("vault.key"));
    let db_path = data_dir.join("control.db");
    let store = ControlPlaneStore::open(&db_path, &key_provider)
        .with_context(|| format!("failed to open control plane DB at {}", db_path.display()))?;
    let sandbox = ProfileSandbox::new(data_dir).context("failed to initialize profile sandbox")?;
    let snapshots =
        SnapshotManager::new(data_dir).context("failed to initialize snapshot manager")?;
    Ok((store, sandbox, snapshots))
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(RedactingMakeWriter::new(std::io::stderr))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    run_cli(cli)
}

fn run_cli(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Init => {
            let (store, sandbox, snapshots) = open_runtime(&cli.data_dir)?;
            let (journal, fk) = store.pragma_status()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "initialized",
                        "data_dir": cli.data_dir,
                        "sqlite_journal_mode": journal,
                        "sqlite_foreign_keys": fk,
                        "profiles_root": sandbox.profiles_root(),
                        "snapshots_root": snapshots.snapshots_root(),
                    }))?
                );
            } else {
                println!(
                    "Initialized Vesper data dir at {} (SQLite journal={}, foreign_keys={})",
                    cli.data_dir.display(),
                    journal,
                    fk
                );
            }
        }
        Command::Profile { action } => handle_profile(&cli.data_dir, cli.json, action)?,
        Command::Secret { action } => handle_secret(&cli.data_dir, cli.json, action)?,
        Command::Snapshot { action } => handle_snapshot(&cli.data_dir, cli.json, action)?,
    }
    Ok(())
}

fn handle_profile(data_dir: &std::path::Path, json: bool, action: ProfileAction) -> Result<()> {
    let (mut store, sandbox, _) = open_runtime(data_dir)?;
    match action {
        ProfileAction::Create {
            name,
            engine,
            os,
            seed,
            country,
            timezone,
            locale,
            accept_language,
        } => {
            let proxy_geo = match (country, timezone, locale, accept_language) {
                (None, None, None, None) => None,
                (Some(c), Some(tz), Some(loc), al) => {
                    let expected_accept_language =
                        al.unwrap_or_else(|| format!("{loc},{};q=0.9", &loc[..2.min(loc.len())]));
                    Some(ProxyGeo {
                        country_code: c.to_ascii_uppercase(),
                        region: None,
                        city: None,
                        expected_timezone: tz,
                        expected_locale: loc,
                        expected_accept_language,
                    })
                }
                _ => {
                    anyhow::bail!(
                        "when configuring proxy geo, --country, --timezone, and --locale are all required"
                    );
                }
            };

            let profile = Profile::create(name, engine, os, seed, proxy_geo)
                .context("failed to synthesize valid profile persona")?;
            sandbox.ensure_profile_dir(profile.profile_id)?;
            store.insert_profile(&profile)?;

            if json {
                println!("{}", serde_json::to_string_pretty(&profile)?);
            } else {
                println!(
                    "Created profile '{}' ({}) [engine={}, os={}, state={}, persona_hash={}]",
                    profile.name,
                    profile.profile_id,
                    profile.engine_family,
                    profile.persona.os.family,
                    profile.state,
                    &profile.persona_hash[..16]
                );
            }
        }
        ProfileAction::List => {
            let profiles = store.list_profiles()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&profiles)?);
            } else if profiles.is_empty() {
                println!("No profiles found.");
            } else {
                for p in profiles {
                    println!(
                        "{}  {:<20}  {:<8}  {:<8}  {:<20}  {}",
                        p.profile_id,
                        p.name,
                        p.engine_family,
                        p.persona.os.family,
                        p.state,
                        &p.persona_hash[..12]
                    );
                }
            }
        }
        ProfileAction::Get { id_or_name } => {
            let profile = store.resolve_profile(&id_or_name)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&profile)?);
            } else {
                println!(
                    "Profile '{}' ({})\n  engine: {}\n  os: {} ({})\n  state: {}\n  persona_hash: {}\n  timezone: {} / locale: {}",
                    profile.name,
                    profile.profile_id,
                    profile.engine_family,
                    profile.persona.os.family,
                    profile.persona.os.platform,
                    profile.state,
                    profile.persona_hash,
                    profile.persona.locale_env.timezone,
                    profile.persona.locale_env.locale,
                );
            }
        }
        ProfileAction::Validate { id_or_name } => {
            let profile = store.resolve_profile(&id_or_name)?;
            profile
                .verify_invariants()
                .context("profile persona failed invariant verification")?;
            let baseline_obs = ObservedCapabilities::from_persona(&profile.persona);
            let drift = compute_capability_drift(&profile.persona, &baseline_obs)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "profile_id": profile.profile_id,
                        "valid": true,
                        "persona_hash": drift.persona_hash,
                        "capability_drift_score": drift.capability_drift_score,
                    }))?
                );
            } else {
                println!(
                    "Profile '{}' ({}) VALID (persona_hash={}, drift={:.2})",
                    profile.name,
                    profile.profile_id,
                    drift.persona_hash,
                    drift.capability_drift_score
                );
            }
        }
        ProfileAction::Transition {
            id_or_name,
            to,
            reason,
        } => {
            let profile = store.resolve_profile(&id_or_name)?;
            let event = store.transition_profile(profile.profile_id, to, reason)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&event)?);
            } else {
                println!(
                    "Transitioned '{}' ({}): {} -> {} ({})",
                    profile.name, profile.profile_id, event.from, event.to, event.reason
                );
            }
        }
        ProfileAction::Events { id_or_name } => {
            let profile = store.resolve_profile(&id_or_name)?;
            let events = store.list_profile_events(profile.profile_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else if events.is_empty() {
                println!("No state transitions recorded for '{}'.", profile.name);
            } else {
                for ev in events {
                    println!(
                        "{}  {} -> {}  ({})",
                        ev.occurred_at.to_rfc3339(),
                        ev.from,
                        ev.to,
                        ev.reason
                    );
                }
            }
        }
        ProfileAction::Delete { id_or_name } => {
            let profile = store.resolve_profile(&id_or_name)?;
            store.delete_profile(profile.profile_id)?;
            sandbox.remove_profile_dir(profile.profile_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "deleted": profile.profile_id
                    }))?
                );
            } else {
                println!(
                    "Deleted profile '{}' ({}).",
                    profile.name, profile.profile_id
                );
            }
        }
    }
    Ok(())
}

fn handle_secret(data_dir: &std::path::Path, json: bool, action: SecretAction) -> Result<()> {
    let (mut store, _, _) = open_runtime(data_dir)?;
    match action {
        SecretAction::Set {
            name,
            value,
            profile,
        } => {
            let profile_id = match profile {
                Some(ref id_or_name) => Some(store.resolve_profile(id_or_name)?.profile_id),
                None => None,
            };
            let secret = SecretString::new(value);
            let meta = store.put_secret(&name, profile_id, &secret)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
            } else {
                println!(
                    "Stored encrypted secret '{}' (id={}, key_version={})",
                    meta.name, meta.secret_id, meta.key_version
                );
            }
        }
        SecretAction::Get { name, reveal } => {
            let secret = store.get_secret(&name)?;
            if json {
                let value_repr = if reveal {
                    secret.expose_secret()
                } else {
                    "[REDACTED]"
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "name": name,
                        "value": value_repr,
                    }))?
                );
            } else if reveal {
                println!("{}", secret.expose_secret());
            } else {
                println!("{name}: {secret} (pass --reveal to display plaintext)");
            }
        }
        SecretAction::List => {
            let secrets = store.list_secrets()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&secrets)?);
            } else if secrets.is_empty() {
                println!("No secrets stored in vault.");
            } else {
                for s in secrets {
                    println!(
                        "{}  {:<24}  v{}  {}",
                        s.secret_id,
                        s.name,
                        s.key_version,
                        s.updated_at.to_rfc3339()
                    );
                }
            }
        }
        SecretAction::Delete { name } => {
            store.delete_secret(&name)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "deleted": name }))?
                );
            } else {
                println!("Deleted secret '{name}'.");
            }
        }
    }
    Ok(())
}

fn handle_snapshot(data_dir: &std::path::Path, json: bool, action: SnapshotAction) -> Result<()> {
    let (mut store, sandbox, snapshots) = open_runtime(data_dir)?;
    match action {
        SnapshotAction::Create { id_or_name, mode } => {
            let profile = store.resolve_profile(&id_or_name)?;
            let (manifest, path) = snapshots.create_snapshot(profile.profile_id, mode, &sandbox)?;
            store.record_snapshot(&manifest, &path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "Created snapshot {} for '{}' [mode={}, files={}, bytes={}, sha256={}]",
                    manifest.snapshot_id,
                    profile.name,
                    manifest.mode,
                    manifest.file_count,
                    manifest.total_bytes,
                    &manifest.manifest_sha256[..16]
                );
            }
        }
        SnapshotAction::List { id_or_name } => {
            let profile = store.resolve_profile(&id_or_name)?;
            let records = store.list_snapshots(profile.profile_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&records)?);
            } else if records.is_empty() {
                println!("No snapshots found for '{}'.", profile.name);
            } else {
                for r in records {
                    println!(
                        "{}  {:<22}  files={:<4}  bytes={:<8}  {}",
                        r.snapshot_id,
                        r.mode,
                        r.file_count,
                        r.total_bytes,
                        &r.manifest_sha256[..16]
                    );
                }
            }
        }
        SnapshotAction::Verify { snapshot_id } => {
            let record = store.get_snapshot(snapshot_id)?;
            let manifest = snapshots.verify_snapshot(std::path::Path::new(&record.storage_path))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "Snapshot {} VERIFIED (manifest_sha256={}, files={})",
                    manifest.snapshot_id, manifest.manifest_sha256, manifest.file_count
                );
            }
        }
        SnapshotAction::Restore {
            id_or_name,
            snapshot_id,
        } => {
            let profile = store.resolve_profile(&id_or_name)?;
            let record = store.get_snapshot(snapshot_id)?;
            let manifest = snapshots.restore_snapshot(
                profile.profile_id,
                std::path::Path::new(&record.storage_path),
                &sandbox,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "Restored snapshot {} into '{}' (sha256={})",
                    manifest.snapshot_id,
                    profile.name,
                    &manifest.manifest_sha256[..16]
                );
            }
        }
    }
    Ok(())
}
