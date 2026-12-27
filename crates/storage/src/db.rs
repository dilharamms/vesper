use crate::error::StorageError;
use crate::redaction::SecretString;
use crate::snapshot::SnapshotManifest;
use crate::vault::{EncryptedBlob, MasterKeyProvider, VaultCipher, GCM_NONCE_LEN};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use tracing::{info, instrument};
use uuid::Uuid;
use vesper_domain::{
    EngineFamily, Persona, Profile, ProfileState, ProxyGeo, SnapshotMode, StateTransitionEvent,
};

const SCHEMA_MIGRATION_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    profile_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    schema_version INTEGER NOT NULL,
    engine_family TEXT NOT NULL,
    state TEXT NOT NULL,
    persona_seed TEXT NOT NULL,
    persona_hash TEXT NOT NULL,
    persona_json TEXT NOT NULL,
    proxy_geo_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profile_state_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    reason TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_profile_state_events_profile_id
    ON profile_state_events(profile_id, id);

CREATE TABLE IF NOT EXISTS vault_secrets (
    secret_id TEXT PRIMARY KEY,
    profile_id TEXT,
    name TEXT NOT NULL UNIQUE,
    key_version INTEGER NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    aad TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS snapshots (
    snapshot_id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    file_count INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (profile_id) REFERENCES profiles(profile_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_snapshots_profile_id
    ON snapshots(profile_id, created_at DESC);
"#;

/// Metadata for an encrypted secret stored in `vault_secrets` (never includes plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRecordMetadata {
    pub secret_id: Uuid,
    pub profile_id: Option<Uuid>,
    pub name: String,
    pub key_version: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Persisted snapshot catalog row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: Uuid,
    pub profile_id: Uuid,
    pub mode: SnapshotMode,
    pub manifest_sha256: String,
    pub storage_path: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub created_at: DateTime<Utc>,
}

/// SQLite-backed control plane store (WAL mode, foreign keys enforced) + AES-256-GCM vault.
pub struct ControlPlaneStore {
    conn: Connection,
    cipher: VaultCipher,
    key_version: u32,
}

impl fmt::Debug for ControlPlaneStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneStore")
            .field("key_version", &self.key_version)
            .finish()
    }
}

impl ControlPlaneStore {
    /// Opens a file-backed SQLite database, enforces WAL + foreign keys, and runs migrations.
    pub fn open(
        db_path: impl AsRef<Path>,
        key_provider: &dyn MasterKeyProvider,
    ) -> Result<Self, StorageError> {
        if let Some(parent) = db_path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)?;
        Self::initialize(conn, key_provider)
    }

    /// Opens an in-memory SQLite database (useful for fast deterministic tests).
    pub fn open_in_memory(key_provider: &dyn MasterKeyProvider) -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::initialize(conn, key_provider)
    }

    fn initialize(
        conn: Connection,
        key_provider: &dyn MasterKeyProvider,
    ) -> Result<Self, StorageError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )?;

        let mut store = Self {
            conn,
            cipher: VaultCipher::new(key_provider.master_key()?),
            key_version: 1,
        };
        store.run_migrations()?;
        Ok(store)
    }

    fn run_migrations(&mut self) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        tx.execute_batch(SCHEMA_MIGRATION_V1)?;
        let applied: Option<i64> = tx
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if applied.is_none() {
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![1_i64, Utc::now().to_rfc3339()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns the active SQLite journal mode and foreign_keys pragma state for diagnostics.
    pub fn pragma_status(&self) -> Result<(String, bool), StorageError> {
        let journal: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        let fk: i64 = self
            .conn
            .query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
        Ok((journal, fk == 1))
    }

    // -----------------------------------------------------------------------
    // Profiles CRUD & Event-Sourced FSM Transitions
    // -----------------------------------------------------------------------

    #[instrument(skip(self, profile), fields(profile_id = %profile.profile_id, name = %profile.name))]
    pub fn insert_profile(&mut self, profile: &Profile) -> Result<(), StorageError> {
        profile.verify_invariants()?;

        let persona_json = serde_json::to_string(&profile.persona)?;
        let proxy_geo_json = profile
            .proxy_geo
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let tx = self.conn.transaction()?;
        let result = tx.execute(
            "INSERT INTO profiles (
                profile_id, name, schema_version, engine_family, state,
                persona_seed, persona_hash, persona_json, proxy_geo_json,
                created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                profile.profile_id.to_string(),
                profile.name,
                i64::from(profile.schema_version),
                profile.engine_family.as_str(),
                profile.state.as_str(),
                profile.persona_seed.to_string(),
                profile.persona_hash,
                persona_json,
                proxy_geo_json,
                profile.created_at.to_rfc3339(),
                profile.updated_at.to_rfc3339(),
            ],
        );

        match result {
            Ok(_) => {
                tx.commit()?;
                info!(engine = %profile.engine_family, "profile persisted");
                Ok(())
            }
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StorageError::Conflict(format!(
                    "profile '{}' or id {} already exists",
                    profile.name, profile.profile_id
                )))
            }
            Err(err) => Err(StorageError::Database(err)),
        }
    }

    pub fn get_profile_by_id(&self, profile_id: Uuid) -> Result<Profile, StorageError> {
        self.conn
            .query_row(
                "SELECT profile_id, name, schema_version, engine_family, state,
                        persona_seed, persona_hash, persona_json, proxy_geo_json,
                        created_at, updated_at
                 FROM profiles WHERE profile_id = ?1",
                params![profile_id.to_string()],
                row_to_profile,
            )
            .optional()?
            .ok_or_else(|| StorageError::NotFound {
                entity: "profile",
                id: profile_id.to_string(),
            })
    }

    pub fn get_profile_by_name(&self, name: &str) -> Result<Profile, StorageError> {
        self.conn
            .query_row(
                "SELECT profile_id, name, schema_version, engine_family, state,
                        persona_seed, persona_hash, persona_json, proxy_geo_json,
                        created_at, updated_at
                 FROM profiles WHERE name = ?1",
                params![name],
                row_to_profile,
            )
            .optional()?
            .ok_or_else(|| StorageError::NotFound {
                entity: "profile",
                id: name.to_owned(),
            })
    }

    /// Resolves a profile either by UUID string or unique name.
    pub fn resolve_profile(&self, id_or_name: &str) -> Result<Profile, StorageError> {
        if let Ok(uuid) = Uuid::parse_str(id_or_name) {
            return self.get_profile_by_id(uuid);
        }
        self.get_profile_by_name(id_or_name)
    }

    pub fn list_profiles(&self) -> Result<Vec<Profile>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT profile_id, name, schema_version, engine_family, state,
                    persona_seed, persona_hash, persona_json, proxy_geo_json,
                    created_at, updated_at
             FROM profiles ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_profile)?;
        let mut profiles = Vec::new();
        for row in rows {
            profiles.push(row?);
        }
        Ok(profiles)
    }

    /// Atomically validates an FSM transition, updates `profiles.state`, and appends an audit event.
    #[instrument(skip(self, reason), fields(profile_id = %profile_id, target = %target))]
    pub fn transition_profile(
        &mut self,
        profile_id: Uuid,
        target: ProfileState,
        reason: impl Into<String>,
    ) -> Result<StateTransitionEvent, StorageError> {
        let mut profile = self.get_profile_by_id(profile_id)?;
        let event = profile.transition_to(target, reason)?;

        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE profiles SET state = ?1, updated_at = ?2 WHERE profile_id = ?3",
            params![
                event.to.as_str(),
                event.occurred_at.to_rfc3339(),
                profile_id.to_string(),
            ],
        )?;
        tx.execute(
            "INSERT INTO profile_state_events (profile_id, from_state, to_state, reason, occurred_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                profile_id.to_string(),
                event.from.as_str(),
                event.to.as_str(),
                event.reason,
                event.occurred_at.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        info!(from = %event.from, to = %event.to, "profile state transitioned");
        Ok(event)
    }

    pub fn list_profile_events(
        &self,
        profile_id: Uuid,
    ) -> Result<Vec<StateTransitionEvent>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT profile_id, from_state, to_state, reason, occurred_at
             FROM profile_state_events
             WHERE profile_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![profile_id.to_string()], |row| {
            let pid_str: String = row.get(0)?;
            let from_str: String = row.get(1)?;
            let to_str: String = row.get(2)?;
            let reason: String = row.get(3)?;
            let occurred_str: String = row.get(4)?;

            let pid = Uuid::parse_str(&pid_str).map_err(to_sql_parse_err)?;
            let from = ProfileState::from_str(&from_str).map_err(to_sql_parse_err)?;
            let to = ProfileState::from_str(&to_str).map_err(to_sql_parse_err)?;
            let occurred_at = DateTime::parse_from_rfc3339(&occurred_str)
                .map_err(to_sql_parse_err)?
                .with_timezone(&Utc);

            Ok(StateTransitionEvent {
                profile_id: pid,
                from,
                to,
                reason,
                occurred_at,
            })
        })?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }

    /// Deletes a profile only if its FSM state is deletable (`Created`, `Stopped`, or `Faulted`).
    pub fn delete_profile(&mut self, profile_id: Uuid) -> Result<(), StorageError> {
        let profile = self.get_profile_by_id(profile_id)?;
        if !profile.state.is_deletable() {
            return Err(StorageError::Conflict(format!(
                "cannot delete profile {} while in active state '{}'",
                profile_id, profile.state
            )));
        }
        self.conn.execute(
            "DELETE FROM profiles WHERE profile_id = ?1",
            params![profile_id.to_string()],
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Encrypted Vault Secrets (AES-256-GCM)
    // -----------------------------------------------------------------------

    /// Encrypts and upserts a named secret with per-record nonce and AAD binding.
    #[instrument(skip(self, secret_value), fields(secret_name = %name))]
    pub fn put_secret(
        &mut self,
        name: &str,
        profile_id: Option<Uuid>,
        secret_value: &SecretString,
    ) -> Result<SecretRecordMetadata, StorageError> {
        if name.trim().is_empty() {
            return Err(StorageError::Conflict(
                "secret name must not be empty".to_owned(),
            ));
        }

        let existing_id: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT secret_id, created_at FROM vault_secrets WHERE name = ?1",
                params![name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let now = Utc::now();
        let (secret_id, created_at) = match existing_id {
            Some((id_str, created_str)) => {
                let id = Uuid::parse_str(&id_str)
                    .map_err(|e| StorageError::Crypto(format!("invalid secret_id: {e}")))?;
                let created = DateTime::parse_from_rfc3339(&created_str)
                    .map_err(|e| StorageError::Crypto(format!("invalid timestamp: {e}")))?
                    .with_timezone(&Utc);
                (id, created)
            }
            None => (Uuid::now_v7(), now),
        };

        let aad = format!("{secret_id}:{name}:v{}", self.key_version);
        let encrypted = self.cipher.encrypt(aad.as_bytes(), secret_value)?;

        self.conn.execute(
            "INSERT INTO vault_secrets (
                secret_id, profile_id, name, key_version, nonce, ciphertext, aad, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(name) DO UPDATE SET
                profile_id = excluded.profile_id,
                key_version = excluded.key_version,
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                aad = excluded.aad,
                updated_at = excluded.updated_at",
            params![
                secret_id.to_string(),
                profile_id.map(|id| id.to_string()),
                name,
                i64::from(self.key_version),
                encrypted.nonce.as_slice(),
                encrypted.ciphertext,
                aad,
                created_at.to_rfc3339(),
                now.to_rfc3339(),
            ],
        )?;

        info!("vault secret encrypted and stored");
        Ok(SecretRecordMetadata {
            secret_id,
            profile_id,
            name: name.to_owned(),
            key_version: self.key_version,
            created_at,
            updated_at: now,
        })
    }

    /// Decrypts and returns a secret wrapped in a redacting [`SecretString`].
    #[instrument(skip(self), fields(secret_name = %name))]
    pub fn get_secret(&self, name: &str) -> Result<SecretString, StorageError> {
        struct RawVaultRow {
            secret_id: String,
            key_version: i64,
            nonce: Vec<u8>,
            ciphertext: Vec<u8>,
            aad: String,
        }

        let row: Option<RawVaultRow> = self
            .conn
            .query_row(
                "SELECT secret_id, key_version, nonce, ciphertext, aad
                 FROM vault_secrets WHERE name = ?1",
                params![name],
                |r| {
                    Ok(RawVaultRow {
                        secret_id: r.get(0)?,
                        key_version: r.get(1)?,
                        nonce: r.get(2)?,
                        ciphertext: r.get(3)?,
                        aad: r.get(4)?,
                    })
                },
            )
            .optional()?;

        let Some(RawVaultRow {
            secret_id,
            key_version,
            nonce: nonce_vec,
            ciphertext,
            aad: stored_aad,
        }) = row
        else {
            return Err(StorageError::NotFound {
                entity: "secret",
                id: name.to_owned(),
            });
        };

        let expected_aad = format!("{secret_id}:{name}:v{key_version}");
        if stored_aad != expected_aad {
            return Err(StorageError::Crypto(
                "vault AAD mismatch detected (possible row substitution)".to_owned(),
            ));
        }

        let nonce: [u8; GCM_NONCE_LEN] = nonce_vec.try_into().map_err(|v: Vec<u8>| {
            StorageError::Crypto(format!("invalid nonce length {}", v.len()))
        })?;

        self.cipher.decrypt(
            expected_aad.as_bytes(),
            &EncryptedBlob { nonce, ciphertext },
        )
    }

    /// Lists secret metadata only — never decrypts or exposes secret values.
    pub fn list_secrets(&self) -> Result<Vec<SecretRecordMetadata>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT secret_id, profile_id, name, key_version, created_at, updated_at
             FROM vault_secrets ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let sid: String = row.get(0)?;
            let pid: Option<String> = row.get(1)?;
            let name: String = row.get(2)?;
            let key_version: i64 = row.get(3)?;
            let created: String = row.get(4)?;
            let updated: String = row.get(5)?;

            Ok(SecretRecordMetadata {
                secret_id: Uuid::parse_str(&sid).map_err(to_sql_parse_err)?,
                profile_id: pid
                    .map(|s| Uuid::parse_str(&s))
                    .transpose()
                    .map_err(to_sql_parse_err)?,
                name,
                key_version: u32::try_from(key_version).map_err(to_sql_parse_err)?,
                created_at: DateTime::parse_from_rfc3339(&created)
                    .map_err(to_sql_parse_err)?
                    .with_timezone(&Utc),
                updated_at: DateTime::parse_from_rfc3339(&updated)
                    .map_err(to_sql_parse_err)?
                    .with_timezone(&Utc),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_secret(&mut self, name: &str) -> Result<(), StorageError> {
        let affected = self
            .conn
            .execute("DELETE FROM vault_secrets WHERE name = ?1", params![name])?;
        if affected == 0 {
            return Err(StorageError::NotFound {
                entity: "secret",
                id: name.to_owned(),
            });
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Snapshot Catalog Persistence
    // -----------------------------------------------------------------------

    pub fn record_snapshot(
        &mut self,
        manifest: &SnapshotManifest,
        storage_path: &Path,
    ) -> Result<(), StorageError> {
        let manifest_json = serde_json::to_string(manifest)?;
        self.conn.execute(
            "INSERT INTO snapshots (
                snapshot_id, profile_id, mode, manifest_sha256, manifest_json,
                storage_path, file_count, total_bytes, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                manifest.snapshot_id.to_string(),
                manifest.profile_id.to_string(),
                manifest.mode.as_str(),
                manifest.manifest_sha256,
                manifest_json,
                storage_path.display().to_string(),
                i64::try_from(manifest.file_count).unwrap_or(i64::MAX),
                i64::try_from(manifest.total_bytes).unwrap_or(i64::MAX),
                manifest.created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn get_snapshot(&self, snapshot_id: Uuid) -> Result<SnapshotRecord, StorageError> {
        self.conn
            .query_row(
                "SELECT snapshot_id, profile_id, mode, manifest_sha256, storage_path,
                        file_count, total_bytes, created_at
                 FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot_id.to_string()],
                row_to_snapshot_record,
            )
            .optional()?
            .ok_or_else(|| StorageError::NotFound {
                entity: "snapshot",
                id: snapshot_id.to_string(),
            })
    }

    pub fn list_snapshots(&self, profile_id: Uuid) -> Result<Vec<SnapshotRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT snapshot_id, profile_id, mode, manifest_sha256, storage_path,
                    file_count, total_bytes, created_at
             FROM snapshots WHERE profile_id = ?1
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![profile_id.to_string()], row_to_snapshot_record)?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }
}

fn to_sql_parse_err<E: std::error::Error + Send + Sync + 'static>(err: E) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
}

fn row_to_profile(row: &rusqlite::Row<'_>) -> rusqlite::Result<Profile> {
    let profile_id_str: String = row.get(0)?;
    let name: String = row.get(1)?;
    let schema_version: i64 = row.get(2)?;
    let engine_str: String = row.get(3)?;
    let state_str: String = row.get(4)?;
    let seed_str: String = row.get(5)?;
    let persona_hash: String = row.get(6)?;
    let persona_json: String = row.get(7)?;
    let proxy_geo_json: Option<String> = row.get(8)?;
    let created_str: String = row.get(9)?;
    let updated_str: String = row.get(10)?;

    let profile_id = Uuid::parse_str(&profile_id_str).map_err(to_sql_parse_err)?;
    let schema_version = u32::try_from(schema_version).map_err(to_sql_parse_err)?;
    let engine_family = EngineFamily::from_str(&engine_str).map_err(to_sql_parse_err)?;
    let state = ProfileState::from_str(&state_str).map_err(to_sql_parse_err)?;
    let persona_seed = seed_str.parse::<u64>().map_err(to_sql_parse_err)?;
    let persona: Persona = serde_json::from_str(&persona_json).map_err(to_sql_parse_err)?;
    let proxy_geo: Option<ProxyGeo> = proxy_geo_json
        .map(|s| serde_json::from_str(&s))
        .transpose()
        .map_err(to_sql_parse_err)?;
    let created_at = DateTime::parse_from_rfc3339(&created_str)
        .map_err(to_sql_parse_err)?
        .with_timezone(&Utc);
    let updated_at = DateTime::parse_from_rfc3339(&updated_str)
        .map_err(to_sql_parse_err)?
        .with_timezone(&Utc);

    Ok(Profile {
        profile_id,
        name,
        schema_version,
        engine_family,
        state,
        persona_seed,
        persona_hash,
        persona,
        proxy_geo,
        created_at,
        updated_at,
    })
}

fn row_to_snapshot_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotRecord> {
    let sid: String = row.get(0)?;
    let pid: String = row.get(1)?;
    let mode_str: String = row.get(2)?;
    let manifest_sha256: String = row.get(3)?;
    let storage_path: String = row.get(4)?;
    let file_count: i64 = row.get(5)?;
    let total_bytes: i64 = row.get(6)?;
    let created_str: String = row.get(7)?;

    Ok(SnapshotRecord {
        snapshot_id: Uuid::parse_str(&sid).map_err(to_sql_parse_err)?,
        profile_id: Uuid::parse_str(&pid).map_err(to_sql_parse_err)?,
        mode: SnapshotMode::from_str(&mode_str).map_err(to_sql_parse_err)?,
        manifest_sha256,
        storage_path,
        file_count: usize::try_from(file_count).map_err(to_sql_parse_err)?,
        total_bytes: u64::try_from(total_bytes).map_err(to_sql_parse_err)?,
        created_at: DateTime::parse_from_rfc3339(&created_str)
            .map_err(to_sql_parse_err)?
            .with_timezone(&Utc),
    })
}
