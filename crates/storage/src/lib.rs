#![deny(unsafe_code)]

//! Transactional SQLite metadata storage, AES-256-GCM secret vault,
//! sandboxed profile directory isolation, atomic SHA-256 snapshots,
//! and redacting tracing utilities for Vesper.

pub mod db;
pub mod error;
pub mod redaction;
pub mod sandbox;
pub mod snapshot;
pub mod vault;

pub use db::{ControlPlaneStore, SecretRecordMetadata, SnapshotRecord};
pub use error::StorageError;
pub use redaction::{redact_sensitive_text, RedactingMakeWriter, SecretString};
pub use sandbox::ProfileSandbox;
pub use snapshot::{SnapshotEntry, SnapshotManager, SnapshotManifest};
pub use vault::{
    EncryptedBlob, FileOrEnvMasterKeyProvider, MasterKey, MasterKeyProvider,
    StaticMasterKeyProvider, VaultCipher, MASTER_KEY_ENV_VAR,
};
