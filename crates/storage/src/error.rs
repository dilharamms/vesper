use thiserror::Error;
use vesper_domain::DomainError;

/// Typed storage, vault, sandbox, and snapshot errors.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("domain invariant error: {0}")]
    Domain(#[from] DomainError),

    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("vault cryptographic error: {0}")]
    Crypto(String),

    #[error("invalid master key material: {0}")]
    InvalidKeyMaterial(String),

    #[error("sandbox path escape rejected: {path}")]
    SandboxEscape { path: String },

    #[error("{entity} not found: {id}")]
    NotFound { entity: &'static str, id: String },

    #[error("storage conflict: {0}")]
    Conflict(String),

    #[error("snapshot integrity violation at '{path}': expected {expected}, got {actual}")]
    SnapshotIntegrityFailure {
        path: String,
        expected: String,
        actual: String,
    },
}
