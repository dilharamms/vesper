use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Machine-readable policy violation codes emitted by the Persona CSP validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationCode {
    UnsupportedSchemaVersion,
    InvalidUuidVersion,
    OsFontMismatch,
    OsGpuMismatch,
    OsPlatformMismatch,
    OsArchitectureMismatch,
    EngineUserAgentMismatch,
    EngineClientHintsMismatch,
    EngineExtensionPolicyMismatch,
    EngineTlsProfileMismatch,
    ProxyTimezoneMismatch,
    ProxyLocaleMismatch,
    ProxyAcceptLanguageMismatch,
    ProxyWebRtcLeakRisk,
    InvalidHardwareSpec,
    DuplicateOrInsufficientFonts,
}

/// A single deterministic constraint violation found while validating a [`crate::Persona`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub code: ViolationCode,
    pub field: String,
    pub message: String,
}

impl PolicyViolation {
    #[must_use]
    pub fn new(code: ViolationCode, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?}] {}: {}", self.code, self.field, self.message)
    }
}

/// Typed domain errors for Vesper control plane invariants.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid {entity} state transition: {from} -> {to}")]
    InvalidStateTransition {
        entity: &'static str,
        from: String,
        to: String,
    },

    #[error("persona failed validation with {} policy violation(s)", violations.len())]
    PersonaPolicyViolation { violations: Vec<PolicyViolation> },

    #[error("invalid profile name: {0}")]
    InvalidProfileName(String),

    #[error("invalid proxy geo configuration: {0}")]
    InvalidProxyGeo(String),

    #[error("unsupported schema version: expected {expected}, got {actual}")]
    UnsupportedSchemaVersion { expected: u32, actual: u32 },

    #[error("canonical serialization failed: {0}")]
    Serialization(String),
}
