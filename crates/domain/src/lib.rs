#![deny(unsafe_code)]

//! Pure domain layer for the Vesper dual-engine browser control plane.
//!
//! Contains zero I/O, zero storage dependencies, and zero engine runtime code.
//! Enforces finite state machine transitions, deterministic constraint-solved
//! persona generation, hard compatibility invariants, and drift detection.

pub mod drift;
pub mod error;
pub mod fsm;
pub mod persona;
pub mod profile;

pub use drift::{
    compute_capability_drift, compute_persona_hash, DriftReport, ObservedCapabilities,
};
pub use error::{DomainError, PolicyViolation, ViolationCode};
pub use fsm::{
    CreatedState, DrainingState, FaultedState, ProfileState, ProvisioningStorageState,
    ProxyLeaseState, ReadyState, RunningState, SessionState, SnapshottingState,
    StateTransitionEvent, StoppedState, TypestateProfile, ValidatingProxyState,
};
pub use persona::{
    validate_persona, BrowserProfile, ClientHints, CpuArch, EngineFamily, GraphicsProfile,
    HardwareProfile, LocaleEnv, NetworkPolicy, OsFamily, OsProfile, Persona, PersonaConstraints,
    PersonaSolver, ProxyGeo, SnapshotMode, TlsProfile, WebRtcPolicy, SCHEMA_VERSION_V1,
};
pub use profile::Profile;
