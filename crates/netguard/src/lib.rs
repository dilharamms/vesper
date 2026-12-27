#![deny(unsafe_code)]

//! Fail-closed proxy verification, GeoIP alignment, and DNS leak guard (M2 scope).
//!
//! Defines the port traits and typed contracts consumed by the daemon and engine adapters.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vesper_domain::{ProxyGeo, ProxyLeaseState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Http,
    Https,
    Socks5,
    Socks5h,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProbeResult {
    pub exit_ip: String,
    pub asn: Option<u32>,
    pub latency_ms: u64,
    pub resolved_geo: ProxyGeo,
    pub dns_verified: bool,
}

#[derive(Debug, Error)]
pub enum NetGuardError {
    #[error("proxy authentication failed")]
    AuthFailed,
    #[error("proxy exit GeoIP diverged from profile invariant: {0}")]
    GeoMismatch(String),
    #[error("proxy probe failed: {0}")]
    ProbeFailed(String),
    #[error("lease in non-runnable state: {0:?}")]
    InvalidLeaseState(ProxyLeaseState),
}

/// Port implemented by fail-closed proxy verifiers in Milestone 2.
pub trait ProxyVerifier: Send + Sync {
    fn verify_preflight(&self, expected_geo: &ProxyGeo) -> Result<ProxyProbeResult, NetGuardError>;
}
