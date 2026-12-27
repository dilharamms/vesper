use crate::error::DomainError;
use crate::persona::{Persona, WebRtcPolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Runtime browser capabilities observed on launch or during an audit run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedCapabilities {
    pub user_agent: String,
    pub platform: String,
    pub timezone: String,
    pub locale: String,
    pub webgl_renderer: String,
    pub hardware_concurrency: u8,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub webrtc_policy: WebRtcPolicy,
}

impl ObservedCapabilities {
    /// Construct an exact zero-drift observation from a baseline [`Persona`].
    #[must_use]
    pub fn from_persona(persona: &Persona) -> Self {
        Self {
            user_agent: persona.browser.user_agent.clone(),
            platform: persona.os.platform.clone(),
            timezone: persona.locale_env.timezone.clone(),
            locale: persona.locale_env.locale.clone(),
            webgl_renderer: persona.graphics.webgl_renderer.clone(),
            hardware_concurrency: persona.hardware.cpu_cores,
            viewport_width: persona.hardware.viewport_width,
            viewport_height: persona.hardware.viewport_height,
            webrtc_policy: persona.network_policy.webrtc_policy,
        }
    }
}

/// Result of comparing a baseline [`Persona`] against runtime [`ObservedCapabilities`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftReport {
    pub persona_hash: String,
    pub capability_drift_score: f64,
    pub drifted_fields: Vec<String>,
}

impl DriftReport {
    #[must_use]
    pub fn within_threshold(&self, max_allowed_drift: f64) -> bool {
        self.capability_drift_score <= max_allowed_drift
    }
}

/// Computes a deterministic SHA-256 hex digest over the canonical JSON representation of a persona.
pub fn compute_persona_hash(persona: &Persona) -> Result<String, DomainError> {
    let canonical =
        serde_json::to_vec(persona).map_err(|e| DomainError::Serialization(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    Ok(hex::encode(hasher.finalize()))
}

/// Computes `capability_drift_score` in `[0.0, 1.0]` comparing baseline persona to observed runtime values.
pub fn compute_capability_drift(
    baseline: &Persona,
    observed: &ObservedCapabilities,
) -> Result<DriftReport, DomainError> {
    let persona_hash = compute_persona_hash(baseline)?;
    let mut drifted_fields = Vec::new();
    const TOTAL_CHECKS: usize = 9;

    if baseline.browser.user_agent != observed.user_agent {
        drifted_fields.push("browser.user_agent".to_owned());
    }
    if baseline.os.platform != observed.platform {
        drifted_fields.push("os.platform".to_owned());
    }
    if baseline.locale_env.timezone != observed.timezone {
        drifted_fields.push("locale_env.timezone".to_owned());
    }
    if baseline.locale_env.locale != observed.locale {
        drifted_fields.push("locale_env.locale".to_owned());
    }
    if baseline.graphics.webgl_renderer != observed.webgl_renderer {
        drifted_fields.push("graphics.webgl_renderer".to_owned());
    }
    if baseline.hardware.cpu_cores != observed.hardware_concurrency {
        drifted_fields.push("hardware.cpu_cores".to_owned());
    }
    if baseline.hardware.viewport_width != observed.viewport_width {
        drifted_fields.push("hardware.viewport_width".to_owned());
    }
    if baseline.hardware.viewport_height != observed.viewport_height {
        drifted_fields.push("hardware.viewport_height".to_owned());
    }
    if baseline.network_policy.webrtc_policy != observed.webrtc_policy {
        drifted_fields.push("network_policy.webrtc_policy".to_owned());
    }

    let score = (drifted_fields.len() as f64) / (TOTAL_CHECKS as f64);

    Ok(DriftReport {
        persona_hash,
        capability_drift_score: score,
        drifted_fields,
    })
}
