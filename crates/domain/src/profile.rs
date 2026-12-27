use crate::drift::compute_persona_hash;
use crate::error::DomainError;
use crate::fsm::{ProfileState, StateTransitionEvent};
use crate::persona::{
    validate_persona, EngineFamily, OsFamily, Persona, PersonaConstraints, PersonaSolver, ProxyGeo,
    SCHEMA_VERSION_V1,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Domain aggregate representing a managed browser profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub profile_id: Uuid,
    pub name: String,
    pub schema_version: u32,
    pub engine_family: EngineFamily,
    pub state: ProfileState,
    pub persona_seed: u64,
    pub persona_hash: String,
    pub persona: Persona,
    pub proxy_geo: Option<ProxyGeo>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Profile {
    /// Creates a new validated profile in `ProfileState::Created`.
    pub fn create(
        name: impl Into<String>,
        engine_family: EngineFamily,
        os_family: OsFamily,
        persona_seed: u64,
        proxy_geo: Option<ProxyGeo>,
    ) -> Result<Self, DomainError> {
        let name = name.into();
        validate_profile_name(&name)?;

        let profile_id = Uuid::now_v7();
        let constraints = PersonaConstraints {
            profile_id,
            engine_family,
            os_family,
            persona_seed,
            proxy_geo: proxy_geo.clone(),
        };
        let persona = PersonaSolver::synthesize(&constraints)?;
        let persona_hash = compute_persona_hash(&persona)?;
        let now = Utc::now();

        Ok(Self {
            profile_id,
            name,
            schema_version: SCHEMA_VERSION_V1,
            engine_family,
            state: ProfileState::Created,
            persona_seed,
            persona_hash,
            persona,
            proxy_geo,
            created_at: now,
            updated_at: now,
        })
    }

    /// Validates that the stored persona and hash still satisfy all domain invariants.
    pub fn verify_invariants(&self) -> Result<(), DomainError> {
        validate_persona(&self.persona, self.proxy_geo.as_ref())?;
        let recomputed = compute_persona_hash(&self.persona)?;
        if recomputed != self.persona_hash {
            return Err(DomainError::Serialization(format!(
                "persona hash mismatch: stored '{}' != computed '{recomputed}'",
                self.persona_hash
            )));
        }
        Ok(())
    }

    /// Applies an explicit FSM transition, returning the event-sourced transition record.
    pub fn transition_to(
        &mut self,
        target: ProfileState,
        reason: impl Into<String>,
    ) -> Result<StateTransitionEvent, DomainError> {
        let from = self.state;
        let next = from.transition(target)?;
        let now = Utc::now();
        self.state = next;
        self.updated_at = now;
        Ok(StateTransitionEvent {
            profile_id: self.profile_id,
            from,
            to: next,
            reason: reason.into(),
            occurred_at: now,
        })
    }
}

fn validate_profile_name(name: &str) -> Result<(), DomainError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DomainError::InvalidProfileName(
            "name must be between 1 and 128 characters".to_owned(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(DomainError::InvalidProfileName(
            "name may only contain ASCII letters, digits, '-', '_', and '.'".to_owned(),
        ));
    }
    Ok(())
}
