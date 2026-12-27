#![deny(unsafe_code)]

//! Firefox/Gecko-lineage engine adapter (Camoufox / C++-patched Gecko) — M3 scope.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use thiserror::Error;
use uuid::Uuid;
use vesper_domain::{EngineFamily, Profile};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeckoLaunchPlan {
    pub profile_id: Uuid,
    pub executable: PathBuf,
    pub profile_dir: PathBuf,
    pub prefs: BTreeMap<String, String>,
}

#[derive(Debug, Error)]
pub enum GeckoAdapterError {
    #[error("profile engine family mismatch: expected gecko, got {0}")]
    EngineMismatch(EngineFamily),
}

/// Builds a deterministic isolated launch plan & prefs map for a Gecko-lineage profile.
pub fn build_launch_plan(
    profile: &Profile,
    executable: PathBuf,
    profile_dir: PathBuf,
) -> Result<GeckoLaunchPlan, GeckoAdapterError> {
    if profile.engine_family != EngineFamily::Gecko {
        return Err(GeckoAdapterError::EngineMismatch(profile.engine_family));
    }
    let mut prefs = BTreeMap::new();
    prefs.insert(
        "intl.locale.requested".to_owned(),
        profile.persona.locale_env.locale.clone(),
    );
    prefs.insert(
        "intl.accept_languages".to_owned(),
        profile.persona.locale_env.accept_language.clone(),
    );
    prefs.insert(
        "media.peerconnection.ice.proxy_only_if_behind_proxy".to_owned(),
        "true".to_owned(),
    );
    Ok(GeckoLaunchPlan {
        profile_id: profile.profile_id,
        executable,
        profile_dir,
        prefs,
    })
}
