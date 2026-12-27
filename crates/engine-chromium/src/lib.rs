#![deny(unsafe_code)]

//! Chromium-lineage engine adapter (Patchright / CDP-patched Chromium) — M2 scope.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;
use uuid::Uuid;
use vesper_domain::{EngineFamily, Profile};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineBinarySpec {
    pub executable_path: PathBuf,
    pub expected_major_version: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCapabilities {
    pub engine_family: EngineFamily,
    pub version: String,
    pub supports_headless: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPlan {
    pub profile_id: Uuid,
    pub executable: PathBuf,
    pub user_data_dir: PathBuf,
    pub args: Vec<String>,
}

#[derive(Debug, Error)]
pub enum ChromiumAdapterError {
    #[error("profile engine family mismatch: expected chromium, got {0}")]
    EngineMismatch(EngineFamily),
    #[error("engine adapter operation not yet implemented (scheduled for M2): {0}")]
    NotImplemented(&'static str),
}

/// Builds a deterministic isolated launch plan for a Chromium-lineage profile.
pub fn build_launch_plan(
    profile: &Profile,
    spec: &EngineBinarySpec,
    user_data_dir: PathBuf,
) -> Result<LaunchPlan, ChromiumAdapterError> {
    if profile.engine_family != EngineFamily::Chromium {
        return Err(ChromiumAdapterError::EngineMismatch(profile.engine_family));
    }
    let args = vec![
        format!("--user-data-dir={}", user_data_dir.display()),
        format!("--lang={}", profile.persona.locale_env.locale),
        format!(
            "--window-size={},{}",
            profile.persona.hardware.viewport_width, profile.persona.hardware.viewport_height
        ),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
    ];
    Ok(LaunchPlan {
        profile_id: profile.profile_id,
        executable: spec.executable_path.clone(),
        user_data_dir,
        args,
    })
}
