use crate::error::DomainError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;
use uuid::Uuid;

/// Explicit lifecycle states for every browser profile.
///
/// ```text
/// Created -> ValidatingProxy -> ProvisioningStorage -> Ready -> Running
///         -> Draining -> Snapshotting -> Stopped | Faulted
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileState {
    Created,
    ValidatingProxy,
    ProvisioningStorage,
    Ready,
    Running,
    Draining,
    Snapshotting,
    Stopped,
    Faulted,
}

impl ProfileState {
    /// All finite states in canonical order (useful for exhaustive verification).
    pub const ALL: [ProfileState; 9] = [
        ProfileState::Created,
        ProfileState::ValidatingProxy,
        ProfileState::ProvisioningStorage,
        ProfileState::Ready,
        ProfileState::Running,
        ProfileState::Draining,
        ProfileState::Snapshotting,
        ProfileState::Stopped,
        ProfileState::Faulted,
    ];

    /// Returns `true` if transitioning from `self` to `target` is legal under the FSM.
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        use ProfileState::{
            Created, Draining, Faulted, ProvisioningStorage, Ready, Running, Snapshotting, Stopped,
            ValidatingProxy,
        };
        matches!(
            (self, target),
            (Created, ValidatingProxy | Faulted)
                | (ValidatingProxy, ProvisioningStorage | Stopped | Faulted)
                | (ProvisioningStorage, Ready | Faulted)
                | (Ready, Running | Snapshotting | Stopped | Faulted)
                | (Running, Draining | Faulted)
                | (Draining, Snapshotting | Stopped | Faulted)
                | (Snapshotting, Stopped | Ready | Faulted)
                | (Stopped, ValidatingProxy | Snapshotting | Faulted)
                | (Faulted, Created | Stopped)
        )
    }

    /// Attempts to transition to `target`, rejecting illegal transitions deterministically.
    pub fn transition(self, target: Self) -> Result<Self, DomainError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(DomainError::InvalidStateTransition {
                entity: "profile",
                from: self.as_str().to_owned(),
                to: target.as_str().to_owned(),
            })
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::ValidatingProxy => "validating_proxy",
            Self::ProvisioningStorage => "provisioning_storage",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::Draining => "draining",
            Self::Snapshotting => "snapshotting",
            Self::Stopped => "stopped",
            Self::Faulted => "faulted",
        }
    }

    /// Whether a profile in this state may be safely deleted.
    #[must_use]
    pub const fn is_deletable(self) -> bool {
        matches!(self, Self::Created | Self::Stopped | Self::Faulted)
    }
}

impl fmt::Display for ProfileState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProfileState {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "created" => Ok(Self::Created),
            "validating_proxy" => Ok(Self::ValidatingProxy),
            "provisioning_storage" => Ok(Self::ProvisioningStorage),
            "ready" => Ok(Self::Ready),
            "running" => Ok(Self::Running),
            "draining" => Ok(Self::Draining),
            "snapshotting" => Ok(Self::Snapshotting),
            "stopped" => Ok(Self::Stopped),
            "faulted" => Ok(Self::Faulted),
            other => Err(DomainError::InvalidStateTransition {
                entity: "profile",
                from: "unknown".to_owned(),
                to: other.to_owned(),
            }),
        }
    }
}

/// Explicit FSM for an active browser session lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Created,
    ValidatingProxy,
    ProvisioningStorage,
    Ready,
    Running,
    Draining,
    Snapshotting,
    Stopped,
    Faulted,
}

impl SessionState {
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        use SessionState::{
            Created, Draining, Faulted, ProvisioningStorage, Ready, Running, Snapshotting, Stopped,
            ValidatingProxy,
        };
        matches!(
            (self, target),
            (Created, ValidatingProxy | Faulted)
                | (ValidatingProxy, ProvisioningStorage | Faulted)
                | (ProvisioningStorage, Ready | Faulted)
                | (Ready, Running | Stopped | Faulted)
                | (Running, Draining | Faulted)
                | (Draining, Snapshotting | Stopped | Faulted)
                | (Snapshotting, Stopped | Faulted)
        )
    }

    pub fn transition(self, target: Self) -> Result<Self, DomainError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(DomainError::InvalidStateTransition {
                entity: "session",
                from: format!("{self:?}").to_lowercase(),
                to: format!("{target:?}").to_lowercase(),
            })
        }
    }
}

/// Explicit FSM for a proxy lease managed by `netguard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyLeaseState {
    Created,
    ValidatingProxy,
    Ready,
    Active,
    Draining,
    Released,
    Quarantined,
}

impl ProxyLeaseState {
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        use ProxyLeaseState::{
            Active, Created, Draining, Quarantined, Ready, Released, ValidatingProxy,
        };
        matches!(
            (self, target),
            (Created, ValidatingProxy | Quarantined)
                | (ValidatingProxy, Ready | Quarantined)
                | (Ready, Active | Released | Quarantined)
                | (Active, Draining | Quarantined)
                | (Draining, Released | Quarantined)
                | (Quarantined, Released)
        )
    }

    pub fn transition(self, target: Self) -> Result<Self, DomainError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(DomainError::InvalidStateTransition {
                entity: "proxy_lease",
                from: format!("{self:?}").to_lowercase(),
                to: format!("{target:?}").to_lowercase(),
            })
        }
    }
}

/// Event-sourced audit entry recorded on every profile FSM transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTransitionEvent {
    pub profile_id: Uuid,
    pub from: ProfileState,
    pub to: ProfileState,
    pub reason: String,
    pub occurred_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Compile-Time Typestate Machine for Zero-Cost Static Transition Guarantees
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct CreatedState;
#[derive(Debug, Clone, Copy)]
pub struct ValidatingProxyState;
#[derive(Debug, Clone, Copy)]
pub struct ProvisioningStorageState;
#[derive(Debug, Clone, Copy)]
pub struct ReadyState;
#[derive(Debug, Clone, Copy)]
pub struct RunningState;
#[derive(Debug, Clone, Copy)]
pub struct DrainingState;
#[derive(Debug, Clone, Copy)]
pub struct SnapshottingState;
#[derive(Debug, Clone, Copy)]
pub struct StoppedState;
#[derive(Debug, Clone, Copy)]
pub struct FaultedState;

/// Compile-time state machine wrapper ensuring only valid transitions compile.
#[derive(Debug, Clone)]
pub struct TypestateProfile<S> {
    profile_id: Uuid,
    _state: PhantomData<S>,
}

impl<S> TypestateProfile<S> {
    #[must_use]
    pub const fn profile_id(&self) -> Uuid {
        self.profile_id
    }

    fn into_state<Next>(self) -> TypestateProfile<Next> {
        TypestateProfile {
            profile_id: self.profile_id,
            _state: PhantomData,
        }
    }

    /// Any non-terminal state may fault on an unrecoverable invariant failure.
    #[must_use]
    pub fn fault(self) -> TypestateProfile<FaultedState> {
        self.into_state()
    }
}

impl TypestateProfile<CreatedState> {
    #[must_use]
    pub const fn new(profile_id: Uuid) -> Self {
        Self {
            profile_id,
            _state: PhantomData,
        }
    }

    #[must_use]
    pub fn begin_proxy_validation(self) -> TypestateProfile<ValidatingProxyState> {
        self.into_state()
    }
}

impl TypestateProfile<ValidatingProxyState> {
    #[must_use]
    pub fn proxy_verified(self) -> TypestateProfile<ProvisioningStorageState> {
        self.into_state()
    }
}

impl TypestateProfile<ProvisioningStorageState> {
    #[must_use]
    pub fn storage_ready(self) -> TypestateProfile<ReadyState> {
        self.into_state()
    }
}

impl TypestateProfile<ReadyState> {
    #[must_use]
    pub fn launch(self) -> TypestateProfile<RunningState> {
        self.into_state()
    }

    #[must_use]
    pub fn stop(self) -> TypestateProfile<StoppedState> {
        self.into_state()
    }
}

impl TypestateProfile<RunningState> {
    #[must_use]
    pub fn drain(self) -> TypestateProfile<DrainingState> {
        self.into_state()
    }
}

impl TypestateProfile<DrainingState> {
    #[must_use]
    pub fn begin_snapshot(self) -> TypestateProfile<SnapshottingState> {
        self.into_state()
    }

    #[must_use]
    pub fn stop_without_snapshot(self) -> TypestateProfile<StoppedState> {
        self.into_state()
    }
}

impl TypestateProfile<SnapshottingState> {
    #[must_use]
    pub fn finish_stopped(self) -> TypestateProfile<StoppedState> {
        self.into_state()
    }

    #[must_use]
    pub fn finish_ready(self) -> TypestateProfile<ReadyState> {
        self.into_state()
    }
}

impl TypestateProfile<StoppedState> {
    #[must_use]
    pub fn relaunch_validate_proxy(self) -> TypestateProfile<ValidatingProxyState> {
        self.into_state()
    }
}

impl TypestateProfile<FaultedState> {
    #[must_use]
    pub fn reset_to_created(self) -> TypestateProfile<CreatedState> {
        self.into_state()
    }
}
