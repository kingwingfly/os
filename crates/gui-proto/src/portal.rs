//! App-specific unified portal protocols (`Mounts`, `Account`/`Settings`, `Desktop`).

use abi::Errno;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum MountConsentAction {
    Capabilities {},
    PickHostFolder {
        writable: bool,
        execute: bool,
        cloud: bool,
        save: bool,
    },
    RenewHostFolder {
        source_id: String,
        writable: bool,
    },
    RegisterOpfs {
        writable: bool,
        execute: bool,
        cloud: bool,
    },
    RegisterHelper {
        url: String,
        token: String,
        writable: bool,
        execute: bool,
        cloud: bool,
    },
    RegisterShare {
        address: String,
        password: String,
        writable: bool,
        execute: bool,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum MountConsentOutcome {
    Capabilities {
        host_picker: bool,
        origin: String,
        browser_label: String,
        relay_ready: bool,
        account_user: String,
        signed_in: bool,
    },
    Granted {
        source_id: String,
        label: String,
        writable: bool,
    },
    Renewed {
        source_id: String,
    },
    Canceled {
        errno: Errno,
    },
    Unsupported {
        origin: String,
        detail: String,
    },
    Error {
        errno: Errno,
        detail: String,
    },
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIdentitySummary {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    #[serde(default)]
    pub root_volume_uuid: Option<String>,
    #[serde(default)]
    pub forked_from: Option<String>,
    #[serde(default)]
    pub ephemeral_if_unmodified: bool,
    #[serde(default)]
    pub can_sudo: bool,
    #[serde(default)]
    pub root_fstype: String,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudAccountSummary {
    pub signed_in: bool,
    #[serde(default)]
    pub cloud_user: Option<String>,
    #[serde(default)]
    pub scope: abi::auth_v2::RemoteScope,
    #[serde(default)]
    pub cloud_mount_active: bool,
    #[serde(default)]
    pub attached_devices: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<abi::sysroot::CloudContextResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_pref: Option<abi::sysroot::CloudBootPref>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u32>,
    #[serde(default)]
    pub keyless: bool,
    #[serde(default)]
    pub vault_unlocked: bool,
    #[serde(default)]
    pub strict_volatile: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_status_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_status_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key_verified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_mode: Option<String>,
    #[serde(default)]
    pub registration_enabled: bool,
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountPortalAction {
    Status {},
    CloudSignIn {
        username: String,
        password: String,
        scope: abi::auth_v2::RemoteScope,
    },
    CloudRegister {
        username: String,
        password: String,
        scope: abi::auth_v2::RemoteScope,
    },
    CloudSignOut {},
    SwitchLocalUser {},
    OpenMounts {
        #[serde(default)]
        tab: Option<String>,
    },
    CreateSaKey {
        org_slug: String,
        sa_id: String,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        expires_at: Option<u64>,
    },
    FinalizeSaKey {
        key_request_id: String,
        committed: bool,
        kid: String,
        #[serde(default)]
        error: Option<String>,
    },
    VaultAction {
        op: String,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        new_password: Option<String>,
        #[serde(default)]
        recovery_key: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        user_id: Option<String>,
    },
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountPortalOutcome {
    State {
        local: LocalIdentitySummary,
        cloud: CloudAccountSummary,
        #[serde(default)]
        notice: Option<String>,
    },
    ActionDone {
        #[serde(default)]
        notice: Option<String>,
    },
    SaKeyGenerated {
        key_request_id: String,
        kid: String,
        public_jwk_json: String,
        kem_public_key_b64: String,
    },
    Canceled {
        errno: Errno,
    },
    Error {
        errno: Errno,
        detail: String,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopPortalAction {
    GetPreferences {},
    ApplyPreferences {
        theme: String,
        dock_autohide: bool,
    },
    SetFullscreen {
        active: bool,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopPortalOutcome {
    Preferences {
        theme: String,
        dock_autohide: bool,
        fullscreen: bool,
    },
    Canceled {
        errno: Errno,
    },
    Error {
        errno: Errno,
        detail: String,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PortalKind {
    Mounts,
    Account,
    Desktop,
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "portal", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalRequest {
    Mounts { action: MountConsentAction },
    Account { action: AccountPortalAction },
    Desktop { action: DesktopPortalAction },
}
impl PortalRequest {
    pub fn kind(&self) -> PortalKind {
        match self {
            Self::Mounts { .. } => PortalKind::Mounts,
            Self::Account { .. } => PortalKind::Account,
            Self::Desktop { .. } => PortalKind::Desktop,
        }
    }
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Self::Mounts {
                action: MountConsentAction::Capabilities {}
            } | Self::Account {
                action: AccountPortalAction::Status {}
                    | AccountPortalAction::FinalizeSaKey { .. }
            } | Self::Desktop {
                action: DesktopPortalAction::GetPreferences {}
            }
        )
    }
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "portal", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalResponse {
    Mounts { outcome: MountConsentOutcome },
    Account { outcome: AccountPortalOutcome },
    Desktop { outcome: DesktopPortalOutcome },
}
impl PortalResponse {
    pub fn kind(&self) -> PortalKind {
        match self {
            Self::Mounts { .. } => PortalKind::Mounts,
            Self::Account { .. } => PortalKind::Account,
            Self::Desktop { .. } => PortalKind::Desktop,
        }
    }
    pub fn canceled(kind: PortalKind, errno: Errno) -> Self {
        match kind {
            PortalKind::Mounts => Self::Mounts {
                outcome: MountConsentOutcome::Canceled { errno },
            },
            PortalKind::Account => Self::Account {
                outcome: AccountPortalOutcome::Canceled { errno },
            },
            PortalKind::Desktop => Self::Desktop {
                outcome: DesktopPortalOutcome::Canceled { errno },
            },
        }
    }
}
