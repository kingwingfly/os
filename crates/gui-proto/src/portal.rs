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
pub const MAX_CLOUD_API_PATH_BYTES: usize = 1024;
pub const MAX_CLOUD_API_REQ_BODY_BYTES: usize = 256 * 1024;
pub const MAX_CLOUD_API_RESP_BODY_BYTES: usize = 512 * 1024;

/// Returns true iff `method` is an exact uppercase HTTP verb permitted on `AccountPortalAction::CloudApi`.
pub fn valid_cloud_api_method(method: &str) -> bool {
    matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
}

fn valid_portal_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 128
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn contains_encoded_traversal(pathname: &str) -> bool {
    let bytes = pathname.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            let pair = [
                bytes[i + 1].to_ascii_lowercase(),
                bytes[i + 2].to_ascii_lowercase(),
            ];
            if matches!(&pair, b"2e" | b"2f" | b"5c" | b"00") {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Strictly allowlists same-origin control-plane paths reachable through `AccountPortalAction::CloudApi`:
/// - `/api/cloud` or `/api/cloud/*`
/// - `/api/volumes/members-keys` (with optional query)
/// - `/api/volumes/<vol>/dek-requests` (`/<id>`, `/<id>/approve`, `/<id>/deny`, optional query)
pub fn valid_cloud_api_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_CLOUD_API_PATH_BYTES || !path.starts_with('/') {
        return false;
    }
    if path
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return false;
    }
    let pathname = path.split_once('?').map_or(path, |(p, _)| p);
    if pathname.contains("..") || pathname.contains("//") || contains_encoded_traversal(pathname) {
        return false;
    }
    if pathname == "/api/cloud" || pathname.starts_with("/api/cloud/") {
        return pathname.split('/').skip(1).all(|seg| seg != "." && seg != "..");
    }
    if pathname == "/api/volumes/members-keys" {
        return true;
    }
    if let Some(rest) = pathname.strip_prefix("/api/volumes/") {
        let segs: Vec<&str> = rest.split('/').collect();
        return match segs.as_slice() {
            [vol, "dek-requests"] => valid_portal_path_segment(vol),
            [vol, "dek-requests", req_id] => {
                valid_portal_path_segment(vol) && valid_portal_path_segment(req_id)
            }
            [vol, "dek-requests", req_id, "approve" | "deny"] => {
                valid_portal_path_segment(vol) && valid_portal_path_segment(req_id)
            }
            _ => false,
        };
    }
    false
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
    CloudSudo {
        password: String,
    },
    CloudApi {
        request_id: u32,
        method: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_json: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_uid: Option<u32>,
    },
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
    GeneratePublisherKey {
        org_slug: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        custody_mode: String,
    },
    RewrapPublisherKey {
        org_slug: String,
        publisher_key_id: String,
    },
    PublishCatalogDdi {
        org_slug: String,
        publisher_key_id: String,
        scope: String,
        kind: String,
        slug: String,
        version: String,
        root_digest_sha384: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        volume_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oci_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delegation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        architecture: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_bytes: Option<u64>,
    },
    VerifyCatalog {
        request_id: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        org: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_scope_org: Option<String>,
        #[serde(default)]
        include_revoked: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_uid: Option<u32>,
    },
    ApproveDekRequest {
        volume_id: String,
        request_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant: Option<String>,
        requester_kem_kid_hex: String,
        requester_kem_pk_b64: String,
    },
    RotateVolumeDek {
        volume_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant: Option<String>,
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
    CloudApiResult {
        request_id: u32,
        http_status: u16,
        body_json: String,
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
        match self {
            Self::Mounts {
                action: MountConsentAction::Capabilities {},
            }
            | Self::Account {
                action:
                    AccountPortalAction::Status {}
                    | AccountPortalAction::FinalizeSaKey { .. }
                    | AccountPortalAction::VerifyCatalog { .. },
            }
            | Self::Desktop {
                action: DesktopPortalAction::GetPreferences {},
            } => false,
            Self::Account {
                action: AccountPortalAction::CloudApi { method, .. },
            } => !method.eq_ignore_ascii_case("GET"),
            _ => true,
        }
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
