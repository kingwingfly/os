//! Explicit per-method & per-target authorization matrix for BOTH local `SO_PEERCRED`
//! Unix-domain peers and remote Cloud IAM Service Account JWTs (`RFC 9964 ML-DSA-87`)
//! evaluated against organization RBAC policies (`os-cloud-iam`).
//!
//! Security invariant: EVERY unknown method fails closed (`org.varlink.service.PermissionDenied`).

pub use abi::socket::PeerCred;

use crate::framing::{REMOTE_AUTH_PARAM_KEY, RemoteAuthEnvelope, VarlinkError};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use os_cloud_iam::iam::{
    CustomRoleRecord, IamBindingRecord, IamDenyPolicyRecord, IamEvalInput, IamExplainResult,
    PERM_VARLINK_BOOT_FACTORY_RESET, PERM_VARLINK_BOOT_MANAGE, PERM_VARLINK_BOOT_READ,
    PERM_VARLINK_CREDS_MANAGE, PERM_VARLINK_CREDS_READ, PERM_VARLINK_EXT_MANAGE,
    PERM_VARLINK_EXT_READ, PERM_VARLINK_HOME_MANAGE, PERM_VARLINK_HOME_READ,
    PERM_VARLINK_INTROSPECT, PERM_VARLINK_MANAGER_MANAGE, PERM_VARLINK_MANAGER_READ,
    PERM_VARLINK_REPART_MANAGE, PERM_VARLINK_REPART_READ, PERM_VARLINK_SYSUPDATE_MANAGE,
    PERM_VARLINK_SYSUPDATE_READ, TagBindingRecord, canonicalize_principal,
    deny_permission_matches, evaluate_iam, valid_deny_permission_pattern,
    valid_resource_id_for_org,
};
use os_cloud_iam::identity::{
    JWT_ALG_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LEN, parse_jwt_unverified, validate_jwt_claims,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// FIPS 204 ML-DSA-87 encoded signature length in bytes.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// Maximum permitted length of a target object identifier (`unit`, `user`, `volume`, etc.).
pub const MAX_TARGET_ID_LEN: usize = 256;

// ---------------------------------------------------------------------------
// Authorization Matrix Types
// ---------------------------------------------------------------------------

/// Local `SO_PEERCRED` authorization rule for a Varlink method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum LocalRule {
    /// Any authenticated local UID may invoke this method (read-only introspection/status).
    AnyUid,
    /// Strictly local `uid == 0` (root) may invoke this method.
    RootOnly,
    /// Local `uid == 0` OR caller `uid` equals the UID of the target user resolved from
    /// `params[user_param]` (fail-closed if target is missing, unknown, or mismatched).
    RootOrTargetUser { user_param: &'static str },
}

/// Target object category governed by per-target authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Unit,
    User,
    Volume,
    Entry,
    Extension,
    Host,
}

impl TargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::User => "user",
            Self::Volume => "volume",
            Self::Entry => "entry",
            Self::Extension => "extension",
            Self::Host => "host",
        }
    }

    pub const fn jwt_allowlist_key(self) -> &'static str {
        match self {
            Self::Unit => "units",
            Self::User => "users",
            Self::Volume => "volumes",
            Self::Entry => "entries",
            Self::Extension => "extensions",
            Self::Host => "hosts",
        }
    }
}

/// Remote Cloud IAM + target-scope authorization rule for a Varlink method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRule {
    /// Canonical `os_cloud_iam::iam::PERM_VARLINK_*` permission required.
    pub permission: &'static str,
    /// Target object category extracted from parameters or transport host context.
    pub target_kind: TargetKind,
    /// Parameter key in `VarlinkCall.parameters` holding the target object name (if any).
    pub target_param: Option<&'static str>,
    /// Whether the target parameter must be present and non-empty.
    pub target_required: bool,
}

/// Complete authorization policy entry for a single fully-qualified Varlink method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodPolicy {
    pub method: &'static str,
    pub interface: &'static str,
    pub mutating: bool,
    pub local: LocalRule,
    pub remote: RemoteRule,
}

impl MethodPolicy {
    /// Render this policy as an OpenAPI `x-varlink-authz` JSON metadata object.
    pub fn to_openapi_extension(&self) -> Value {
        let local = match self.local {
            LocalRule::AnyUid => json!({ "rule": "any_uid" }),
            LocalRule::RootOnly => json!({ "rule": "root_only" }),
            LocalRule::RootOrTargetUser { user_param } => json!({
                "rule": "root_or_target_user",
                "user_param": user_param,
            }),
        };
        json!({
            "fail_closed": true,
            "mutating": self.mutating,
            "local": local,
            "remote": {
                "permission": self.remote.permission,
                "target_kind": self.remote.target_kind.as_str(),
                "target_param": self.remote.target_param,
                "target_required": self.remote.target_required,
                "requires_org_scope": true,
                "jws_alg": JWT_ALG_ML_DSA_87,
            },
        })
    }
}

const fn host_target() -> (TargetKind, Option<&'static str>, bool) {
    (TargetKind::Host, None, false)
}

const fn req_target(
    kind: TargetKind,
    param: &'static str,
) -> (TargetKind, Option<&'static str>, bool) {
    (kind, Some(param), true)
}

const fn opt_target(
    kind: TargetKind,
    param: &'static str,
) -> (TargetKind, Option<&'static str>, bool) {
    (kind, Some(param), false)
}

const fn policy(
    interface: &'static str,
    method: &'static str,
    mutating: bool,
    local: LocalRule,
    permission: &'static str,
    target: (TargetKind, Option<&'static str>, bool),
) -> MethodPolicy {
    MethodPolicy {
        method,
        interface,
        mutating,
        local,
        remote: RemoteRule {
            permission,
            target_kind: target.0,
            target_param: target.1,
            target_required: target.2,
        },
    }
}

/// Complete, explicit authorization matrix covering `org.varlink.service` and all 8
/// canonical `io.systemd.*` Varlink interfaces (45 methods total).
///
/// Any method NOT present in this table is rejected fail-closed by both
/// [`authorize_local`] and [`authorize_remote`].
pub const AUTHZ_MATRIX: &[MethodPolicy] = &[
    // --- org.varlink.service ---
    policy(
        "org.varlink.service",
        "org.varlink.service.GetInfo",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_INTROSPECT,
        host_target(),
    ),
    policy(
        "org.varlink.service",
        "org.varlink.service.GetInterfaceDescription",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_INTROSPECT,
        host_target(),
    ),
    // --- io.systemd.Manager ---
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.ListUnits",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_MANAGER_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.GetUnitStatus",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_MANAGER_READ,
        req_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.Describe",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_MANAGER_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.StartUnit",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_MANAGER_MANAGE,
        req_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.StopUnit",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_MANAGER_MANAGE,
        req_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.RestartUnit",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_MANAGER_MANAGE,
        req_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.ReloadUnit",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_MANAGER_MANAGE,
        req_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Manager",
        "io.systemd.Manager.SoftReboot",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_MANAGER_MANAGE,
        host_target(),
    ),
    // --- io.systemd.Boot ---
    policy(
        "io.systemd.Boot",
        "io.systemd.Boot.GetStatus",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_BOOT_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Boot",
        "io.systemd.Boot.GetSecurityState",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_BOOT_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Boot",
        "io.systemd.Boot.SoftRebootCheck",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_BOOT_READ,
        opt_target(TargetKind::Entry, "entry"),
    ),
    policy(
        "io.systemd.Boot",
        "io.systemd.Boot.Bless",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_BOOT_MANAGE,
        host_target(),
    ),
    policy(
        "io.systemd.Boot",
        "io.systemd.Boot.SyncSecurityState",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_BOOT_MANAGE,
        host_target(),
    ),
    policy(
        "io.systemd.Boot",
        "io.systemd.Boot.SoftRebootPrepare",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_BOOT_MANAGE,
        opt_target(TargetKind::Entry, "entry"),
    ),
    policy(
        "io.systemd.Boot",
        "io.systemd.Boot.FactoryReset",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_BOOT_FACTORY_RESET,
        host_target(),
    ),
    // --- io.systemd.SysUpdate ---
    policy(
        "io.systemd.SysUpdate",
        "io.systemd.SysUpdate.List",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_SYSUPDATE_READ,
        host_target(),
    ),
    policy(
        "io.systemd.SysUpdate",
        "io.systemd.SysUpdate.Check",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_SYSUPDATE_READ,
        host_target(),
    ),
    policy(
        "io.systemd.SysUpdate",
        "io.systemd.SysUpdate.Update",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_SYSUPDATE_MANAGE,
        opt_target(TargetKind::Entry, "entry"),
    ),
    policy(
        "io.systemd.SysUpdate",
        "io.systemd.SysUpdate.Vacuum",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_SYSUPDATE_MANAGE,
        host_target(),
    ),
    // --- io.systemd.Sysext ---
    policy(
        "io.systemd.Sysext",
        "io.systemd.Sysext.Status",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_EXT_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Sysext",
        "io.systemd.Sysext.List",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_EXT_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Sysext",
        "io.systemd.Sysext.Merge",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_EXT_MANAGE,
        host_target(),
    ),
    policy(
        "io.systemd.Sysext",
        "io.systemd.Sysext.Unmerge",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_EXT_MANAGE,
        host_target(),
    ),
    policy(
        "io.systemd.Sysext",
        "io.systemd.Sysext.Refresh",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_EXT_MANAGE,
        host_target(),
    ),
    // --- io.systemd.Confext ---
    policy(
        "io.systemd.Confext",
        "io.systemd.Confext.Status",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_EXT_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Confext",
        "io.systemd.Confext.List",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_EXT_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Confext",
        "io.systemd.Confext.Merge",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_EXT_MANAGE,
        host_target(),
    ),
    policy(
        "io.systemd.Confext",
        "io.systemd.Confext.Unmerge",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_EXT_MANAGE,
        host_target(),
    ),
    policy(
        "io.systemd.Confext",
        "io.systemd.Confext.Refresh",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_EXT_MANAGE,
        host_target(),
    ),
    // --- io.systemd.Home ---
    policy(
        "io.systemd.Home",
        "io.systemd.Home.List",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_HOME_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Home",
        "io.systemd.Home.Inspect",
        false,
        LocalRule::RootOrTargetUser { user_param: "user" },
        PERM_VARLINK_HOME_READ,
        req_target(TargetKind::User, "user"),
    ),
    policy(
        "io.systemd.Home",
        "io.systemd.Home.Activate",
        true,
        LocalRule::RootOrTargetUser { user_param: "user" },
        PERM_VARLINK_HOME_MANAGE,
        req_target(TargetKind::User, "user"),
    ),
    policy(
        "io.systemd.Home",
        "io.systemd.Home.Deactivate",
        true,
        LocalRule::RootOrTargetUser { user_param: "user" },
        PERM_VARLINK_HOME_MANAGE,
        req_target(TargetKind::User, "user"),
    ),
    policy(
        "io.systemd.Home",
        "io.systemd.Home.Create",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_HOME_MANAGE,
        req_target(TargetKind::User, "user"),
    ),
    policy(
        "io.systemd.Home",
        "io.systemd.Home.Remove",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_HOME_MANAGE,
        req_target(TargetKind::User, "user"),
    ),
    // --- io.systemd.Credentials ---
    policy(
        "io.systemd.Credentials",
        "io.systemd.Credentials.HasTpm2",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_CREDS_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Credentials",
        "io.systemd.Credentials.List",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_CREDS_READ,
        opt_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Credentials",
        "io.systemd.Credentials.Encrypt",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_CREDS_MANAGE,
        opt_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Credentials",
        "io.systemd.Credentials.Decrypt",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_CREDS_MANAGE,
        opt_target(TargetKind::Unit, "unit"),
    ),
    policy(
        "io.systemd.Credentials",
        "io.systemd.Credentials.Setup",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_CREDS_MANAGE,
        host_target(),
    ),
    // --- io.systemd.Repart ---
    policy(
        "io.systemd.Repart",
        "io.systemd.Repart.List",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_REPART_READ,
        host_target(),
    ),
    policy(
        "io.systemd.Repart",
        "io.systemd.Repart.Inspect",
        false,
        LocalRule::AnyUid,
        PERM_VARLINK_REPART_READ,
        req_target(TargetKind::Volume, "volume"),
    ),
    policy(
        "io.systemd.Repart",
        "io.systemd.Repart.Grow",
        true,
        LocalRule::RootOnly,
        PERM_VARLINK_REPART_MANAGE,
        req_target(TargetKind::Volume, "volume"),
    ),
];

/// Look up the authorization policy for a fully-qualified Varlink method (`<iface>.<Method>`).
///
/// Returns `None` for any unknown method so callers always fail closed.
pub fn lookup_method_policy(method: &str) -> Option<&'static MethodPolicy> {
    AUTHZ_MATRIX.iter().find(|entry| entry.method == method)
}

// ---------------------------------------------------------------------------
// Local `SO_PEERCRED` Authorization Evaluator
// ---------------------------------------------------------------------------

/// Authorize a local Unix-domain socket peer (`SO_PEERCRED`) against [`AUTHZ_MATRIX`].
///
/// Always fails closed with `org.varlink.service.PermissionDenied` for unknown methods,
/// missing/unresolved target users on non-root self-scoped `Home` methods, or non-root
/// callers invoking privileged/mutating methods.
pub fn authorize_local(
    cred: PeerCred,
    method: &str,
    params: &Value,
    target_uid_resolver: impl Fn(&str) -> Option<u32>,
) -> Result<(), VarlinkError> {
    let Some(policy) = lookup_method_policy(method) else {
        return Err(VarlinkError::permission_denied(format!(
            "unknown Varlink method '{method}' rejected (fail-closed)"
        )));
    };
    if !params.is_object() {
        return Err(VarlinkError::invalid_parameter("parameters"));
    }

    match policy.local {
        LocalRule::AnyUid => Ok(()),
        LocalRule::RootOnly => {
            if cred.uid == 0 {
                Ok(())
            } else {
                Err(VarlinkError::permission_denied(format!(
                    "method '{method}' requires uid 0 (caller uid={})",
                    cred.uid
                )))
            }
        }
        LocalRule::RootOrTargetUser { user_param } => {
            if cred.uid == 0 {
                return Ok(());
            }
            if cred.uid == u32::MAX {
                return Err(VarlinkError::permission_denied("invalid caller uid"));
            }
            let Some(target_user) = params
                .get(user_param)
                .and_then(Value::as_str)
                .filter(|s| valid_target_id(s))
            else {
                return Err(VarlinkError::permission_denied(format!(
                    "method '{method}' requires valid target '{user_param}' for non-root caller"
                )));
            };
            match target_uid_resolver(target_user) {
                Some(target_uid) if target_uid == cred.uid => Ok(()),
                Some(_) => Err(VarlinkError::permission_denied(format!(
                    "caller uid {} does not match target user '{target_user}'",
                    cred.uid
                ))),
                None => Err(VarlinkError::permission_denied(format!(
                    "unable to resolve target user '{target_user}' (fail-closed)"
                ))),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 9964 `ML-DSA-87` JWS Verification (Zero RNG, Zero `pqc-auth` Dep)
// ---------------------------------------------------------------------------

/// Verify an RFC 9964 `ML-DSA-87` compact JWS signature using **empty FIPS 204 context `b""`**.
///
/// Enforces canonical unpadded base64url encoding and exact byte lengths (`2592`-byte public key,
/// `4627`-byte signature). Identical cryptographic check to `pqc_auth::verify_jws_ml_dsa_87`.
pub fn verify_jws_ml_dsa_87(pub_b64: &str, signing_input: &str, sig_b64: &str) -> bool {
    if signing_input.is_empty() || !signing_input.is_ascii() {
        return false;
    }
    let Some(expected_pk_b64_len) = base64::encoded_len(ML_DSA_87_PUBLIC_KEY_LEN, false) else {
        return false;
    };
    if pub_b64.len() != expected_pk_b64_len {
        return false;
    }
    let Some(expected_sig_b64_len) = base64::encoded_len(ML_DSA_87_SIGNATURE_LEN, false) else {
        return false;
    };
    if sig_b64.len() != expected_sig_b64_len {
        return false;
    }
    let Ok(pk) = URL_SAFE_NO_PAD.decode(pub_b64) else {
        return false;
    };
    if pk.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return false;
    }
    let Ok(sig) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return false;
    };
    if sig.len() != ML_DSA_87_SIGNATURE_LEN {
        return false;
    }
    let Ok(encoded_vk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(pk.as_slice())
    else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_vk);
    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig.as_slice()) else {
        return false;
    };
    vk.verify_with_context(signing_input.as_bytes(), b"", &signature)
}

// ---------------------------------------------------------------------------
// Remote Cloud IAM SA JWT + Org RBAC Authorization Evaluator
// ---------------------------------------------------------------------------

/// Registered Service Account `ML-DSA-87` public key entry used to verify remote JWTs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaKeyEntry {
    /// JWS `kid` header identifier.
    pub kid: String,
    /// Canonical Service Account ID (`sa:<org_slug>:<sa_slug>`).
    pub sa_id: String,
    /// Canonical Service Account email (`<sa_slug>@<org_slug>.sa.os`).
    pub sa_email: String,
    /// Canonical IAM principal (`serviceAccount:<org_slug>:<sa_slug>`).
    pub principal: String,
    /// Owning organization ID (`org:<org_slug>`).
    pub org_id: String,
    /// Canonical unpadded base64url 2592-byte FIPS 204 `ML-DSA-87` verifying key (`AKP` `pub`).
    pub ml_dsa_87_pub_b64: String,
    /// Optional additional group principals within the same org.
    #[serde(default)]
    pub extra_principals: Vec<String>,
    /// True if this key has been revoked.
    #[serde(default)]
    pub revoked: bool,
    /// Optional key expiry UNIX timestamp in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// True if the owning Service Account is disabled.
    #[serde(default)]
    pub sa_disabled: bool,
}

/// Lookup interface resolving a JWS `kid` to its registered [`SaKeyEntry`].
pub trait SaKeyLookup {
    fn lookup_sa_key(&self, kid: &str) -> Option<SaKeyEntry>;
}

impl SaKeyLookup for BTreeMap<String, SaKeyEntry> {
    fn lookup_sa_key(&self, kid: &str) -> Option<SaKeyEntry> {
        self.get(kid).cloned()
    }
}

impl SaKeyLookup for HashMap<String, SaKeyEntry> {
    fn lookup_sa_key(&self, kid: &str) -> Option<SaKeyEntry> {
        self.get(kid).cloned()
    }
}

impl<T: SaKeyLookup + ?Sized> SaKeyLookup for &T {
    fn lookup_sa_key(&self, kid: &str) -> Option<SaKeyEntry> {
        (*self).lookup_sa_key(kid)
    }
}

/// Extracted and validated target object for an authorized remote Varlink call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedTarget {
    pub kind: TargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Verified remote Service Account identity returned by [`authorize_remote`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRemotePrincipal {
    pub kid: String,
    pub sa_id: String,
    pub sa_email: String,
    pub principal: String,
    pub org_id: String,
    pub iss: String,
    pub sub: String,
    pub jti: Option<String>,
    pub permission: &'static str,
    pub target: AuthorizedTarget,
    pub iam_explain: IamExplainResult,
}

/// Full verification & RBAC context for [`authorize_remote`].
pub struct RemoteAuthContext<'a> {
    /// Bearer JWT and optional `org_id` / `target_host` metadata.
    pub envelope: &'a RemoteAuthEnvelope,
    /// Required JWT `aud` claim value (fail-closed if empty).
    pub expected_audience: &'a str,
    /// Optional required JWT `iss` claim; when `None`, enforces `iss == sub` matching SA owner.
    pub expected_issuer: Option<&'a str>,
    /// Canonical IAM resource ID (`org:<slug>`, `ns:<slug>:<ns>`, or `sr:<slug>:<ns>:<sr>`).
    pub resource_id: &'a str,
    /// Owning organization ID of the target host (`org:<slug>`).
    pub host_org_id: &'a str,
    /// Optional target host name/ID enforced when `envelope.target_host` or token host allowlist is set.
    pub host_id: Option<&'a str>,
    /// Optional IAM `resource_kind` override passed into `IamEvalInput` (defaults to target kind).
    pub resource_kind: Option<&'a str>,
    /// Current UNIX timestamp in seconds (explicit for deterministic native & WASI execution).
    pub now_sec: u64,
    /// Org IAM policy epoch passed into [`evaluate_iam`].
    pub policy_epoch: u64,
    /// Service Account `ML-DSA-87` public key lookup table.
    pub key_lookup: &'a dyn SaKeyLookup,
    /// Organization IAM allow bindings.
    pub bindings: &'a [IamBindingRecord],
    /// Organization IAM explicit deny policies (always override allow).
    pub deny_policies: &'a [IamDenyPolicyRecord],
    /// Organization custom IAM roles.
    pub custom_roles: &'a [CustomRoleRecord],
    /// Organization governed tag bindings.
    pub tag_bindings: &'a [TagBindingRecord],
}

/// Verify an RFC 9964 `ML-DSA-87` Cloud IAM Service Account JWT and evaluate per-method,
/// per-target, org-scoped RBAC authorization via [`evaluate_iam`].
pub fn authorize_remote(
    ctx: &RemoteAuthContext<'_>,
    method: &str,
    params: &Value,
) -> Result<VerifiedRemotePrincipal, VarlinkError> {
    // 1. Fail-closed method policy lookup.
    let Some(policy) = lookup_method_policy(method) else {
        return Err(VarlinkError::permission_denied(format!(
            "unknown Varlink method '{method}' rejected (fail-closed)"
        )));
    };
    if !params.is_object() {
        return Err(VarlinkError::invalid_parameter("parameters"));
    }

    // 2. Validate envelope syntax and host org / resource / host scope invariants.
    ctx.envelope.validate()?;
    if ctx.expected_audience.trim().is_empty() {
        return Err(VarlinkError::permission_denied(
            "expected JWT audience must be configured",
        ));
    }
    let Some(host_org_slug) = ctx.host_org_id.strip_prefix("org:") else {
        return Err(VarlinkError::permission_denied(
            "invalid host_org_id (expected 'org:<slug>')",
        ));
    };
    if !valid_resource_id_for_org(host_org_slug, ctx.host_org_id)
        || !valid_resource_id_for_org(host_org_slug, ctx.resource_id)
    {
        return Err(VarlinkError::permission_denied(
            "resource_id does not belong to host organization",
        ));
    }
    if let Some(ref req_org) = ctx.envelope.org_id
        && req_org != ctx.host_org_id
    {
        return Err(VarlinkError::permission_denied(format!(
            "cross-org request rejected: envelope org '{req_org}' != host org '{}'",
            ctx.host_org_id
        )));
    }
    if let Some(req_host) = ctx.envelope.target_host.as_deref() {
        let Some(actual_host) = ctx.host_id else {
            return Err(VarlinkError::permission_denied(
                "target host specified in envelope, but responder host identity is not configured",
            ));
        };
        if req_host != actual_host {
            return Err(VarlinkError::permission_denied(format!(
                "target host mismatch: requested '{req_host}' != host '{actual_host}'"
            )));
        }
    }
    // M10 defense-in-depth: if inline `_auth` is still present in `params`, validate its syntax
    // and enforce strict agreement with BOTH `ctx.envelope` AND `ctx.host_org_id` / `ctx.host_id`.
    if let Some(raw_inline) = params.get(REMOTE_AUTH_PARAM_KEY) {
        let inline_auth: RemoteAuthEnvelope = serde_json::from_value(raw_inline.clone())
            .map_err(|_| VarlinkError::invalid_parameter(REMOTE_AUTH_PARAM_KEY))?;
        inline_auth.validate()?;
        if inline_auth.bearer_jwt != ctx.envelope.bearer_jwt {
            return Err(VarlinkError::permission_denied(
                "conflicting bearer_jwt between transport auth envelope and _auth parameter",
            ));
        }
        if let Some(inline_org) = inline_auth.org_id.as_deref() {
            if inline_org != ctx.host_org_id {
                return Err(VarlinkError::permission_denied(format!(
                    "cross-org inline _auth rejected: '{inline_org}' != host org '{}'",
                    ctx.host_org_id
                )));
            }
            if let Some(env_org) = ctx.envelope.org_id.as_deref()
                && inline_org != env_org
            {
                return Err(VarlinkError::permission_denied(
                    "conflicting org_id between transport auth envelope and _auth parameter",
                ));
            }
        }
        if let Some(inline_host) = inline_auth.target_host.as_deref() {
            let Some(actual_host) = ctx.host_id else {
                return Err(VarlinkError::permission_denied(
                    "inline _auth.target_host specified, but responder host identity is not configured",
                ));
            };
            if inline_host != actual_host {
                return Err(VarlinkError::permission_denied(format!(
                    "inline _auth.target_host mismatch: '{inline_host}' != host '{actual_host}'"
                )));
            }
            if let Some(env_host) = ctx.envelope.target_host.as_deref()
                && inline_host != env_host
            {
                return Err(VarlinkError::permission_denied(
                    "conflicting target_host between transport auth envelope and _auth parameter",
                ));
            }
        }
    }

    // 3. Parse compact JWT strictly (no dup keys, rejects `crit` / `b64: false`) and enforce ML-DSA-87.
    let parsed = parse_jwt_unverified(&ctx.envelope.bearer_jwt)
        .map_err(|e| VarlinkError::permission_denied(format!("invalid JWT: {e}")))?;
    if parsed.header.alg != JWT_ALG_ML_DSA_87 {
        return Err(VarlinkError::permission_denied(format!(
            "unsupported JWT alg '{}': remote Varlink requires '{JWT_ALG_ML_DSA_87}'",
            parsed.header.alg
        )));
    }
    if let Some(typ) = parsed.header.typ.as_deref()
        && !typ.eq_ignore_ascii_case("JWT")
        && !typ.eq_ignore_ascii_case("varlink+jwt")
    {
        return Err(VarlinkError::permission_denied(format!(
            "unsupported JWT typ '{typ}': expected 'JWT' or 'varlink+jwt'"
        )));
    }
    let Some(kid) = parsed
        .header
        .kid
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 128)
    else {
        return Err(VarlinkError::permission_denied("JWT header missing 'kid'"));
    };

    // 4. Validate standard JWT claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`).
    let validated = validate_jwt_claims(
        &parsed.claims,
        ctx.expected_issuer,
        Some(ctx.expected_audience),
        None,
        ctx.now_sec,
    )
    .map_err(|e| VarlinkError::permission_denied(format!("JWT claim validation failed: {e}")))?;
    if ctx.expected_issuer.is_none() && validated.iss != validated.sub {
        return Err(VarlinkError::permission_denied(
            "self-signed Service Account JWT requires iss == sub",
        ));
    }

    // 5. Look up registered SA key and verify key status, SA identity binding, and org ownership.
    let Some(key) = ctx.key_lookup.lookup_sa_key(kid) else {
        return Err(VarlinkError::permission_denied("unknown Service Account key"));
    };
    if key.kid != kid {
        return Err(VarlinkError::permission_denied(
            "Service Account key record kid mismatch",
        ));
    }
    if key.revoked {
        return Err(VarlinkError::permission_denied(
            "Service Account key has been revoked",
        ));
    }
    if key.sa_disabled {
        return Err(VarlinkError::permission_denied(
            "Service Account is disabled",
        ));
    }
    if key.expires_at.is_some_and(|exp| ctx.now_sec >= exp) {
        return Err(VarlinkError::permission_denied(
            "Service Account key has expired",
        ));
    }
    if validated.sub != key.sa_email
        && validated.sub != key.sa_id
        && validated.sub != key.principal
    {
        return Err(VarlinkError::permission_denied(
            "JWT 'sub' does not match Service Account key owner",
        ));
    }
    if key.org_id != ctx.host_org_id {
        return Err(VarlinkError::permission_denied(format!(
            "cross-org Service Account rejected: key org '{}' != host org '{}'",
            key.org_id, ctx.host_org_id
        )));
    }
    if let Some(jwt_org_val) = parsed.claims.get("org_id") {
        let Some(jwt_org) = jwt_org_val.as_str() else {
            return Err(VarlinkError::permission_denied(
                "JWT 'org_id' claim must be a string",
            ));
        };
        if jwt_org != ctx.host_org_id {
            return Err(VarlinkError::permission_denied(format!(
                "cross-org JWT rejected: claim org_id '{jwt_org}' != host org '{}'",
                ctx.host_org_id
            )));
        }
    }

    // 6. Cryptographically verify RFC 9964 ML-DSA-87 JWS signature (empty context b"").
    if !verify_jws_ml_dsa_87(
        &key.ml_dsa_87_pub_b64,
        &parsed.signing_input,
        &parsed.signature_b64,
    ) {
        return Err(VarlinkError::permission_denied(
            "invalid ML-DSA-87 JWT signature",
        ));
    }

    // 7. Extract and validate target object (`unit`, `user`, `volume`, `entry`, `extension`, `host`).
    let target = extract_target(policy, params, ctx.host_id)?;

    // 8. Enforce explicit token scope & target allowlists when present in JWT claims.
    //    NEVER fall back to untrusted caller `_auth.target_host` when `ctx.host_id` is `None`:
    //    if the JWT specifies `varlink_targets.hosts` and the responder has no verified `host_id`,
    //    `check_jwt_token_targets` fails closed with `PermissionDenied`!
    check_jwt_token_scopes(&parsed.claims, policy)?;
    check_jwt_token_targets(&parsed.claims, policy, &target, ctx.host_id, params)?;

    // 9. Evaluate org IAM RBAC (Explicit Deny ALWAYS overrides Allow).
    let mut principals = BTreeSet::new();
    let Some(canon_sa) = canonicalize_principal(host_org_slug, &key.principal) else {
        return Err(VarlinkError::permission_denied(
            "Service Account principal does not belong to host organization",
        ));
    };
    principals.insert(canon_sa);
    principals.insert("allUsers".to_owned());
    for extra in &key.extra_principals {
        if let Some(canon_extra) = canonicalize_principal(host_org_slug, extra) {
            principals.insert(canon_extra);
        }
    }

    let iam_explain = evaluate_iam(&IamEvalInput {
        resource_id: ctx.resource_id,
        resource_kind: Some(ctx.resource_kind.unwrap_or(policy.remote.target_kind.as_str())),
        backing: None,
        permission: policy.remote.permission,
        policy_epoch: ctx.policy_epoch,
        now_sec: ctx.now_sec,
        principals: &principals,
        bindings: ctx.bindings,
        deny_policies: ctx.deny_policies,
        custom_roles: ctx.custom_roles,
        tag_bindings: ctx.tag_bindings,
    });

    if !iam_explain.allowed {
        return Err(VarlinkError::permission_denied(format!(
            "Cloud IAM denied '{}' for '{}': {}",
            policy.remote.permission, key.principal, iam_explain.reason
        )));
    }

    Ok(VerifiedRemotePrincipal {
        kid: key.kid,
        sa_id: key.sa_id,
        sa_email: key.sa_email,
        principal: key.principal,
        org_id: key.org_id,
        iss: validated.iss,
        sub: validated.sub,
        jti: validated.jti,
        permission: policy.remote.permission,
        target,
        iam_explain,
    })
}

fn valid_target_id(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.trim().is_empty()
        && raw.len() <= MAX_TARGET_ID_LEN
        && !raw.chars().any(|c| c == '\0' || c.is_control())
}

fn extract_target(
    policy: &MethodPolicy,
    params: &Value,
    host_id: Option<&str>,
) -> Result<AuthorizedTarget, VarlinkError> {
    if let Some(param_name) = policy.remote.target_param {
        match params.get(param_name) {
            Some(Value::String(val)) => {
                if !valid_target_id(val) {
                    return Err(VarlinkError::invalid_parameter(param_name));
                }
                Ok(AuthorizedTarget {
                    kind: policy.remote.target_kind,
                    value: Some(val.clone()),
                })
            }
            None | Some(Value::Null) => {
                if policy.remote.target_required {
                    return Err(VarlinkError::invalid_parameter(param_name));
                }
                Ok(AuthorizedTarget {
                    kind: policy.remote.target_kind,
                    value: None,
                })
            }
            Some(_) => Err(VarlinkError::invalid_parameter(param_name)),
        }
    } else {
        Ok(AuthorizedTarget {
            kind: policy.remote.target_kind,
            value: host_id.map(str::to_owned),
        })
    }
}

fn scope_entry_allows(entry: &str, policy: &MethodPolicy) -> bool {
    if entry == policy.remote.permission || entry == policy.method {
        return true;
    }
    if entry.starts_with("varlink.")
        && valid_deny_permission_pattern(entry)
        && deny_permission_matches(entry, policy.remote.permission)
    {
        return true;
    }
    false
}

fn check_scope_claim_value(claim_name: &str, val: &Value, policy: &MethodPolicy) -> Result<(), VarlinkError> {
    let entries: Vec<&str> = match val {
        Value::String(s) if claim_name == "scope" => {
            s.split_ascii_whitespace().filter(|t| !t.is_empty()).collect()
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str().filter(|s| !s.is_empty()) else {
                    return Err(VarlinkError::permission_denied(format!(
                        "JWT '{claim_name}' array must contain non-empty strings"
                    )));
                };
                out.push(s);
            }
            out
        }
        _ => {
            return Err(VarlinkError::permission_denied(format!(
                "JWT '{claim_name}' claim has invalid type"
            )));
        }
    };

    if entries.is_empty() {
        return Err(VarlinkError::permission_denied(format!(
            "JWT '{claim_name}' allowlist is empty"
        )));
    }
    if entries.iter().any(|entry| scope_entry_allows(entry, policy)) {
        Ok(())
    } else {
        Err(VarlinkError::permission_denied(format!(
            "JWT '{claim_name}' does not permit '{}' ({})",
            policy.remote.permission, policy.method
        )))
    }
}

fn check_jwt_token_scopes(claims: &Value, policy: &MethodPolicy) -> Result<(), VarlinkError> {
    for claim_name in ["varlink_scopes", "scopes", "scope"] {
        if let Some(val) = claims.get(claim_name) {
            check_scope_claim_value(claim_name, val, policy)?;
        }
    }
    Ok(())
}

fn parse_non_empty_string_list<'a>(
    val: &'a Value,
    label: &str,
) -> Result<Vec<&'a str>, VarlinkError> {
    let Some(arr) = val.as_array() else {
        return Err(VarlinkError::permission_denied(format!(
            "JWT '{label}' must be an array of strings"
        )));
    };
    if arr.is_empty() {
        return Err(VarlinkError::permission_denied(format!(
            "JWT '{label}' allowlist must not be empty"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str().filter(|s| valid_target_id(s)) else {
            return Err(VarlinkError::permission_denied(format!(
                "JWT '{label}' contains invalid target entry"
            )));
        };
        out.push(s);
    }
    Ok(out)
}

fn decode_b64_prefix(raw: &str, max_b64_chars: usize) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let prefix = if trimmed.len() > max_b64_chars {
        let aligned = max_b64_chars - (max_b64_chars % 4);
        &trimmed[..aligned]
    } else {
        trimmed
    };
    STANDARD
        .decode(prefix)
        .or_else(|_| STANDARD_NO_PAD.decode(prefix))
        .or_else(|_| URL_SAFE_NO_PAD.decode(prefix))
        .ok()
}

/// H7 hardening: When a unit-scoped JWT (`varlink_targets.units`) invokes
/// `io.systemd.Credentials.Decrypt`, inspect recognized credential formats (`OSCR` v1 and
/// `OSTC1\0` TPM2 envelopes) and fail closed if the blob is unbound (host-wide) or bound to a
/// different unit than `target_unit`.
fn verify_unit_scoped_decrypt_ciphertext(
    params: &Value,
    target_unit: &str,
) -> Result<(), VarlinkError> {
    const OSCR_MAGIC: &[u8; 4] = b"OSCR";
    const OSCR_VERSION_V1: u16 = 1;
    const OSCR_FLAG_HAS_UNIT_BINDING: u16 = 1 << 1;
    const OSCR_FIXED_HEADER_LEN: usize = 80;
    const OSCR_MAX_UNIT_LEN: usize = 128;
    const OSTC1_MAGIC: &[u8; 6] = b"OSTC1\0";
    const MAX_OSTC1_B64_LEN: usize = 256 * 1024;

    let Some(ct_val) = params.get("ciphertext_b64") else {
        return Ok(());
    };
    let Some(ct_b64) = ct_val.as_str().filter(|s| !s.is_empty()) else {
        return Err(VarlinkError::invalid_parameter("ciphertext_b64"));
    };

    // First 280 base64 chars decode to 210 bytes, covering OSCR fixed header (80 B) + max unit (128 B).
    let Some(prefix) = decode_b64_prefix(ct_b64, 280) else {
        return Ok(());
    };

    if prefix.starts_with(OSCR_MAGIC) {
        if prefix.len() < OSCR_FIXED_HEADER_LEN {
            return Err(VarlinkError::permission_denied(
                "unit-scoped JWT cannot decrypt truncated OSCR credential",
            ));
        }
        let version = u16::from_be_bytes([prefix[4], prefix[5]]);
        let flags = u16::from_be_bytes([prefix[6], prefix[7]]);
        let unit_len = u16::from_be_bytes([prefix[76], prefix[77]]) as usize;
        if version != OSCR_VERSION_V1
            || (flags & OSCR_FLAG_HAS_UNIT_BINDING) == 0
            || unit_len == 0
            || unit_len > OSCR_MAX_UNIT_LEN
        {
            return Err(VarlinkError::permission_denied(
                "unit-scoped JWT cannot decrypt unbound host OSCR credential",
            ));
        }
        let unit_end = OSCR_FIXED_HEADER_LEN + unit_len;
        let Some(unit_bytes) = prefix.get(OSCR_FIXED_HEADER_LEN..unit_end) else {
            return Err(VarlinkError::permission_denied(
                "unit-scoped JWT cannot decrypt malformed OSCR credential header",
            ));
        };
        let Ok(bound_unit) = std::str::from_utf8(unit_bytes) else {
            return Err(VarlinkError::permission_denied(
                "unit-scoped JWT cannot decrypt OSCR credential with invalid UTF-8 unit",
            ));
        };
        if bound_unit != target_unit {
            return Err(VarlinkError::permission_denied(format!(
                "OSCR credential is bound to unit '{bound_unit}', not permitted target '{target_unit}'"
            )));
        }
    } else if prefix.starts_with(OSTC1_MAGIC) {
        if ct_b64.len() > MAX_OSTC1_B64_LEN {
            return Err(VarlinkError::permission_denied(
                "OSTC1 credential exceeds maximum inspectable size",
            ));
        }
        let Some(full) = decode_b64_prefix(ct_b64, MAX_OSTC1_B64_LEN) else {
            return Err(VarlinkError::permission_denied(
                "unit-scoped JWT cannot decrypt invalid base64 OSTC1 credential",
            ));
        };
        let Some(json_bytes) = full.strip_prefix(OSTC1_MAGIC) else {
            return Err(VarlinkError::permission_denied(
                "unit-scoped JWT cannot decrypt malformed OSTC1 credential",
            ));
        };
        let Ok(env) = serde_json::from_slice::<Value>(json_bytes) else {
            return Err(VarlinkError::permission_denied(
                "unit-scoped JWT cannot decrypt corrupt OSTC1 credential envelope",
            ));
        };
        match env.get("unit_name").and_then(Value::as_str) {
            Some(bound_unit) if bound_unit == target_unit => {}
            Some(bound_unit) => {
                return Err(VarlinkError::permission_denied(format!(
                    "TPM2 OSTC1 credential is bound to unit '{bound_unit}', not permitted target '{target_unit}'"
                )));
            }
            None => {
                return Err(VarlinkError::permission_denied(
                    "unit-scoped JWT cannot decrypt unbound host TPM2 OSTC1 credential",
                ));
            }
        }
    }

    Ok(())
}

fn check_jwt_token_targets(
    claims: &Value,
    policy: &MethodPolicy,
    target: &AuthorizedTarget,
    effective_host: Option<&str>,
    params: &Value,
) -> Result<(), VarlinkError> {
    let Some(targets_val) = claims.get("varlink_targets") else {
        return Ok(());
    };
    let Some(obj) = targets_val.as_object() else {
        return Err(VarlinkError::permission_denied(
            "JWT 'varlink_targets' claim must be a JSON object",
        ));
    };
    if obj.is_empty() {
        return Err(VarlinkError::permission_denied(
            "JWT 'varlink_targets' claim must not be an empty object",
        ));
    }

    const RESOURCE_KEYS: &[&str] = &["units", "users", "volumes", "entries", "extensions"];
    const ALLOWED_KEYS: &[&str] = &[
        "methods",
        "units",
        "users",
        "volumes",
        "entries",
        "extensions",
        "hosts",
    ];
    for key in obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(VarlinkError::permission_denied(format!(
                "JWT 'varlink_targets' contains unsupported key '{key}'"
            )));
        }
    }

    if let Some(methods_val) = obj.get("methods") {
        let allowed_methods = parse_non_empty_string_list(methods_val, "varlink_targets.methods")?;
        if !allowed_methods.contains(&policy.method) {
            return Err(VarlinkError::permission_denied(format!(
                "JWT 'varlink_targets.methods' does not allow '{}'",
                policy.method
            )));
        }
    }

    if let Some(hosts_val) = obj.get("hosts") {
        let allowed_hosts = parse_non_empty_string_list(hosts_val, "varlink_targets.hosts")?;
        let Some(host) = effective_host else {
            return Err(VarlinkError::permission_denied(
                "JWT restricts target hosts, but no host identity is present",
            ));
        };
        if !allowed_hosts.contains(&host) {
            return Err(VarlinkError::permission_denied(format!(
                "target host '{host}' is not permitted by JWT 'varlink_targets.hosts'"
            )));
        }
    }

    // Validate all present resource allowlist keys and determine whether the token carries any
    // resource-kind restriction (orthogonal to host pinning via `hosts` or method allowlisting).
    let mut has_resource_restriction = false;
    for &res_key in RESOURCE_KEYS {
        if let Some(res_val) = obj.get(res_key) {
            parse_non_empty_string_list(res_val, &format!("varlink_targets.{res_key}"))?;
            has_resource_restriction = true;
        }
    }

    if has_resource_restriction {
        let kind_key = target.kind.jwt_allowlist_key();
        // When any resource allowlist key is set, Host-scoped methods and any resource kind
        // absent from `varlink_targets` MUST fail closed.
        if target.kind == TargetKind::Host {
            return Err(VarlinkError::permission_denied(format!(
                "JWT 'varlink_targets' restricts specific resource targets and does not permit host-scoped method '{}'",
                policy.method
            )));
        }
        let Some(kind_val) = obj.get(kind_key) else {
            return Err(VarlinkError::permission_denied(format!(
                "JWT 'varlink_targets' restricts resource targets and does not allow '{}' targets for '{}'",
                kind_key, policy.method
            )));
        };
        let allowed =
            parse_non_empty_string_list(kind_val, &format!("varlink_targets.{kind_key}"))?;
        let Some(target_value) = target.value.as_deref() else {
            return Err(VarlinkError::permission_denied(format!(
                "JWT restricts 'varlink_targets.{kind_key}', but call omitted target"
            )));
        };
        if !allowed.contains(&target_value) {
            return Err(VarlinkError::permission_denied(format!(
                "target '{}' ({}) is not permitted by JWT 'varlink_targets.{kind_key}'",
                target_value,
                target.kind.as_str()
            )));
        }
        if policy.method == "io.systemd.Credentials.Decrypt" {
            verify_unit_scoped_decrypt_ciphertext(params, target_value)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::ERR_PERMISSION_DENIED;
    use ml_dsa::Keypair;
    use os_cloud_iam::iam::ROLE_OWNER;

    fn make_sa_and_jwt(claims: &Value) -> (BTreeMap<String, SaKeyEntry>, Vec<IamBindingRecord>, String) {
        let seed = [77u8; 32];
        let dsa_seed = ml_dsa::Seed::from(seed);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk_b64 = URL_SAFE_NO_PAD.encode(sk.verifying_key().encode().as_slice());

        let entry = SaKeyEntry {
            kid: "kid-h2-test".to_owned(),
            sa_id: "sa:acme:ops".to_owned(),
            sa_email: "ops@acme.sa.os".to_owned(),
            principal: "serviceAccount:acme:ops".to_owned(),
            org_id: "org:acme".to_owned(),
            ml_dsa_87_pub_b64: pk_b64,
            extra_principals: Vec::new(),
            revoked: false,
            expires_at: None,
            sa_disabled: false,
        };
        let mut keys = BTreeMap::new();
        keys.insert(entry.kid.clone(), entry.clone());

        let bindings = vec![IamBindingRecord {
            id: "bind-owner".to_owned(),
            org_id: "org:acme".to_owned(),
            resource_id: "org:acme".to_owned(),
            role: ROLE_OWNER.to_owned(),
            principal: entry.principal.clone(),
            condition: None,
            synthetic: false,
            created_by: 1,
            created_at: 1000,
        }];

        let header = json!({
            "alg": JWT_ALG_ML_DSA_87,
            "typ": "JWT",
            "kid": entry.kid,
        });
        let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{hdr_b64}.{pay_b64}");
        let sig = sk
            .expanded_key()
            .sign_deterministic(signing_input.as_bytes(), b"")
            .expect("deterministic ML-DSA-87 signing");
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.encode().as_slice());
        (keys, bindings, format!("{signing_input}.{sig_b64}"))
    }

    #[test]
    fn host_scoped_class_and_factory_reset_methods_in_authz_matrix() {
        for method in [
            "io.systemd.Boot.FactoryReset",
            "io.systemd.Sysext.Merge",
            "io.systemd.Sysext.Unmerge",
            "io.systemd.Sysext.Refresh",
            "io.systemd.Confext.Merge",
            "io.systemd.Confext.Unmerge",
            "io.systemd.Confext.Refresh",
        ] {
            let pol = lookup_method_policy(method).expect("method policy must exist");
            assert_eq!(pol.remote.target_kind, TargetKind::Host, "method={method}");
            assert_eq!(pol.remote.target_param, None, "method={method}");
            assert!(!pol.remote.target_required, "method={method}");
        }
    }

    #[test]
    fn varlink_targets_denies_cross_kind_and_host_scoped_methods_fail_closed() {
        let now = 1_750_000_000u64;
        let claims = json!({
            "iss": "ops@acme.sa.os",
            "sub": "ops@acme.sa.os",
            "aud": "varlink.os.example",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": "jti-h2-unit-only",
            "org_id": "org:acme",
            "varlink_targets": {
                "units": ["nginx.service"]
            }
        });
        let (keys, bindings, jwt) = make_sa_and_jwt(&claims);
        let env = RemoteAuthEnvelope {
            bearer_jwt: jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: Some("node-1".to_owned()),
        };
        let ctx = RemoteAuthContext {
            envelope: &env,
            expected_audience: "varlink.os.example",
            expected_issuer: None,
            resource_id: "org:acme",
            host_org_id: "org:acme",
            host_id: Some("node-1"),
            resource_kind: None,
            now_sec: now,
            policy_epoch: 1,
            key_lookup: &keys,
            bindings: &bindings,
            deny_policies: &[],
            custom_roles: &[],
            tag_bindings: &[],
        };

        // Allowed on exact listed unit.
        assert!(
            authorize_remote(
                &ctx,
                "io.systemd.Manager.RestartUnit",
                &json!({ "unit": "nginx.service" })
            )
            .is_ok()
        );

        // Denied on different unit, Host-scoped methods, and EVERY other resource kind.
        for (method, params) in [
            ("io.systemd.Manager.RestartUnit", json!({ "unit": "sshd.service" })),
            ("io.systemd.Manager.SoftReboot", json!({})),
            ("io.systemd.Manager.ListUnits", json!({})),
            ("io.systemd.Boot.FactoryReset", json!({ "confirm": "FACTORY-RESET", "volume": "var" })),
            ("io.systemd.Boot.FactoryReset", json!({ "confirm": "FACTORY-RESET" })),
            ("io.systemd.Sysext.Merge", json!({ "extension": "devtools" })),
            ("io.systemd.Sysext.Merge", json!({})),
            ("io.systemd.Sysext.Unmerge", json!({ "extension": "devtools" })),
            ("io.systemd.Sysext.Unmerge", json!({})),
            ("io.systemd.Confext.Unmerge", json!({ "extension": "devtools" })),
            ("io.systemd.Home.Remove", json!({ "user": "alice" })),
        ] {
            let err = authorize_remote(&ctx, method, &params).unwrap_err();
            assert_eq!(
                err.error, ERR_PERMISSION_DENIED,
                "unit-scoped JWT MUST be denied on {method} with {params}"
            );
        }
    }

    #[test]
    fn extension_and_volume_scoped_jwts_denied_on_host_wide_methods_and_hosts_pinning_fails_closed_without_host_id()
    {
        let now = 1_750_000_000u64;

        // 1. Extension-scoped JWT CANNOT call ANY class-overlay mutator (`Merge`, `Refresh`,
        //    `Unmerge`) on `Sysext` or `Confext`, because rebuilding/replacing the class overlay
        //    can evict unrelated active extensions!
        let ext_claims = json!({
            "iss": "ops@acme.sa.os",
            "sub": "ops@acme.sa.os",
            "aud": "varlink.os.example",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": "jti-h2-ext-only",
            "org_id": "org:acme",
            "varlink_targets": {
                "extensions": ["dev-tools"]
            }
        });
        let (keys, bindings, ext_jwt) = make_sa_and_jwt(&ext_claims);
        let ext_env = RemoteAuthEnvelope {
            bearer_jwt: ext_jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: Some("node-1".to_owned()),
        };
        let ext_ctx = RemoteAuthContext {
            envelope: &ext_env,
            expected_audience: "varlink.os.example",
            expected_issuer: None,
            resource_id: "org:acme",
            host_org_id: "org:acme",
            host_id: Some("node-1"),
            resource_kind: None,
            now_sec: now,
            policy_epoch: 1,
            key_lookup: &keys,
            bindings: &bindings,
            deny_policies: &[],
            custom_roles: &[],
            tag_bindings: &[],
        };
        for ext_method in [
            "io.systemd.Sysext.Merge",
            "io.systemd.Sysext.Refresh",
            "io.systemd.Sysext.Unmerge",
            "io.systemd.Confext.Merge",
            "io.systemd.Confext.Refresh",
            "io.systemd.Confext.Unmerge",
        ] {
            assert_eq!(
                authorize_remote(&ext_ctx, ext_method, &json!({ "extension": "dev-tools" }))
                    .unwrap_err()
                    .error,
                ERR_PERMISSION_DENIED,
                "extension-scoped JWT MUST be denied on {ext_method} with extension param"
            );
            assert_eq!(
                authorize_remote(&ext_ctx, ext_method, &json!({}))
                    .unwrap_err()
                    .error,
                ERR_PERMISSION_DENIED,
                "extension-scoped JWT MUST be denied on {ext_method} without extension param"
            );
        }

        // 2. Volume-scoped JWT (`varlink_targets: { "volumes": ["acme:vol-1"] }`) can grow its
        //    allowed volume, but MUST be DENIED on `io.systemd.Boot.FactoryReset` (which always
        //    shreds local `/var`!).
        let vol_claims = json!({
            "iss": "ops@acme.sa.os",
            "sub": "ops@acme.sa.os",
            "aud": "varlink.os.example",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": "jti-b8-vol-only",
            "org_id": "org:acme",
            "varlink_targets": {
                "volumes": ["acme:vol-1"]
            }
        });
        let (vol_keys, vol_bindings, vol_jwt) = make_sa_and_jwt(&vol_claims);
        let vol_env = RemoteAuthEnvelope {
            bearer_jwt: vol_jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: Some("node-1".to_owned()),
        };
        let vol_ctx = RemoteAuthContext {
            envelope: &vol_env,
            expected_audience: "varlink.os.example",
            expected_issuer: None,
            resource_id: "org:acme",
            host_org_id: "org:acme",
            host_id: Some("node-1"),
            resource_kind: None,
            now_sec: now,
            policy_epoch: 1,
            key_lookup: &vol_keys,
            bindings: &vol_bindings,
            deny_policies: &[],
            custom_roles: &[],
            tag_bindings: &[],
        };
        assert!(
            authorize_remote(
                &vol_ctx,
                "io.systemd.Repart.Grow",
                &json!({ "volume": "acme:vol-1", "target_bytes": 16_777_216 })
            )
            .is_ok()
        );
        for reset_params in [
            json!({ "confirm": "FACTORY-RESET", "volume": "acme:vol-1", "include_cloud": false }),
            json!({ "confirm": "FACTORY-RESET", "volume": "acme:vol-1", "include_cloud": true }),
            json!({ "confirm": "FACTORY-RESET" }),
        ] {
            assert_eq!(
                authorize_remote(&vol_ctx, "io.systemd.Boot.FactoryReset", &reset_params)
                    .unwrap_err()
                    .error,
                ERR_PERMISSION_DENIED,
                "volume-scoped JWT MUST be denied on Boot.FactoryReset with {reset_params}"
            );
        }

        // 3. Host-pinning-only JWT (`varlink_targets: { "hosts": ["node-1"] }`) stays orthogonal:
        //    allows Host-scoped and resource-scoped calls on verified `host_id: Some("node-1")`,
        //    denies on `node-2`, and FAILS CLOSED when `ctx.host_id` is `None` (NEVER falling
        //    back to untrusted caller `_auth.target_host`!).
        let host_claims = json!({
            "iss": "ops@acme.sa.os",
            "sub": "ops@acme.sa.os",
            "aud": "varlink.os.example",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": "jti-h2-host-only",
            "org_id": "org:acme",
            "varlink_targets": {
                "hosts": ["node-1"]
            }
        });
        let (keys2, bindings2, host_jwt) = make_sa_and_jwt(&host_claims);
        let host_env_ok = RemoteAuthEnvelope {
            bearer_jwt: host_jwt.clone(),
            org_id: Some("org:acme".to_owned()),
            target_host: Some("node-1".to_owned()),
        };
        let host_ctx_ok = RemoteAuthContext {
            envelope: &host_env_ok,
            expected_audience: "varlink.os.example",
            expected_issuer: None,
            resource_id: "org:acme",
            host_org_id: "org:acme",
            host_id: Some("node-1"),
            resource_kind: None,
            now_sec: now,
            policy_epoch: 1,
            key_lookup: &keys2,
            bindings: &bindings2,
            deny_policies: &[],
            custom_roles: &[],
            tag_bindings: &[],
        };
        assert!(authorize_remote(&host_ctx_ok, "io.systemd.Manager.SoftReboot", &json!({})).is_ok());
        assert!(authorize_remote(&host_ctx_ok, "io.systemd.Sysext.Merge", &json!({})).is_ok());
        assert!(authorize_remote(&host_ctx_ok, "io.systemd.Sysext.Refresh", &json!({})).is_ok());
        assert!(authorize_remote(&host_ctx_ok, "io.systemd.Sysext.Unmerge", &json!({})).is_ok());
        assert!(
            authorize_remote(
                &host_ctx_ok,
                "io.systemd.Boot.FactoryReset",
                &json!({ "confirm": "FACTORY-RESET" })
            )
            .is_ok()
        );
        assert!(
            authorize_remote(
                &host_ctx_ok,
                "io.systemd.Manager.RestartUnit",
                &json!({ "unit": "nginx.service" })
            )
            .is_ok()
        );

        let host_env_bad = RemoteAuthEnvelope {
            bearer_jwt: host_jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: Some("node-2".to_owned()),
        };
        let host_ctx_bad = RemoteAuthContext {
            envelope: &host_env_bad,
            host_id: Some("node-2"),
            ..host_ctx_ok
        };
        assert_eq!(
            authorize_remote(&host_ctx_bad, "io.systemd.Manager.SoftReboot", &json!({}))
                .unwrap_err()
                .error,
            ERR_PERMISSION_DENIED
        );

        // CRITICAL (#7 native): When `ctx.host_id` is `None`, even if caller spoofs
        // `_auth.target_host = Some("node-1")` matching `varlink_targets.hosts`, MUST fail closed!
        let host_ctx_unconfigured = RemoteAuthContext {
            envelope: &host_env_ok,
            host_id: None,
            ..host_ctx_ok
        };
        assert_eq!(
            authorize_remote(
                &host_ctx_unconfigured,
                "io.systemd.Manager.SoftReboot",
                &json!({})
            )
            .unwrap_err()
            .error,
            ERR_PERMISSION_DENIED
        );
    }
}
