//! Dual-PQC-signed (`ML-DSA-87 + SLH-DSA-SHA2-256s`, SHA-384) DDI package repository index
//! (`os.pkg.index.v1`) with strict `deny_unknown_fields`, monotonic `min_repo_generation`
//! anti-rollback enforcement, and signed freshness TTL checks.

use crate::error::{PackageError, Result};
use abi::boot::{compare_vpick_version, is_lower_hex_sha384};
use abi::boot_ctl::{SecurityStateRecord, valid_repo_id};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CatalogScope, DdiKind, DualSignatureV4,
    OFFICIAL_PUBLISHER, PublisherPin, SIGNING_DOMAIN_PKG_INDEX, SignedColdRootDelegationV4, Trust,
    key_id_hex, valid_catalog_slug, valid_catalog_version, valid_publisher_id,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path};

pub const PKG_INDEX_FORMAT: &str = "os.pkg.index.v1";
pub const PKG_INDEX_SCHEMA_VERSION: u32 = 1;
pub const MAX_PKG_INDEX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_INDEX_PACKAGES: usize = 4096;
pub const MAX_DEPS_PER_PACKAGE: usize = 64;
pub const MAX_ENTRYPOINTS_PER_PACKAGE: usize = 32;
pub const MAX_DECLARED_GRANTS: usize = 32;
pub const MAX_DECLARED_FILES: usize = 4096;
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
pub const DEFAULT_INDEX_TTL_CEILING_SECS: u64 = 7 * 86_400;

/// Target deployment role for an immutable DDI package. Live `/usr` is never mutated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageTargetRole {
    /// Immutable base OS root/usr image deployed into an inactive A/B slot.
    OsSlot,
    /// Dual-signed kernel/UKI image staged onto independent `/boot` ESP (`+3` boot tries).
    Kernel,
    /// Immutable system extension staged in `/var/lib/extensions` (RO overlay over `/usr`, `/opt`).
    Sysext,
    /// Immutable configuration extension staged in `/var/lib/confexts` (RO overlay over `/etc`).
    Confext,
    /// Immutable application DDI staged in `/var/lib/apps` or `--user` `~/.local/share/os/apps`.
    App,
}

impl PackageTargetRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsSlot => "os_slot",
            Self::Kernel => "kernel",
            Self::Sysext => "sysext",
            Self::Confext => "confext",
            Self::App => "app",
        }
    }

    pub const fn expected_ddi_kind(self) -> DdiKind {
        match self {
            Self::OsSlot => DdiKind::Rootfs,
            Self::Kernel => DdiKind::Boot,
            Self::Sysext => DdiKind::Sysext,
            Self::Confext => DdiKind::Confext,
            Self::App => DdiKind::App,
        }
    }

    pub fn from_ddi_kind(kind: DdiKind) -> Result<Self> {
        match kind {
            DdiKind::Rootfs => Ok(Self::OsSlot),
            DdiKind::Boot => Ok(Self::Kernel),
            DdiKind::Sysext => Ok(Self::Sysext),
            DdiKind::Confext => Ok(Self::Confext),
            DdiKind::App => Ok(Self::App),
            DdiKind::Home => Err(PackageError::PolicyViolation(
                "portable home DDIs are managed exclusively by homectl, not pacman".into(),
            )),
        }
    }
}

impl fmt::Display for PackageTargetRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Comparison operator for package dependency/conflict version constraints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VersionOp {
    Any,
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
}

/// Parsed Arch-style dependency/conflict/provides specification (`name`, `name>=1.2`, `name=2.0`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DepSpec {
    pub name: String,
    pub op: VersionOp,
    pub version: Option<String>,
}

impl DepSpec {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 200 || trimmed.chars().any(char::is_whitespace) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid dependency specification '{raw}'"
            )));
        }
        let ops: &[(&str, VersionOp)] = &[
            (">=", VersionOp::Ge),
            ("<=", VersionOp::Le),
            ("=", VersionOp::Eq),
            (">", VersionOp::Gt),
            ("<", VersionOp::Lt),
        ];
        for &(sym, op) in ops {
            if let Some((name, ver)) = trimmed.split_once(sym) {
                if !valid_catalog_slug(name) {
                    return Err(PackageError::InvalidFormat(format!(
                        "invalid package name '{name}' in constraint '{raw}'"
                    )));
                }
                if !valid_catalog_version(ver) {
                    return Err(PackageError::InvalidFormat(format!(
                        "invalid version '{ver}' in constraint '{raw}'"
                    )));
                }
                return Ok(Self {
                    name: name.to_string(),
                    op,
                    version: Some(ver.to_string()),
                });
            }
        }
        if !valid_catalog_slug(trimmed) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid package name '{trimmed}'"
            )));
        }
        Ok(Self {
            name: trimmed.to_string(),
            op: VersionOp::Any,
            version: None,
        })
    }

    pub fn matches(&self, candidate_version: &str) -> bool {
        match (&self.op, self.version.as_deref()) {
            (VersionOp::Any, _) => true,
            (op, Some(req)) => {
                let ord = compare_vpick_version(candidate_version, req);
                match op {
                    VersionOp::Any => true,
                    VersionOp::Eq => ord == Ordering::Equal,
                    VersionOp::Ge => matches!(ord, Ordering::Greater | Ordering::Equal),
                    VersionOp::Gt => ord == Ordering::Greater,
                    VersionOp::Le => matches!(ord, Ordering::Less | Ordering::Equal),
                    VersionOp::Lt => ord == Ordering::Less,
                }
            }
            (_, None) => false,
        }
    }
}

impl fmt::Display for DepSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.op, self.version.as_deref()) {
            (VersionOp::Any, _) => f.write_str(&self.name),
            (VersionOp::Eq, Some(v)) => write!(f, "{}={v}", self.name),
            (VersionOp::Ge, Some(v)) => write!(f, "{}>={v}", self.name),
            (VersionOp::Gt, Some(v)) => write!(f, "{}>{v}", self.name),
            (VersionOp::Le, Some(v)) => write!(f, "{}<={v}", self.name),
            (VersionOp::Lt, Some(v)) => write!(f, "{}<{v}", self.name),
            (_, None) => f.write_str(&self.name),
        }
    }
}

/// Declared executable entrypoint inside an immutable `DdiKind::App` package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntrypoint {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

impl AppEntrypoint {
    pub fn validate(&self) -> Result<()> {
        if !valid_catalog_slug(&self.name) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid app entrypoint name '{}'",
                self.name
            )));
        }
        if !os_image::valid_path(&self.path)
            || self.path == "/"
            || os_image::is_forbidden_app_path(&self.path)
        {
            return Err(PackageError::PolicyViolation(format!(
                "forbidden app entrypoint path '{}' (must stay inside isolated app root)",
                self.path
            )));
        }
        if self.args.len() > 32 {
            return Err(PackageError::InvalidFormat(
                "app entrypoint args exceed maximum (32)".into(),
            ));
        }
        for arg in &self.args {
            if arg.len() > 256 || arg.contains('\0') || arg.chars().any(char::is_control) {
                return Err(PackageError::InvalidFormat(
                    "invalid control character or oversized app entrypoint argument".into(),
                ));
            }
        }
        Ok(())
    }
}

pub fn validate_safe_rel_artifact_path(rel: &str, label: &str) -> Result<()> {
    if rel.is_empty()
        || rel.len() > 256
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.contains("..")
        || Path::new(rel).is_absolute()
        || Path::new(rel)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(PackageError::InvalidFormat(format!(
            "unsafe relative path '{rel}' for {label}"
        )));
    }
    Ok(())
}

/// Complete immutable DDI package descriptor authenticated inside a signed [`RepoIndex`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDescriptor {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub ddi_kind: DdiKind,
    pub role: PackageTargetRole,
    pub scope: CatalogScope,
    pub manifest_sha384: String,
    pub root_sha384: String,
    #[serde(default)]
    pub raw_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoints: Vec<AppEntrypoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_grants: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_sig_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_sig_file: Option<String>,
    #[serde(default)]
    pub user_installable: bool,
}

impl PackageDescriptor {
    pub fn validate(&self) -> Result<()> {
        if !valid_catalog_slug(&self.name) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid package name '{}'",
                self.name
            )));
        }
        if !valid_catalog_version(&self.version) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid package version '{}' for '{}'",
                self.version, self.name
            )));
        }
        if self.arch != "wasm32" {
            return Err(PackageError::InvalidFormat(format!(
                "unsupported architecture '{}' for '{}' (expected 'wasm32')",
                self.arch, self.name
            )));
        }
        if self.ddi_kind == DdiKind::Home {
            return Err(PackageError::PolicyViolation(format!(
                "package '{}': DdiKind::Home is managed exclusively by homectl",
                self.name
            )));
        }
        if self.role.expected_ddi_kind() != self.ddi_kind {
            return Err(PackageError::InvalidFormat(format!(
                "package '{}': role '{}' disagrees with ddi_kind '{}'",
                self.name, self.role, self.ddi_kind
            )));
        }
        if self.user_installable && self.ddi_kind != DdiKind::App {
            return Err(PackageError::PolicyViolation(format!(
                "package '{}': only DdiKind::App packages may set user_installable=true",
                self.name
            )));
        }
        if !is_lower_hex_sha384(&self.manifest_sha384) {
            return Err(PackageError::InvalidFormat(format!(
                "package '{}': invalid manifest_sha384",
                self.name
            )));
        }
        if !is_lower_hex_sha384(&self.root_sha384) {
            return Err(PackageError::InvalidFormat(format!(
                "package '{}': invalid root_sha384",
                self.name
            )));
        }
        if let Some(ref desc) = self.description
            && (desc.len() > 1024 || desc.contains('\0') || desc.chars().any(char::is_control))
        {
            return Err(PackageError::InvalidFormat(format!(
                "package '{}': invalid description",
                self.name
            )));
        }
        for (label, list) in [
            ("depends", &self.depends),
            ("provides", &self.provides),
            ("conflicts", &self.conflicts),
            ("replaces", &self.replaces),
        ] {
            if list.len() > MAX_DEPS_PER_PACKAGE {
                return Err(PackageError::LimitExceeded(format!(
                    "package '{}' exceeds max {label} count ({MAX_DEPS_PER_PACKAGE})",
                    self.name
                )));
            }
            for item in list {
                DepSpec::parse(item)?;
            }
        }
        if self.entrypoints.len() > MAX_ENTRYPOINTS_PER_PACKAGE {
            return Err(PackageError::LimitExceeded(format!(
                "package '{}' exceeds max entrypoints ({MAX_ENTRYPOINTS_PER_PACKAGE})",
                self.name
            )));
        }
        let mut seen_ep = BTreeSet::new();
        for ep in &self.entrypoints {
            ep.validate()?;
            if !seen_ep.insert(ep.name.as_str()) {
                return Err(PackageError::InvalidFormat(format!(
                    "package '{}': duplicate entrypoint '{}'",
                    self.name, ep.name
                )));
            }
        }
        if self.declared_grants.len() > MAX_DECLARED_GRANTS {
            return Err(PackageError::LimitExceeded(format!(
                "package '{}' exceeds max declared_grants ({MAX_DECLARED_GRANTS})",
                self.name
            )));
        }
        for grant in &self.declared_grants {
            if grant.is_empty()
                || grant.len() > 128
                || grant.contains('\0')
                || grant.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(PackageError::InvalidFormat(format!(
                    "package '{}': invalid declared grant '{grant}'",
                    self.name
                )));
            }
            if self.ddi_kind == DdiKind::App
                && crate::app_launch::is_forbidden_app_grant(grant)
            {
                return Err(PackageError::PolicyViolation(format!(
                    "app package '{}' declares forbidden privileged grant '{grant}'",
                    self.name
                )));
            }
        }
        if self.files.len() > MAX_DECLARED_FILES {
            return Err(PackageError::LimitExceeded(format!(
                "package '{}' exceeds max declared files ({MAX_DECLARED_FILES})",
                self.name
            )));
        }
        for f in &self.files {
            if !os_image::valid_path(f) {
                return Err(PackageError::InvalidFormat(format!(
                    "package '{}': invalid declared file path '{f}'",
                    self.name
                )));
            }
        }
        for (label, rel_opt) in [
            ("raw_file", &self.raw_file),
            ("manifest_file", &self.manifest_file),
            ("sig_file", &self.sig_file),
            ("delegation_file", &self.delegation_file),
            ("kernel_file", &self.kernel_file),
            ("kernel_sig_file", &self.kernel_sig_file),
            ("initramfs_file", &self.initramfs_file),
            ("initramfs_sig_file", &self.initramfs_sig_file),
        ] {
            if let Some(rel) = rel_opt {
                validate_safe_rel_artifact_path(rel, label)?;
            }
        }
        Ok(())
    }

    pub fn parsed_depends(&self) -> Result<Vec<DepSpec>> {
        self.depends.iter().map(|s| DepSpec::parse(s)).collect()
    }

    pub fn parsed_provides(&self) -> Result<Vec<DepSpec>> {
        self.provides.iter().map(|s| DepSpec::parse(s)).collect()
    }

    pub fn parsed_conflicts(&self) -> Result<Vec<DepSpec>> {
        self.conflicts.iter().map(|s| DepSpec::parse(s)).collect()
    }

    pub fn parsed_replaces(&self) -> Result<Vec<DepSpec>> {
        self.replaces.iter().map(|s| DepSpec::parse(s)).collect()
    }

    /// Return `true` if this package directly matches or provides `spec`.
    pub fn satisfies(&self, spec: &DepSpec) -> bool {
        if self.name == spec.name && spec.matches(&self.version) {
            return true;
        }
        for prov in &self.provides {
            if let Ok(p) = DepSpec::parse(prov)
                && p.name == spec.name
            {
                let provided_ver = p.version.as_deref().unwrap_or(self.version.as_str());
                if spec.matches(provided_ver) {
                    return true;
                }
            }
        }
        false
    }
}

/// Dual-PQC-signed DDI package repository index (`os.pkg.index.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoIndex {
    pub format: String,
    pub version: u32,
    pub repo_id: String,
    pub scope: CatalogScope,
    pub publisher: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_epoch: Option<u32>,
    pub repo_generation: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub trust_epoch: u64,
    pub min_release_seq: u64,
    pub packages: Vec<PackageDescriptor>,
}

impl RepoIndex {
    /// Strictly parse UTF-8 JSON bytes (rejecting duplicate JSON keys and unknown fields) and validate.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PKG_INDEX_BYTES {
            return Err(PackageError::InvalidFormat(format!(
                "repository index exceeds maximum size of {MAX_PKG_INDEX_BYTES} bytes"
            )));
        }
        std::str::from_utf8(bytes)
            .map_err(|_| PackageError::InvalidFormat("repository index must be valid UTF-8".into()))?;
        let index: Self = os_image::parse(bytes)
            .map_err(|e| PackageError::InvalidFormat(format!("parse RepoIndex: {e}")))?;
        index.validate()?;
        Ok(index)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != PKG_INDEX_FORMAT || self.version != PKG_INDEX_SCHEMA_VERSION {
            return Err(PackageError::InvalidFormat(format!(
                "unsupported repository index format/version '{}' v{} (expected '{}' v{})",
                self.format, self.version, PKG_INDEX_FORMAT, PKG_INDEX_SCHEMA_VERSION
            )));
        }
        if !valid_repo_id(&self.repo_id) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid repo_id '{}'",
                self.repo_id
            )));
        }
        if !valid_publisher_id(&self.publisher) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid repository publisher '{}'",
                self.publisher
            )));
        }
        if self.scope == CatalogScope::OfficialPublic && self.publisher != OFFICIAL_PUBLISHER {
            return Err(PackageError::PolicyViolation(
                "official_public repository index publisher must be 'root'".into(),
            ));
        }
        if let Some(ref kid) = self.publisher_key_id
            && !valid_publisher_id(kid)
        {
            return Err(PackageError::InvalidFormat(format!(
                "invalid publisher_key_id '{kid}'"
            )));
        }
        if self.key_epoch == Some(0) {
            return Err(PackageError::InvalidFormat(
                "key_epoch must be >= 1 when present".into(),
            ));
        }
        if self.repo_generation == 0 {
            return Err(PackageError::InvalidFormat(
                "repo_generation must be >= 1".into(),
            ));
        }
        if self.created_at == 0 || self.expires_at <= self.created_at {
            return Err(PackageError::InvalidFormat(
                "repository index requires 0 < created_at < expires_at".into(),
            ));
        }
        if self.trust_epoch == 0 {
            return Err(PackageError::InvalidFormat(
                "trust_epoch must be >= 1".into(),
            ));
        }
        if self.packages.len() > MAX_INDEX_PACKAGES {
            return Err(PackageError::LimitExceeded(format!(
                "repository index contains {} packages (max {MAX_INDEX_PACKAGES})",
                self.packages.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for pkg in &self.packages {
            pkg.validate()?;
            if pkg.scope != self.scope {
                return Err(PackageError::PolicyViolation(format!(
                    "package '{}' scope '{}' disagrees with repository '{}' scope '{}'",
                    pkg.name, pkg.scope, self.repo_id, self.scope
                )));
            }
            if !seen.insert((pkg.name.as_str(), pkg.version.as_str())) {
                return Err(PackageError::InvalidFormat(format!(
                    "duplicate package entry '{}-{}' in repository '{}'",
                    pkg.name, pkg.version, self.repo_id
                )));
            }
        }
        Ok(())
    }
}

/// Freshness policy for verifying repository index timestamps and detecting freeze/rollback clocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexFreshnessPolicy {
    pub local_ttl_ceiling_secs: u64,
    pub cli_ttl_secs: Option<u64>,
    pub last_seen_unix_secs: Option<u64>,
    pub allow_expired_for_query: bool,
}

impl Default for IndexFreshnessPolicy {
    fn default() -> Self {
        Self {
            local_ttl_ceiling_secs: DEFAULT_INDEX_TTL_CEILING_SECS,
            cli_ttl_secs: None,
            last_seen_unix_secs: None,
            allow_expired_for_query: false,
        }
    }
}

/// Audited freshness outcome for a signed repository index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexFreshnessReport {
    pub stale: bool,
    pub now_unix_s: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub effective_ttl_secs: u64,
    pub age_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Evaluate signed index freshness (`min(signed_ttl, local_ceiling, cli_ttl)`), clock-skew bounds,
/// and backward-clock-jump detection.
pub fn evaluate_index_freshness(
    index: &RepoIndex,
    now_unix_s: u64,
    policy: &IndexFreshnessPolicy,
) -> Result<IndexFreshnessReport> {
    if let Some(last_seen) = policy.last_seen_unix_secs
        && now_unix_s.saturating_add(MAX_CLOCK_SKEW_SECS) < last_seen
    {
        return Err(PackageError::ClockRollback(format!(
            "wall clock {now_unix_s} moved backward behind last verified timestamp {last_seen}"
        )));
    }
    if index.created_at > now_unix_s.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(PackageError::MetadataExpired(format!(
            "repository '{}' created_at={} is in the future beyond {MAX_CLOCK_SKEW_SECS}s skew (now={now_unix_s})",
            index.repo_id, index.created_at
        )));
    }
    let signed_ttl = index.expires_at.saturating_sub(index.created_at);
    let mut effective_ttl = signed_ttl.min(policy.local_ttl_ceiling_secs.max(1));
    if let Some(cli) = policy.cli_ttl_secs {
        if cli == 0 {
            return Err(PackageError::InvalidFormat(
                "metadata TTL override must be >= 1 second".into(),
            ));
        }
        effective_ttl = effective_ttl.min(cli);
    }
    let age_secs = now_unix_s.saturating_sub(index.created_at);
    let expired_by_ts = now_unix_s > index.expires_at;
    let expired_by_ttl = age_secs > effective_ttl;
    let stale = expired_by_ts || expired_by_ttl;
    let reason = if expired_by_ts {
        Some(format!(
            "repository '{}' index expired at {} (now={now_unix_s})",
            index.repo_id, index.expires_at
        ))
    } else if expired_by_ttl {
        Some(format!(
            "repository '{}' index age {age_secs}s exceeds effective TTL {effective_ttl}s",
            index.repo_id
        ))
    } else {
        None
    };
    let report = IndexFreshnessReport {
        stale,
        now_unix_s,
        created_at: index.created_at,
        expires_at: index.expires_at,
        effective_ttl_secs: effective_ttl,
        age_secs,
        reason: reason.clone(),
    };
    if stale && !policy.allow_expired_for_query {
        return Err(PackageError::MetadataExpired(
            reason.unwrap_or_else(|| "repository index expired".into()),
        ));
    }
    Ok(report)
}

/// Build the canonical length-prefixed signing transcript bound to exact `index_json` UTF-8 bytes
/// under domain [`SIGNING_DOMAIN_PKG_INDEX`] (`"os.pkg.index.v1"`).
pub fn repo_index_transcript(index: &RepoIndex, index_json: &[u8]) -> Result<Vec<u8>> {
    index.validate()?;
    if index_json.len() > MAX_PKG_INDEX_BYTES {
        return Err(PackageError::InvalidFormat(
            "repository index exceeds max size".into(),
        ));
    }
    let index_sha384 = Sha384::digest(index_json);
    let gen_be = index.repo_generation.to_be_bytes();
    let created_be = index.created_at.to_be_bytes();
    let expires_be = index.expires_at.to_be_bytes();
    let epoch_be = index.trust_epoch.to_be_bytes();
    let min_seq_be = index.min_release_seq.to_be_bytes();
    Ok(pqc_common::encode_fields(&[
        SIGNING_DOMAIN_PKG_INDEX.as_bytes(),
        b"1",
        index.repo_id.as_bytes(),
        index.scope.as_str().as_bytes(),
        index.publisher.as_bytes(),
        &gen_be,
        &created_be,
        &expires_be,
        &epoch_be,
        &min_seq_be,
        index_sha384.as_slice(),
    ]))
}

/// Deterministically dual-sign exact canonical `index_json` bytes using BOTH `ML-DSA-87` and
/// `SLH-DSA-SHA2-256s` under [`SIGNING_DOMAIN_PKG_INDEX`].
#[cfg(any(feature = "signing", test))]
pub fn sign_repo_index(
    index_json: &[u8],
    mldsa_seed: &[u8; os_image::ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<DualSignatureV4> {
    let index = RepoIndex::parse(index_json)?;
    let transcript = repo_index_transcript(&index, index_json)?;
    os_image::sign_dual_v4(SIGNING_DOMAIN_PKG_INDEX, &transcript, mldsa_seed, slh_sk)
        .map_err(PackageError::from)
}

/// Outcome of verifying a dual-PQC-signed repository index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRepoIndex {
    pub index: RepoIndex,
    pub index_sha384: String,
    pub mldsa_key_id: String,
    pub slh_key_id: String,
    pub freshness: IndexFreshnessReport,
}

/// Parse and verify raw pinned trust anchor bytes against out-of-`/var` [`SecurityStateRecord`]
/// (`trust_epoch` monotonicity + exact `committed_trust_sha384` match when committed at the same
/// epoch).
pub fn verify_trust_anchor_bytes(
    trust_bytes: &[u8],
    security_state: &SecurityStateRecord,
) -> Result<Trust> {
    security_state
        .validate()
        .map_err(PackageError::InvalidFormat)?;
    let trust = Trust::parse(trust_bytes)?;
    if trust.epoch < security_state.trust_epoch {
        return Err(PackageError::SignatureFailed(format!(
            "pinned trust anchor epoch {} is behind host security-state trust_epoch {}",
            trust.epoch, security_state.trust_epoch
        )));
    }
    if let Some(ref committed_sha) = security_state.committed_trust_sha384
        && trust.epoch == security_state.trust_epoch
    {
        let got_sha = os_image::sha384_hex(trust_bytes);
        if !got_sha.eq_ignore_ascii_case(committed_sha) {
            return Err(PackageError::SignatureFailed(format!(
                "pinned trust anchor SHA-384 '{got_sha}' disagrees with host committed_trust_sha384 '{committed_sha}'"
            )));
        }
    }
    Ok(trust)
}

/// Strictly verify a dual-PQC-signed (`ML-DSA-87 + SLH-DSA-SHA2-256s`) [`RepoIndex`] against
/// pinned trust/publisher keys, out-of-`/var` [`SecurityStateRecord`] anti-rollback floors
/// (`min_repo_generation`, `min_release_seq`, revoked keys/delegations), and freshness TTL.
#[allow(clippy::too_many_arguments)]
pub fn verify_repo_index(
    index_json: &[u8],
    signature_json: &[u8],
    trust: Option<&Trust>,
    delegation_json: Option<&[u8]>,
    publisher_pins: &[PublisherPin],
    security_state: &SecurityStateRecord,
    now_unix_s: u64,
    freshness_policy: &IndexFreshnessPolicy,
) -> Result<VerifiedRepoIndex> {
    security_state
        .validate()
        .map_err(PackageError::InvalidFormat)?;
    let index = RepoIndex::parse(index_json)?;
    if signature_json.len() > MAX_PKG_INDEX_BYTES {
        return Err(PackageError::SignatureFailed(
            "repository index signature too large".into(),
        ));
    }
    let signature = DualSignatureV4::parse(signature_json)?;
    signature.validate_structure(SIGNING_DOMAIN_PKG_INDEX)?;
    if security_state.is_key_revoked(&signature.mldsa.key) {
        return Err(PackageError::SignatureFailed(
            "repository index ML-DSA-87 key is revoked in security state".into(),
        ));
    }
    if security_state.is_key_revoked(&signature.slh.key) {
        return Err(PackageError::SignatureFailed(
            "repository index SLH-DSA-SHA2-256s key is revoked in security state".into(),
        ));
    }

    // Monotonic out-of-/var anti-rollback check on `min_repo_generation`.
    let floor = security_state.min_repo_generation_for(&index.repo_id);
    if index.repo_generation < floor {
        return Err(PackageError::RollbackRejected {
            repo_id: index.repo_id.clone(),
            incoming: index.repo_generation,
            floor,
        });
    }

    // Signed freshness TTL & backward clock-jump guard.
    let freshness = evaluate_index_freshness(&index, now_unix_s, freshness_policy)?;

    // Build canonical transcript binding all headers + exact JSON SHA-384.
    let transcript = repo_index_transcript(&index, index_json)?;
    let index_sha384 = os_image::sha384_hex(index_json);

    let (mldsa_kid, slh_kid) = match index.scope {
        CatalogScope::OfficialPublic => {
            let trust_anchor = trust.ok_or_else(|| {
                PackageError::SignatureFailed(
                    "official_public repository verification requires a pinned os.trust anchor"
                        .into(),
                )
            })?;
            trust_anchor.validate()?;
            if trust_anchor.epoch < security_state.trust_epoch {
                return Err(PackageError::SignatureFailed(format!(
                    "pinned trust anchor epoch {} is behind host security-state trust_epoch {}",
                    trust_anchor.epoch, security_state.trust_epoch
                )));
            }
            if index.trust_epoch < trust_anchor.epoch {
                return Err(PackageError::SignatureFailed(format!(
                    "repository '{}' trust_epoch {} is behind pinned trust anchor epoch {}",
                    index.repo_id, index.trust_epoch, trust_anchor.epoch
                )));
            }
            let mut effective_trust = trust_anchor.clone();
            effective_trust
                .revoked
                .extend(security_state.revoked_keys.iter().cloned());
            effective_trust
                .revoked_delegations
                .extend(security_state.revoked_delegations.iter().cloned());
            effective_trust.min_delegation_revocation_seq = effective_trust
                .min_delegation_revocation_seq
                .max(security_state.min_delegation_revocation_seq);
            effective_trust.min_release_seq = effective_trust
                .min_release_seq
                .max(security_state.min_release_seq);

            if effective_trust.revoked.contains(&signature.mldsa.key)
                || effective_trust.revoked.contains(&signature.slh.key)
            {
                return Err(PackageError::SignatureFailed(
                    "repository index signing key is revoked in trust anchor".into(),
                ));
            }
            if index.trust_epoch < security_state.trust_epoch {
                return Err(PackageError::SignatureFailed(format!(
                    "repository '{}' trust_epoch {} is behind host trust_epoch {}",
                    index.repo_id, index.trust_epoch, security_state.trust_epoch
                )));
            }

            // Option A: verified via cold-root delegation (explicit or embedded in trust).
            if let Some(del_bytes) = delegation_json {
                let del = SignedColdRootDelegationV4::parse(del_bytes)?;
                let (mldsa_pk, slh_pk) =
                    del.verify_cold_root_delegation_v4(&effective_trust, now_unix_s)?;
                if let Some(ref kid) = index.publisher_key_id
                    && kid != &del.delegation.publisher_key_id
                {
                    return Err(PackageError::SignatureFailed(
                        "repository index publisher_key_id does not match delegation".into(),
                    ));
                }
                if let Some(ep) = index.key_epoch
                    && ep != del.delegation.key_epoch
                {
                    return Err(PackageError::SignatureFailed(
                        "repository index key_epoch does not match delegation".into(),
                    ));
                }
                signature.verify_with_raw_keys(
                    SIGNING_DOMAIN_PKG_INDEX,
                    &transcript,
                    &mldsa_pk,
                    &slh_pk,
                )?
            } else if effective_trust.release_keys.contains_key(&signature.mldsa.key)
                && effective_trust
                    .release_slh_keys
                    .contains_key(&signature.slh.key)
            {
                let mldsa_entry = effective_trust
                    .release_keys
                    .get(&signature.mldsa.key)
                    .ok_or_else(|| PackageError::SignatureFailed("missing ML-DSA-87 release key".into()))?;
                let slh_entry = effective_trust
                    .release_slh_keys
                    .get(&signature.slh.key)
                    .ok_or_else(|| {
                        PackageError::SignatureFailed("missing SLH-DSA-SHA2-256s release key".into())
                    })?;
                let mldsa_pk = os_image::b64url_decode_exact(
                    &mldsa_entry.public_key,
                    os_image::ML_DSA_87_PUBLIC_KEY_LEN,
                )?;
                let slh_pk = os_image::b64url_decode_exact(
                    &slh_entry.public_key,
                    os_image::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
                )?;
                signature.verify_with_raw_keys(
                    SIGNING_DOMAIN_PKG_INDEX,
                    &transcript,
                    &mldsa_pk,
                    &slh_pk,
                )?
            } else {
                let mut matched = None;
                let mut last_err = None;
                for del in &effective_trust.delegations {
                    if del.delegation.dsa_kid_hex == signature.mldsa.key
                        && del.delegation.slh_kid_hex == signature.slh.key
                    {
                        match del.verify_cold_root_delegation_v4(&effective_trust, now_unix_s) {
                            Ok((mldsa_pk, slh_pk)) => {
                                if let Some(ref kid) = index.publisher_key_id
                                    && kid != &del.delegation.publisher_key_id
                                {
                                    last_err = Some(PackageError::SignatureFailed(
                                        "repository index publisher_key_id does not match embedded delegation".into(),
                                    ));
                                    continue;
                                }
                                if let Some(ep) = index.key_epoch
                                    && ep != del.delegation.key_epoch
                                {
                                    last_err = Some(PackageError::SignatureFailed(
                                        "repository index key_epoch does not match embedded delegation".into(),
                                    ));
                                    continue;
                                }
                                matched = Some(signature.verify_with_raw_keys(
                                    SIGNING_DOMAIN_PKG_INDEX,
                                    &transcript,
                                    &mldsa_pk,
                                    &slh_pk,
                                )?);
                                break;
                            }
                            Err(e) => last_err = Some(PackageError::from(e)),
                        }
                    }
                }
                match matched {
                    Some(kids) => kids,
                    None => {
                        return Err(last_err.unwrap_or_else(|| {
                            PackageError::SignatureFailed(
                                "untrusted official_public repository index key pair".into(),
                            )
                        }));
                    }
                }
            }
        }
        CatalogScope::Org | CatalogScope::Private => {
            if delegation_json.is_some() {
                return Err(PackageError::PolicyViolation(
                    "cold-root delegation is not permitted for org/private repository indexes"
                        .into(),
                ));
            }
            let expected_key_id = index.publisher_key_id.as_deref().ok_or_else(|| {
                PackageError::InvalidFormat(
                    "org/private repository index requires publisher_key_id".into(),
                )
            })?;
            let mut candidate: Option<(Vec<u8>, Vec<u8>)> = None;
            for pin in publisher_pins {
                let (mldsa_pk, slh_pk) = pin.validate_and_decode()?;
                let pin_dsa_kid = key_id_hex(ALG_ML_DSA_87, &mldsa_pk);
                let pin_slh_kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_pk);
                let id_matches = pin.key_id == expected_key_id
                    && pin.scope == index.scope
                    && pin.publisher == index.publisher;
                let key_matches_either =
                    pin_dsa_kid == signature.mldsa.key || pin_slh_kid == signature.slh.key;
                if pin.revoked && (id_matches || key_matches_either) {
                    return Err(PackageError::SignatureFailed(
                        "repository publisher pin is revoked".into(),
                    ));
                }
                if id_matches
                    && pin_dsa_kid == signature.mldsa.key
                    && pin_slh_kid == signature.slh.key
                    && candidate.is_none()
                {
                    candidate = Some((mldsa_pk, slh_pk));
                }
            }
            let (mldsa_pk, slh_pk) = candidate.ok_or_else(|| {
                PackageError::SignatureFailed(format!(
                    "no trusted publisher pin matches repository '{}' publisher '{}'",
                    index.repo_id, index.publisher
                ))
            })?;
            signature.verify_with_raw_keys(
                SIGNING_DOMAIN_PKG_INDEX,
                &transcript,
                &mldsa_pk,
                &slh_pk,
            )?
        }
    };

    Ok(VerifiedRepoIndex {
        index,
        index_sha384,
        mldsa_key_id: mldsa_kid,
        slh_key_id: slh_kid,
        freshness,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestKeys {
        ml_seed: [u8; 32],
        slh_sk: [u8; 128],
        trust: Trust,
    }

    fn make_keys() -> TestKeys {
        let ml_seed = [0x42u8; 32];
        struct FixedRng(u8);
        impl slh_dsa::signature::rand_core::TryRng for FixedRng {
            type Error = std::convert::Infallible;

            fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                let mut b = [0u8; 4];
                self.try_fill_bytes(&mut b)?;
                Ok(u32::from_le_bytes(b))
            }

            fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                let mut b = [0u8; 8];
                self.try_fill_bytes(&mut b)?;
                Ok(u64::from_le_bytes(b))
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), Self::Error> {
                for slot in dest {
                    *slot = self.0;
                    self.0 = self.0.wrapping_add(13);
                }
                Ok(())
            }
        }
        impl slh_dsa::signature::rand_core::TryCryptoRng for FixedRng {}

        let mut frng = FixedRng(7);
        let slh_sk = os_image::slh_dsa_keygen(&mut frng);
        let ml_pk = os_image::mldsa87_public_key_from_seed(&ml_seed);
        let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
        let mut trust = Trust::default();
        trust.add_release_key(&ml_pk).unwrap();
        trust.add_release_slh_key(&slh_pk).unwrap();
        TestKeys {
            ml_seed,
            slh_sk,
            trust,
        }
    }

    fn sample_pkg(name: &str, version: &str) -> PackageDescriptor {
        PackageDescriptor {
            name: name.into(),
            version: version.into(),
            arch: "wasm32".into(),
            ddi_kind: DdiKind::Sysext,
            role: PackageTargetRole::Sysext,
            scope: CatalogScope::OfficialPublic,
            manifest_sha384: os_image::sha384_hex(format!("manifest-{name}-{version}").as_bytes()),
            root_sha384: os_image::sha384_hex(format!("root-{name}-{version}").as_bytes()),
            raw_size_bytes: 1024,
            release_seq: Some(1),
            description: Some(format!("{name} package")),
            depends: vec![],
            provides: vec![],
            conflicts: vec![],
            replaces: vec![],
            entrypoints: vec![],
            declared_grants: vec![],
            files: vec![format!("/usr/bin/{name}")],
            raw_file: Some(format!("{name}_{version}.raw")),
            manifest_file: Some(format!("{name}_{version}.manifest.json")),
            sig_file: Some(format!("{name}_{version}.sig.json")),
            delegation_file: None,
            kernel_file: None,
            kernel_sig_file: None,
            initramfs_file: None,
            initramfs_sig_file: None,
            user_installable: false,
        }
    }

    #[test]
    fn repo_index_dual_pqc_verify_rollback_and_ttl_enforcement() {
        let keys = make_keys();
        let index = RepoIndex {
            format: PKG_INDEX_FORMAT.into(),
            version: PKG_INDEX_SCHEMA_VERSION,
            repo_id: "core".into(),
            scope: CatalogScope::OfficialPublic,
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: None,
            key_epoch: None,
            repo_generation: 3,
            created_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            trust_epoch: 1,
            min_release_seq: 1,
            packages: vec![sample_pkg("ripgrep", "14.1.0")],
        };
        let raw_json = serde_json::to_vec_pretty(&index).unwrap();
        let sig = sign_repo_index(&raw_json, &keys.ml_seed, &keys.slh_sk).unwrap();
        let sig_json = serde_json::to_vec(&sig).unwrap();

        let mut sec = SecurityStateRecord::new();
        let verified = verify_repo_index(
            &raw_json,
            &sig_json,
            Some(&keys.trust),
            None,
            &[],
            &sec,
            1_700_001_000,
            &IndexFreshnessPolicy::default(),
        )
        .unwrap();
        assert_eq!(verified.index.repo_generation, 3);
        assert!(!verified.freshness.stale);

        // Tampered JSON bytes fail dual signature verification.
        let mut tampered = raw_json.clone();
        tampered[10] ^= 0x01;
        assert!(
            verify_repo_index(
                &tampered,
                &sig_json,
                Some(&keys.trust),
                None,
                &[],
                &sec,
                1_700_001_000,
                &IndexFreshnessPolicy::default(),
            )
            .is_err()
        );

        // Out-of-/var min_repo_generation rejects rollback (generation 3 < floor 4).
        sec.advance_repo_generation("core", 4, 1_700_001_000).unwrap();
        let err = verify_repo_index(
            &raw_json,
            &sig_json,
            Some(&keys.trust),
            None,
            &[],
            &sec,
            1_700_001_000,
            &IndexFreshnessPolicy::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            PackageError::RollbackRejected {
                incoming: 3,
                floor: 4,
                ..
            }
        ));

        // Expired index fails closed for sync/install, allowed with stale flag for query.
        let fresh_sec = SecurityStateRecord::new();
        let exp_err = verify_repo_index(
            &raw_json,
            &sig_json,
            Some(&keys.trust),
            None,
            &[],
            &fresh_sec,
            1_700_100_000,
            &IndexFreshnessPolicy::default(),
        )
        .unwrap_err();
        assert!(matches!(exp_err, PackageError::MetadataExpired(_)));

        let query_ok = verify_repo_index(
            &raw_json,
            &sig_json,
            Some(&keys.trust),
            None,
            &[],
            &fresh_sec,
            1_700_100_000,
            &IndexFreshnessPolicy {
                allow_expired_for_query: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(query_ok.freshness.stale);

        // Unknown fields rejected (`deny_unknown_fields`).
        let mut v: serde_json::Value = serde_json::from_slice(&raw_json).unwrap();
        v["rogue"] = serde_json::json!(true);
        assert!(RepoIndex::parse(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    #[test]
    fn dep_spec_parsing_and_matching() {
        let d = DepSpec::parse("libpcre-ext>=1.2.0").unwrap();
        assert_eq!(d.name, "libpcre-ext");
        assert!(d.matches("1.2.0"));
        assert!(d.matches("1.10.0"));
        assert!(!d.matches("1.1.9"));
        assert!(DepSpec::parse("../escape").is_err());
        assert!(DepSpec::parse("bad name").is_err());
    }
}
