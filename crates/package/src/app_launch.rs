//! Immutable `DdiKind::App` launch descriptors and private read-only `nodev,nosuid` isolation policy.
//!
//! Apps installed into `/var/lib/apps` (system) or `~/.local/share/os/apps` (`--user`) NEVER
//! mutate live `/usr` or `/etc`, mount read-only with `MS_RDONLY | MS_NODEV | MS_NOSUID` inside
//! a private mount namespace, and can never claim `SurfaceKind::Host` or desktop-shell privilege.

use crate::error::{PackageError, Result};
use crate::index::AppEntrypoint;
use abi::boot::is_lower_hex_sha384;
use abi::contract::mount_flags;
use os_image::{audit_app_tree_symlinks, is_forbidden_app_path, valid_catalog_slug, valid_catalog_version};
use serde::{Deserialize, Serialize};

pub const APP_LAUNCH_DESCRIPTOR_VERSION: u32 = 1;

/// Grants that ordinary and user-installed `DdiKind::App` packages are unconditionally forbidden
/// from requesting.
const FORBIDDEN_APP_GRANTS: &[&str] = &[
    "surface:host",
    "surface_kind:host",
    "desktop-shell",
    "desktop_shell",
    "host-root",
    "privileged",
    "usr-write",
    "etc-write",
    "kernel-ctl",
];

/// Returns `true` if `grant` attempts to claim host-shell or privileged system authority.
pub fn is_forbidden_app_grant(grant: &str) -> bool {
    let norm = grant.trim().to_ascii_lowercase();
    FORBIDDEN_APP_GRANTS.contains(&norm.as_str())
        || norm.starts_with("surface:host")
        || norm.starts_with("host:")
}

/// Mandatory kernel mount policy enforced when launching any immutable `DdiKind::App` DDI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppMountPolicy {
    pub read_only: bool,
    pub nodev: bool,
    pub nosuid: bool,
    pub private_mount_namespace: bool,
    pub mutates_usr: bool,
    pub surface_host_forbidden: bool,
    pub mount_flags_mask: u64,
}

impl Default for AppMountPolicy {
    fn default() -> Self {
        Self::strict_isolated()
    }
}

impl AppMountPolicy {
    pub const fn strict_isolated() -> Self {
        Self {
            read_only: true,
            nodev: true,
            nosuid: true,
            private_mount_namespace: true,
            mutates_usr: false,
            surface_host_forbidden: true,
            mount_flags_mask: mount_flags::MS_RDONLY
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOSUID,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let required = mount_flags::MS_RDONLY | mount_flags::MS_NODEV | mount_flags::MS_NOSUID;
        if !self.read_only
            || !self.nodev
            || !self.nosuid
            || !self.private_mount_namespace
            || self.mutates_usr
            || !self.surface_host_forbidden
            || (self.mount_flags_mask & required) != required
        {
            return Err(PackageError::PolicyViolation(
                "AppMountPolicy must enforce read_only, nodev, nosuid, private_mount_namespace, !mutates_usr, and surface_host_forbidden".into(),
            ));
        }
        Ok(())
    }
}

/// Verified launcher projection written under `/run/os/apps/<name>.json` (system) or
/// `~/.local/share/os/apps/launchers/<name>.json` (`--user`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppLaunchDescriptor {
    pub version: u32,
    pub name: String,
    pub version_str: String,
    pub user_scoped: bool,
    pub ddi_path: String,
    pub manifest_sha384: String,
    pub root_sha384: String,
    pub mount_policy: AppMountPolicy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoints: Vec<AppEntrypoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_grants: Vec<String>,
}

impl AppLaunchDescriptor {
    pub fn validate(&self) -> Result<()> {
        if self.version != APP_LAUNCH_DESCRIPTOR_VERSION {
            return Err(PackageError::InvalidFormat(format!(
                "unsupported AppLaunchDescriptor version {}",
                self.version
            )));
        }
        if !valid_catalog_slug(&self.name) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid app name '{}'",
                self.name
            )));
        }
        if !valid_catalog_version(&self.version_str) {
            return Err(PackageError::InvalidFormat(format!(
                "invalid app version '{}'",
                self.version_str
            )));
        }
        if self.ddi_path.is_empty()
            || self.ddi_path.contains('\0')
            || self.ddi_path.contains("..")
        {
            return Err(PackageError::InvalidFormat(format!(
                "invalid app ddi_path '{}'",
                self.ddi_path
            )));
        }
        if !is_lower_hex_sha384(&self.manifest_sha384) || !is_lower_hex_sha384(&self.root_sha384) {
            return Err(PackageError::InvalidFormat(
                "AppLaunchDescriptor requires valid 96-hex SHA-384 digests".into(),
            ));
        }
        self.mount_policy.validate()?;
        for ep in &self.entrypoints {
            ep.validate()?;
        }
        for grant in &self.declared_grants {
            if is_forbidden_app_grant(grant) {
                return Err(PackageError::PolicyViolation(format!(
                    "app '{}' requested forbidden grant '{grant}'",
                    self.name
                )));
            }
        }
        Ok(())
    }
}

/// Audit all entry paths, file modes, and symlinks extracted from a verified `DdiKind::App` archive.
///
/// Rejects:
/// - any path targeting host system trees (`/usr`, `/etc`, `/boot`, `/var`, `/dev`, `/proc`, etc.),
/// - whiteout/opaque markers,
/// - setuid/setgid permission bits (`mode & 0o6000 != 0`),
/// - device/FIFO special files (`is_special`),
/// - escaping or cyclic symlinks.
pub fn audit_app_ddi_paths<'a, I, S>(entries: I, symlinks: S) -> Result<()>
where
    I: IntoIterator<Item = (&'a str, u16, bool)>,
    S: IntoIterator<Item = (&'a str, &'a str)>,
{
    for (path, mode, is_special) in entries {
        if is_special {
            return Err(PackageError::PolicyViolation(format!(
                "app DDI contains forbidden special/device file '{path}'"
            )));
        }
        if mode & 0o6000 != 0 {
            return Err(PackageError::PolicyViolation(format!(
                "app DDI contains forbidden setuid/setgid bit on '{path}' (mode={mode:o})"
            )));
        }
        if is_forbidden_app_path(path) {
            return Err(PackageError::PolicyViolation(format!(
                "app DDI contains forbidden path '{path}' (apps cannot touch /usr, /etc, or host roots)"
            )));
        }
    }
    audit_app_tree_symlinks(symlinks).map_err(|e| PackageError::PolicyViolation(e.0))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_policy_rejects_usr_mutation_setuid_and_host_surface_grants() {
        let ok = AppLaunchDescriptor {
            version: APP_LAUNCH_DESCRIPTOR_VERSION,
            name: "notes".into(),
            version_str: "1.0.0".into(),
            user_scoped: true,
            ddi_path: "/home/alice/.local/share/os/apps/notes.v/notes_1.0.0.raw".into(),
            manifest_sha384: os_image::sha384_hex(b"m"),
            root_sha384: os_image::sha384_hex(b"r"),
            mount_policy: AppMountPolicy::strict_isolated(),
            entrypoints: vec![AppEntrypoint {
                name: "notes".into(),
                path: "/app/bin/notes.wasm".into(),
                args: vec![],
            }],
            declared_grants: vec!["portal:file-open".into()],
        };
        ok.validate().unwrap();

        let mut bad_grant = ok.clone();
        bad_grant.declared_grants.push("surface:host".into());
        assert!(bad_grant.validate().is_err());

        let mut bad_policy = ok;
        bad_policy.mount_policy.nosuid = false;
        assert!(bad_policy.validate().is_err());

        assert!(audit_app_ddi_paths([("/app/bin/notes.wasm", 0o755, false)], []).is_ok());
        assert!(audit_app_ddi_paths([("/usr/bin/hijack", 0o755, false)], []).is_err());
        assert!(audit_app_ddi_paths([("/app/bin/suid", 0o4755, false)], []).is_err());
        assert!(audit_app_ddi_paths([("/app/dev0", 0o600, true)], []).is_err());
        assert!(
            audit_app_ddi_paths([("/app/link", 0o777, false)], [("/app/link", "../../etc/passwd")])
                .is_err()
        );
    }
}
