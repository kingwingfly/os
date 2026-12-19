#![forbid(unsafe_code)]
//! Shared transactional DDI verification, OSCOWA2 tree policy audit, atomic vpick staging,
//! and rollback helpers reused across `pacman`, `pacstrap`, and `updatectl`.

use abi::boot_ctl::SecurityStateRecord;
use abi::fs::Timespec;
use cowfs::archive_pack::{SliceArchiveReader, open_archive_cowfs};
use cowfs::fs::CowFsConfig;
use cowfs::fsck::verify_archive_file;
use cowfs::oci_client::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CatalogDdiManifestV4, CatalogScope, DdiKind,
    DualSignatureV4, SIGNING_DOMAIN_CATALOG_DDI_V4, SignedColdRootDelegationV4, Trust,
    audit_extension_tree_symlinks, is_forbidden_extension_entry, verify_catalog_ddi_v4,
    verify_official_catalog_ddi_v4,
};
use os_package::app_launch::audit_app_ddi_paths;
use os_package::deployment::{DeploymentJournalEntry, DeploymentJournalStore};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use vfs::{Cred, FileType, Filesystem};

/// Cross-platform POSIX permission mode enforcement (works on BOTH native Unix and `wasm32-wasip1`!).
pub fn set_path_mode(path: &Path, mode: u16) -> io::Result<()> {
    #[cfg(target_os = "wasi")]
    {
        os_posix::chmod(path, u32::from(mode))
    }
    #[cfg(all(unix, not(target_os = "wasi")))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(u32::from(mode)))
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Convert an on-disk path under `root_dir` into a canonical target-relative POSIX path
/// (e.g., `/mnt/var/lib/extensions/foo.raw` with root `/mnt` -> `/var/lib/extensions/foo.raw`).
pub fn target_relative_posix_path(root_dir: &Path, abs_path: &Path) -> String {
    if let Ok(rel) = abs_path.strip_prefix(root_dir) {
        let s = rel.to_string_lossy().replace('\\', "/");
        let trimmed = s.trim_start_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            format!("/{trimmed}")
        }
    } else {
        abs_path.to_string_lossy().replace('\\', "/")
    }
}

/// Safely resolve a recorded receipt path (`ddi_path` or `launcher_path`) inside `root_dir` (for
/// system scope) or `user_home` (for user scope), rejecting `..`, NUL, or escapes outside `base`.
pub fn resolve_under_root(base_dir: &Path, recorded_path: &str) -> Result<PathBuf, String> {
    if recorded_path.is_empty() || recorded_path.contains('\0') {
        return Err(format!("invalid empty/NUL recorded path '{recorded_path}'"));
    }
    let rec_path = Path::new(recorded_path);
    for comp in rec_path.components() {
        if matches!(comp, Component::ParentDir | Component::Prefix(_)) {
            return Err(format!(
                "refusing traversal recorded path '{recorded_path}'"
            ));
        }
    }
    if base_dir == Path::new("/") {
        return Ok(rec_path.to_path_buf());
    }
    // If `recorded_path` is already scoped beneath `base_dir` (e.g., user-scoped paths), keep it.
    if let Ok(rel) = rec_path.strip_prefix(base_dir) {
        return Ok(base_dir.join(rel));
    }
    let rel = recorded_path.trim_start_matches('/');
    if rel.is_empty() {
        return Err(format!("recorded path '{recorded_path}' resolves to base root"));
    }
    Ok(base_dir.join(rel))
}

/// Expected package descriptor identity cross-checked against the verified signed DDI manifest.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedPackageIdentity<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub kind: DdiKind,
    pub scope: CatalogScope,
    pub release_seq: Option<u64>,
    pub manifest_sha384: &'a str,
    pub root_sha384: &'a str,
}

const MAX_AUDITED_ARCHIVE_ENTRIES: usize = 4096;
const MAX_AUDITED_ARCHIVE_DEPTH: usize = 32;

/// Cryptographically and structurally verified immutable DDI artifact ready for transactional staging.
#[derive(Clone, Debug)]
pub struct VerifiedDdiArtifact {
    pub manifest: CatalogDdiManifestV4,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sha384: String,
    pub sig_bytes: Vec<u8>,
    pub delegation_bytes: Option<Vec<u8>>,
    pub raw_bytes: Vec<u8>,
    pub archive_root_hex: String,
    pub files: Vec<String>,
}

/// Wire compatibility entry for `/etc/os-trust/publisher-pins.json`.
#[derive(Clone, Debug, Deserialize)]
struct WirePublisherPin {
    #[serde(alias = "key_id")]
    publisher_key_id: String,
    #[serde(default, alias = "publisher")]
    subject_org_id: Option<String>,
    #[serde(default)]
    scope: Option<CatalogScope>,
    #[serde(alias = "mldsa_87_pk_b64")]
    ml_dsa_87_pk_b64: String,
    #[serde(alias = "slh_dsa_sha2_256s_pk_b64")]
    slh_dsa_sha2_256s_pk_b64: String,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    revoked_at: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct WirePublisherPinsEnvelope {
    pins: Vec<WirePublisherPin>,
}

/// Parse publisher pins from either canonical `Vec<os_package::PublisherPin>` or
/// `{ "pins": [...] }` envelope JSON.
pub fn parse_publisher_pins(bytes: &[u8]) -> Result<Vec<os_package_image_pin::PublisherPin>, String> {
    if let Ok(canonical) = os_package_image_pin::PublisherPin::parse_list(bytes) {
        return Ok(canonical);
    }
    let wire_list: Vec<WirePublisherPin> =
        if let Ok(env) = serde_json::from_slice::<WirePublisherPinsEnvelope>(bytes) {
            env.pins
        } else if let Ok(arr) = serde_json::from_slice::<Vec<WirePublisherPin>>(bytes) {
            arr
        } else if let Ok(single) = serde_json::from_slice::<WirePublisherPin>(bytes) {
            vec![single]
        } else {
            return Err("invalid publisher-pins JSON format".into());
        };

    let mut out = Vec::with_capacity(wire_list.len());
    for w in wire_list {
        let publisher = w.subject_org_id.ok_or_else(|| {
            format!(
                "publisher pin '{}' missing publisher/subject_org_id binding",
                w.publisher_key_id
            )
        })?;
        let scope = w.scope.unwrap_or_else(|| {
            if publisher.starts_with("org:personal-") {
                CatalogScope::Private
            } else {
                CatalogScope::Org
            }
        });
        let revoked = w.revoked || matches!(w.revoked_at, Some(ref v) if !v.is_null());
        let pin = os_package_image_pin::PublisherPin {
            key_id: w.publisher_key_id,
            mldsa_87_pk_b64: w.ml_dsa_87_pk_b64,
            slh_dsa_sha2_256s_pk_b64: w.slh_dsa_sha2_256s_pk_b64,
            scope,
            publisher,
            revoked,
        };
        pin.validate_and_decode()
            .map_err(|e| format!("invalid publisher pin '{}': {e}", pin.key_id))?;
        out.push(pin);
    }
    Ok(out)
}

// Re-export the verify-only `PublisherPin` type through `os_package`'s dependency without adding
// another direct `os-image` dependency to `os-utilities`.
pub mod os_package_image_pin {
    pub use os_package::index::*;
    // Use `Trust` & `PublisherPin` via `cowfs::oci_client` / `os_package` signatures.
    pub use super::LocalPublisherPin as PublisherPin;
}

/// Verify-only pinned publisher key record matching `os_image::PublisherPin`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPublisherPin {
    pub key_id: String,
    pub mldsa_87_pk_b64: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    pub scope: CatalogScope,
    pub publisher: String,
    #[serde(default)]
    pub revoked: bool,
}

impl LocalPublisherPin {
    pub fn parse_list(bytes: &[u8]) -> Result<Vec<Self>, String> {
        let list: Vec<Self> =
            serde_json::from_slice(bytes).map_err(|e| format!("parse publisher pins: {e}"))?;
        for pin in &list {
            let _ = pin.validate_and_decode()?;
        }
        Ok(list)
    }

    pub fn validate_and_decode(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        if self.key_id.is_empty() || self.publisher.is_empty() {
            return Err("empty publisher pin key_id or publisher".into());
        }
        if !matches!(self.scope, CatalogScope::Org | CatalogScope::Private) {
            return Err("publisher pins are restricted to org and private scopes".into());
        }
        let dsa = URL_SAFE_NO_PAD
            .decode(self.mldsa_87_pk_b64.as_bytes())
            .or_else(|_| STANDARD.decode(self.mldsa_87_pk_b64.as_bytes()))
            .map_err(|e| format!("decode mldsa_87_pk_b64: {e}"))?;
        let slh = URL_SAFE_NO_PAD
            .decode(self.slh_dsa_sha2_256s_pk_b64.as_bytes())
            .or_else(|_| STANDARD.decode(self.slh_dsa_sha2_256s_pk_b64.as_bytes()))
            .map_err(|e| format!("decode slh_dsa_sha2_256s_pk_b64: {e}"))?;
        if dsa.len() != 2592 || slh.len() != 64 {
            return Err("invalid ML-DSA-87 or SLH-DSA-SHA2-256s public key length".into());
        }
        Ok((dsa, slh))
    }
}

/// Fold out-of-`/var` [`SecurityStateRecord`] revocations and floors monotonically into a pinned [`Trust`].
pub fn effective_trust_with_security_state(
    trust: &Trust,
    sec: &SecurityStateRecord,
) -> Result<Trust, String> {
    trust.validate().map_err(|e| format!("invalid trust anchor: {e}"))?;
    if trust.epoch < sec.trust_epoch {
        return Err(format!(
            "trust anchor epoch {} is behind host out-of-/var trust_epoch {}",
            trust.epoch, sec.trust_epoch
        ));
    }
    let mut eff = trust.clone();
    eff.revoked.extend(sec.revoked_keys.iter().cloned());
    eff.revoked_delegations
        .extend(sec.revoked_delegations.iter().cloned());
    eff.min_delegation_revocation_seq = eff
        .min_delegation_revocation_seq
        .max(sec.min_delegation_revocation_seq);
    eff.min_release_seq = eff.min_release_seq.max(sec.min_release_seq);
    Ok(eff)
}

/// Walk a verified read-only OSCOWA2 archive to collect file paths and enforce class-specific
/// path, mode, special-file, and symlink safety invariants BEFORE anything touches live dirs.
pub fn audit_and_list_cowpack_ddi(
    raw_bytes: &[u8],
    kind: DdiKind,
    label: &str,
) -> Result<(String, Vec<String>), String> {
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.to_vec())));
    let fsck = futures::executor::block_on(verify_archive_file(Rc::clone(&reader), label))
        .map_err(|e| format!("{label}: archive integrity verification error ({e:?})"))?;
    if !fsck.ok || fsck.root.is_empty() {
        return Err(format!(
            "{label}: OSCOWA2 archive integrity failed: {}",
            fsck.errors.join("; ")
        ));
    }

    let clock = Rc::new(|| Timespec { sec: 0, nsec: 0 });
    let cfg = CowFsConfig::local_native(clock);
    let files = futures::executor::block_on(async {
        let archive = open_archive_cowfs(reader, format!("audit:{label}"), cfg)
            .await
            .map_err(|e| format!("{label}: open verified archive: {e:?}"))?;
        let cred = Cred::root();
        let mut files: Vec<String> = Vec::new();
        let mut symlinks: Vec<(String, String)> = Vec::new();
        let mut app_entries: Vec<(String, u16, bool)> = Vec::new();
        let mut visited_count = 0usize;

        struct StackItem {
            handle: abi::fs::Handle,
            path: String,
            depth: usize,
        }
        let mut stack = vec![StackItem {
            handle: archive.root(),
            path: "/".into(),
            depth: 0,
        }];

        while let Some(dir) = stack.pop() {
            if dir.depth > MAX_AUDITED_ARCHIVE_DEPTH {
                return Err(format!(
                    "{label}: archive directory depth exceeds limit ({MAX_AUDITED_ARCHIVE_DEPTH})"
                ));
            }
            let entries = archive
                .read_dir(&cred, &dir.handle)
                .await
                .map_err(|e| format!("{label}: read_dir '{}': {e:?}", dir.path))?;
            for de in entries {
                if de.name == "." || de.name == ".." {
                    continue;
                }
                visited_count += 1;
                if visited_count > MAX_AUDITED_ARCHIVE_ENTRIES {
                    return Err(format!(
                        "{label}: archive exceeds max audited entries ({MAX_AUDITED_ARCHIVE_ENTRIES})"
                    ));
                }
                let child_path = if dir.path == "/" {
                    format!("/{}", de.name)
                } else {
                    format!("{}/{}", dir.path, de.name)
                };
                let entry = archive
                    .lookup(&cred, &dir.handle, &de.name)
                    .await
                    .map_err(|e| format!("{label}: lookup '{child_path}': {e:?}"))?;
                let h = entry.handle;
                let st = entry.metadata;
                let is_dir = st.file_type == FileType::Dir;
                let is_symlink = st.file_type == FileType::Symlink;
                let is_special = !matches!(
                    st.file_type,
                    FileType::Dir | FileType::File | FileType::Symlink
                );
                let link_target = if is_symlink {
                    let target = archive
                        .read_link(&cred, &h)
                        .await
                        .map_err(|e| format!("{label}: read_link '{child_path}': {e:?}"))?;
                    Some(target)
                } else {
                    None
                };

                match kind {
                    DdiKind::Sysext | DdiKind::Confext => {
                        if is_special {
                            return Err(format!(
                                "{label}: {kind} DDI contains forbidden special file '{child_path}'"
                            ));
                        }
                        if st.mode & 0o6000 != 0 {
                            return Err(format!(
                                "{label}: {kind} DDI contains forbidden setuid/setgid bit on '{child_path}'"
                            ));
                        }
                        let is_opaque = is_dir
                            && archive
                                .getxattr(&cred, &h, "trusted.overlay.opaque")
                                .await
                                .is_ok_and(|v| v == b"y");
                        if is_forbidden_extension_entry(
                            &child_path,
                            kind,
                            is_dir,
                            link_target.as_deref(),
                            is_opaque,
                        ) {
                            return Err(format!(
                                "{label}: {kind} DDI contains forbidden path/entry '{child_path}'"
                            ));
                        }
                    }
                    DdiKind::App => {
                        app_entries.push((child_path.clone(), st.mode, is_special));
                    }
                    DdiKind::Rootfs | DdiKind::Boot => {
                        if is_special {
                            return Err(format!(
                                "{label}: {kind} DDI contains forbidden special file '{child_path}'"
                            ));
                        }
                    }
                    DdiKind::Home => {
                        return Err(format!(
                            "{label}: home DDIs are managed exclusively by homectl"
                        ));
                    }
                }

                if let Some(target) = link_target {
                    symlinks.push((child_path.clone(), target));
                }
                if is_dir {
                    stack.push(StackItem {
                        handle: h,
                        path: child_path,
                        depth: dir.depth + 1,
                    });
                } else {
                    files.push(child_path);
                }
            }
        }

        match kind {
            DdiKind::Sysext | DdiKind::Confext => {
                let refs = symlinks
                    .iter()
                    .map(|(p, t)| (p.as_str(), t.as_str()));
                audit_extension_tree_symlinks(kind, refs)
                    .map_err(|e| format!("{label}: {e}"))?;
            }
            DdiKind::App => {
                let e_refs = app_entries
                    .iter()
                    .map(|(p, m, s)| (p.as_str(), *m, *s));
                let s_refs = symlinks
                    .iter()
                    .map(|(p, t)| (p.as_str(), t.as_str()));
                audit_app_ddi_paths(e_refs, s_refs)
                    .map_err(|e| format!("{label}: {e}"))?;
            }
            _ => {}
        }

        files.sort();
        Ok::<Vec<String>, String>(files)
    })?;

    Ok((fsck.root, files))
}

/// Inspect a verified read-only `DdiKind::App` OSCOWA2 archive to discover executable WASI
/// (`\0asm`) regular files under `/app/bin/*`, returning sorted [`os_package::index::AppEntrypoint`]
/// entries with any entrypoint matching `app_name` placed first.
pub fn discover_app_entrypoints_from_raw(
    raw_bytes: &[u8],
    app_name: &str,
    label: &str,
) -> Result<Vec<os_package::index::AppEntrypoint>, String> {
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.to_vec())));
    let clock = Rc::new(|| Timespec { sec: 0, nsec: 0 });
    let cfg = CowFsConfig::local_native(clock);
    futures::executor::block_on(async {
        let archive = open_archive_cowfs(reader, format!("ep:{label}"), cfg)
            .await
            .map_err(|e| format!("{label}: open verified app archive: {e:?}"))?;
        let cred = Cred::root();
        let Ok(app_ent) = archive.lookup(&cred, &archive.root(), "app").await else {
            return Ok(Vec::new());
        };
        if app_ent.metadata.file_type != FileType::Dir {
            return Ok(Vec::new());
        }
        let Ok(bin_ent) = archive.lookup(&cred, &app_ent.handle, "bin").await else {
            return Ok(Vec::new());
        };
        if bin_ent.metadata.file_type != FileType::Dir {
            return Ok(Vec::new());
        }
        let mut entries = archive
            .read_dir(&cred, &bin_ent.handle)
            .await
            .map_err(|e| format!("{label}: read_dir /app/bin: {e:?}"))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let mut eps = Vec::new();
        for de in entries {
            if de.name == "." || de.name == ".." {
                continue;
            }
            let child = archive
                .lookup(&cred, &bin_ent.handle, &de.name)
                .await
                .map_err(|e| format!("{label}: lookup /app/bin/{}: {e:?}", de.name))?;
            if child.metadata.file_type != FileType::File {
                continue;
            }
            if child.metadata.mode & 0o6000 != 0 {
                return Err(format!(
                    "{label}: app entrypoint '/app/bin/{}' carries forbidden setuid/setgid mode {:o}",
                    de.name, child.metadata.mode
                ));
            }
            let mut ro = vfs::OpenOptions::new();
            ro.read(true);
            let open = archive
                .open(&cred, &child.handle, &ro)
                .await
                .map_err(|e| format!("{label}: open /app/bin/{}: {e:?}", de.name))?;
            let mut magic = [0u8; 4];
            let read_res = archive.read_at(&open, &mut magic, 0).await;
            let _ = archive.release(&open).await;
            let n = read_res.map_err(|e| format!("{label}: read /app/bin/{}: {e:?}", de.name))?;
            if n < 4 || &magic != b"\0asm" {
                continue;
            }
            let stem = de
                .name
                .strip_suffix(".wasm")
                .unwrap_or(&de.name)
                .to_string();
            let ep = os_package::index::AppEntrypoint {
                name: stem,
                path: format!("/app/bin/{}", de.name),
                args: Vec::new(),
            };
            if ep.validate().is_ok() {
                eps.push(ep);
            }
        }
        // Place primary entrypoint matching `app_name` first if present.
        if let Some(pos) = eps.iter().position(|e| e.name == app_name) {
            let primary = eps.remove(pos);
            eps.insert(0, primary);
        }
        Ok(eps)
    })
}

/// Verify that a specific declared entrypoint path inside a verified `DdiKind::App` OSCOWA2
/// archive exists as a non-setuid regular WASI (`\0asm`) file without traversing symlinks.
pub fn verify_app_entrypoint_in_raw(
    raw_bytes: &[u8],
    exec_path: &str,
    label: &str,
) -> Result<(), String> {
    if !exec_path.starts_with("/app/")
        || exec_path.contains('\0')
        || exec_path.contains("..")
        || exec_path.ends_with('/')
    {
        return Err(format!(
            "{label}: invalid app entrypoint path '{exec_path}' (must stay strictly under /app/)"
        ));
    }
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.to_vec())));
    let clock = Rc::new(|| Timespec { sec: 0, nsec: 0 });
    let cfg = CowFsConfig::local_native(clock);
    futures::executor::block_on(async {
        let archive = open_archive_cowfs(reader, format!("verify-ep:{label}"), cfg)
            .await
            .map_err(|e| format!("{label}: open verified app archive: {e:?}"))?;
        let cred = Cred::root();
        let mut cur = archive.root();
        let parts: Vec<&str> = exec_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() < 2 {
            return Err(format!("{label}: invalid app entrypoint path '{exec_path}'"));
        }
        for (idx, seg) in parts.iter().enumerate() {
            let ent = archive
                .lookup(&cred, &cur, seg)
                .await
                .map_err(|e| format!("{label}: entrypoint '{exec_path}' missing segment '{seg}': {e:?}"))?;
            if idx + 1 == parts.len() {
                if ent.metadata.file_type != FileType::File {
                    return Err(format!(
                        "{label}: entrypoint '{exec_path}' is not a regular file"
                    ));
                }
                if ent.metadata.mode & 0o6000 != 0 {
                    return Err(format!(
                        "{label}: entrypoint '{exec_path}' has forbidden setuid/setgid bit"
                    ));
                }
                let mut ro = vfs::OpenOptions::new();
                ro.read(true);
                let open = archive
                    .open(&cred, &ent.handle, &ro)
                    .await
                    .map_err(|e| format!("{label}: open entrypoint '{exec_path}': {e:?}"))?;
                let mut magic = [0u8; 4];
                let r = archive.read_at(&open, &mut magic, 0).await;
                let _ = archive.release(&open).await;
                let n = r.map_err(|e| format!("{label}: read entrypoint '{exec_path}': {e:?}"))?;
                if n < 4 || &magic != b"\0asm" {
                    return Err(format!(
                        "{label}: entrypoint '{exec_path}' is not a valid WASI executable (missing \\0asm header)"
                    ));
                }
                return Ok(());
            } else if ent.metadata.file_type != FileType::Dir {
                return Err(format!(
                    "{label}: entrypoint '{exec_path}' traverses non-directory segment '{seg}'"
                ));
            }
            cur = ent.handle;
        }
        Err(format!("{label}: entrypoint '{exec_path}' not found"))
    })
}

/// Strictly verify a dual-PQC-signed DDI artifact (`manifest.json`, `sig.json`, optional
/// `delegation.json`, and `OSCOWA2` `.raw` archive) against pinned trust/publisher pins and
/// out-of-`/var` [`SecurityStateRecord`] BEFORE touching any target directory!
///
/// Matches kernel activation policy (`os_image::verify_local_extension_manifest_v4` /
/// `verify_local_app_manifest_v4`): `OfficialPublic` DDIs strictly require a valid cold-root
/// delegation (`delegation.json` or embedded in `trust.delegations`); direct release keys are
/// never accepted for catalog DDIs.
#[allow(clippy::too_many_arguments)]
pub fn verify_ddi_artifact_strict(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    delegation_bytes: Option<&[u8]>,
    raw_bytes: &[u8],
    expected: Option<ExpectedPackageIdentity<'_>>,
    trust: Option<&Trust>,
    pins: &[LocalPublisherPin],
    security_state: &SecurityStateRecord,
    now_unix_s: u64,
) -> Result<VerifiedDdiArtifact, String> {
    let manifest_sha384 = os_sha256::sha384_hex(manifest_bytes);
    if let Some(exp) = expected
        && !manifest_sha384.eq_ignore_ascii_case(exp.manifest_sha384)
    {
        return Err(format!(
            "manifest SHA-384 '{manifest_sha384}' disagrees with signed index '{}'",
            exp.manifest_sha384
        ));
    }
    let manifest = CatalogDdiManifestV4::parse(manifest_bytes)
        .map_err(|e| format!("invalid DDI manifest: {e}"))?;
    if manifest.kind == DdiKind::Home {
        return Err("portable home DDIs are managed exclusively by homectl".into());
    }
    if let Some(exp) = expected {
        if manifest.slug != exp.name {
            return Err(format!(
                "DDI manifest slug '{}' disagrees with signed package descriptor '{}'",
                manifest.slug, exp.name
            ));
        }
        if manifest.version != exp.version {
            return Err(format!(
                "DDI '{}' manifest version '{}' disagrees with signed package descriptor '{}'",
                manifest.slug, manifest.version, exp.version
            ));
        }
        if manifest.kind != exp.kind {
            return Err(format!(
                "DDI '{}' kind '{}' disagrees with expected '{}'",
                manifest.slug, manifest.kind, exp.kind
            ));
        }
        if manifest.scope != exp.scope {
            return Err(format!(
                "DDI '{}' scope '{:?}' disagrees with signed package descriptor '{:?}'",
                manifest.slug, manifest.scope, exp.scope
            ));
        }
        if manifest.release_seq != exp.release_seq {
            return Err(format!(
                "DDI '{}' release_seq {:?} disagrees with signed package descriptor {:?}",
                manifest.slug, manifest.release_seq, exp.release_seq
            ));
        }
        if !manifest.root_digest_sha384.eq_ignore_ascii_case(exp.root_sha384) {
            return Err(format!(
                "DDI '{}' root_digest_sha384 '{}' disagrees with signed index '{}'",
                manifest.slug, manifest.root_digest_sha384, exp.root_sha384
            ));
        }
    }
    if manifest.architecture.as_deref() != Some("wasm32") {
        return Err(format!(
            "DDI '{}' architecture must be 'wasm32' (got {:?})",
            manifest.slug, manifest.architecture
        ));
    }
    if !security_state.allows_release_seq(manifest.release_seq) {
        return Err(format!(
            "DDI '{}' release_seq {:?} is below out-of-/var anti-rollback floor {}",
            manifest.slug, manifest.release_seq, security_state.min_release_seq
        ));
    }

    let sig = DualSignatureV4::parse(sig_bytes)
        .map_err(|e| format!("DDI '{}' invalid dual signature: {e}", manifest.slug))?;
    sig.validate_structure(SIGNING_DOMAIN_CATALOG_DDI_V4)
        .map_err(|e| format!("DDI '{}' invalid signature structure: {e}", manifest.slug))?;
    if security_state.is_key_revoked(&sig.mldsa.key) || security_state.is_key_revoked(&sig.slh.key)
    {
        return Err(format!(
            "DDI '{}' signing key is revoked in host security state",
            manifest.slug
        ));
    }

    match manifest.scope {
        CatalogScope::OfficialPublic => {
            let trust_anchor = trust.ok_or_else(|| {
                format!(
                    "DDI '{}': official_public verification requires pinned os.trust anchor",
                    manifest.slug
                )
            })?;
            let eff_trust = effective_trust_with_security_state(trust_anchor, security_state)?;
            eff_trust
                .check_catalog_release_seq(&manifest, security_state.min_release_seq)
                .map_err(|e| format!("DDI '{}': {e}", manifest.slug))?;
            if eff_trust.revoked.contains(&sig.mldsa.key)
                || eff_trust.revoked.contains(&sig.slh.key)
            {
                return Err(format!(
                    "DDI '{}' signing key is revoked in trust anchor",
                    manifest.slug
                ));
            }
            if let Some(del_raw) = delegation_bytes {
                let del = SignedColdRootDelegationV4::parse(del_raw)
                    .map_err(|e| format!("DDI '{}' invalid delegation: {e}", manifest.slug))?;
                verify_official_catalog_ddi_v4(
                    manifest_bytes,
                    &sig,
                    &del,
                    &eff_trust,
                    now_unix_s,
                )
                .map_err(|e| format!("DDI '{}' signature verification failed: {e}", manifest.slug))?;
            } else {
                let mut verified = false;
                let mut last_err = None;
                for del in &eff_trust.delegations {
                    if del.delegation.dsa_kid_hex == sig.mldsa.key
                        && del.delegation.slh_kid_hex == sig.slh.key
                    {
                        match verify_official_catalog_ddi_v4(
                            manifest_bytes,
                            &sig,
                            del,
                            &eff_trust,
                            now_unix_s,
                        ) {
                            Ok(_) => {
                                verified = true;
                                break;
                            }
                            Err(e) => last_err = Some(e.to_string()),
                        }
                    }
                }
                if !verified {
                    return Err(last_err.unwrap_or_else(|| {
                        format!(
                            "DDI '{}': untrusted official_public signing key pair (valid cold-root delegation required)",
                            manifest.slug
                        )
                    }));
                }
            }
        }
        CatalogScope::Org | CatalogScope::Private => {
            if delegation_bytes.is_some() {
                return Err(format!(
                    "DDI '{}': cold-root delegation forbidden for org/private scope",
                    manifest.slug
                ));
            }
            let mut matched_keys: Option<(Vec<u8>, Vec<u8>)> = None;
            for pin in pins {
                let (dsa_pk, slh_pk) = pin.validate_and_decode()?;
                let dsa_kid = pqc_auth::publisher_key::publisher_dsa_kid_hex(&dsa_pk);
                let slh_kid = pqc_auth::publisher_key::publisher_slh_kid_hex(&slh_pk);
                let id_matches = pin.key_id == manifest.publisher_key_id
                    && pin.scope == manifest.scope
                    && pin.publisher == manifest.publisher;
                let key_matches = dsa_kid == sig.mldsa.key || slh_kid == sig.slh.key;
                if pin.revoked && (id_matches || key_matches) {
                    return Err(format!(
                        "DDI '{}': publisher pin '{}' is revoked",
                        manifest.slug, pin.key_id
                    ));
                }
                if id_matches
                    && dsa_kid == sig.mldsa.key
                    && slh_kid == sig.slh.key
                    && matched_keys.is_none()
                {
                    matched_keys = Some((dsa_pk, slh_pk));
                }
            }
            let (dsa_pk, slh_pk) = matched_keys.ok_or_else(|| {
                format!(
                    "DDI '{}': no trusted publisher pin for '{}' ({})",
                    manifest.slug, manifest.publisher, manifest.publisher_key_id
                )
            })?;
            verify_catalog_ddi_v4(manifest_bytes, &sig, &dsa_pk, &slh_pk).map_err(|e| {
                format!("DDI '{}' dual PQC verification failed: {e}", manifest.slug)
            })?;
        }
    }

    let label = format!("{}_{}", manifest.slug, manifest.version);
    let (archive_root_hex, files) = audit_and_list_cowpack_ddi(raw_bytes, manifest.kind, &label)?;
    if !archive_root_hex.eq_ignore_ascii_case(&manifest.root_digest_sha384) {
        return Err(format!(
            "DDI '{label}': verified OSCOWA2 archive root '{archive_root_hex}' disagrees with signed manifest '{}'",
            manifest.root_digest_sha384
        ));
    }

    Ok(VerifiedDdiArtifact {
        manifest,
        manifest_bytes: manifest_bytes.to_vec(),
        manifest_sha384,
        sig_bytes: sig_bytes.to_vec(),
        delegation_bytes: delegation_bytes.map(|b| b.to_vec()),
        raw_bytes: raw_bytes.to_vec(),
        archive_root_hex,
        files,
    })
}

/// Companion paths for one vpick DDI slot `<base>/<slug>.v/<slug>_<ver>.*`.
#[derive(Clone, Debug)]
pub struct VpickSlotPaths {
    pub vdir: PathBuf,
    pub raw: PathBuf,
    pub manifest: PathBuf,
    pub sig: PathBuf,
    pub delegation: PathBuf,
}

pub fn vpick_slot_paths(base_dir: &Path, slug: &str, version: &str) -> VpickSlotPaths {
    let vdir = base_dir.join(format!("{slug}.v"));
    let stem = format!("{slug}_{version}");
    VpickSlotPaths {
        raw: vdir.join(format!("{stem}.raw")),
        manifest: vdir.join(format!("{stem}.manifest.json")),
        sig: vdir.join(format!("{stem}.sig.json")),
        delegation: vdir.join(format!("{stem}.delegation.json")),
        vdir,
    }
}

/// Stage verified DDI bytes into the hidden journal staging directory and return staged file paths.
pub fn stage_ddi_in_journal(
    journal: &DeploymentJournalStore,
    tx: &mut DeploymentJournalEntry,
    artifact: &VerifiedDdiArtifact,
    now_sec: u64,
) -> Result<(PathBuf, PathBuf, PathBuf, Option<PathBuf>), String> {
    let stem = format!("{}_{}", artifact.manifest.slug, artifact.manifest.version);
    let raw = journal
        .stage_file(tx, &format!("{stem}.raw"), &artifact.raw_bytes, now_sec)
        .map_err(|e| e.to_string())?;
    let man = journal
        .stage_file(
            tx,
            &format!("{stem}.manifest.json"),
            &artifact.manifest_bytes,
            now_sec,
        )
        .map_err(|e| e.to_string())?;
    let sig = journal
        .stage_file(tx, &format!("{stem}.sig.json"), &artifact.sig_bytes, now_sec)
        .map_err(|e| e.to_string())?;
    let del = match &artifact.delegation_bytes {
        Some(bytes) => Some(
            journal
                .stage_file(tx, &format!("{stem}.delegation.json"), bytes, now_sec)
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    Ok((raw, man, sig, del))
}

/// Atomically publish a staged DDI from journal staging into its vpick slot with full backup.
pub fn publish_staged_ddi_slot(
    journal: &DeploymentJournalStore,
    tx: &mut DeploymentJournalEntry,
    base_dir: &Path,
    artifact: &VerifiedDdiArtifact,
    staged: &(PathBuf, PathBuf, PathBuf, Option<PathBuf>),
    now_sec: u64,
) -> Result<VpickSlotPaths, String> {
    let dst = vpick_slot_paths(base_dir, &artifact.manifest.slug, &artifact.manifest.version);
    // Publish metadata companions first, then `.raw` last so discovery never sees a raw without sig.
    journal
        .publish_staged(tx, &staged.1, &dst.manifest, now_sec)
        .map_err(|e| e.to_string())?;
    journal
        .publish_staged(tx, &staged.2, &dst.sig, now_sec)
        .map_err(|e| e.to_string())?;
    if let Some(ref del_staged) = staged.3 {
        journal
            .publish_staged(tx, del_staged, &dst.delegation, now_sec)
            .map_err(|e| e.to_string())?;
    }
    journal
        .publish_staged(tx, &staged.0, &dst.raw, now_sec)
        .map_err(|e| e.to_string())?;
    Ok(dst)
}

/// Transactionally remove a vpick DDI slot with backups so rollback restores every companion file.
pub fn remove_ddi_slot_with_backup(
    journal: &DeploymentJournalStore,
    tx: &mut DeploymentJournalEntry,
    raw_path: &Path,
    now_sec: u64,
) -> Result<(), String> {
    let raw_str = raw_path.to_string_lossy();
    let stem_prefix = raw_str.strip_suffix(".raw").unwrap_or(&raw_str);
    let candidates = [
        raw_path.to_path_buf(),
        PathBuf::from(format!("{stem_prefix}.manifest.json")),
        PathBuf::from(format!("{stem_prefix}.sig.json")),
        PathBuf::from(format!("{stem_prefix}.delegation.json")),
    ];
    for p in candidates {
        if p.exists() {
            journal
                .remove_with_backup(tx, &p, now_sec)
                .map_err(|e| e.to_string())?;
        }
    }
    if let Some(parent) = raw_path.parent()
        && let Ok(mut rd) = fs::read_dir(parent)
        && rd.next().is_none()
    {
        let _ = fs::remove_dir(parent);
    }
    Ok(())
}

/// Read an optional out-of-`/var` security state JSON file fail-closed:
/// returns `Ok(None)` ONLY when the file genuinely does not exist (`NotFound`), and returns `Err`
/// on I/O failures, malformed JSON, or failed validation so corruption can never downgrade floors.
pub fn read_optional_security_state_file(
    path: &Path,
) -> Result<Option<SecurityStateRecord>, String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "read security state '{}': {e}",
                path.display()
            ));
        }
    };
    let rec: SecurityStateRecord = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse security state '{}': {e}", path.display()))?;
    rec.validate()
        .map_err(|e| format!("invalid security state '{}': {e}", path.display()))?;
    Ok(Some(rec))
}

/// Read an out-of-`/var` ESP mirror `/boot/os-security-state.json` fail-closed.
pub fn read_esp_security_state(esp_dir: &Path) -> Result<Option<SecurityStateRecord>, String> {
    read_optional_security_state_file(&esp_dir.join("os-security-state.json"))
}

/// Monotonically merge & persist an out-of-`/var` security state JSON file (e.g. ESP or user floor).
pub fn merge_and_write_security_state_file(
    path: &Path,
    incoming: &SecurityStateRecord,
) -> Result<SecurityStateRecord, String> {
    let mut merged = if path.is_file() {
        let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let cur: SecurityStateRecord = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse {}: {e}", path.display()))?;
        cur.validate()?;
        cur
    } else {
        SecurityStateRecord::new()
    };
    merged.merge_monotonic(incoming);
    merged.validate()?;
    let bytes = serde_json::to_vec_pretty(&merged).map_err(|e| e.to_string())?;
    os_package::deployment::write_atomic_file(path, &bytes).map_err(|e| e.to_string())?;
    Ok(merged)
}

/// Convert `LocalPublisherPin` slice into canonical JSON and keep algorithm IDs aligned for callers.
pub fn verify_dual_kernel_descriptor_bytes(
    kernel_bytes: &[u8],
    sig_bytes: &[u8],
    trust: &Trust,
    security_state: &SecurityStateRecord,
) -> Result<abi::boot::WasmKernelDescriptor, String> {
    let desc = abi::boot::parse_kernel_descriptor(kernel_bytes)
        .map_err(|e| format!("invalid kernel/UKI descriptor: {e}"))?;
    let sig = DualSignatureV4::parse(sig_bytes)
        .map_err(|e| format!("invalid kernel dual signature: {e}"))?;
    if security_state.is_key_revoked(&sig.mldsa.key) || security_state.is_key_revoked(&sig.slh.key)
    {
        return Err("kernel signing key is revoked in host security state".into());
    }
    let eff_trust = effective_trust_with_security_state(trust, security_state)?;
    eff_trust
        .verify_dual("os.kernel.v4", kernel_bytes, sig_bytes)
        .map_err(|e| format!("kernel/UKI dual PQC verification failed: {e}"))?;
    let _ = (ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S);
    Ok(desc)
}

/// Strictly verify a dual-PQC-signed `os.wasm.initramfs` descriptor and its mandatory `.sig`
/// under `"os.kernel.v4"`, matching Stage 1 `read_verified_esp_initramfs_descriptor_with_binding_mode_fs`.
pub fn verify_dual_initramfs_descriptor_bytes(
    initrd_bytes: &[u8],
    sig_bytes: &[u8],
    trust: &Trust,
    security_state: &SecurityStateRecord,
    expected_initramfs_sha384: Option<&str>,
) -> Result<abi::boot::WasmKernelDescriptor, String> {
    let desc = verify_dual_kernel_descriptor_bytes(initrd_bytes, sig_bytes, trust, security_state)?;
    if desc.kind != abi::boot::KERNEL_KIND_INITRAMFS {
        return Err(format!(
            "initramfs artifact must be a signed os.wasm.initramfs descriptor (got kind '{}')",
            desc.kind
        ));
    }
    if let Some(exp) = expected_initramfs_sha384 {
        desc.validate_initramfs_binding(exp)
            .map_err(|e| format!("initramfs digest binding failed: {e}"))?;
    }
    Ok(desc)
}

/// Collect the set of currently protected active/blessed OS slot names from boot status.
pub fn collect_protected_slots(installed: &[os_package::InstalledPackageRecord]) -> BTreeSet<String> {
    installed
        .iter()
        .filter(|r| {
            matches!(
                r.role,
                os_package::PackageTargetRole::OsSlot | os_package::PackageTargetRole::Kernel
            ) && (r.active || r.blessed_fallback)
        })
        .map(|r| r.name.clone())
        .collect()
}
