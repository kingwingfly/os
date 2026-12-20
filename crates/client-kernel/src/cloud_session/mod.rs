//! Standalone `os-cowfs` root boot cutover (`boot_cowfs_root`, `close_clean_root`, `boot_status`)
//! and explicit Cloud / Cluster Sign-In lifecycle (`cloud_sign_in`, `cloud_sign_out`,
//! `cloud_status`, `revoke_cloud_tokens_only`, `#56` L3c + `#57` L3d).
//!
//! Enforces Contract v2 invariants:
//! - Default `/` is local `os-cowfs` (with `ForkOnBusy` default and `EPROTONOSUPPORT` -> Stage 1
//!   recovery; NEVER silently wipes incompatible user volumes).
//! - Cloud Sign-In is 100% explicit, NEVER modifies local `/etc/passwd` or local UIDs, writes
//!   `/run/user/<uid>/cloud-creds.json` (`0600`), mounts optional `FsType::Cloud` at `/mnt/cloud`,
//!   and attaches only explicitly scoped remote devices.
//! - Cloud Sign-Out unmounts `/mnt/cloud`, detaches remote devices, revokes all `ServiceAuth v2`
//!   tokens, clears ambient process remote creds WITHOUT killing or signalling any local process.

use crate::boot_stage::BootStage;
use crate::cowfs_bridge::{DirtyFlushGuard, JsCowfsStore};
use crate::release_v2::{VerifiedAssetBlobStore, read_verified_image_file};
use crate::{INIT, Kernel};
use abi::auth_v2::RemoteScope;
use abi::contract::{mount_flags, umount_flags};
use abi::{Errno, Error, S_IFDIR};
use cowfs::CowFs;
use image::{Image, Node};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use vfs::imagefs::{BuildAssetSizes, ImageFs};
use vfs::memfs::MemFs;
use vfs::{
    Cred, Filesystem, FsId, FsType, MountBacking, MountFlags, OpenOptions, SetAttr, StartAnchor,
    Vfs, WriteAt,
};
use wasm_bindgen::prelude::*;

mod amutable_boot;
mod boot_root;
mod boot_stage1;
mod cloud_auth;
mod portal_grants;
mod standalone_ops;

#[cfg(test)]
mod tests;

pub(crate) use cloud_auth::{SysrootCatalogMeta, build_direct_vault_volume_scope};
pub(crate) use standalone_ops::{
    OciSysrootTransport, check_cloud_esp_ro_scope, check_ephemeral_root_against_uki_pin,
    merge_oci_cowtree_root_pins, merge_remote_cowfs_root_pin, parse_uki_cowtree_root_pin_digest,
    persist_provisioned_cowfs_profile_root, resolve_canonical_remote_cowfs_coords,
    resolve_desktop_cowfs_local_spec, resolve_public_unencrypted_sysroot_pinned_root,
    resolve_stage1_usr_ddi, resolve_uki_cowtree_root_pin, select_oci_sysroot_transport,
    validate_stage2_init_in_sysroot_detailed, validate_standalone_local_esp_request,
    verify_opened_cowfs_head_pin,
};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KernelBootSecurityOpts {
    #[serde(default, alias = "trust_json")]
    trust_json: Option<String>,
    #[serde(default, alias = "kernel_json")]
    kernel_json: Option<String>,
    #[serde(default, alias = "kernel_sig")]
    kernel_sig: Option<String>,
    #[serde(default, alias = "initramfs_desc_json")]
    initramfs_desc_json: Option<String>,
    #[serde(default, alias = "initramfs_sig")]
    initramfs_sig: Option<String>,
    #[serde(default, alias = "release_json")]
    release_json: Option<String>,
    #[serde(default, alias = "release_sig")]
    release_sig: Option<String>,
    #[serde(default, alias = "allow_unsigned_kernel")]
    allow_unsigned_kernel: bool,
    #[serde(default, alias = "dispatched_kernel_sha384")]
    dispatched_kernel_sha384: Option<String>,
    #[serde(default, alias = "stage0_fallback_from")]
    stage0_fallback_from: Option<String>,
    #[serde(default, alias = "stage0_fallback_reason")]
    stage0_fallback_reason: Option<String>,
}

struct ParsedKernelBootSecurity {
    trust: Option<image::Trust>,
    trust_raw: Option<Vec<u8>>,
    kernel_raw: Option<Vec<u8>>,
    kernel_sig: Option<Vec<u8>>,
    initramfs_desc_raw: Option<Vec<u8>>,
    initramfs_sig: Option<Vec<u8>>,
    binding: Option<crate::linux_boot::ReleaseKernelBinding>,
    allow_unsigned_kernel: bool,
    dispatched_kernel_sha384: Option<String>,
    stage0_fallback_from: Option<String>,
    stage0_fallback_reason: Option<String>,
}

impl ParsedKernelBootSecurity {
    fn from_opts_json(opts_json: Option<&str>) -> Result<Self, Error> {
        let raw_opts: KernelBootSecurityOpts = match opts_json
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "null")
        {
            Some(s) => serde_json::from_str(s).map_err(|e| {
                Error::because(Errno::EINVAL, format!("invalid boot security opts: {e}"))
            })?,
            None => KernelBootSecurityOpts::default(),
        };
        let (trust, trust_raw) = match raw_opts
            .trust_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(s) => (
                Some(image::Trust::parse(s.as_bytes()).map_err(|e| {
                    Error::because(Errno::EINVAL, format!("invalid trustJson bundle: {e}"))
                })?),
                Some(s.as_bytes().to_vec()),
            ),
            None => (None, None),
        };
        let release_raw = raw_opts
            .release_json
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let release_sig = raw_opts
            .release_sig
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let binding = if let Some(ref trust) = trust {
            let Some(rel_str) = release_raw else {
                return Err(Error::because(
                    Errno::EACCES,
                    "authenticated boot requires releaseJson",
                ));
            };
            let Some(sig_str) = release_sig else {
                return Err(Error::because(
                    Errno::EACCES,
                    "authenticated boot requires releaseSig",
                ));
            };
            Some(
                crate::linux_boot::ReleaseKernelBinding::verify_authenticated_release(
                    rel_str.as_bytes(),
                    sig_str.as_bytes(),
                    trust,
                )
                .map_err(|e| {
                    Error::because(e, "releaseJson authentication or floor check failed")
                })?,
            )
        } else {
            if release_raw.is_some() || release_sig.is_some() {
                return Err(Error::because(
                    Errno::EACCES,
                    "releaseJson/releaseSig cannot be used without trustJson",
                ));
            }
            None
        };
        let kernel_raw = raw_opts
            .kernel_json
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        let kernel_sig = raw_opts
            .kernel_sig
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        let initramfs_desc_raw = raw_opts
            .initramfs_desc_json
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        let initramfs_sig = raw_opts
            .initramfs_sig
            .filter(|s| !s.trim().is_empty())
            .map(String::into_bytes);
        let dispatched_kernel_sha384 = match raw_opts
            .dispatched_kernel_sha384
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sha) => {
                if !abi::boot::is_lower_hex_sha384(sha) {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "dispatchedKernelSha384 must be a 96-character lowercase hex SHA-384 digest",
                    ));
                }
                Some(sha.to_string())
            }
            None => None,
        };
        let stage0_fallback_from = raw_opts
            .stage0_fallback_from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let stage0_fallback_reason = raw_opts
            .stage0_fallback_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(Self {
            trust,
            trust_raw,
            kernel_raw,
            kernel_sig,
            initramfs_desc_raw,
            initramfs_sig,
            binding,
            allow_unsigned_kernel: raw_opts.allow_unsigned_kernel,
            dispatched_kernel_sha384,
            stage0_fallback_from,
            stage0_fallback_reason,
        })
    }

    fn verify_mounted_initramfs_bytes(&self, raw: &[u8]) -> vfs::Result<()> {
        if let Some(ref binding) = self.binding {
            binding.verify_initramfs_image_bytes(raw)
        } else if self.trust.is_some() {
            Err(Errno::EACCES)
        } else {
            Ok(())
        }
    }

    fn verify_before_esp(&self) -> vfs::Result<()> {
        if self.trust.is_none() {
            if !self.allow_unsigned_kernel || self.binding.is_some() {
                return Err(Errno::EACCES);
            }
            return Ok(());
        }
        let trust = self.trust.as_ref().expect("checked above");
        let Some(ref binding) = self.binding else {
            return Err(Errno::EACCES);
        };
        match (
            self.kernel_raw.as_deref(),
            self.kernel_sig.as_deref(),
            self.initramfs_desc_raw.as_deref(),
            self.initramfs_sig.as_deref(),
        ) {
            (Some(k_raw), Some(k_sig), Some(i_raw), Some(i_sig)) => {
                crate::linux_boot::AuthenticatedEspUpgrade::verify(
                    trust, binding, k_raw, k_sig, i_raw, i_sig,
                )?;
                Ok(())
            }
            (None, None, None, None) => Ok(()),
            _ => Err(Errno::EACCES),
        }
    }

    fn esp_seed_artifacts(&self) -> crate::linux_boot::EspSeedArtifacts<'_> {
        let authenticated_upgrade = match (
            self.trust.as_ref(),
            self.binding.as_ref(),
            self.kernel_raw.as_deref(),
            self.kernel_sig.as_deref(),
            self.initramfs_desc_raw.as_deref(),
            self.initramfs_sig.as_deref(),
        ) {
            (Some(t), Some(b), Some(kr), Some(ks), Some(ir), Some(is)) => {
                crate::linux_boot::AuthenticatedEspUpgrade::verify(t, b, kr, ks, ir, is).ok()
            }
            _ => None,
        };
        crate::linux_boot::EspSeedArtifacts {
            kernel_raw: self.kernel_raw.as_deref(),
            kernel_sig: self.kernel_sig.as_deref(),
            initramfs_desc_raw: self.initramfs_desc_raw.as_deref(),
            initramfs_sig: self.initramfs_sig.as_deref(),
            initramfs_sha384: self.binding.as_ref().map(|b| b.initramfs_sha384.as_str()),
            authenticated_upgrade,
        }
    }

    fn policy(&self) -> crate::linux_boot::KernelVerificationPolicy<'_> {
        crate::linux_boot::KernelVerificationPolicy {
            trust: self.trust.as_ref(),
            binding: self.binding.as_ref(),
            allow_unsigned_kernel: self.allow_unsigned_kernel,
            dispatched_kernel_sha384: self.dispatched_kernel_sha384.as_deref(),
        }
    }
}

#[cfg(test)]
pub(crate) fn parse_cmdline_root_read_only(cmdline: &str) -> bool {
    let mut read_only = false;
    for tok in cmdline.split_whitespace() {
        match tok {
            "ro" => read_only = true,
            "rw" => read_only = false,
            _ => {}
        }
    }
    if let Some(rootflags) = abi::boot::cmdline_param(cmdline, "rootflags") {
        for opt in rootflags
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match opt {
                "ro" => read_only = true,
                "rw" => read_only = false,
                _ => {}
            }
        }
    }
    read_only
}

pub(crate) fn validate_boot_cloud_scope(
    boot_stage: BootStage,
    scope: &RemoteScope,
) -> Result<(), Error> {
    if boot_stage == BootStage::Stage2 {
        return Ok(());
    }
    if scope.volumes
        && (scope.volume_ids.is_empty()
            || !scope.volume_ids.iter().all(|id| abi::auth_v2::valid_id(id)))
    {
        return Err(Error::because(
            Errno::EINVAL,
            "Stage 0/1 remote volume boot scope requires explicit valid volume_ids (wildcards forbidden)",
        ));
    }
    if (scope.registry_pull || scope.registry_push)
        && (scope.registry_repos.is_empty()
            || !scope
                .registry_repos
                .iter()
                .all(|repo| os_oci::valid_repo_name(repo) && !repo.contains('*')))
    {
        return Err(Error::because(
            Errno::EINVAL,
            "Stage 0/1 OCI boot scope requires explicit non-wildcard registry_repos",
        ));
    }
    Ok(())
}

/// Resolve the underlying `(parent_mount_id, mountpoint_handle)` for `target` inside `ns`,
/// crossing intermediate mountpoints (such as `/mnt` tmpfs under `#1338` #2) while stopping
/// BEFORE any mount stacked on the final path component itself.
async fn resolve_mountpoint_in_ns(
    ns: &Rc<RefCell<vfs::MountNamespace>>,
    cred: &Cred,
    target: &str,
) -> Option<(vfs::MountId, vfs::Handle)> {
    let segs: Vec<&str> = target.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    let (mut cur_mid, mut cur_fs, mut cur_handle) = {
        let guard = ns.borrow();
        let root = guard.root_entry();
        (
            guard.root_mount_id(),
            Rc::clone(&root.slot.backing.fs),
            root.root.clone(),
        )
    };
    for (idx, seg) in segs.iter().enumerate() {
        let ent = cur_fs.lookup(cred, &cur_handle, seg).await.ok()?;
        if !ent.metadata.is_dir() {
            return None;
        }
        if idx + 1 == segs.len() {
            return Some((cur_mid, ent.handle));
        }
        if let Some((slot, child_root)) = ns.borrow().top_mount_at(cur_mid, ent.handle.node) {
            cur_mid = slot.id;
            cur_fs = Rc::clone(&slot.backing.fs);
            cur_handle = child_root;
        } else {
            cur_handle = ent.handle;
        }
    }
    None
}

pub(crate) async fn ensure_dir_vfs(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    let mut cur = String::new();
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        cur.push('/');
        cur.push_str(part);
        let is_last = i + 1 == parts.len();
        let m = if is_last { mode } else { 0o755 };
        match vfs.statat(INIT, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.kind() == S_IFDIR => continue,
            Ok(_) => return Err(Errno::ENOTDIR),
            Err(Errno::ENOENT) => {}
            Err(e) => return Err(e),
        }
        match vfs.mkdirat(INIT, StartAnchor::Root, &cur, m).await {
            Ok(_) | Err(Errno::EEXIST) => {
                let st = vfs.statat(INIT, StartAnchor::Root, &cur, false).await?;
                if st.kind() != S_IFDIR {
                    return Err(Errno::ENOTDIR);
                }
                if is_last {
                    let _ = vfs
                        .setattrat(
                            INIT,
                            StartAnchor::Root,
                            &cur,
                            &SetAttr {
                                mode: Some(mode),
                                ..SetAttr::default()
                            },
                            false,
                        )
                        .await;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn populate_ephemeral_memfs(fs: &MemFs, root_template: Option<&Image>) -> vfs::Result<()> {
    let Some(tpl) = root_template else {
        return crate::local_accounts::seed_fresh_cowfs_root(fs).await;
    };
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let blobs = VerifiedAssetBlobStore;
    let mut handles: HashMap<String, abi::fs::Handle> = HashMap::new();
    handles.insert("/".to_string(), fs.root());
    for entry in &tpl.entries {
        if entry.path == "/" {
            continue;
        }
        let (parent_path, name) = match entry.path.rsplit_once('/') {
            Some(("", n)) => ("/", n),
            Some((p, n)) => (p, n),
            None => return Err(Errno::EINVAL),
        };
        let parent_h = handles.get(parent_path).cloned().ok_or(Errno::ENOENT)?;
        match &entry.node {
            Node::Directory => {
                let created = match fs.mkdir(&root_cred, &parent_h, name, entry.mode).await {
                    Ok(e) => e,
                    Err(Errno::EEXIST) => fs.lookup(&root_cred, &parent_h, name).await?,
                    Err(e) => return Err(e),
                };
                fs.setattr(
                    &root_cred,
                    &created.handle,
                    &SetAttr {
                        mode: Some(entry.mode),
                        uid: Some(entry.uid),
                        gid: Some(entry.gid),
                        ..SetAttr::default()
                    },
                )
                .await?;
                handles.insert(entry.path.clone(), created.handle);
            }
            Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } => {
                let data =
                    read_verified_image_file(&blobs, sha384, *size, *chunk_size, chunks).await?;
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                let (created, open) = fs
                    .create(&root_cred, &parent_h, name, entry.mode, &opts)
                    .await?;
                let mut off = 0u64;
                while (off as usize) < data.len() {
                    let w = fs
                        .write_at(&open, &data[off as usize..], WriteAt::Offset(off))
                        .await?;
                    if w.len == 0 {
                        let _ = fs.release(&open).await;
                        return Err(Errno::EIO);
                    }
                    off += w.len as u64;
                }
                fs.release(&open).await?;
                fs.setattr(
                    &root_cred,
                    &created.handle,
                    &SetAttr {
                        mode: Some(entry.mode),
                        uid: Some(entry.uid),
                        gid: Some(entry.gid),
                        ..SetAttr::default()
                    },
                )
                .await?;
                handles.insert(entry.path.clone(), created.handle);
            }
            Node::Symlink { target } => {
                let created = fs.symlink(&root_cred, &parent_h, name, target).await?;
                handles.insert(entry.path.clone(), created.handle);
            }
        }
    }
    // Ensure core Stage 2 mountpoint directories exist on volatile tmpfs BEFORE any `ro` mount.
    let root_h = fs.root();
    for (dir_path, mode) in [
        ("/.extra", 0o755u16),
        ("/.extra/sysext", 0o755u16),
        ("/.extra/confext", 0o755u16),
        ("/boot", 0o755u16),
        ("/dev", 0o755u16),
        ("/etc", 0o755u16),
        ("/etc/os", 0o755u16),
        ("/etc/os/homed-keys", 0o755u16),
        ("/etc/cryptsetup-keys.d", 0o700u16),
        ("/home", 0o755u16),
        ("/mnt", 0o755u16),
        ("/mnt/local", 0o755u16),
        ("/mnt/public", 0o755u16),
        ("/mnt/shared", 0o755u16),
        ("/mnt/sysroots", 0o755u16),
        ("/opt", 0o755u16),
        ("/opt/private", 0o755u16),
        ("/proc", 0o555u16),
        ("/root", 0o700u16),
        ("/run", 0o755u16),
        ("/sys", 0o555u16),
        ("/tmp", 0o1777u16),
        ("/usr", 0o755u16),
        ("/usr/lib", 0o755u16),
        ("/var", 0o755u16),
        ("/var/lib", 0o755u16),
        ("/var/lib/extensions", 0o755u16),
        ("/var/lib/confexts", 0o755u16),
        ("/var/lib/os", 0o755u16),
        ("/var/lib/os/services", 0o755u16),
    ] {
        let mut cur = root_h.clone();
        let segs: Vec<&str> = dir_path.split('/').filter(|s| !s.is_empty()).collect();
        for (idx, seg) in segs.iter().enumerate() {
            let is_last = idx + 1 == segs.len();
            let seg_mode = if is_last { mode } else { 0o755u16 };
            match fs.lookup(&root_cred, &cur, seg).await {
                Ok(e) => cur = e.handle,
                Err(Errno::ENOENT) => {
                    let created = fs.mkdir(&root_cred, &cur, seg, seg_mode).await?;
                    let _ = fs
                        .setattr(
                            &root_cred,
                            &created.handle,
                            &SetAttr {
                                mode: Some(seg_mode),
                                ..SetAttr::default()
                            },
                        )
                        .await;
                    cur = created.handle;
                }
                Err(e) => return Err(e),
            }
        }
    }
    // Seed unified `/etc/os-release` & `/usr/lib/os-release` if absent in root_template.
    for (dir_parts, file_name) in [
        (&["etc"][..], "os-release"),
        (&["usr", "lib"][..], "os-release"),
    ] {
        let mut cur = root_h.clone();
        let mut ok = true;
        for seg in dir_parts {
            match fs.lookup(&root_cred, &cur, seg).await {
                Ok(e) => cur = e.handle,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok
            && matches!(
                fs.lookup(&root_cred, &cur, file_name).await,
                Err(Errno::ENOENT)
            )
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            let (_created, open) = fs.create(&root_cred, &cur, file_name, 0o644, &opts).await?;
            let _ = fs
                .write_at(
                    &open,
                    crate::local_accounts::UNIFIED_OS_RELEASE.as_bytes(),
                    WriteAt::Offset(0),
                )
                .await?;
            fs.release(&open).await?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct Stage1BootAttempt {
    sysroot: Option<vfs::MountId>,
    /// R7-H10 (#134): Exact `MountId`s allocated by this `Stage1BootAttempt` (`self.sysroot` plus
    /// every Stage-1 submount created beneath it) so unblocked cleanup uses
    /// `detach_subtree_if_owned` and refuses (`EBUSY`) to detach unrelated foreign child mounts.
    owned_mount_ids: std::collections::BTreeSet<vfs::MountId>,
    /// R6-H11 / R7-H9 / R7-H10 (#134): When bind rollback, carrier restoration, or owned-subtree
    /// verification encounters an un-unwound boot mount, foreign descendant, or preserved carrier
    /// under `/sysroot`, refuse to detach `/sysroot` AND retain all backing handles open.
    preserve_sysroot_on_cleanup: bool,
    crypt_mappers: Vec<String>,
    dm_root: Option<Rc<crate::linux_boot::DmBootRoot>>,
    root: Option<Rc<CowFs<JsCowfsStore, JsCowfsStore>>>,
    root_dirty: Option<DirtyFlushGuard>,
    dps: Vec<Rc<CowFs<JsCowfsStore, JsCowfsStore>>>,
    dps_dirty: Vec<DirtyFlushGuard>,
    esp: Option<crate::linux_boot::OpenedEsp<JsCowfsStore, JsCowfsStore>>,
    esp_dirty: Option<DirtyFlushGuard>,
    cloud_esp: Option<vfs::MountedFs>,
    policy_locked: bool,
}

/// R7-H9 (#134): Shared helper that either retains a still-mounted `CowFs` backing handle +
/// `active_volumes`/`vd0` slot intact when `/sysroot` was preserved (`EBUSY`), or cleanly detaches
/// `vd0` and calls `close_clean()` once `/sysroot` is detached.
async fn finalize_root_cowfs_on_cleanup<
    H: cowtree::HeadStore + 'static,
    P: cowtree::PackStore + 'static,
>(
    preserve_backing: bool,
    fs: Rc<CowFs<H, P>>,
    active_volumes: &mut std::collections::HashMap<String, Rc<CowFs<H, P>>>,
    devices: &vfs::vblk::VblkRegistry,
) -> std::result::Result<Option<Rc<CowFs<H, P>>>, (Errno, Rc<CowFs<H, P>>)> {
    if preserve_backing {
        return Ok(Some(fs));
    }
    if active_volumes.remove(&fs.current_head().volume.0).is_some() {
        let _ = devices.detach("vd0");
    }
    match fs.close_clean().await {
        Ok(()) => Ok(None),
        Err(e) => Err((e, fs)),
    }
}

impl Stage1BootAttempt {
    async fn prepare_dm_root(
        &mut self,
        kernel: &Kernel,
        policy: &abi::boot::LockedBootPolicy,
        volume_uuid: Option<&str>,
        pin: Option<cowtree::CasDigest>,
    ) -> Result<
        (
            Rc<dyn Filesystem>,
            String,
            crate::boot_stage::MountedRootInfo,
            Option<cowfs::FsckReport>,
        ),
        Error,
    > {
        let (dm, ctx, vfs) = {
            let rt = kernel.vfs_rt.borrow();
            (rt.dm_reg.clone(), rt.cowfs_ctx.clone(), rt.vfs.clone())
        };
        if ctx.borrow().dm_root.is_some() {
            return Err(Errno::EBUSY.into());
        }
        let (root, report) = crate::linux_boot::open_stage1_dm_root(
            &dm,
            policy,
            volume_uuid,
            pin,
            Rc::new(crate::cowfs_bridge::now_timespec),
        )
        .await?;
        let root = Rc::new(root);
        let source = format!("/dev/mapper/{}", root.name);
        let info = crate::boot_stage::MountedRootInfo {
            fstype: "cowfs".into(),
            volume_uuid: root.fs.volume_id().0.clone(),
            forked_from: None,
            base_epoch: root.fs.current_head().epoch,
            ephemeral_if_unmodified: false,
            first_boot_seeded: false,
            writer_mode: crate::boot_stage::BootWriterMode::Exclusive,
            mounted_at: crate::now_secs(),
        };
        self.dm_root = Some(Rc::clone(&root));
        ctx.borrow_mut().dm_root = Some(Rc::clone(&root));
        if let Some(ref rep) = report
            && let Ok(bytes) = serde_json::to_vec_pretty(rep)
        {
            let _ =
                write_file_vfs(&vfs, crate::boot_stage::COWFSCK_REPORT_PATH, &bytes, 0o444).await;
        }
        Ok((
            Rc::clone(&root.fs) as Rc<dyn Filesystem>,
            source,
            info,
            report,
        ))
    }

    fn record_sysroot(&mut self, id: vfs::MountId) {
        self.sysroot = Some(id);
        self.owned_mount_ids.insert(id);
    }

    fn record_mount(&mut self, id: vfs::MountId) {
        self.owned_mount_ids.insert(id);
    }

    fn clear_sysroot_handoff(&mut self) {
        self.sysroot = None;
        self.owned_mount_ids.clear();
    }

    fn detach_sysroot_on_cleanup(
        &mut self,
        ns: &Rc<RefCell<vfs::MountNamespace>>,
    ) -> vfs::Result<()> {
        if let Some(id) = self.sysroot {
            if self.preserve_sysroot_on_cleanup {
                // R6-H11 (#134): Preserve the contaminated `/sysroot` subtree so foreign
                // overmounts / descendants and un-restored carriers are NOT detached.
                return Err(Errno::EBUSY);
            }
            // R7-H10 (#134): Detach ONLY when `id` and every descendant belong to this attempt's
            // recorded `owned_mount_ids`. If any foreign child mount sits beneath `/sysroot`,
            // fail closed with `EBUSY` and preserve both `/sysroot` and its backing handles.
            let mut owned = self.owned_mount_ids.clone();
            owned.insert(id);
            let detach_res = ns.borrow_mut().detach_subtree_if_owned(id, &owned);
            match detach_res {
                Ok(_detached) => {}
                Err(Errno::EBUSY) => {
                    self.preserve_sysroot_on_cleanup = true;
                    return Err(Errno::EBUSY);
                }
                Err(e) => {
                    if ns.borrow().contains_mount(id) {
                        self.preserve_sysroot_on_cleanup = true;
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    async fn cleanup(mut self, kernel: &Kernel) -> vfs::Result<()> {
        let mut result = if self.sysroot.is_some() {
            let ns = kernel.vfs_rt.borrow().vfs.system_namespace();
            self.detach_sysroot_on_cleanup(&ns)
        } else {
            Ok(())
        };
        let preserve_backing = self.preserve_sysroot_on_cleanup;
        if preserve_backing {
            // R7-H9 (#134): `/sysroot` remained attached (`EBUSY`); do NOT detach `vd0`, drop
            // `active_volumes`, remove crypt mappers, or call `close_clean()` / `close_mounts()`
            // on still-mounted backing handles (which would leave live mounts returning `EBADF`).
            // Transfer any owned handles & dirty guards into `VfsRuntime` recovery state instead.
            let mut rt = kernel.vfs_rt.borrow_mut();
            if let Some(fs) = self.root {
                rt.root_cowfs = Some(fs);
                rt.root_dirty_guard = self.root_dirty;
            }
            if !self.dps.is_empty() {
                rt.dps_cowfs.extend(self.dps);
                rt.dps_dirty_guards.extend(self.dps_dirty);
            }
            if let Some(esp) = self.esp {
                rt.esp_cowfs = Some(esp.fs);
                rt.esp_dirty_guard = self.esp_dirty;
            }
            // Keep `cloud_esp`'s underlying remote mount open in `cowfs_ctx` (do not call
            // `remote_volume_bridge::close_mounts`).
            drop(self.cloud_esp);
            rt.last_shutdown = Some(json!({"clean":false,"errno":Errno::EBUSY}));
        } else {
            if let Some(root) = self.dm_root.take() {
                let ctx = kernel.vfs_rt.borrow().cowfs_ctx.clone();
                match root.fs.close_clean().await {
                    Ok(()) => {
                        ctx.borrow_mut().dm_root = None;
                    }
                    Err(e) => {
                        kernel.vfs_rt.borrow_mut().last_shutdown =
                            Some(json!({"clean":false,"errno":e}));
                        result = result.and(Err(e));
                    }
                }
            }
            if !self.crypt_mappers.is_empty() {
                let dm_reg = kernel.vfs_rt.borrow().dm_reg.clone();
                let root_cred = Cred::root();
                for name in self.crypt_mappers.into_iter().rev() {
                    if let Err(e) = dm_reg.remove_mapping(&root_cred, &name).await
                        && e != Errno::ENOENT
                    {
                        result = result.and(Err(e));
                    }
                }
            }
            drop(self.dps_dirty);
            for dps_fs in self.dps.into_iter().rev() {
                if let Err(e) = dps_fs.close_clean().await {
                    let mut rt = kernel.vfs_rt.borrow_mut();
                    rt.dps_cowfs.push(dps_fs);
                    rt.last_shutdown = Some(json!({"clean":false,"errno":e}));
                    result = result.and(Err(e));
                }
            }
            if let Some(fs) = self.root {
                let (ctx, devices) = {
                    let rt = kernel.vfs_rt.borrow();
                    (rt.cowfs_ctx.clone(), rt.vblk.clone())
                };
                let mut active = std::mem::take(&mut ctx.borrow_mut().active_volumes);
                let close_res =
                    finalize_root_cowfs_on_cleanup(false, fs, &mut active, &devices).await;
                ctx.borrow_mut().active_volumes.extend(active);
                if let Err((e, fs)) = close_res {
                    let mut rt = kernel.vfs_rt.borrow_mut();
                    rt.root_cowfs = Some(fs);
                    rt.root_dirty_guard = self.root_dirty;
                    rt.last_shutdown = Some(json!({"clean":false,"errno":e}));
                    result = result.and(Err(e));
                }
            }
            if let Some(esp) = self.esp
                && let Err(e) = esp.fs.close_clean().await
            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.esp_cowfs = Some(esp.fs);
                rt.esp_dirty_guard = self.esp_dirty;
                rt.last_shutdown = Some(json!({"clean":false,"errno":e}));
                result = result.and(Err(e));
            }
            if let Some(cloud_esp) = self.cloud_esp {
                drop(cloud_esp);
                let ctx = kernel.vfs_rt.borrow().cowfs_ctx.clone();
                if let Err(e) = crate::remote_volume_bridge::close_mounts(&ctx, false).await {
                    result = result.and(Err(e));
                }
            }
        }
        if self.policy_locked {
            let vfs = {
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.boot_policy.reset_for_reboot();
                rt.ext_state = Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new()));
                rt.homed_state =
                    Rc::new(RefCell::new(crate::homed_bridge::HomedManagerState::new()));
                rt.vfs.clone()
            };
            let _ = vfs
                .unlinkat(INIT, StartAnchor::Root, abi::boot::BOOT_POLICY_PATH, false)
                .await;
        }
        result
    }
}

/// Populate Stage 1 `tmpfs` `/` from a verified `Kind::Initramfs` image and mount Stage 1 `/usr`
/// (`ro,nodev`), shared by standalone console boot and signed Release v2 desktop Stage 1 boot
/// (`WEB-R3-P1-02`).
async fn populate_stage1_initramfs_on_vfs(
    vfs: &Vfs,
    initramfs: &Image,
    now: abi::fs::Timespec,
    drop_desktop_carriers: bool,
) -> Result<usize, Error> {
    let sys_ns = vfs.system_namespace();
    let mut root_cred = Cred::root();
    root_cred.umask = 0;

    let drops: &[&str] = if drop_desktop_carriers {
        &[
            "/usr",
            "/tmp",
            "/mnt/local",
            "/mnt/public",
            "/mnt/shared",
            "/opt/private",
        ]
    } else {
        &["/usr", "/tmp", "/mnt/public"]
    };
    for stage1_drop in drops {
        let _ = vfs
            .umount2(INIT, stage1_drop, umount_flags::MNT_DETACH)
            .await;
    }
    let stage1_usr_entries = crate::release_v2::image_to_vfs_entries(initramfs);
    let stage1_usr_fs = ImageFs::new(
        FsId("image:stage1-usr".to_string()),
        true,
        now,
        stage1_usr_entries,
        VerifiedAssetBlobStore,
    )
    .map_err(Error::from)?;
    if let Some(subroot) = stage1_usr_fs
        .handle_at("/usr")
        .map(|h| (h, "/usr".to_string()))
    {
        let usr_backing = Rc::new(
            MountBacking::new(Rc::new(stage1_usr_fs), FsType::Image).with_ceilings(true, false),
        );
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            usr_backing,
            Some(subroot),
            "initramfs-usr",
            "/usr",
            MountFlags {
                rdonly: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
            None,
        )
        .await
        .map_err(Error::from)?;
    }
    // Remove pre-seeded merged-`/usr` symlinks on Stage 1 `tmpfs` so `Kind::Initramfs`
    // directories like `/bin` populate cleanly without hitting `ENOTDIR`.
    for link in ["/bin", "/sbin", "/lib", "/lib64"] {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, link, false).await;
    }
    let mut stage1_entry_count = 0usize;
    for entry in &initramfs.entries {
        if entry.path == "/" || entry.path.starts_with("/usr/") {
            continue;
        }
        stage1_entry_count += 1;
        match &entry.node {
            Node::Directory => {
                let _ = ensure_dir_vfs(vfs, &entry.path, entry.mode).await;
            }
            Node::File {
                sha384,
                size,
                chunk_size,
                chunks,
            } => {
                let data = read_verified_image_file(
                    &VerifiedAssetBlobStore,
                    sha384,
                    *size,
                    *chunk_size,
                    chunks,
                )
                .await
                .map_err(Error::from)?;
                write_file_vfs(vfs, &entry.path, &data, entry.mode)
                    .await
                    .map_err(Error::from)?;
            }
            Node::Symlink { target } => {
                let _ = vfs
                    .unlinkat(INIT, StartAnchor::Root, &entry.path, false)
                    .await;
                let _ = vfs
                    .symlinkat(INIT, target, StartAnchor::Root, &entry.path)
                    .await;
            }
        }
    }
    Ok(stage1_entry_count.max(1))
}

async fn write_file_vfs(vfs: &Vfs, path: &str, data: &[u8], mode: u16) -> vfs::Result<()> {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        ensure_dir_vfs(vfs, parent, 0o755).await?;
    }
    let _ = vfs.unlinkat(INIT, StartAnchor::Root, path, false).await;
    let (file, _) = vfs
        .open_file(
            INIT,
            StartAnchor::Root,
            path,
            abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
            mode,
        )
        .await?;
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + 256 * 1024).min(data.len());
        match file.write_at(&data[off..end], off as u64).await {
            Ok(w) if w > 0 => off += w,
            Ok(_) => {
                let _ = file.close().await;
                return Err(Errno::EIO);
            }
            Err(e) => {
                let _ = file.close().await;
                return Err(e);
            }
        }
    }
    let _ = file.close().await;
    let _ = vfs
        .setattrat(
            INIT,
            StartAnchor::Root,
            path,
            &SetAttr {
                mode: Some(mode),
                ..SetAttr::default()
            },
            false,
        )
        .await;
    Ok(())
}

fn unlink_oldroot_bounded<'a>(
    vfs: &'a Vfs,
    dir_fd: u32,
    oldroot_dev: u64,
    reclaimed: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
    Box::pin(async move {
        let mut names = Vec::new();
        let mut cookie = 0u64;
        loop {
            let Ok(page) = vfs
                .read_dir_page(INIT, StartAnchor::DirFd(dir_fd), ".", cookie, 256)
                .await
            else {
                break;
            };
            for e in page.entries {
                if e.name != "." && e.name != ".." {
                    names.push(e.name);
                }
            }
            match page.next_cookie {
                Some(next) if next != cookie => cookie = next,
                _ => break,
            }
        }
        for name in names {
            let Ok(st) = vfs
                .statat(INIT, StartAnchor::DirFd(dir_fd), &name, false)
                .await
            else {
                continue;
            };
            if st.dev != oldroot_dev {
                continue;
            }
            if st.kind() == S_IFDIR {
                if let Ok(child_fd) = vfs
                    .openat(
                        INIT,
                        StartAnchor::DirFd(dir_fd),
                        &name,
                        abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                {
                    if vfs
                        .fstat(INIT, child_fd)
                        .await
                        .is_ok_and(|fst| fst.dev == oldroot_dev)
                    {
                        unlink_oldroot_bounded(vfs, child_fd, oldroot_dev, reclaimed).await;
                    }
                    let _ = vfs.close(INIT, child_fd).await;
                }
                if vfs
                    .unlinkat(INIT, StartAnchor::DirFd(dir_fd), &name, true)
                    .await
                    .is_ok()
                {
                    *reclaimed += 1;
                }
            } else if vfs
                .unlinkat(INIT, StartAnchor::DirFd(dir_fd), &name, false)
                .await
                .is_ok()
            {
                *reclaimed += 1;
            }
        }
    })
}

fn extract_service_digests_from_image(img: &Image) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for entry in &img.entries {
        if let Some((canonical_path, _)) = crate::canonical_verified_service_path(&entry.path)
            && let Node::File { sha384, .. } = &entry.node
        {
            out.insert(canonical_path.to_string(), sha384.clone());
        }
    }
    out
}

fn extract_service_digests_from_composition(json_text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return out;
    };
    let entries_val = val.get("entries").unwrap_or(&val);
    let record = |out: &mut HashMap<String, String>, entry: &Value| {
        let Some(path) = entry.get("path").and_then(|v| v.as_str()) else {
            return;
        };
        let Some((canonical_path, _)) = crate::canonical_verified_service_path(path) else {
            return;
        };
        let sha = entry.get("sha384").and_then(|v| v.as_str()).or_else(|| {
            entry
                .get("node")
                .and_then(|n| n.get("sha384"))
                .and_then(|v| v.as_str())
        });
        if let Some(s) = sha {
            out.insert(canonical_path.to_string(), s.to_string());
        }
    };
    if let Some(map) = entries_val.as_object() {
        for entry in map.values() {
            record(&mut out, entry);
        }
    } else if let Some(arr) = entries_val.as_array() {
        for entry in arr {
            record(&mut out, entry);
        }
    }
    out
}

fn default_asset_sizes() -> BuildAssetSizes {
    BuildAssetSizes {
        coreutils: 64 * 1024,
        utilities: 64 * 1024,
        dash: 64 * 1024,
        supervise: 64 * 1024,
        init: 64 * 1024,
        mountd: 64 * 1024,
        exportd: 64 * 1024,
        kubelet: 64 * 1024,
        netd: 64 * 1024,
    }
}
