//! Standard runnable OCI Image tar/tar+gzip layer importer and reproducible exporter
//! (`docs/architecture/contract.md` §2.15; #81).
//!
//! - **Importer (`import_oci_tar_layers`):** Bounded streaming `flate2::read::MultiGzDecoder` +
//!   `tar::Archive` with strict `BudgetReader` (defeating gzip bombs & entry floods), uncompressed
//!   `DiffID` verification, OCI `.wh.<name>` and `.wh..wh..opq` whiteouts (both tar orderings!),
//!   regular-file hard links, `SymlinkPolicy::StrictConfined` + post-import multi-hop symlink chain
//!   verifier (`MAXSYMLINKS = 40`), `os_image` non-elevating `SetuidPolicy::Reject` default, and
//!   rejection of device/FIFO nodes (`EPERM`).
//! - **Exporter (`export_cowfs_oci_tar_layer`):** Canonical lexicographic tree walk emitting
//!   deterministic POSIX tar / tar+gzip layers while simultaneously hashing uncompressed `DiffID`
//!   and compressed blob digest, plus OCI Image Config & Manifest builders and direct push.

use crate::fs::{CowFs, CowFsConfig, CowFsOpenMode};
use crate::oci_client::{OciClient, OciTransport};
use abi::Errno;
use abi::fs::{FileType, Handle, OpenOptions, SetAttr, Timespec, WriteAt, check_component};
use abi::registry::CowfsOciPushResp;
use os_oci::{
    OCI_IMAGE_CONFIG_MEDIA_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE, OCI_LAYER_TAR_GZIP_MEDIA_TYPE,
    OCI_LAYER_TAR_MEDIA_TYPE, OciDescriptor, OciImageConfig, OciImageManifest, OciRootFs,
    OciRuntimeConfig, parse_sha256_digest,
};
use cowtree::{HeadStore, OciSha256, PackStore, VolumeId, WriterMode, digest_to_hex, oci_sha256};
use flate2::read::MultiGzDecoder;
use flate2::{Compression, GzBuilder};
use sha2::{Digest as _, Sha256};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Cursor, Read, Write};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use vfs::{Cred, Filesystem, Result};

/// Symlink confinement policy for OCI tar layer import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymlinkPolicy {
    /// Reject absolute symlink targets (`/etc/shadow`), backslashes, `//` host/UNC prefixes,
    /// scheme/drive colons, and any relative `..` escape above the image root.
    StrictConfined,
    /// Permit clean root-confined absolute symlinks without `..`, `//`, or `\`, still rejecting
    /// escapes, host prefixes, and multi-hop escapes/loops.
    RootedAbsolute,
}

/// Setuid/setgid policy for OCI tar layer import (matches `os_image::Image::validate_shallow`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetuidPolicy {
    /// Reject any tar entry with `S_ISUID | S_ISGID` (`mode & 0o6000 != 0`) with `Errno::EPERM`.
    Reject,
    /// Strip `S_ISUID | S_ISGID` down to `mode & 0o1777`.
    Strip,
}

/// Bounded streaming safety limits for [`import_oci_tar_layers`].
#[derive(Clone, Debug)]
pub struct OciTarImportOptions {
    pub max_layer_uncompressed_bytes: u64,
    pub max_total_uncompressed_bytes: u64,
    pub max_entries: usize,
    /// Maximum number of distinct inodes allocated across all layers (including implicit parent
    /// directories, explicit directories, regular files, and symlinks; hard links do not allocate
    /// a new inode). Defends against deep implicit-directory / inode-exhaustion zip bombs.
    pub max_inodes: usize,
    pub max_file_bytes: u64,
    pub max_path_bytes: usize,
    pub max_component_bytes: usize,
    pub symlink_policy: SymlinkPolicy,
    pub setuid_policy: SetuidPolicy,
    /// Optional expected staged cowtree Merkle root SHA-384 (`#134` R6-H16). Verified strictly
    /// before promoting or committing to the target volume (`Errno::ESTALE` on mismatch, leaving
    /// the target volume completely untouched).
    pub expected_root_digest: Option<cowtree::Digest>,
    /// Optional fixed UNIX epoch timestamp (seconds, `nsec = 0`) applied to fresh volume
    /// formatting and staging inode timestamps so repeating an import of the same archive +
    /// target volume yields an identical `root_sha384` (`#134` R6-H16).
    pub stage_timestamp_secs: Option<u64>,
    /// When `true`, stage and verify (including `expected_root_digest`), delete the temporary
    /// staging volume, and return the computed `root` without creating, promoting, or committing
    /// the target volume (`#134` R6-H16).
    pub dry_run: bool,
}

impl Default for OciTarImportOptions {
    fn default() -> Self {
        Self {
            max_layer_uncompressed_bytes: 256 * 1024 * 1024,
            max_total_uncompressed_bytes: 512 * 1024 * 1024,
            max_entries: 65_536,
            max_inodes: 65_536,
            max_file_bytes: 128 * 1024 * 1024,
            max_path_bytes: abi::PATH_MAX,
            max_component_bytes: abi::NAME_MAX,
            symlink_policy: SymlinkPolicy::StrictConfined,
            setuid_policy: SetuidPolicy::Reject,
            expected_root_digest: None,
            stage_timestamp_secs: None,
            dry_run: false,
        }
    }
}

/// Input specification for one OCI tar / tar+gzip layer.
#[derive(Clone, Copy, Debug)]
pub struct OciTarLayerInput<'a> {
    pub bytes: &'a [u8],
    pub expected_diff_id: Option<&'a str>,
}

/// Summary returned by [`import_oci_tar_layers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciImportReport {
    pub volume: String,
    pub root: String,
    pub epoch: u64,
    pub snapshot: Option<String>,
    pub diff_ids: Vec<String>,
    pub entries_imported: u64,
    pub uncompressed_bytes: u64,
}

/// Options for [`export_cowfs_oci_tar_layer`].
#[derive(Clone, Copy, Debug)]
pub struct OciTarExportOptions {
    pub compress: bool,
    pub reproducible: bool,
    pub max_file_bytes: u64,
}

impl Default for OciTarExportOptions {
    fn default() -> Self {
        Self {
            compress: true,
            reproducible: true,
            max_file_bytes: 128 * 1024 * 1024,
        }
    }
}

/// Streaming export metadata returned by [`export_cowfs_oci_tar_layer_to_writer`] without
/// buffering the entire exported layer in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciExportedLayerMeta {
    pub media_type: String,
    pub diff_id: String,
    pub blob_digest: String,
    pub blob_size: u64,
    pub uncompressed_size: u64,
    pub entries_exported: u64,
}

/// Result of [`export_cowfs_oci_tar_layer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciExportedLayer {
    pub bytes: Vec<u8>,
    pub media_type: String,
    pub diff_id: String,
    pub blob_digest: String,
    pub blob_size: u64,
    pub uncompressed_size: u64,
    pub entries_exported: u64,
}

/// Strict decompressed byte-budgeting reader that simultaneously hashes uncompressed bytes for
/// OCI `DiffID` verification and immediately aborts gzip bombs with `budget_exceeded`.
struct BudgetReader<R: Read> {
    inner: R,
    layer_read: u64,
    layer_limit: u64,
    total_remaining: u64,
    hasher: Sha256,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> BudgetReader<R> {
    fn new(inner: R, layer_limit: u64, total_remaining: u64, exceeded: Rc<Cell<bool>>) -> Self {
        Self {
            inner,
            layer_read: 0,
            layer_limit,
            total_remaining,
            hasher: Sha256::new(),
            exceeded,
        }
    }

    fn drain_and_finish(mut self) -> Result<(String, u64)> {
        let mut scratch = vec![0u8; 16 * 1024];
        loop {
            match self.read(&mut scratch) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) if self.exceeded.get() => return Err(Errno::EFBIG),
                Err(_) => return Err(Errno::EIO),
            }
        }
        let digest = OciSha256(self.hasher.finalize().into());
        Ok((digest.to_prefixed(), self.layer_read))
    }
}

impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_allowed = self
            .layer_limit
            .saturating_sub(self.layer_read)
            .min(self.total_remaining);
        // Probe up to max_allowed + 1 so exceeding the budget by even 1 byte trips EFBIG!
        let probe_cap = max_allowed.saturating_add(1).min(buf.len() as u64) as usize;
        if probe_cap == 0 {
            self.exceeded.set(true);
            return Err(io::Error::other("budget_exceeded"));
        }
        let n = self.inner.read(&mut buf[..probe_cap])?;
        if n == 0 {
            return Ok(0);
        }
        let n64 = n as u64;
        if n64 > max_allowed {
            self.exceeded.set(true);
            return Err(io::Error::other("budget_exceeded"));
        }
        self.layer_read += n64;
        self.total_remaining -= n64;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

/// Normalize a tar entry path into validated relative path components (empty vec means root `.`).
fn normalize_tar_path(
    raw: &[u8],
    max_path_bytes: usize,
    max_component_bytes: usize,
) -> Result<Vec<String>> {
    if raw.is_empty() || raw.len() > max_path_bytes || raw.contains(&0) {
        return Err(Errno::EINVAL);
    }
    let s = std::str::from_utf8(raw).map_err(|_| Errno::EINVAL)?;
    if s.contains('\\') || s.starts_with("//") {
        return Err(Errno::EACCES);
    }
    let trimmed = s.trim_end_matches('/');
    let mut comps = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(Errno::EACCES);
        }
        if part.len() > max_component_bytes {
            return Err(Errno::ENAMETOOLONG);
        }
        check_component(part)?;
        comps.push(part.to_string());
    }
    Ok(comps)
}

/// Validate a symlink target at extraction time against `policy` and `parent_depth`.
fn validate_symlink_target(
    target: &str,
    parent_depth: usize,
    policy: SymlinkPolicy,
    max_path_bytes: usize,
) -> Result<()> {
    if target.is_empty() || target.len() > max_path_bytes || target.contains('\0') {
        return Err(Errno::EINVAL);
    }
    if target.contains('\\') || target.starts_with("//") || target.contains("//") {
        return Err(Errno::EACCES);
    }
    // Reject drive/scheme prefixes like `C:...` or `http:...` in the first segment.
    let first_seg = target.split('/').next().unwrap_or("");
    if first_seg.contains(':') {
        return Err(Errno::EACCES);
    }
    if let Some(stripped) = target.strip_prefix('/') {
        match policy {
            SymlinkPolicy::StrictConfined => return Err(Errno::EACCES),
            SymlinkPolicy::RootedAbsolute => {
                // Absolute path within root must not contain `..` components.
                for comp in stripped.split('/') {
                    if comp == ".." {
                        return Err(Errno::EACCES);
                    }
                }
                return Ok(());
            }
        }
    }
    let mut depth = parent_depth as isize;
    for comp in target.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(Errno::EACCES);
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

fn root_cred_zero_umask() -> Cred {
    let mut cred = Cred::root();
    cred.umask = 0;
    cred
}

fn rm_rf<'a, H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &'a CowFs<H, P>,
    cred: &'a Cred,
    parent: Handle,
    name: String,
) -> vfs::BoxFuture<'a, ()> {
    Box::pin(async move {
        let entry = match fs.lookup(cred, &parent, &name).await {
            Ok(e) => e,
            Err(Errno::ENOENT) => return Ok(()),
            Err(e) => return Err(e),
        };
        if entry.metadata.file_type == FileType::Dir {
            let children = fs.read_dir(cred, &entry.handle).await?;
            for child in children {
                if child.name == "." || child.name == ".." {
                    continue;
                }
                rm_rf(fs, cred, entry.handle.clone(), child.name).await?;
            }
            fs.rmdir(cred, &parent, &name).await
        } else {
            fs.unlink(cred, &parent, &name).await
        }
    })
}

fn rm_rf_lower_only<'a, H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &'a CowFs<H, P>,
    cred: &'a Cred,
    dir: Handle,
    dir_prefix: String,
    created_in_layer: &'a HashSet<String>,
) -> vfs::BoxFuture<'a, ()> {
    Box::pin(async move {
        let existing = fs.read_dir(cred, &dir).await?;
        for child in existing {
            if child.name == "." || child.name == ".." {
                continue;
            }
            let child_path = format!("{dir_prefix}/{}", child.name);
            let descendant_prefix = format!("{child_path}/");
            let has_descendant = created_in_layer
                .iter()
                .any(|p| p.starts_with(&descendant_prefix));
            let created_here = created_in_layer.contains(&child_path);
            if created_here && !has_descendant {
                // Non-directory (or newly-created dir with no lower-layer contents): keep intact.
                let entry = fs.lookup(cred, &dir, &child.name).await?;
                if entry.metadata.file_type == FileType::Dir {
                    // Even if the dir entry itself was re-emitted in this layer, remove any
                    // lower-layer children inside it that were not created in this layer!
                    rm_rf_lower_only(fs, cred, entry.handle, child_path, created_in_layer).await?;
                }
                continue;
            }
            if has_descendant {
                let entry = fs.lookup(cred, &dir, &child.name).await?;
                if entry.metadata.file_type == FileType::Dir {
                    rm_rf_lower_only(fs, cred, entry.handle, child_path, created_in_layer).await?;
                    continue;
                }
            }
            rm_rf(fs, cred, dir.clone(), child.name).await?;
        }
        Ok(())
    })
}

fn charge_inode(inodes_created: &mut usize, max_inodes: usize) -> Result<()> {
    let next = inodes_created.checked_add(1).ok_or(Errno::EFBIG)?;
    if next > max_inodes {
        return Err(Errno::EFBIG);
    }
    *inodes_created = next;
    Ok(())
}

async fn ensure_parent_dir<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    cred: &Cred,
    comps: &[String],
    created_in_layer: &mut HashSet<String>,
    inodes_created: &mut usize,
    max_inodes: usize,
) -> Result<Handle> {
    let mut cur = fs.root();
    let mut path_acc = String::new();
    for comp in comps {
        path_acc.push('/');
        path_acc.push_str(comp);
        match fs.lookup(cred, &cur, comp).await {
            Ok(entry) => {
                if entry.metadata.file_type == FileType::Symlink {
                    // Never traverse a symlink parent during tar extraction!
                    return Err(Errno::EACCES);
                }
                if entry.metadata.file_type != FileType::Dir {
                    return Err(Errno::ENOTDIR);
                }
                cur = entry.handle;
            }
            Err(Errno::ENOENT) => {
                charge_inode(inodes_created, max_inodes)?;
                let created = fs.mkdir(cred, &cur, comp, 0o755).await?;
                created_in_layer.insert(path_acc.clone());
                cur = created.handle;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(cur)
}

async fn lookup_exact_no_follow<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    cred: &Cred,
    comps: &[String],
) -> Result<abi::fs::Entry> {
    let mut cur = fs.root();
    let mut last_entry = None;
    for (idx, comp) in comps.iter().enumerate() {
        let entry = fs.lookup(cred, &cur, comp).await?;
        if idx + 1 < comps.len() && entry.metadata.file_type != FileType::Dir {
            return Err(if entry.metadata.file_type == FileType::Symlink {
                Errno::EACCES
            } else {
                Errno::ENOTDIR
            });
        }
        cur = entry.handle.clone();
        last_entry = Some(entry);
    }
    last_entry.ok_or(Errno::ENOENT)
}

fn verify_symlinks_in_tree<'a, H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &'a CowFs<H, P>,
    cred: &'a Cred,
    dir: Handle,
    dir_comps: Vec<String>,
    policy: SymlinkPolicy,
    max_path_bytes: usize,
) -> vfs::BoxFuture<'a, ()> {
    Box::pin(async move {
        let entries = fs.read_dir(cred, &dir).await?;
        for de in entries {
            if de.name == "." || de.name == ".." {
                continue;
            }
            let entry = fs.lookup(cred, &dir, &de.name).await?;
            let mut child_comps = dir_comps.clone();
            child_comps.push(de.name);
            match entry.metadata.file_type {
                FileType::Dir => {
                    verify_symlinks_in_tree(
                        fs,
                        cred,
                        entry.handle,
                        child_comps,
                        policy,
                        max_path_bytes,
                    )
                    .await?;
                }
                FileType::Symlink => {
                    let target = fs.read_link(cred, &entry.handle).await?;
                    verify_multihop_symlink(fs, cred, &dir_comps, &target, policy, max_path_bytes)
                        .await?;
                }
                _ => {}
            }
        }
        Ok(())
    })
}

async fn verify_multihop_symlink<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    cred: &Cred,
    start_dir: &[String],
    initial_target: &str,
    policy: SymlinkPolicy,
    max_path_bytes: usize,
) -> Result<()> {
    validate_symlink_target(initial_target, start_dir.len(), policy, max_path_bytes)?;
    let mut stack: Vec<String> = if initial_target.starts_with('/') {
        Vec::new()
    } else {
        start_dir.to_vec()
    };
    let mut queue: std::collections::VecDeque<String> = initial_target
        .trim_start_matches('/')
        .split('/')
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect();
    let mut hops = 0usize;

    while let Some(comp) = queue.pop_front() {
        match comp.as_str() {
            "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(Errno::EACCES);
                }
                continue;
            }
            _ => {
                stack.push(comp);
            }
        }
        if let Ok(entry) = lookup_exact_no_follow(fs, cred, &stack).await
            && entry.metadata.file_type == FileType::Symlink
        {
            hops += 1;
            if hops > abi::MAXSYMLINKS {
                return Err(Errno::ELOOP);
            }
            let next_target = fs.read_link(cred, &entry.handle).await?;
            // Pop the symlink's own filename to resolve relative to its containing directory.
            stack.pop();
            validate_symlink_target(&next_target, stack.len(), policy, max_path_bytes)?;
            if next_target.starts_with('/') {
                stack.clear();
            }
            let next_parts: Vec<String> = next_target
                .trim_start_matches('/')
                .split('/')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect();
            for p in next_parts.into_iter().rev() {
                queue.push_front(p);
            }
        }
    }
    Ok(())
}

/// Apply one or more ordered OCI tar / tar+gzip layers into an open mutable [`CowFs`], verifying
/// DiffIDs, whiteouts, hard links, symlink confinement (including multi-hop resolution), and
/// `os_image` setuid policy, then commits the transaction group and verifies the volume strictly.
pub async fn import_oci_tar_layers_into_cowfs<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    layers: &[OciTarLayerInput<'_>],
    opts: &OciTarImportOptions,
    snapshot_name: Option<&str>,
) -> Result<OciImportReport> {
    import_oci_tar_layers_into_cowfs_head(fs, layers, opts, snapshot_name)
        .await
        .map(|(_, report)| report)
}

async fn import_oci_tar_layers_into_cowfs_head<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    layers: &[OciTarLayerInput<'_>],
    opts: &OciTarImportOptions,
    snapshot_name: Option<&str>,
) -> Result<(cowtree::VolumeHead, OciImportReport)> {
    if fs.is_read_only() {
        return Err(Errno::EROFS);
    }
    let cred = root_cred_zero_umask();
    let mut total_uncompressed = 0u64;
    let mut total_entries = 0usize;
    let mut inodes_created = 0usize;
    let mut diff_ids = Vec::with_capacity(layers.len());

    for layer in layers {
        let exceeded = Rc::new(Cell::new(false));
        let remaining_total = opts
            .max_total_uncompressed_bytes
            .saturating_sub(total_uncompressed);
        let reader: Box<dyn Read + '_> = if is_gzip(layer.bytes) {
            Box::new(MultiGzDecoder::new(Cursor::new(layer.bytes)))
        } else {
            Box::new(Cursor::new(layer.bytes))
        };
        let budget = BudgetReader::new(
            reader,
            opts.max_layer_uncompressed_bytes,
            remaining_total,
            Rc::clone(&exceeded),
        );
        let mut archive = tar::Archive::new(budget);
        let mut created_in_layer: HashSet<String> = HashSet::new();

        {
            let entries_iter = archive.entries().map_err(|_| {
                if exceeded.get() {
                    Errno::EFBIG
                } else {
                    Errno::EIO
                }
            })?;
            for entry_res in entries_iter {
                let mut entry = entry_res.map_err(|_| {
                    if exceeded.get() {
                        Errno::EFBIG
                    } else {
                        Errno::EIO
                    }
                })?;
                total_entries += 1;
                if total_entries > opts.max_entries {
                    return Err(Errno::EFBIG);
                }

                let etype = entry.header().entry_type();
                if matches!(
                    etype,
                    tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo
                ) {
                    return Err(Errno::EPERM);
                }
                if matches!(
                    etype,
                    tar::EntryType::GNULongName
                        | tar::EntryType::GNULongLink
                        | tar::EntryType::XHeader
                        | tar::EntryType::XGlobalHeader
                ) {
                    continue;
                }

                let raw_path = entry.path_bytes();
                let comps =
                    normalize_tar_path(&raw_path, opts.max_path_bytes, opts.max_component_bytes)?;
                if comps.is_empty() {
                    continue;
                }
                let (parent_comps, name) = (&comps[..comps.len() - 1], &comps[comps.len() - 1]);
                if parent_comps.iter().any(|c| c.starts_with(".wh.")) {
                    return Err(Errno::EINVAL);
                }
                let parent_handle = ensure_parent_dir(
                    fs,
                    &cred,
                    parent_comps,
                    &mut created_in_layer,
                    &mut inodes_created,
                    opts.max_inodes,
                )
                .await?;
                let canon_path = format!("/{}", comps.join("/"));

                // Handle OCI whiteouts BEFORE mode/type processing.
                if name == ".wh..wh..opq" {
                    let parent_prefix = if parent_comps.is_empty() {
                        String::new()
                    } else {
                        format!("/{}", parent_comps.join("/"))
                    };
                    rm_rf_lower_only(fs, &cred, parent_handle, parent_prefix, &created_in_layer)
                        .await?;
                    continue;
                }
                if let Some(victim) = name.strip_prefix(".wh.") {
                    if victim.is_empty()
                        || victim == "."
                        || victim == ".."
                        || victim.starts_with(".wh.")
                    {
                        return Err(Errno::EINVAL);
                    }
                    check_component(victim)?;
                    rm_rf(fs, &cred, parent_handle, victim.to_string()).await?;
                    continue;
                }

                let raw_mode = entry.header().mode().map_err(|_| Errno::EIO)? & 0o7777;
                if raw_mode & 0o6000 != 0 {
                    match opts.setuid_policy {
                        SetuidPolicy::Reject => return Err(Errno::EPERM),
                        SetuidPolicy::Strip => {}
                    }
                }
                let mode = (raw_mode & 0o1777) as u16;
                let uid = entry.header().uid().unwrap_or(0).min(u64::from(u32::MAX)) as u32;
                let gid = entry.header().gid().unwrap_or(0).min(u64::from(u32::MAX)) as u32;
                let mtime_sec = entry.header().mtime().unwrap_or(0);
                let ts = Timespec {
                    sec: mtime_sec,
                    nsec: 0,
                };

                match etype {
                    tar::EntryType::Directory => {
                        let dir_handle = match fs.lookup(&cred, &parent_handle, name).await {
                            Ok(existing) if existing.metadata.file_type == FileType::Dir => {
                                existing.handle
                            }
                            Ok(_) => {
                                charge_inode(&mut inodes_created, opts.max_inodes)?;
                                rm_rf(fs, &cred, parent_handle.clone(), name.clone()).await?;
                                fs.mkdir(&cred, &parent_handle, name, mode).await?.handle
                            }
                            Err(Errno::ENOENT) => {
                                charge_inode(&mut inodes_created, opts.max_inodes)?;
                                fs.mkdir(&cred, &parent_handle, name, mode).await?.handle
                            }
                            Err(e) => return Err(e),
                        };
                        fs.setattr(
                            &cred,
                            &dir_handle,
                            &SetAttr {
                                mode: Some(mode),
                                uid: Some(uid),
                                gid: Some(gid),
                                mtime: abi::Time::At {
                                    sec: ts.sec,
                                    nsec: ts.nsec,
                                },
                                ..Default::default()
                            },
                        )
                        .await?;
                        created_in_layer.insert(canon_path);
                    }
                    tar::EntryType::Regular | tar::EntryType::Continuous => {
                        let size = entry.header().size().map_err(|_| Errno::EIO)?;
                        if size > opts.max_file_bytes {
                            return Err(Errno::EFBIG);
                        }
                        charge_inode(&mut inodes_created, opts.max_inodes)?;
                        if fs.lookup(&cred, &parent_handle, name).await.is_ok() {
                            rm_rf(fs, &cred, parent_handle.clone(), name.clone()).await?;
                        }
                        let mut create_opts = OpenOptions::new();
                        create_opts.read(true).write(true).create_new(true);
                        let (created, open_ref) = fs
                            .create(&cred, &parent_handle, name, 0o600, &create_opts)
                            .await?;
                        let mut offset = 0u64;
                        let mut buf = vec![0u8; 64 * 1024];
                        let write_res: Result<()> = async {
                            loop {
                                let n = entry.read(&mut buf).map_err(|_| {
                                    if exceeded.get() {
                                        Errno::EFBIG
                                    } else {
                                        Errno::EIO
                                    }
                                })?;
                                if n == 0 {
                                    break;
                                }
                                let next_off = offset.checked_add(n as u64).ok_or(Errno::EFBIG)?;
                                if next_off > opts.max_file_bytes {
                                    return Err(Errno::EFBIG);
                                }
                                fs.write_at(&open_ref, &buf[..n], WriteAt::Offset(offset))
                                    .await?;
                                offset = next_off;
                            }
                            if offset != size {
                                return Err(Errno::EIO);
                            }
                            Ok(())
                        }
                        .await;
                        let rel_res = fs.release(&open_ref).await;
                        write_res?;
                        rel_res?;
                        fs.setattr(
                            &cred,
                            &created.handle,
                            &SetAttr {
                                mode: Some(mode),
                                uid: Some(uid),
                                gid: Some(gid),
                                mtime: abi::Time::At {
                                    sec: ts.sec,
                                    nsec: ts.nsec,
                                },
                                ..Default::default()
                            },
                        )
                        .await?;
                        created_in_layer.insert(canon_path);
                    }
                    tar::EntryType::Link => {
                        let raw_link = entry.link_name_bytes().ok_or(Errno::EINVAL)?;
                        let target_comps = normalize_tar_path(
                            &raw_link,
                            opts.max_path_bytes,
                            opts.max_component_bytes,
                        )?;
                        if target_comps.is_empty() {
                            return Err(Errno::EPERM);
                        }
                        let target_entry = lookup_exact_no_follow(fs, &cred, &target_comps).await?;
                        if target_entry.metadata.file_type != FileType::File {
                            return Err(Errno::EPERM);
                        }
                        if fs.lookup(&cred, &parent_handle, name).await.is_ok() {
                            rm_rf(fs, &cred, parent_handle.clone(), name.clone()).await?;
                        }
                        fs.link(&cred, &target_entry.handle, &parent_handle, name)
                            .await?;
                        created_in_layer.insert(canon_path);
                    }
                    tar::EntryType::Symlink => {
                        let raw_link = entry.link_name_bytes().ok_or(Errno::EINVAL)?;
                        let target_str =
                            std::str::from_utf8(&raw_link).map_err(|_| Errno::EINVAL)?;
                        validate_symlink_target(
                            target_str,
                            parent_comps.len(),
                            opts.symlink_policy,
                            opts.max_path_bytes,
                        )?;
                        charge_inode(&mut inodes_created, opts.max_inodes)?;
                        if fs.lookup(&cred, &parent_handle, name).await.is_ok() {
                            rm_rf(fs, &cred, parent_handle.clone(), name.clone()).await?;
                        }
                        let sym = fs.symlink(&cred, &parent_handle, name, target_str).await?;
                        fs.setattr(
                            &cred,
                            &sym.handle,
                            &SetAttr {
                                uid: Some(uid),
                                gid: Some(gid),
                                mtime: abi::Time::At {
                                    sec: ts.sec,
                                    nsec: ts.nsec,
                                },
                                ..Default::default()
                            },
                        )
                        .await?;
                        created_in_layer.insert(canon_path);
                    }
                    _ => return Err(Errno::EPERM),
                }
            }
        }

        let budget = archive.into_inner();
        let (actual_diff_id, layer_bytes) = budget.drain_and_finish()?;
        if layer_bytes > 0 && !layer_bytes.is_multiple_of(512) {
            return Err(Errno::EIO);
        }
        if let Some(expected) = layer.expected_diff_id
            && actual_diff_id != expected
        {
            return Err(Errno::EIO);
        }
        total_uncompressed = total_uncompressed.saturating_add(layer_bytes);
        diff_ids.push(actual_diff_id);
    }

    // Post-import multi-hop symlink chain verifier (`MAXSYMLINKS = 40`).
    verify_symlinks_in_tree(
        fs,
        &cred,
        fs.root(),
        Vec::new(),
        opts.symlink_policy,
        opts.max_path_bytes,
    )
    .await?;

    let head = fs.commit_tx_group().await?;
    let snap_out = if let Some(sname) = snapshot_name {
        fs.create_snapshot(sname).await?;
        Some(sname.to_string())
    } else {
        None
    };

    let hs = fs.head_store_rc();
    let ps = fs.pack_store_rc();
    // R7-H22 (#134): Pin and verify the exact committed `head` rather than re-reading the volume
    // head by mutable name.
    let (verified_head, report) =
        crate::fsck::verify_view(&*hs, &*ps, fs.volume_id(), None, Some(&head)).await?;
    if verified_head.root != head.root || !report.ok {
        return Err(Errno::EIO);
    }

    let report = OciImportReport {
        volume: head.volume.0.clone(),
        // Canonical `os-cowfs` cowtree Merkle root head SHA-384 (`#134` B2).
        // Distinct from an `os.release` `Kind::RootTemplate` `Image` JSON manifest SHA-384.
        root: digest_to_hex(&head.root),
        epoch: head.epoch,
        snapshot: snap_out,
        diff_ids,
        entries_imported: total_entries as u64,
        uncompressed_bytes: total_uncompressed,
    };
    Ok((head, report))
}

static NEXT_STAGE_VOLUME_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_staging_volume_id_with_nonce(
    volume: &VolumeId,
    now: Timespec,
    salt: usize,
    seq: u64,
    nonce: &[u8; 32],
) -> VolumeId {
    let mut seed = Vec::with_capacity(volume.0.len() + 72);
    seed.extend_from_slice(b"oci-tar-stage:");
    seed.extend_from_slice(volume.0.as_bytes());
    seed.extend_from_slice(&now.sec.to_be_bytes());
    seed.extend_from_slice(&now.nsec.to_be_bytes());
    seed.extend_from_slice(&(salt as u64).to_be_bytes());
    seed.extend_from_slice(&seq.to_be_bytes());
    seed.extend_from_slice(nonce);
    let h = cowtree::sha384(&seed);
    VolumeId(format!("oci-stage-{}", &digest_to_hex(&h)[..32]))
}

async fn open_and_import_stage<H: HeadStore + 'static, P: PackStore + 'static>(
    stage_hs: Rc<H>,
    stage_ps: Rc<P>,
    stage_vol: &VolumeId,
    layers: &[OciTarLayerInput<'_>],
    opts: &OciTarImportOptions,
    stage_config: CowFsConfig,
) -> Result<(cowtree::VolumeHead, OciImportReport)> {
    let stage_fs = match CowFs::open(
        Rc::clone(&stage_hs),
        stage_ps,
        stage_vol.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        stage_config,
    )
    .await
    {
        Ok(fs) => fs,
        Err(e) => {
            let _ = stage_hs.delete_volume(stage_vol).await;
            return Err(e);
        }
    };

    let res = import_oci_tar_layers_into_cowfs_head(&stage_fs, layers, opts, None).await;
    match res {
        Ok((stage_head, report)) => {
            // R6-H16 / R7-H22 (#134): Verify expected Merkle root strictly against the live open
            // exclusive staging writer's committed head BEFORE closing/releasing the lease — never
            // re-read `stage_vol` by mutable name after `close_clean()`.
            if stage_fs.current_head().root != stage_head.root {
                let _ = stage_fs.abort_close().await;
                let _ = stage_hs.delete_volume(stage_vol).await;
                return Err(Errno::ESTALE);
            }
            if let Some(expected_root) = opts.expected_root_digest
                && stage_head.root != expected_root
            {
                let _ = stage_fs.abort_close().await;
                let _ = stage_hs.delete_volume(stage_vol).await;
                return Err(Errno::ESTALE);
            }
            if let Err(e) = stage_fs.close_clean().await {
                let _ = stage_hs.delete_volume(stage_vol).await;
                return Err(e);
            }
            if stage_fs.current_head().root != stage_head.root {
                let _ = stage_hs.delete_volume(stage_vol).await;
                return Err(Errno::ESTALE);
            }
            Ok((stage_head, report))
        }
        Err(e) => {
            let _ = stage_fs.abort_close().await;
            let _ = stage_hs.delete_volume(stage_vol).await;
            Err(e)
        }
    }
}

/// Stage OCI tar layers into an isolated temporary volume (forked from `base_volume` if present),
/// verifying all DiffIDs, symlink confinement, exact `fsck`, and optional `expected_root_digest`
/// while still holding the exclusive staging writer lease strictly before closing it. On ANY
/// failure, the staging volume is aborted and deleted so the target volume stays untouched.
#[allow(clippy::too_many_arguments)]
async fn stage_oci_tar_layers<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: &Rc<H>,
    pack_store: &Rc<P>,
    base_volume: &VolumeId,
    base_root: Option<cowtree::Digest>,
    layers: &[OciTarLayerInput<'_>],
    opts: &OciTarImportOptions,
    config: CowFsConfig,
    require_scoped: bool,
) -> Result<(VolumeId, Rc<H>, cowtree::VolumeHead, OciImportReport)> {
    let real_now = (config.clock)();
    let stage_now = opts
        .stage_timestamp_secs
        .map(|sec| Timespec { sec, nsec: 0 })
        .unwrap_or(real_now);
    let mut stage_config = config;
    if opts.stage_timestamp_secs.is_some() {
        stage_config.clock = Rc::new(move || stage_now);
    }
    // R7-H22 (#134): Mix a monotonic counter and platform CSPRNG bytes so staging volume names
    // stay unpredictable even under fixed `stage_timestamp_secs` or a deterministic clock.
    let seq = NEXT_STAGE_VOLUME_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = cowtree::generate_pack_salt()?;
    let mut chosen: Option<(VolumeId, Option<cowtree::store::ScopedStores<H>>)> = None;
    for attempt in 0..8usize {
        let candidate =
            make_staging_volume_id_with_nonce(base_volume, real_now, attempt, seq, &nonce);
        // R7-H23 (#134): Open remote staging volumes through fresh isolated `scoped_stores` bound
        // to `candidate` so staging/dry-run never overwrites the live mount's `volume` or `writer`
        // lease; fail closed if a fenced/remote mount cannot supply `scoped_stores`.
        let scoped = head_store.scoped_stores(&candidate);
        if require_scoped && scoped.is_none() {
            return Err(Errno::EOPNOTSUPP);
        }
        let probe_hs: &H = scoped.as_ref().map_or(&**head_store, |(h, _)| &**h);
        match probe_hs.read_head(&candidate).await {
            Err(Errno::ENOENT) => {
                chosen = Some((candidate, scoped));
                break;
            }
            Ok(_) => continue,
            Err(e) => return Err(e),
        }
    }
    let (stage_vol, scoped_stage) = chosen.ok_or(Errno::EEXIST)?;
    let cleanup_hs: Rc<H> = scoped_stage
        .as_ref()
        .map_or_else(|| Rc::clone(head_store), |(h, _)| Rc::clone(h));
    if let Some(root) = base_root {
        cleanup_hs
            .fork_volume(&cowtree::ForkRequest {
                source_volume: base_volume.clone(),
                source_snapshot: None,
                source_root: root,
                new_volume: stage_vol.clone(),
                ephemeral_if_unmodified: false,
                created_at: real_now,
            })
            .await?;
    } else {
        if let Some(v) = cleanup_hs.format_version().await?
            && v != cowtree::COWFS_FORMAT_VERSION
        {
            return Err(Errno::EPROTONOSUPPORT);
        }
        // R6-H16 (#134): Hash the logical target `base_volume` (not the ephemeral `stage_vol`
        // name derived from wall clock + collision `attempt` + CSPRNG nonce) into
        // `RootObject.volume_uuid` and apply `stage_now` so repeated fresh imports with the same
        // archive + target volume + fixed timestamp produce the exact identical `root_sha384`.
        let (mut init_head, init_nodes) = CowFs::<H, P>::build_initial_volume_nodes(
            base_volume.clone(),
            0,
            0,
            0o755,
            stage_now,
        )?;
        init_head.volume = stage_vol.clone();
        init_head.updated_at = real_now;
        cleanup_hs.create_volume(&init_head, &init_nodes).await?;
    }

    let (stage_head, report) = match scoped_stage {
        Some((scoped_hs, scoped_ps)) => {
            open_and_import_stage(
                scoped_hs,
                Rc::new(scoped_ps),
                &stage_vol,
                layers,
                opts,
                stage_config,
            )
            .await?
        }
        None => {
            open_and_import_stage(
                Rc::clone(head_store),
                Rc::clone(pack_store),
                &stage_vol,
                layers,
                opts,
                stage_config,
            )
            .await?
        }
    };
    Ok((stage_vol, cleanup_hs, stage_head, report))
}

/// Atomically import OCI tar layers into an already-mounted RW [`CowFs`] by staging in an
/// isolated temporary volume first and adopting the verified root only after every layer, DiffID,
/// symlink confinement check, and `fsck` succeeds.
pub async fn import_oci_tar_layers_into_mounted<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    layers: &[OciTarLayerInput<'_>],
    opts: &OciTarImportOptions,
    snapshot_name: Option<&str>,
    config: CowFsConfig,
) -> Result<OciImportReport> {
    if fs.is_read_only() {
        return Err(Errno::EROFS);
    }
    // R7-H21 (#134): Guarded imports (`expected_root_digest.is_some()`) MUST NOT call
    // `commit_tx_group()` on a dirty target mount before staging and verifying the digest;
    // require a clean base so preview and promotion match and rejected (`ESTALE`) imports never
    // advance the target root or epoch.
    if opts.expected_root_digest.is_some() {
        if fs.has_dirty_overlay() {
            return Err(Errno::ESTALE);
        }
    } else if !opts.dry_run && fs.has_dirty_overlay() {
        fs.commit_tx_group().await?;
    }
    let head_store = fs.head_store_rc();
    let pack_store = fs.pack_store_rc();
    let base_head = fs.current_head();
    let require_scoped = fs.is_fenced_remote();
    let (stage_vol, stage_cleanup_hs, stage_head, mut report) = stage_oci_tar_layers(
        &head_store,
        &pack_store,
        fs.volume_id(),
        Some(base_head.root),
        layers,
        opts,
        config,
        require_scoped,
    )
    .await?;
    if opts.dry_run {
        let _ = stage_cleanup_hs.delete_volume(&stage_vol).await;
        report.volume = base_head.volume.0;
        report.root = digest_to_hex(&stage_head.root);
        report.epoch = base_head.epoch;
        report.snapshot = None;
        return Ok(report);
    }
    let adopt_res = fs
        .adopt_verified_root(&base_head, stage_head.root, snapshot_name)
        .await;
    let _ = stage_cleanup_hs.delete_volume(&stage_vol).await;
    let head = adopt_res?;
    report.volume = head.volume.0;
    report.root = digest_to_hex(&head.root);
    report.epoch = head.epoch;
    report.snapshot = snapshot_name.map(str::to_owned);
    Ok(report)
}

/// Format (if needed) or open `volume`, atomically import all ordered OCI tar layers via an
/// isolated staging volume, and publish the verified root only on complete success.
#[allow(clippy::too_many_arguments)]
pub async fn import_oci_tar_layers<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: Rc<H>,
    pack_store: Rc<P>,
    volume: VolumeId,
    layers: &[OciTarLayerInput<'_>],
    opts: &OciTarImportOptions,
    snapshot_name: Option<&str>,
    config: CowFsConfig,
) -> Result<OciImportReport> {
    let existing_head = match head_store.read_head(&volume).await {
        Ok(head) => Some(head),
        Err(Errno::ENOENT) => None,
        Err(e) => return Err(e),
    };
    let now = (config.clock)();
    let require_scoped = config.capabilities.writer_model == abi::contract::WriterModel::Fenced
        || config.capabilities.durability == abi::contract::Durability::FencedCommit;
    let (stage_vol, stage_cleanup_hs, stage_head, mut report) = stage_oci_tar_layers(
        &head_store,
        &pack_store,
        &volume,
        existing_head.as_ref().map(|h| h.root),
        layers,
        opts,
        config,
        require_scoped,
    )
    .await?;
    let stage_root = stage_head.root;
    if opts.dry_run {
        let _ = stage_cleanup_hs.delete_volume(&stage_vol).await;
        report.volume = volume.0;
        report.root = digest_to_hex(&stage_root);
        report.epoch = existing_head.as_ref().map_or(0, |h| h.epoch);
        report.snapshot = None;
        return Ok(report);
    }

    let publish_res: Result<cowtree::VolumeHead> = async {
        let mut lease_guard = None;
        let expected_lease = if let Some(h) = existing_head {
            let lease = head_store
                .acquire_writer(&volume, WriterMode::Exclusive)
                .await?;
            if !h.same_revision(&lease.head) {
                head_store.release_writer(lease).await?;
                return Err(Errno::ESTALE);
            }
            let expected = Some((lease.incarnation, lease.fence, lease.epoch));
            lease_guard = Some(lease);
            expected
        } else {
            None
        };
        let mut seed = Vec::with_capacity(64);
        if let Some((inc, fence, epoch)) = expected_lease {
            seed.extend_from_slice(&inc.to_be_bytes());
            seed.extend_from_slice(&fence.to_be_bytes());
            seed.extend_from_slice(&epoch.to_be_bytes());
        }
        seed.extend_from_slice(stage_root.as_slice());
        seed.extend_from_slice(volume.0.as_bytes());
        seed.extend_from_slice(&now.sec.to_be_bytes());
        seed.extend_from_slice(&now.nsec.to_be_bytes());
        if let Some(s) = snapshot_name {
            seed.extend_from_slice(s.as_bytes());
        }
        let op_hash = cowtree::sha384(&seed);
        let mut op_id = [0u8; 16];
        op_id.copy_from_slice(&op_hash[..16]);
        let req = cowtree::ReceiveCommitRequest {
            op_id,
            volume: volume.clone(),
            expected_lease,
            new_root: stage_root,
            put_nodes: Vec::new(),
            put_packs: Vec::new(),
            put_blocks: Vec::new(),
            snapshot_name: snapshot_name.map(str::to_owned),
            committed_at: now,
        };
        let res = head_store.commit_received_root(&req).await;
        if let Some(l) = lease_guard {
            let _ = head_store.release_writer(l).await;
        }
        res
    }
    .await;

    let _ = stage_cleanup_hs.delete_volume(&stage_vol).await;
    let head = publish_res?;
    report.volume = head.volume.0;
    report.root = digest_to_hex(&head.root);
    report.epoch = head.epoch;
    report.snapshot = snapshot_name.map(str::to_owned);
    Ok(report)
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(self) -> (W, String, u64) {
        let digest = OciSha256(self.hasher.finalize().into());
        (self.inner, digest.to_prefixed(), self.written)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum ExportNode {
    Dir {
        path: String,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u64,
    },
    File {
        path: String,
        ino: u64,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u64,
        size: u64,
        handle: Handle,
    },
    Symlink {
        path: String,
        uid: u32,
        gid: u32,
        mtime: u64,
        target: String,
    },
}

fn collect_canonical_tree<'a, H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &'a CowFs<H, P>,
    cred: &'a Cred,
    dir: Handle,
    prefix: String,
    out: &'a mut Vec<ExportNode>,
) -> vfs::BoxFuture<'a, ()> {
    Box::pin(async move {
        let mut entries = fs.read_dir(cred, &dir).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for de in entries {
            if de.name == "." || de.name == ".." {
                continue;
            }
            let entry = fs.lookup(cred, &dir, &de.name).await?;
            let rel_path = if prefix.is_empty() {
                de.name.clone()
            } else {
                format!("{prefix}/{}", de.name)
            };
            let m = &entry.metadata;
            match m.file_type {
                FileType::Dir => {
                    out.push(ExportNode::Dir {
                        path: rel_path.clone(),
                        mode: m.mode & 0o1777,
                        uid: m.uid,
                        gid: m.gid,
                        mtime: m.mtime.sec,
                    });
                    collect_canonical_tree(fs, cred, entry.handle, rel_path, out).await?;
                }
                FileType::File => {
                    out.push(ExportNode::File {
                        path: rel_path,
                        ino: entry.handle.node.ino,
                        mode: m.mode & 0o1777,
                        uid: m.uid,
                        gid: m.gid,
                        mtime: m.mtime.sec,
                        size: m.size,
                        handle: entry.handle,
                    });
                }
                FileType::Symlink => {
                    let target = fs.read_link(cred, &entry.handle).await?;
                    out.push(ExportNode::Symlink {
                        path: rel_path,
                        uid: m.uid,
                        gid: m.gid,
                        mtime: m.mtime.sec,
                        target,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    })
}

async fn write_tar_entries<H: HeadStore + 'static, P: PackStore + 'static, W: Write>(
    fs: &CowFs<H, P>,
    cred: &Cred,
    nodes: Vec<ExportNode>,
    opts: &OciTarExportOptions,
    writer: W,
) -> Result<(W, u64)> {
    let mut builder = tar::Builder::new(writer);
    let mut seen_inodes: HashMap<u64, String> = HashMap::new();
    let mut exported = 0u64;
    let mut chunk = vec![0u8; 64 * 1024];

    for node in nodes {
        match node {
            ExportNode::Dir {
                path,
                mode,
                uid,
                gid,
                mtime,
            } => {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Directory);
                hdr.set_size(0);
                hdr.set_mode(u32::from(mode & 0o1777));
                hdr.set_uid(u64::from(uid));
                hdr.set_gid(u64::from(gid));
                hdr.set_mtime(if opts.reproducible { 0 } else { mtime });
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, &path, io::empty())
                    .map_err(|_| Errno::EIO)?;
                exported += 1;
            }
            ExportNode::File {
                path,
                ino,
                mode,
                uid,
                gid,
                mtime,
                size,
                handle,
            } => {
                if let Some(first_path) = seen_inodes.get(&ino) {
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Link);
                    hdr.set_size(0);
                    hdr.set_mode(u32::from(mode & 0o1777));
                    hdr.set_uid(u64::from(uid));
                    hdr.set_gid(u64::from(gid));
                    hdr.set_mtime(if opts.reproducible { 0 } else { mtime });
                    hdr.set_cksum();
                    builder
                        .append_link(&mut hdr, &path, first_path)
                        .map_err(|_| Errno::EIO)?;
                    exported += 1;
                    continue;
                }
                if size > opts.max_file_bytes {
                    return Err(Errno::EFBIG);
                }
                let mut read_opts = OpenOptions::new();
                read_opts.read(true);
                let open_ref = fs.open(cred, &handle, &read_opts).await?;
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_size(size);
                hdr.set_mode(u32::from(mode & 0o1777));
                hdr.set_uid(u64::from(uid));
                hdr.set_gid(u64::from(gid));
                hdr.set_mtime(if opts.reproducible { 0 } else { mtime });
                let stream_res: Result<()> = async {
                    if hdr.set_path(&path).is_err() {
                        let path_bytes = path.as_bytes();
                        let max_name = hdr.as_old().name.len();
                        let truncated = match std::str::from_utf8(
                            &path_bytes[..max_name.min(path_bytes.len())],
                        ) {
                            Ok(s) => s,
                            Err(e) => std::str::from_utf8(&path_bytes[..e.valid_up_to()])
                                .unwrap_or("long"),
                        };
                        let mut long_hdr = tar::Header::new_gnu();
                        long_hdr.set_entry_type(tar::EntryType::GNULongName);
                        long_hdr.set_size((path_bytes.len() as u64).saturating_add(1));
                        long_hdr.set_mode(0o644);
                        long_hdr.set_uid(0);
                        long_hdr.set_gid(0);
                        long_hdr.set_mtime(0);
                        long_hdr.set_cksum();
                        let mut long_data = Vec::with_capacity(path_bytes.len() + 1);
                        long_data.extend_from_slice(path_bytes);
                        long_data.push(0);
                        builder
                            .append_data(&mut long_hdr, "././@LongLink", Cursor::new(&long_data))
                            .map_err(|_| Errno::EIO)?;
                        hdr.set_path(truncated).map_err(|_| Errno::EINVAL)?;
                    }
                    hdr.set_cksum();
                    builder
                        .get_mut()
                        .write_all(hdr.as_bytes())
                        .map_err(|_| Errno::EIO)?;

                    let mut offset = 0u64;
                    while offset < size {
                        let want = (size - offset).min(chunk.len() as u64) as usize;
                        let n = fs.read_at(&open_ref, &mut chunk[..want], offset).await?;
                        if n == 0 {
                            return Err(Errno::EIO);
                        }
                        builder
                            .get_mut()
                            .write_all(&chunk[..n])
                            .map_err(|_| Errno::EIO)?;
                        offset += n as u64;
                    }
                    let rem = (size % 512) as usize;
                    if rem != 0 {
                        let pad = [0u8; 512];
                        builder
                            .get_mut()
                            .write_all(&pad[..512 - rem])
                            .map_err(|_| Errno::EIO)?;
                    }
                    Ok(())
                }
                .await;
                let rel_res = fs.release(&open_ref).await;
                stream_res?;
                rel_res?;
                seen_inodes.insert(ino, path);
                exported += 1;
            }
            ExportNode::Symlink {
                path,
                uid,
                gid,
                mtime,
                target,
            } => {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Symlink);
                hdr.set_size(0);
                hdr.set_mode(0o777);
                hdr.set_uid(u64::from(uid));
                hdr.set_gid(u64::from(gid));
                hdr.set_mtime(if opts.reproducible { 0 } else { mtime });
                hdr.set_cksum();
                builder
                    .append_link(&mut hdr, &path, &target)
                    .map_err(|_| Errno::EIO)?;
                exported += 1;
            }
        }
    }

    let inner = builder.into_inner().map_err(|_| Errno::EIO)?;
    Ok((inner, exported))
}

/// Stream a pinned [`CowFs`] tree as a reproducible OCI tar or tar+gzip layer directly into
/// `sink` in bounded 64 KiB file chunks without buffering whole files or the final archive in RAM.
pub async fn export_cowfs_oci_tar_layer_to_writer<
    H: HeadStore + 'static,
    P: PackStore + 'static,
    W: Write,
>(
    fs: &CowFs<H, P>,
    opts: &OciTarExportOptions,
    sink: W,
) -> Result<(W, OciExportedLayerMeta)> {
    let cred = root_cred_zero_umask();
    let mut nodes = Vec::new();
    collect_canonical_tree(fs, &cred, fs.root(), String::new(), &mut nodes).await?;

    if opts.compress {
        let compressed_writer = HashingWriter::new(sink);
        let gz_writer = GzBuilder::new()
            .mtime(0)
            .operating_system(3)
            .write(compressed_writer, Compression::default());
        let tar_hashing = HashingWriter::new(gz_writer);
        let (tar_hashing, entries_exported) =
            write_tar_entries(fs, &cred, nodes, opts, tar_hashing).await?;
        let (gz_writer, diff_id, uncompressed_size) = tar_hashing.finish();
        let compressed_writer = gz_writer.finish().map_err(|_| Errno::EIO)?;
        let (sink, blob_digest, blob_size) = compressed_writer.finish();
        Ok((
            sink,
            OciExportedLayerMeta {
                media_type: OCI_LAYER_TAR_GZIP_MEDIA_TYPE.into(),
                diff_id,
                blob_digest,
                blob_size,
                uncompressed_size,
                entries_exported,
            },
        ))
    } else {
        let raw_writer = HashingWriter::new(sink);
        let (raw_writer, entries_exported) =
            write_tar_entries(fs, &cred, nodes, opts, raw_writer).await?;
        let (sink, digest, size) = raw_writer.finish();
        Ok((
            sink,
            OciExportedLayerMeta {
                media_type: OCI_LAYER_TAR_MEDIA_TYPE.into(),
                diff_id: digest.clone(),
                blob_digest: digest,
                blob_size: size,
                uncompressed_size: size,
                entries_exported,
            },
        ))
    }
}

/// Export a pinned [`CowFs`] tree as a reproducible OCI tar or tar+gzip layer, simultaneously
/// computing the exact uncompressed `DiffID` and compressed blob SHA-256 digest.
pub async fn export_cowfs_oci_tar_layer<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    opts: &OciTarExportOptions,
) -> Result<OciExportedLayer> {
    let (bytes, meta) = export_cowfs_oci_tar_layer_to_writer(fs, opts, Vec::<u8>::new()).await?;
    Ok(OciExportedLayer {
        bytes,
        media_type: meta.media_type,
        diff_id: meta.diff_id,
        blob_digest: meta.blob_digest,
        blob_size: meta.blob_size,
        uncompressed_size: meta.uncompressed_size,
        entries_exported: meta.entries_exported,
    })
}

/// Build a canonical OCI Image Config (`application/vnd.oci.image.config.v1+json`) from layer
/// uncompressed `diff_ids`.
pub fn build_oci_image_config(
    diff_ids: Vec<String>,
    architecture: &str,
    os: &str,
    runtime_config: Option<OciRuntimeConfig>,
) -> Result<(OciImageConfig, Vec<u8>, OciDescriptor)> {
    for d in &diff_ids {
        if parse_sha256_digest(d).is_none() {
            return Err(Errno::EINVAL);
        }
    }
    let cfg = OciImageConfig {
        created: Some("1970-01-01T00:00:00Z".into()),
        architecture: architecture.into(),
        os: os.into(),
        config: runtime_config,
        rootfs: OciRootFs {
            kind: "layers".into(),
            diff_ids,
        },
    };
    let bytes = serde_json::to_vec(&cfg).map_err(|_| Errno::EIO)?;
    let digest = oci_sha256(&bytes).to_prefixed();
    let desc = OciDescriptor {
        media_type: OCI_IMAGE_CONFIG_MEDIA_TYPE.into(),
        digest,
        size: bytes.len() as u64,
        urls: None,
        annotations: None,
        artifact_type: None,
        platform: None,
        data: None,
    };
    Ok((cfg, bytes, desc))
}

/// Build a canonical OCI Image Manifest (`application/vnd.oci.image.manifest.v1+json`).
pub fn build_oci_image_manifest(
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
    annotations: Option<BTreeMap<String, String>>,
) -> Result<(OciImageManifest, Vec<u8>, String)> {
    let manifest = OciImageManifest {
        schema_version: 2,
        media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
        artifact_type: None,
        config,
        layers,
        subject: None,
        annotations,
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|_| Errno::EIO)?;
    let digest = oci_sha256(&bytes).to_prefixed();
    Ok((manifest, bytes, digest))
}

/// Export a pinned `cowfs` root as a standard runnable OCI tar+gzip image and push its config,
/// layer, and manifest directly to an OCI Distribution v1.1 registry (pullable by `podman pull`).
#[allow(clippy::too_many_arguments)]
pub async fn export_and_push_oci_image<
    H: HeadStore + 'static,
    P: PackStore + 'static,
    T: OciTransport,
>(
    fs: &CowFs<H, P>,
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    export_opts: &OciTarExportOptions,
    architecture: &str,
    os: &str,
    runtime_config: Option<OciRuntimeConfig>,
) -> Result<CowfsOciPushResp> {
    export_and_push_oci_image_checked(
        fs,
        client,
        repo,
        reference,
        export_opts,
        architecture,
        os,
        runtime_config,
        None,
    )
    .await
}

/// Export a pinned `cowfs` root as a standard runnable OCI tar+gzip image and push it to an OCI
/// Distribution v1.1 registry, enforcing an optional `expected_root_digest` (`Errno::ESTALE` on
/// mismatch or concurrent commit during export) and returning the exact root head captured BEFORE
/// export/upload (`#134` R3-H16).
#[allow(clippy::too_many_arguments)]
pub async fn export_and_push_oci_image_checked<
    H: HeadStore + 'static,
    P: PackStore + 'static,
    T: OciTransport,
>(
    fs: &CowFs<H, P>,
    client: &OciClient<T>,
    repo: &str,
    reference: &str,
    export_opts: &OciTarExportOptions,
    architecture: &str,
    os: &str,
    runtime_config: Option<OciRuntimeConfig>,
    expected_root_digest: Option<cowtree::Digest>,
) -> Result<CowfsOciPushResp> {
    let export_head = fs.current_head();
    if let Some(expected) = expected_root_digest
        && export_head.root != expected
    {
        return Err(Errno::ESTALE);
    }
    let layer = export_cowfs_oci_tar_layer(fs, export_opts).await?;
    let post_export_head = fs.current_head();
    if post_export_head.root != export_head.root || post_export_head.epoch != export_head.epoch {
        return Err(Errno::ESTALE);
    }
    let (_cfg, cfg_bytes, cfg_desc) = build_oci_image_config(
        vec![layer.diff_id.clone()],
        architecture,
        os,
        runtime_config,
    )?;
    let layer_desc = OciDescriptor {
        media_type: layer.media_type.clone(),
        digest: layer.blob_digest.clone(),
        size: layer.blob_size,
        urls: None,
        annotations: None,
        artifact_type: None,
        platform: None,
        data: None,
    };
    let (_manifest, manifest_bytes, _mdig) =
        build_oci_image_manifest(cfg_desc.clone(), vec![layer_desc], None)?;

    let mut bytes_pushed = 0u64;
    if client.head_blob(repo, &cfg_desc.digest).await?.is_none() {
        client
            .put_blob_monolithic(repo, &cfg_desc.digest, &cfg_bytes)
            .await?;
        bytes_pushed += cfg_bytes.len() as u64;
    }
    if client.head_blob(repo, &layer.blob_digest).await?.is_none() {
        client
            .put_blob_monolithic(repo, &layer.blob_digest, &layer.bytes)
            .await?;
        bytes_pushed += layer.blob_size;
    }
    let (manifest_digest, _) = client
        .put_manifest(
            repo,
            reference,
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            &manifest_bytes,
        )
        .await?;
    use base64::Engine as _;
    let manifest_bytes_b64 = (manifest_bytes.len() <= 2 * 1024 * 1024)
        .then(|| base64::engine::general_purpose::STANDARD.encode(&manifest_bytes));
    Ok(CowfsOciPushResp {
        repo: repo.into(),
        reference: reference.into(),
        manifest_digest,
        media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
        shards: 1,
        packs_pushed: 1,
        bytes_pushed,
        volume: Some(export_head.volume.0),
        root_sha384: Some(export_head.root.to_hex()),
        manifest_size: Some(manifest_bytes.len() as u64),
        manifest_bytes_b64,
    })
}

/// Summary returned by [`import_tar_to_directory`].
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirImportReport {
    pub entries_imported: u64,
    pub inodes_created: u64,
    pub uncompressed_bytes: u64,
    pub diff_id: String,
    pub tree_sha384: String,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn create_host_symlink(target: &str, link_path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path).map_err(|_| Errno::EIO)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, link_path);
        Err(Errno::EOPNOTSUPP)
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn set_host_mode(path: &std::path::Path, mode: u16) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(u32::from(mode)))
            .map_err(|_| Errno::EIO)
    }
    #[cfg(not(unix))]
    {
        // Never silently drop executable (`+x`) or permission bits on WASI / non-Unix hosts
        // (`#134` H10): WASI callers must pass `os_posix::chmod` via
        // `import_tar_to_directory_with_ops`.
        let _ = (path, mode);
        Err(Errno::EOPNOTSUPP)
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn host_mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        if meta.is_dir() { 0o755 } else { 0o644 }
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn remove_host_entry(path: &std::path::Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                std::fs::remove_dir_all(path).map_err(|_| Errno::EIO)
            } else {
                std::fs::remove_file(path).map_err(|_| Errno::EIO)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Errno::EIO),
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn remove_host_lower_only(
    dir: &std::path::Path,
    dir_prefix: &str,
    created_in_layer: &HashSet<String>,
) -> Result<()> {
    let entries = std::fs::read_dir(dir).map_err(|_| Errno::EIO)?;
    for entry_res in entries {
        let entry = entry_res.map_err(|_| Errno::EIO)?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            return Err(Errno::EINVAL);
        };
        if name == "." || name == ".." {
            continue;
        }
        let child_path = format!("{dir_prefix}/{name}");
        let desc_prefix = format!("{child_path}/");
        let has_desc = created_in_layer.iter().any(|p| p.starts_with(&desc_prefix));
        let created_here = created_in_layer.contains(&child_path);
        let full = dir.join(name);
        let meta = std::fs::symlink_metadata(&full).map_err(|_| Errno::EIO)?;
        if (created_here || has_desc) && meta.file_type().is_dir() {
            remove_host_lower_only(&full, &child_path, created_in_layer)?;
            continue;
        }
        if created_here {
            continue;
        }
        remove_host_entry(&full)?;
    }
    Ok(())
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn ensure_host_parent_dir<M>(
    root: &std::path::Path,
    comps: &[String],
    created_in_layer: &mut HashSet<String>,
    inodes_created: &mut usize,
    max_inodes: usize,
    set_mode: &mut M,
) -> Result<std::path::PathBuf>
where
    M: FnMut(&std::path::Path, u16) -> Result<()>,
{
    let mut cur = root.to_path_buf();
    let mut path_acc = String::new();
    for comp in comps {
        path_acc.push('/');
        path_acc.push_str(comp);
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(Errno::EACCES);
                }
                if !meta.file_type().is_dir() {
                    return Err(Errno::ENOTDIR);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                charge_inode(inodes_created, max_inodes)?;
                std::fs::create_dir(&cur).map_err(|_| Errno::EIO)?;
                set_mode(&cur, 0o755)?;
                created_in_layer.insert(path_acc.clone());
            }
            Err(_) => return Err(Errno::EIO),
        }
    }
    Ok(cur)
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn verify_host_multihop_symlink(
    root: &std::path::Path,
    start_dir: &[String],
    initial_target: &str,
    policy: SymlinkPolicy,
    max_path_bytes: usize,
) -> Result<()> {
    validate_symlink_target(initial_target, start_dir.len(), policy, max_path_bytes)?;
    let mut stack: Vec<String> = if initial_target.starts_with('/') {
        Vec::new()
    } else {
        start_dir.to_vec()
    };
    let mut queue: std::collections::VecDeque<String> = initial_target
        .trim_start_matches('/')
        .split('/')
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect();
    let mut hops = 0usize;
    while let Some(comp) = queue.pop_front() {
        match comp.as_str() {
            "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(Errno::EACCES);
                }
                continue;
            }
            _ => stack.push(comp),
        }
        let mut candidate = root.to_path_buf();
        for seg in &stack {
            candidate.push(seg);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
        {
            hops += 1;
            if hops > abi::MAXSYMLINKS {
                return Err(Errno::ELOOP);
            }
            let next_raw = std::fs::read_link(&candidate).map_err(|_| Errno::EIO)?;
            let next_target = next_raw.to_str().ok_or(Errno::EINVAL)?.to_owned();
            stack.pop();
            validate_symlink_target(&next_target, stack.len(), policy, max_path_bytes)?;
            if next_target.starts_with('/') {
                stack.clear();
            }
            let next_parts: Vec<String> = next_target
                .trim_start_matches('/')
                .split('/')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect();
            for p in next_parts.into_iter().rev() {
                queue.push_front(p);
            }
        }
    }
    Ok(())
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn verify_host_symlinks_in_tree(
    root: &std::path::Path,
    dir: &std::path::Path,
    dir_comps: &[String],
    policy: SymlinkPolicy,
    max_path_bytes: usize,
    depth: usize,
) -> Result<()> {
    if depth > 256 {
        return Err(Errno::ELOOP);
    }
    let entries = std::fs::read_dir(dir).map_err(|_| Errno::EIO)?;
    for entry_res in entries {
        let entry = entry_res.map_err(|_| Errno::EIO)?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            return Err(Errno::EINVAL);
        };
        if name == "." || name == ".." {
            continue;
        }
        let child = dir.join(name);
        let meta = std::fs::symlink_metadata(&child).map_err(|_| Errno::EIO)?;
        let mut child_comps = dir_comps.to_vec();
        child_comps.push(name.to_owned());
        if meta.file_type().is_dir() {
            verify_host_symlinks_in_tree(
                root,
                &child,
                &child_comps,
                policy,
                max_path_bytes,
                depth + 1,
            )?;
        } else if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&child).map_err(|_| Errno::EIO)?;
            let target_str = target.to_str().ok_or(Errno::EINVAL)?;
            verify_host_multihop_symlink(root, dir_comps, target_str, policy, max_path_bytes)?;
        }
    }
    Ok(())
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn hash_dir_recursive<G>(
    dir: &std::path::Path,
    rel_prefix: &str,
    hasher: &mut sha2::Sha384,
    entries: &mut u64,
    total_bytes: &mut u64,
    depth: usize,
    get_mode: &mut G,
) -> Result<()>
where
    G: FnMut(&std::path::Path, &std::fs::Metadata) -> Result<u32>,
{
    if depth > 256 {
        return Err(Errno::ELOOP);
    }
    let mut names = Vec::new();
    for entry_res in std::fs::read_dir(dir).map_err(|_| Errno::EIO)? {
        let entry = entry_res.map_err(|_| Errno::EIO)?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            return Err(Errno::EINVAL);
        };
        if name == "." || name == ".." {
            continue;
        }
        names.push(name.to_owned());
    }
    names.sort();
    let mut buf = vec![0u8; 64 * 1024];
    for name in names {
        let full = dir.join(&name);
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let meta = std::fs::symlink_metadata(&full).map_err(|_| Errno::EIO)?;
        *entries = entries.saturating_add(1);
        hasher.update((rel.len() as u64).to_be_bytes());
        hasher.update(rel.as_bytes());
        hasher.update((get_mode(&full, &meta)? & 0o7777).to_be_bytes());
        let ft = meta.file_type();
        if ft.is_dir() {
            hasher.update(b"D");
            hash_dir_recursive(&full, &rel, hasher, entries, total_bytes, depth + 1, get_mode)?;
        } else if ft.is_symlink() {
            hasher.update(b"L");
            let target = std::fs::read_link(&full).map_err(|_| Errno::EIO)?;
            let target_str = target.to_str().ok_or(Errno::EINVAL)?;
            hasher.update((target_str.len() as u64).to_be_bytes());
            hasher.update(target_str.as_bytes());
        } else if ft.is_file() {
            hasher.update(b"F");
            let mut f = std::fs::File::open(&full).map_err(|_| Errno::EIO)?;
            let mut fh = sha2::Sha384::new();
            let mut file_len = 0u64;
            loop {
                let n = f.read(&mut buf).map_err(|_| Errno::EIO)?;
                if n == 0 {
                    break;
                }
                fh.update(&buf[..n]);
                file_len = file_len.saturating_add(n as u64);
            }
            *total_bytes = total_bytes.saturating_add(file_len);
            hasher.update(file_len.to_be_bytes());
            hasher.update(fh.finalize());
        } else {
            return Err(Errno::EPERM);
        }
    }
    Ok(())
}

/// Compute a deterministic canonical SHA-384 digest over a directory tree without following
/// symlinks, returning `(sha384_hex, entry_count, total_file_bytes)`.
///
/// NOTE (`#134` H9): This digest hashes a host directory tree (`os.ddi.tree.sha384.v1`); it is
/// **NOT** an `os-cowfs` cowtree Merkle root head digest and must not be registered in a catalog
/// entry as a cowfs `root_digest_sha384`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn compute_directory_tree_sha384(dir: &std::path::Path) -> Result<(String, u64, u64)> {
    compute_directory_tree_sha384_with_mode(dir, |_, meta| Ok(host_mode(meta)))
}

/// Like [`compute_directory_tree_sha384`], accepting a mode-reader hook so `wasm32-wasip1`
/// callers (`importctl`) can query real POSIX permission bits via `os_posix::stat`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn compute_directory_tree_sha384_with_mode<G>(
    dir: &std::path::Path,
    mut get_mode: G,
) -> Result<(String, u64, u64)>
where
    G: FnMut(&std::path::Path, &std::fs::Metadata) -> Result<u32>,
{
    let meta = std::fs::symlink_metadata(dir).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Errno::ENOENT,
        io::ErrorKind::PermissionDenied => Errno::EACCES,
        _ => Errno::EIO,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(Errno::ENOTDIR);
    }
    let mut hasher = sha2::Sha384::new();
    hasher.update(b"os.ddi.tree.sha384.v1");
    let mut entries = 0u64;
    let mut total_bytes = 0u64;
    hash_dir_recursive(
        dir,
        "",
        &mut hasher,
        &mut entries,
        &mut total_bytes,
        0,
        &mut get_mode,
    )?;
    let out: [u8; 48] = hasher.finalize().into();
    Ok((os_image::hex(&out), entries, total_bytes))
}

/// Extract a `.tar` or `.tar.gz`/`.tgz` archive faithfully into `target_dir` (native Linux and
/// WASI `importctl`), enforcing **ONLY** archive safety (malformed/truncated headers & payloads,
/// `..` traversal, NUL bytes, invalid UTF-8, symlink length/loop limits, device/FIFO rejection,
/// setuid policy, byte & inode quotas). Never inspects or rejects ELF binaries (`\x7fELF`),
/// `.so`/`.a` libraries, scripts, or arbitrary data blobs.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn import_tar_to_directory(
    bytes: &[u8],
    target_dir: &std::path::Path,
    opts: &OciTarImportOptions,
) -> Result<DirImportReport> {
    import_tar_to_directory_with_ops(
        bytes,
        target_dir,
        opts,
        create_host_symlink,
        set_host_mode,
        |_, meta| Ok(host_mode(meta)),
    )
}

/// Like [`import_tar_to_directory`], accepting an explicit symlink-creation callback.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn import_tar_to_directory_with_symlink<F>(
    bytes: &[u8],
    target_dir: &std::path::Path,
    opts: &OciTarImportOptions,
    make_symlink: F,
) -> Result<DirImportReport>
where
    F: FnMut(&str, &std::path::Path) -> Result<()>,
{
    import_tar_to_directory_with_ops(
        bytes,
        target_dir,
        opts,
        make_symlink,
        set_host_mode,
        |_, meta| Ok(host_mode(meta)),
    )
}

/// Like [`import_tar_to_directory`], accepting explicit `make_symlink`, `set_mode`, and `get_mode`
/// callbacks so `wasm32-wasip1` callers (`importctl`) preserve symlinks and POSIX permission bits
/// (including `+x` on `/usr/bin/init`, `#134` H10) via `os_posix::{symlinkat,chmod,stat}`.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn import_tar_to_directory_with_ops<F, M, G>(
    bytes: &[u8],
    target_dir: &std::path::Path,
    opts: &OciTarImportOptions,
    mut make_symlink: F,
    mut set_mode: M,
    mut get_mode: G,
) -> Result<DirImportReport>
where
    F: FnMut(&str, &std::path::Path) -> Result<()>,
    M: FnMut(&std::path::Path, u16) -> Result<()>,
    G: FnMut(&std::path::Path, &std::fs::Metadata) -> Result<u32>,
{
    if target_dir.as_os_str().is_empty() {
        return Err(Errno::EINVAL);
    }
    let created_root = match std::fs::symlink_metadata(target_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(Errno::EACCES);
            }
            if !meta.file_type().is_dir() {
                return Err(Errno::ENOTDIR);
            }
            false
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(target_dir).map_err(|e| match e.kind() {
                io::ErrorKind::PermissionDenied => Errno::EACCES,
                _ => Errno::EIO,
            })?;
            true
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(Errno::EACCES),
        Err(_) => return Err(Errno::EIO),
    };

    let res = (|| -> Result<DirImportReport> {
        let exceeded = Rc::new(Cell::new(false));
        let reader: Box<dyn Read + '_> = if is_gzip(bytes) {
            Box::new(MultiGzDecoder::new(Cursor::new(bytes)))
        } else {
            Box::new(Cursor::new(bytes))
        };
        let budget = BudgetReader::new(
            reader,
            opts.max_layer_uncompressed_bytes,
            opts.max_total_uncompressed_bytes,
            Rc::clone(&exceeded),
        );
        let mut archive = tar::Archive::new(budget);
        let mut created_in_layer: HashSet<String> = HashSet::new();
        let mut total_entries = 0usize;
        let mut inodes_created = 0usize;

        {
            let entries_iter = archive.entries().map_err(|_| {
                if exceeded.get() {
                    Errno::EFBIG
                } else {
                    Errno::EIO
                }
            })?;
            for entry_res in entries_iter {
                let mut entry = entry_res.map_err(|_| {
                    if exceeded.get() {
                        Errno::EFBIG
                    } else {
                        Errno::EIO
                    }
                })?;
                total_entries += 1;
                if total_entries > opts.max_entries {
                    return Err(Errno::EFBIG);
                }
                let etype = entry.header().entry_type();
                if matches!(
                    etype,
                    tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo
                ) {
                    return Err(Errno::EPERM);
                }
                if matches!(
                    etype,
                    tar::EntryType::GNULongName
                        | tar::EntryType::GNULongLink
                        | tar::EntryType::XHeader
                        | tar::EntryType::XGlobalHeader
                ) {
                    continue;
                }
                let raw_path = entry.path_bytes();
                let comps =
                    normalize_tar_path(&raw_path, opts.max_path_bytes, opts.max_component_bytes)?;
                if comps.is_empty() {
                    continue;
                }
                let (parent_comps, name) = (&comps[..comps.len() - 1], &comps[comps.len() - 1]);
                if parent_comps.iter().any(|c| c.starts_with(".wh.")) {
                    return Err(Errno::EINVAL);
                }
                let parent_path = ensure_host_parent_dir(
                    target_dir,
                    parent_comps,
                    &mut created_in_layer,
                    &mut inodes_created,
                    opts.max_inodes,
                    &mut set_mode,
                )?;
                let canon_path = format!("/{}", comps.join("/"));
                if name == ".wh..wh..opq" {
                    let parent_prefix = if parent_comps.is_empty() {
                        String::new()
                    } else {
                        format!("/{}", parent_comps.join("/"))
                    };
                    remove_host_lower_only(&parent_path, &parent_prefix, &created_in_layer)?;
                    continue;
                }
                if let Some(victim) = name.strip_prefix(".wh.") {
                    if victim.is_empty()
                        || victim == "."
                        || victim == ".."
                        || victim.starts_with(".wh.")
                    {
                        return Err(Errno::EINVAL);
                    }
                    check_component(victim)?;
                    remove_host_entry(&parent_path.join(victim))?;
                    continue;
                }

                let raw_mode = entry.header().mode().map_err(|_| Errno::EIO)? & 0o7777;
                if raw_mode & 0o6000 != 0 {
                    match opts.setuid_policy {
                        SetuidPolicy::Reject => return Err(Errno::EPERM),
                        SetuidPolicy::Strip => {}
                    }
                }
                let mode = (raw_mode & 0o1777) as u16;
                let dest = parent_path.join(name);
                match etype {
                    tar::EntryType::Directory => {
                        match std::fs::symlink_metadata(&dest) {
                            Ok(meta) if meta.file_type().is_dir() => {}
                            Ok(_) => {
                                charge_inode(&mut inodes_created, opts.max_inodes)?;
                                remove_host_entry(&dest)?;
                                std::fs::create_dir(&dest).map_err(|_| Errno::EIO)?;
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                charge_inode(&mut inodes_created, opts.max_inodes)?;
                                std::fs::create_dir(&dest).map_err(|_| Errno::EIO)?;
                            }
                            Err(_) => return Err(Errno::EIO),
                        }
                        set_mode(&dest, mode)?;
                        created_in_layer.insert(canon_path);
                    }
                    tar::EntryType::Regular | tar::EntryType::Continuous => {
                        let size = entry.header().size().map_err(|_| Errno::EIO)?;
                        if size > opts.max_file_bytes {
                            return Err(Errno::EFBIG);
                        }
                        charge_inode(&mut inodes_created, opts.max_inodes)?;
                        remove_host_entry(&dest)?;
                        let mut f = std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&dest)
                            .map_err(|_| Errno::EIO)?;
                        let mut offset = 0u64;
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            let n = entry.read(&mut buf).map_err(|_| {
                                if exceeded.get() {
                                    Errno::EFBIG
                                } else {
                                    Errno::EIO
                                }
                            })?;
                            if n == 0 {
                                break;
                            }
                            let next_off = offset.checked_add(n as u64).ok_or(Errno::EFBIG)?;
                            if next_off > opts.max_file_bytes {
                                return Err(Errno::EFBIG);
                            }
                            f.write_all(&buf[..n]).map_err(|_| Errno::EIO)?;
                            offset = next_off;
                        }
                        if offset != size {
                            return Err(Errno::EIO);
                        }
                        drop(f);
                        set_mode(&dest, mode)?;
                        created_in_layer.insert(canon_path);
                    }
                    tar::EntryType::Link => {
                        let raw_link = entry.link_name_bytes().ok_or(Errno::EINVAL)?;
                        let target_comps = normalize_tar_path(
                            &raw_link,
                            opts.max_path_bytes,
                            opts.max_component_bytes,
                        )?;
                        if target_comps.is_empty() {
                            return Err(Errno::EPERM);
                        }
                        let mut target_path = target_dir.to_path_buf();
                        for (idx, seg) in target_comps.iter().enumerate() {
                            target_path.push(seg);
                            let meta =
                                std::fs::symlink_metadata(&target_path).map_err(|_| Errno::ENOENT)?;
                            if idx + 1 < target_comps.len() {
                                if meta.file_type().is_symlink() {
                                    return Err(Errno::EACCES);
                                }
                                if !meta.file_type().is_dir() {
                                    return Err(Errno::ENOTDIR);
                                }
                            } else if !meta.file_type().is_file() {
                                return Err(Errno::EPERM);
                            }
                        }
                        remove_host_entry(&dest)?;
                        std::fs::hard_link(&target_path, &dest).map_err(|_| Errno::EIO)?;
                        created_in_layer.insert(canon_path);
                    }
                    tar::EntryType::Symlink => {
                        let raw_link = entry.link_name_bytes().ok_or(Errno::EINVAL)?;
                        let target_str =
                            std::str::from_utf8(&raw_link).map_err(|_| Errno::EINVAL)?;
                        validate_symlink_target(
                            target_str,
                            parent_comps.len(),
                            opts.symlink_policy,
                            opts.max_path_bytes,
                        )?;
                        charge_inode(&mut inodes_created, opts.max_inodes)?;
                        remove_host_entry(&dest)?;
                        make_symlink(target_str, &dest)?;
                        created_in_layer.insert(canon_path);
                    }
                    _ => return Err(Errno::EPERM),
                }
            }
        }

        let budget = archive.into_inner();
        let (diff_id, layer_bytes) = budget.drain_and_finish()?;
        if layer_bytes > 0 && !layer_bytes.is_multiple_of(512) {
            return Err(Errno::EIO);
        }
        verify_host_symlinks_in_tree(
            target_dir,
            target_dir,
            &[],
            opts.symlink_policy,
            opts.max_path_bytes,
            0,
        )?;
        let (tree_sha384, _, _) =
            compute_directory_tree_sha384_with_mode(target_dir, &mut get_mode)?;
        Ok(DirImportReport {
            entries_imported: total_entries as u64,
            inodes_created: inodes_created as u64,
            uncompressed_bytes: layer_bytes,
            diff_id,
            tree_sha384,
        })
    })();

    if res.is_err() && created_root {
        let _ = std::fs::remove_dir_all(target_dir);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
    use vfs::now_or_never;

    fn test_clock() -> crate::CowFsClock {
        Rc::new(|| Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        })
    }

    fn build_tar(f: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        f(&mut builder);
        builder.into_inner().unwrap()
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzBuilder::new().write(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn append_file(b: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32, data: &[u8]) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(mode);
        h.set_size(data.len() as u64);
        h.set_mtime(1_700_000_000);
        h.set_cksum();
        b.append_data(&mut h, path, Cursor::new(data)).unwrap();
    }

    fn append_pax_path_entry(b: &mut tar::Builder<Vec<u8>>, raw_path: &[u8], data: &[u8]) {
        // PAX extended header record: "<len> path=<raw_path>\n"
        let body_len_no_digits = b" path=".len() + raw_path.len() + 1;
        let mut total = body_len_no_digits + 1;
        loop {
            let digits = total.to_string().len();
            if digits + body_len_no_digits == total {
                break;
            }
            total = digits + body_len_no_digits;
        }
        let mut pax = Vec::with_capacity(total);
        pax.extend_from_slice(total.to_string().as_bytes());
        pax.extend_from_slice(b" path=");
        pax.extend_from_slice(raw_path);
        pax.push(b'\n');

        let mut ph = tar::Header::new_ustar();
        ph.set_entry_type(tar::EntryType::XHeader);
        ph.set_size(pax.len() as u64);
        ph.set_mode(0o644);
        ph.set_cksum();
        b.append_data(&mut ph, "PaxHeader", Cursor::new(&pax))
            .unwrap();

        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "fallback.bin", Cursor::new(data))
            .unwrap();
    }

    fn read_cowfs_file(
        fs: &CowFs<MemoryHeadStore, MemoryPackStore>,
        path: &str,
    ) -> Vec<u8> {
        now_or_never(async {
            let cred = Cred::root();
            let mut cur = fs.root();
            for comp in path.trim_start_matches('/').split('/') {
                cur = fs.lookup(&cred, &cur, comp).await.unwrap().handle;
            }
            let meta = fs.metadata(&cred, &cur).await.unwrap();
            let mut opts = OpenOptions::new();
            opts.read(true);
            let open = fs.open(&cred, &cur, &opts).await.unwrap();
            let mut out = vec![0u8; meta.size as usize];
            let mut off = 0usize;
            while off < out.len() {
                let n = fs.read_at(&open, &mut out[off..], off as u64).await.unwrap();
                if n == 0 {
                    break;
                }
                off += n;
            }
            fs.release(&open).await.unwrap();
            out
        })
        .unwrap()
    }

    fn import_cowfs(
        bytes: &[u8],
        opts: &OciTarImportOptions,
    ) -> Result<(
        Rc<MemoryHeadStore>,
        Rc<MemoryPackStore>,
        VolumeId,
        OciImportReport,
    )> {
        now_or_never(async {
            let head = Rc::new(MemoryHeadStore::new());
            let packs = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("tar-unit-test".into());
            let rep = import_oci_tar_layers(
                Rc::clone(&head),
                Rc::clone(&packs),
                vol.clone(),
                &[OciTarLayerInput {
                    bytes,
                    expected_diff_id: None,
                }],
                opts,
                None,
                CowFsConfig::local_native(test_clock()),
            )
            .await?;
            Ok((head, packs, vol, rep))
        })
        .unwrap()
    }

    #[test]
    fn linux_faithful_elf_so_archive_and_binary_blobs_import_verbatim() {
        // Minimal 64-byte ELF64 header + payload, .so, static .a, script, and full 0..=255 blob.
        let mut elf_init = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf_init.extend_from_slice(&[0u8; 8]);
        elf_init.extend_from_slice(&[2, 0, 0x3e, 0, 1, 0, 0, 0]);
        elf_init.extend_from_slice(b"raw-linux-x86_64-elf-init-payload\x00\xff");

        let mut elf_so = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 3];
        elf_so.extend_from_slice(b"shared-object-bytes\xde\xad\xbe\xef");

        let static_a = b"!<arch>\n/               0           0     0     0       4         `\n\x00\x00\x00\x00".to_vec();
        let script = b"#!/bin/sh\necho hello\n".to_vec();
        let all_bytes: Vec<u8> = (0u8..=255u8).cycle().take(4096).collect();

        let raw_tar = build_tar(|b| {
            append_file(b, "usr/bin/init", 0o755, &elf_init);
            append_file(b, "usr/lib/libfoo.so.1", 0o644, &elf_so);
            append_file(b, "usr/lib/libbar.a", 0o644, &static_a);
            append_file(b, "usr/bin/helper.sh", 0o755, &script);
            append_file(b, "usr/share/blob.bin", 0o644, &all_bytes);
        });
        let gz_tar = gzip_bytes(&raw_tar);

        for (label, archive) in [("tar", &raw_tar), ("tar.gz", &gz_tar)] {
            let (head, packs, vol, rep) =
                import_cowfs(archive, &OciTarImportOptions::default()).expect(label);
            assert_eq!(rep.entries_imported, 5);
            let fs = now_or_never(CowFs::open(
                head,
                packs,
                vol,
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(test_clock()),
            ))
            .unwrap()
            .unwrap();
            assert_eq!(read_cowfs_file(&fs, "/usr/bin/init"), elf_init, "{label}");
            assert_eq!(read_cowfs_file(&fs, "/usr/lib/libfoo.so.1"), elf_so, "{label}");
            assert_eq!(read_cowfs_file(&fs, "/usr/lib/libbar.a"), static_a, "{label}");
            assert_eq!(read_cowfs_file(&fs, "/usr/bin/helper.sh"), script, "{label}");
            assert_eq!(read_cowfs_file(&fs, "/usr/share/blob.bin"), all_bytes, "{label}");

            let tmp_dir = std::env::temp_dir().join(format!(
                "os-cowfs-elf-{label}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            let drep =
                import_tar_to_directory(archive, &tmp_dir, &OciTarImportOptions::default())
                    .expect(label);
            assert_eq!(drep.entries_imported, 5);
            assert_eq!(drep.tree_sha384.len(), 96);
            assert_eq!(std::fs::read(tmp_dir.join("usr/bin/init")).unwrap(), elf_init);
            assert_eq!(
                std::fs::read(tmp_dir.join("usr/lib/libfoo.so.1")).unwrap(),
                elf_so
            );
            assert_eq!(
                std::fs::read(tmp_dir.join("usr/share/blob.bin")).unwrap(),
                all_bytes
            );
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }

    fn import_cowfs_err(bytes: &[u8], opts: &OciTarImportOptions) -> Errno {
        match import_cowfs(bytes, opts) {
            Ok(_) => panic!("expected import error, got Ok"),
            Err(e) => e,
        }
    }

    #[test]
    fn archive_safety_rejects_traversal_nul_non_utf8_truncation_and_quotas() {
        // 1. `..` path traversal rejected (via raw header bytes so tar::Builder doesn't block us).
        let mut dotdot = vec![0u8; 2048];
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(1);
        h.set_mode(0o644);
        let hbytes = h.as_mut_bytes();
        let bad = b"a/../../etc/passwd";
        hbytes[..bad.len()].copy_from_slice(bad);
        h.set_cksum();
        dotdot[..512].copy_from_slice(h.as_bytes());
        dotdot[512] = b'x';
        assert_eq!(
            import_cowfs_err(&dotdot, &OciTarImportOptions::default()),
            Errno::EACCES
        );

        // 2. Embedded NUL byte in PAX path rejected.
        let nul_tar = build_tar(|b| append_pax_path_entry(b, b"usr/bin/bad\0name", b"x"));
        assert_eq!(
            import_cowfs_err(&nul_tar, &OciTarImportOptions::default()),
            Errno::EINVAL
        );

        // 3. Invalid UTF-8 in PAX path rejected.
        let non_utf8_tar = build_tar(|b| append_pax_path_entry(b, b"usr/bin/\xff\xfe", b"x"));
        assert_eq!(
            import_cowfs_err(&non_utf8_tar, &OciTarImportOptions::default()),
            Errno::EINVAL
        );

        // 4. Truncated tar header, truncated payload, and truncated gzip rejected.
        let good_tar = build_tar(|b| append_file(b, "usr/bin/data", 0o644, &[0x42u8; 2048]));
        assert_eq!(
            import_cowfs_err(&good_tar[..200], &OciTarImportOptions::default()),
            Errno::EIO
        );
        // Header (512B) + only 100 bytes of a 2048-byte file.
        assert_eq!(
            import_cowfs_err(&good_tar[..612], &OciTarImportOptions::default()),
            Errno::EIO
        );
        // Header (512B) + 512 bytes (block-aligned!) of a 2048-byte file.
        assert_eq!(
            import_cowfs_err(&good_tar[..1024], &OciTarImportOptions::default()),
            Errno::EIO
        );
        let gz = gzip_bytes(&good_tar);
        assert_eq!(
            import_cowfs_err(&gz[..gz.len() / 2], &OciTarImportOptions::default()),
            Errno::EIO
        );

        // 5. Byte quota overrun rejected.
        assert_eq!(
            import_cowfs_err(
                &good_tar,
                &OciTarImportOptions {
                    max_layer_uncompressed_bytes: 1024,
                    ..Default::default()
                },
            ),
            Errno::EFBIG
        );

        // 6. Inode quota overrun (including implicit nested parent directories!) rejected.
        // Single tar entry `a/b/c/d/e/f.bin` creates 5 implicit dirs + 1 file = 6 inodes.
        let deep_tar = build_tar(|b| append_file(b, "a/b/c/d/e/f.bin", 0o644, b"ok"));
        assert_eq!(
            import_cowfs_err(
                &deep_tar,
                &OciTarImportOptions {
                    max_entries: 100,
                    max_inodes: 5,
                    ..Default::default()
                },
            ),
            Errno::EFBIG
        );
        assert!(
            import_cowfs(
                &deep_tar,
                &OciTarImportOptions {
                    max_entries: 100,
                    max_inodes: 6,
                    ..Default::default()
                },
            )
            .is_ok()
        );
        let tmp_dir = std::env::temp_dir().join(format!("os-cowfs-quota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert_eq!(
            import_tar_to_directory(
                &deep_tar,
                &tmp_dir,
                &OciTarImportOptions {
                    max_entries: 100,
                    max_inodes: 5,
                    ..Default::default()
                },
            )
            .unwrap_err(),
            Errno::EFBIG
        );
        // Clean rollback when created_root == true.
        assert!(!tmp_dir.exists());

        // 7. Symlink target length > max_path_bytes rejected.
        let long_target = "a/".repeat(64) + "leaf";
        let sym_tar = build_tar(|b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            b.append_link(&mut h, "link", &long_target).unwrap();
        });
        assert_eq!(
            import_cowfs_err(
                &sym_tar,
                &OciTarImportOptions {
                    max_path_bytes: 32,
                    ..Default::default()
                },
            ),
            Errno::EINVAL
        );
    }

    #[test]
    fn h10_directory_import_preserves_exec_mode_and_invokes_mode_hook() {
        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        elf.extend_from_slice(b"exec-init");
        let archive = build_tar(|b| {
            append_file(b, "usr/bin/init", 0o755, &elf);
            append_file(b, "etc/data.txt", 0o644, b"plain");
        });
        let tmp_dir =
            std::env::temp_dir().join(format!("os-cowfs-h10-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let mut recorded_modes: Vec<(String, u16)> = Vec::new();
        let rep = import_tar_to_directory_with_ops(
            &archive,
            &tmp_dir,
            &OciTarImportOptions::default(),
            create_host_symlink,
            |path, mode| {
                let rel = path
                    .strip_prefix(&tmp_dir)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                recorded_modes.push((rel, mode));
                set_host_mode(path, mode)
            },
            |_, meta| Ok(host_mode(meta)),
        )
        .unwrap();
        assert_eq!(rep.entries_imported, 2);
        assert!(
            recorded_modes.contains(&("usr".to_string(), 0o755))
                && recorded_modes.contains(&("usr/bin".to_string(), 0o755))
                && recorded_modes.contains(&("usr/bin/init".to_string(), 0o755))
                && recorded_modes.contains(&("etc/data.txt".to_string(), 0o644)),
            "unexpected recorded set_mode calls: {recorded_modes:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let init_mode = std::fs::metadata(tmp_dir.join("usr/bin/init"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(init_mode, 0o755, "ELF init must retain +x mode bits");
            let data_mode = std::fs::metadata(tmp_dir.join("etc/data.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(data_mode, 0o644);
        }
        // Hook errors propagate and roll back newly created target_dir rather than silently dropping +x.
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let err = import_tar_to_directory_with_ops(
            &archive,
            &tmp_dir,
            &OciTarImportOptions::default(),
            create_host_symlink,
            |_path, _mode| Err(Errno::EOPNOTSUPP),
            |_, meta| Ok(host_mode(meta)),
        )
        .unwrap_err();
        assert_eq!(err, Errno::EOPNOTSUPP);
        assert!(!tmp_dir.exists());
    }

    #[test]
    fn r6_h16_expected_root_checked_pre_commit_and_fresh_root_is_deterministic() {
        let mut b = tar::Builder::new(Vec::new());
        append_file(&mut b, "usr/bin/app", 0o755, b"#!/bin/sh\necho deterministic\n");
        append_file(&mut b, "etc/release", 0o644, b"v1.0.0\n");
        let archive = b.into_inner().unwrap();

        let fixed_ts = 1_700_000_123u64;
        let wrong_root = cowtree::Digest::from_hex(&"fe".repeat(48)).unwrap();
        let target_vol = VolumeId("vol-official-det".into());

        let clock_a: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
            sec: 1_710_000_001,
            nsec: 111,
        });
        let clock_b: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
            sec: 1_799_999_999,
            nsec: 999,
        });

        now_or_never(async {
            // (b) Dry-run computes deterministic root WITHOUT creating the target volume.
            let hs_dry = Rc::new(MemoryHeadStore::new());
            let ps_dry = Rc::new(MemoryPackStore::new());
            let dry_rep = import_oci_tar_layers(
                Rc::clone(&hs_dry),
                Rc::clone(&ps_dry),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    stage_timestamp_secs: Some(fixed_ts),
                    dry_run: true,
                    ..Default::default()
                },
                Some("snap-ignored"),
                CowFsConfig::local_native(Rc::clone(&clock_a)),
            )
            .await
            .unwrap();
            assert_eq!(dry_rep.volume, target_vol.0);
            assert!(dry_rep.snapshot.is_none());
            assert_eq!(hs_dry.read_head(&target_vol).await.unwrap_err(), Errno::ENOENT);

            // (a) Mismatched expected_root_digest on fresh unmounted import fails with ESTALE
            // without creating the target volume.
            let err_fresh = import_oci_tar_layers(
                Rc::clone(&hs_dry),
                Rc::clone(&ps_dry),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(wrong_root),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                Some("snap-bad"),
                CowFsConfig::local_native(Rc::clone(&clock_a)),
            )
            .await
            .unwrap_err();
            assert_eq!(err_fresh, Errno::ESTALE);
            assert_eq!(hs_dry.read_head(&target_vol).await.unwrap_err(), Errno::ENOENT);

            // (b) Repeating a fresh import with a different wall clock AND an occupied attempt-0
            // staging slot yields the EXACT identical root_sha384 as dry_rep, and RootObject stores
            // `target_vol.0` (not the ephemeral `oci-stage-*` name).
            let expected_dig = cowtree::Digest::from_hex(&dry_rep.root).unwrap();
            let hs_1 = Rc::new(MemoryHeadStore::new());
            let ps_1 = Rc::new(MemoryPackStore::new());
            let rep_1 = import_oci_tar_layers(
                Rc::clone(&hs_1),
                Rc::clone(&ps_1),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(expected_dig),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                Some("v1"),
                CowFsConfig::local_native(Rc::clone(&clock_a)),
            )
            .await
            .unwrap();
            assert_eq!(rep_1.root, dry_rep.root);
            let head_1 = hs_1.read_head(&target_vol).await.unwrap();
            let root_bytes = hs_1.get_node(&head_1.root).await.unwrap();
            let root_obj = cowtree::RootObject::decode_verified(&head_1.root, &root_bytes).unwrap();
            assert_eq!(root_obj.volume_uuid, target_vol.0);

            let hs_2 = Rc::new(MemoryHeadStore::new());
            let ps_2 = Rc::new(MemoryPackStore::new());
            // Force staging name with an independent nonce to verify unpredictable staging names
            // never perturb the deterministic root digest (which hashes logical `target_vol`).
            let colliding = make_staging_volume_id_with_nonce(
                &target_vol,
                (clock_b)(),
                0,
                0,
                &[0x11; 32],
            );
            CowFs::format_volume(&*hs_2, &*ps_2, colliding, 0, 0, 0o755, (clock_b)())
                .await
                .unwrap();
            let rep_2 = import_oci_tar_layers(
                Rc::clone(&hs_2),
                Rc::clone(&ps_2),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(expected_dig),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                None,
                CowFsConfig::local_native(Rc::clone(&clock_b)),
            )
            .await
            .unwrap();
            assert_eq!(rep_2.root, rep_1.root);

            // (a) Mismatched expected_root_digest on EXISTING unmounted volume returns ESTALE and
            // leaves the target volume head, epoch, and snapshots completely untouched.
            let mut b2 = tar::Builder::new(Vec::new());
            append_file(&mut b2, "etc/release", 0o644, b"v2.0.0\n");
            let archive_v2 = b2.into_inner().unwrap();
            let err_unmounted = import_oci_tar_layers(
                Rc::clone(&hs_1),
                Rc::clone(&ps_1),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive_v2,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(wrong_root),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                Some("v2-bad"),
                CowFsConfig::local_native(Rc::clone(&clock_b)),
            )
            .await
            .unwrap_err();
            assert_eq!(err_unmounted, Errno::ESTALE);
            let head_after_unmounted = hs_1.read_head(&target_vol).await.unwrap();
            assert_eq!(head_after_unmounted.root, head_1.root);
            assert_eq!(head_after_unmounted.epoch, head_1.epoch);
            assert!(hs_1.get_snapshot(&target_vol, "v2-bad").await.is_err());

            // (a) Mismatched expected_root_digest on EXISTING mounted RW volume returns ESTALE
            // without adopting or creating the requested snapshot; also verify has_dirty_overlay().
            let mounted = CowFs::open(
                Rc::clone(&hs_1),
                Rc::clone(&ps_1),
                target_vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(Rc::clone(&clock_b)),
            )
            .await
            .unwrap();
            assert!(!mounted.has_dirty_overlay());
            let m_head_before = mounted.current_head();
            let dry_v2 = import_oci_tar_layers_into_mounted(
                &mounted,
                &[OciTarLayerInput {
                    bytes: &archive_v2,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    stage_timestamp_secs: Some(fixed_ts),
                    dry_run: true,
                    ..Default::default()
                },
                Some("v2-dry"),
                CowFsConfig::local_native(Rc::clone(&clock_b)),
            )
            .await
            .unwrap();
            assert_eq!(mounted.current_head().root, m_head_before.root);
            assert!(hs_1.get_snapshot(&target_vol, "v2-dry").await.is_err());

            let err_mounted = import_oci_tar_layers_into_mounted(
                &mounted,
                &[OciTarLayerInput {
                    bytes: &archive_v2,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(wrong_root),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                Some("v2-mounted-bad"),
                CowFsConfig::local_native(Rc::clone(&clock_b)),
            )
            .await
            .unwrap_err();
            assert_eq!(err_mounted, Errno::ESTALE);
            assert_eq!(mounted.current_head().root, m_head_before.root);
            assert_eq!(mounted.current_head().epoch, m_head_before.epoch);
            assert!(hs_1.get_snapshot(&target_vol, "v2-mounted-bad").await.is_err());

            // Matching expected_root_digest promotes cleanly.
            let v2_dig = cowtree::Digest::from_hex(&dry_v2.root).unwrap();
            let ok_mounted = import_oci_tar_layers_into_mounted(
                &mounted,
                &[OciTarLayerInput {
                    bytes: &archive_v2,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(v2_dig),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                Some("v2-ok"),
                CowFsConfig::local_native(Rc::clone(&clock_b)),
            )
            .await
            .unwrap();
            assert_eq!(ok_mounted.root, dry_v2.root);
            assert_eq!(mounted.current_head().root, v2_dig);
            assert!(hs_1.get_snapshot(&target_vol, "v2-ok").await.is_ok());
            mounted.close_clean().await.unwrap();
        });
    }

    #[test]
    fn r7_h21_mounted_import_never_commits_dirty_target_on_estale() {
        let mut b = tar::Builder::new(Vec::new());
        append_file(&mut b, "etc/release", 0o644, b"v2-guarded\n");
        let archive = b.into_inner().unwrap();

        let fixed_ts = 1_700_000_222u64;
        let wrong_root = cowtree::Digest::from_hex(&"ab".repeat(48)).unwrap();
        let target_vol = VolumeId("vol-r7-h21".into());
        let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
            sec: 1_720_000_000,
            nsec: 0,
        });

        now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            CowFs::format_volume(&*hs, &*ps, target_vol.clone(), 0, 0, 0o755, (clock)())
                .await
                .unwrap();
            let mounted = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    target_vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clock)),
                )
                .await
                .unwrap(),
            );
            let dry = import_oci_tar_layers_into_mounted(
                &mounted,
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    stage_timestamp_secs: Some(fixed_ts),
                    dry_run: true,
                    ..Default::default()
                },
                None,
                CowFsConfig::local_native(Rc::clone(&clock)),
            )
            .await
            .unwrap();
            let dry_dig = cowtree::Digest::from_hex(&dry.root).unwrap();

            // 1. Pre-existing uncommitted dirty write on target mount: guarded import MUST return
            //    ESTALE without calling `commit_tx_group()` or advancing root/epoch.
            let cred = root_cred_zero_umask();
            let mut open_opts = OpenOptions::new();
            open_opts.write(true).create(true);
            let (_, fd) = mounted
                .create(&cred, &mounted.root(), "pending.txt", 0o644, &open_opts)
                .await
                .unwrap();
            mounted
                .write_at(&fd, b"uncommitted", WriteAt::Offset(0))
                .await
                .unwrap();
            mounted.release(&fd).await.unwrap();
            assert!(mounted.has_dirty_overlay());
            let head_before = mounted.current_head();

            for candidate_root in [wrong_root, dry_dig] {
                let err = import_oci_tar_layers_into_mounted(
                    &mounted,
                    &[OciTarLayerInput {
                        bytes: &archive,
                        expected_diff_id: None,
                    }],
                    &OciTarImportOptions {
                        expected_root_digest: Some(candidate_root),
                        stage_timestamp_secs: Some(fixed_ts),
                        ..Default::default()
                    },
                    Some("should-not-exist"),
                    CowFsConfig::local_native(Rc::clone(&clock)),
                )
                .await
                .unwrap_err();
                assert_eq!(err, Errno::ESTALE);
                assert!(mounted.has_dirty_overlay());
                assert_eq!(mounted.current_head().root, head_before.root);
                assert_eq!(mounted.current_head().epoch, head_before.epoch);
                let stored = hs.read_head(&target_vol).await.unwrap();
                assert_eq!(stored.root, head_before.root);
                assert_eq!(stored.epoch, head_before.epoch);
                assert!(hs.get_snapshot(&target_vol, "should-not-exist").await.is_err());
            }
            assert_eq!(hs.list_volumes().await.unwrap().len(), 1);

            // 2. Clean mount at entry, with a concurrent UNCOMMITTED dirty write arriving during
            //    staging: `adopt_verified_root` MUST return ESTALE without flushing/advancing head.
            mounted.commit_tx_group().await.unwrap();
            assert!(!mounted.has_dirty_overlay());
            let clean_head = mounted.current_head();
            let dry_clean = import_oci_tar_layers_into_mounted(
                &mounted,
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    dry_run: true,
                    ..Default::default()
                },
                None,
                CowFsConfig::local_native(Rc::clone(&clock)),
            )
            .await
            .unwrap();
            let dry_clean_dig = cowtree::Digest::from_hex(&dry_clean.root).unwrap();

            let dirtied = Rc::new(Cell::new(false));
            let race_clock: Rc<dyn Fn() -> Timespec> = {
                let mounted = Rc::clone(&mounted);
                let hs = Rc::clone(&hs);
                let dirtied = Rc::clone(&dirtied);
                let now = (clock)();
                Rc::new(move || {
                    if !dirtied.get()
                        && now_or_never(hs.list_volumes()).unwrap().unwrap().len() > 1
                    {
                        let cred = root_cred_zero_umask();
                        let mut oo = OpenOptions::new();
                        oo.write(true).create(true);
                        let (_, fd) = now_or_never(mounted.create(
                            &cred,
                            &mounted.root(),
                            "mid-stage.txt",
                            0o644,
                            &oo,
                        ))
                        .unwrap()
                        .unwrap();
                        now_or_never(mounted.write_at(&fd, b"race", WriteAt::Offset(0)))
                            .unwrap()
                            .unwrap();
                        now_or_never(mounted.release(&fd)).unwrap().unwrap();
                        dirtied.set(true);
                    }
                    now
                })
            };
            let race_err = import_oci_tar_layers_into_mounted(
                &mounted,
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(dry_clean_dig),
                    ..Default::default()
                },
                Some("race-snap"),
                CowFsConfig::local_native(race_clock),
            )
            .await
            .unwrap_err();
            assert_eq!(race_err, Errno::ESTALE);
            assert!(dirtied.get());
            assert!(mounted.has_dirty_overlay());
            assert_eq!(mounted.current_head().root, clean_head.root);
            assert_eq!(mounted.current_head().epoch, clean_head.epoch);
            let stored_after_race = hs.read_head(&target_vol).await.unwrap();
            assert_eq!(stored_after_race.root, clean_head.root);
            assert_eq!(stored_after_race.epoch, clean_head.epoch);
            assert!(hs.get_snapshot(&target_vol, "race-snap").await.is_err());
            assert_eq!(hs.list_volumes().await.unwrap().len(), 1);
            mounted.close_clean().await.unwrap();
        });
    }

    #[test]
    fn r7_h22_stage_verifies_live_writer_head_with_unpredictable_name_without_reread() {
        use cowtree::{
            BlockLoc, CommitRequest, Digest, ForkRequest, GcLockGuard, GcRoot, PackId, PackMeta,
            ReceiveCommitRequest, RoPinGuard, SnapshotRecord, VolumeHead, WriterLease,
        };
        use std::cell::RefCell;
        use vfs::BoxFuture;

        struct TamperOnReleaseHeadStore {
            inner: MemoryHeadStore,
            rogue_root: Digest,
            released_stages: RefCell<HashSet<VolumeId>>,
            reread_after_release: Cell<usize>,
            tamper_commits: Cell<usize>,
        }

        impl HeadStore for TamperOnReleaseHeadStore {
            fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
                self.inner.format_version()
            }
            fn create_volume<'a>(
                &'a self,
                head: &'a VolumeHead,
                initial_nodes: &'a [(Digest, Vec<u8>)],
            ) -> BoxFuture<'a, VolumeHead> {
                self.inner.create_volume(head, initial_nodes)
            }
            fn grace_window_secs(&self) -> u64 {
                self.inner.grace_window_secs()
            }
            fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
                if self.released_stages.borrow().contains(volume) {
                    self.reread_after_release
                        .set(self.reread_after_release.get() + 1);
                }
                self.inner.read_head(volume)
            }
            fn commit_received_root<'a>(
                &'a self,
                req: &'a ReceiveCommitRequest,
            ) -> BoxFuture<'a, VolumeHead> {
                self.inner.commit_received_root(req)
            }
            fn stage_objects<'a>(
                &'a self,
                nodes: &'a [(Digest, Vec<u8>)],
                packs: &'a [PackMeta],
                blocks: &'a [(Digest, BlockLoc)],
                now: Timespec,
            ) -> BoxFuture<'a, ()> {
                self.inner.stage_objects(nodes, packs, blocks, now)
            }
            fn pin_ro_root<'a>(
                &'a self,
                volume: &'a VolumeId,
                snapshot: Option<&'a str>,
            ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
                self.inner.pin_ro_root(volume, snapshot)
            }
            fn unpin_ro_root<'a>(&'a self, pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
                self.inner.unpin_ro_root(pin)
            }
            fn acquire_writer<'a>(
                &'a self,
                volume: &'a VolumeId,
                mode: WriterMode,
            ) -> BoxFuture<'a, WriterLease> {
                self.inner.acquire_writer(volume, mode)
            }
            fn renew_writer<'a>(&'a self, lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
                self.inner.renew_writer(lease)
            }
            fn release_writer<'a>(&'a self, lease: WriterLease) -> BoxFuture<'a, ()> {
                let vol = lease.volume.clone();
                let (inc, fence, epoch) = (lease.incarnation, lease.fence, lease.epoch);
                Box::pin(async move {
                    if vol.0.starts_with("oci-stage-") {
                        let mut op_id = [0u8; 16];
                        op_id[..8].copy_from_slice(
                            &(self.tamper_commits.get() as u64 + 1).to_be_bytes(),
                        );
                        let req = CommitRequest {
                            op_id,
                            volume: vol.clone(),
                            expected_incarnation: inc,
                            expected_fence: fence,
                            expected_epoch: epoch,
                            new_root: self.rogue_root,
                            put_nodes: Vec::new(),
                            put_packs: Vec::new(),
                            put_blocks: Vec::new(),
                            committed_at: Timespec {
                                sec: 1_720_000_009,
                                nsec: 0,
                            },
                        };
                        self.inner.commit_head(&req).await?;
                        self.tamper_commits.set(self.tamper_commits.get() + 1);
                        self.released_stages.borrow_mut().insert(vol);
                    }
                    self.inner.release_writer(lease).await
                })
            }
            fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
                self.inner.get_node(digest)
            }
            fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
                self.inner.lookup_block(digest)
            }
            fn commit_head<'a>(&'a self, req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
                self.inner.commit_head(req)
            }
            fn create_snapshot<'a>(
                &'a self,
                volume: &'a VolumeId,
                name: &'a str,
                head: &'a VolumeHead,
                now: Timespec,
            ) -> BoxFuture<'a, SnapshotRecord> {
                self.inner.create_snapshot(volume, name, head, now)
            }
            fn get_snapshot<'a>(
                &'a self,
                volume: &'a VolumeId,
                name: &'a str,
            ) -> BoxFuture<'a, SnapshotRecord> {
                self.inner.get_snapshot(volume, name)
            }
            fn list_snapshots<'a>(
                &'a self,
                volume: &'a VolumeId,
            ) -> BoxFuture<'a, Vec<SnapshotRecord>> {
                self.inner.list_snapshots(volume)
            }
            fn delete_snapshot<'a>(
                &'a self,
                volume: &'a VolumeId,
                name: &'a str,
            ) -> BoxFuture<'a, ()> {
                self.inner.delete_snapshot(volume, name)
            }
            fn fork_volume<'a>(&'a self, req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
                self.inner.fork_volume(req)
            }
            fn delete_volume<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
                self.inner.delete_volume(volume)
            }
            fn delete_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                only_if_unmodified_ephemeral: bool,
            ) -> BoxFuture<'a, bool> {
                self.inner
                    .delete_volume_with_lease(lease, only_if_unmodified_ephemeral)
            }
            fn reformat_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                new_head: &'a VolumeHead,
                initial_nodes: &'a [(Digest, Vec<u8>)],
            ) -> BoxFuture<'a, VolumeHead> {
                self.inner
                    .reformat_volume_with_lease(lease, new_head, initial_nodes)
            }
            fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
                self.inner.acquire_gc_lock(exclusive)
            }
            fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
                self.inner.list_all_roots()
            }
            fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
                self.inner.list_indexed_packs()
            }
            fn prune_abandoned_ephemeral_forks(
                &self,
                now: Timespec,
                grace_window_secs: u64,
            ) -> BoxFuture<'_, usize> {
                self.inner
                    .prune_abandoned_ephemeral_forks(now, grace_window_secs)
            }
            fn sweep_metadata<'a>(
                &'a self,
                keep_nodes: &'a HashSet<Digest>,
                keep_packs: &'a HashSet<PackId>,
                now: Timespec,
                grace_window_secs: u64,
            ) -> BoxFuture<'a, Vec<PackId>> {
                self.inner
                    .sweep_metadata(keep_nodes, keep_packs, now, grace_window_secs)
            }
        }

        let mut b = tar::Builder::new(Vec::new());
        append_file(&mut b, "etc/release", 0o644, b"authentic-a\n");
        let archive = b.into_inner().unwrap();

        let fixed_ts = 1_700_000_333u64;
        let clock: Rc<dyn Fn() -> Timespec> = Rc::new(move || Timespec {
            sec: fixed_ts,
            nsec: 0,
        });
        let target_vol = VolumeId("vol-r7-h22".into());

        // Distinct nonces produce unpredictable 32-hex `oci-stage-*` names even at fixed wall clock.
        let s1 = make_staging_volume_id_with_nonce(
            &target_vol,
            (clock)(),
            0,
            NEXT_STAGE_VOLUME_SEQ.fetch_add(1, Ordering::Relaxed),
            &cowtree::generate_pack_salt().unwrap(),
        );
        let s2 = make_staging_volume_id_with_nonce(
            &target_vol,
            (clock)(),
            0,
            NEXT_STAGE_VOLUME_SEQ.fetch_add(1, Ordering::Relaxed),
            &cowtree::generate_pack_salt().unwrap(),
        );
        assert_ne!(s1, s2);
        assert_eq!(s1.0.len(), "oci-stage-".len() + 32);

        now_or_never(async {
            let inner = MemoryHeadStore::new();
            let ps = Rc::new(MemoryPackStore::new());
            // Seed a valid rogue root node `B` in the same store so tampering on close produces a
            // real decodable root distinct from the imported root `A`.
            let rogue_vol = VolumeId("rogue-seed".into());
            let rogue_head =
                CowFs::format_volume(&inner, &*ps, rogue_vol.clone(), 0, 0, 0o755, (clock)())
                    .await
                    .unwrap();
            let rogue_root = rogue_head.root;
            inner.delete_volume(&rogue_vol).await.unwrap();

            let hs = Rc::new(TamperOnReleaseHeadStore {
                inner,
                rogue_root,
                released_stages: RefCell::new(HashSet::new()),
                reread_after_release: Cell::new(0),
                tamper_commits: Cell::new(0),
            });

            // 1. Dry-run returns authentic root `A` despite post-close overwrite of `stage_vol` to `B`.
            let dry = import_oci_tar_layers(
                Rc::clone(&hs),
                Rc::clone(&ps),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    stage_timestamp_secs: Some(fixed_ts),
                    dry_run: true,
                    ..Default::default()
                },
                None,
                CowFsConfig::local_native(Rc::clone(&clock)),
            )
            .await
            .unwrap();
            let root_a = cowtree::Digest::from_hex(&dry.root).unwrap();
            assert_ne!(root_a, rogue_root);
            assert_eq!(hs.tamper_commits.get(), 1);
            assert_eq!(hs.reread_after_release.get(), 0);

            // 2. Expecting rogue post-close root `B` fails with ESTALE before promoting.
            let err_rogue = import_oci_tar_layers(
                Rc::clone(&hs),
                Rc::clone(&ps),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(rogue_root),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                None,
                CowFsConfig::local_native(Rc::clone(&clock)),
            )
            .await
            .unwrap_err();
            assert_eq!(err_rogue, Errno::ESTALE);
            assert_eq!(hs.read_head(&target_vol).await.unwrap_err(), Errno::ENOENT);
            assert_eq!(hs.reread_after_release.get(), 0);

            // 3. Expecting authentic root `A` promotes EXACT `A` (never tampered `B`) with zero
            //    post-close `read_head(&stage_vol)` calls, and distinct random stage names across runs.
            let rep = import_oci_tar_layers(
                Rc::clone(&hs),
                Rc::clone(&ps),
                target_vol.clone(),
                &[OciTarLayerInput {
                    bytes: &archive,
                    expected_diff_id: None,
                }],
                &OciTarImportOptions {
                    expected_root_digest: Some(root_a),
                    stage_timestamp_secs: Some(fixed_ts),
                    ..Default::default()
                },
                None,
                CowFsConfig::local_native(Rc::clone(&clock)),
            )
            .await
            .unwrap();
            assert_eq!(rep.root, dry.root);
            assert_eq!(hs.read_head(&target_vol).await.unwrap().root, root_a);
            assert_eq!(hs.reread_after_release.get(), 0);
            assert_eq!(hs.released_stages.borrow().len(), 3);
        });
    }

    #[test]
    fn r7_h23_mounted_fenced_import_rejects_missing_scoped_stores() {
        let mut b = tar::Builder::new(Vec::new());
        append_file(&mut b, "etc/release", 0o644, b"remote-fail-closed\n");
        let archive = b.into_inner().unwrap();
        let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
            sec: 1_720_000_100,
            nsec: 0,
        });
        let vol = VolumeId("vol-fenced-no-scope".into());

        now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            CowFs::format_volume(&*hs, &*ps, vol.clone(), 0, 0, 0o755, (clock)())
                .await
                .unwrap();
            let mounted = CowFs::open(
                Rc::clone(&hs),
                Rc::clone(&ps),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::remote(Rc::clone(&clock)),
            )
            .await
            .unwrap();
            let head_before = mounted.current_head();
            for dry_run in [true, false] {
                let err = import_oci_tar_layers_into_mounted(
                    &mounted,
                    &[OciTarLayerInput {
                        bytes: &archive,
                        expected_diff_id: None,
                    }],
                    &OciTarImportOptions {
                        dry_run,
                        ..Default::default()
                    },
                    None,
                    CowFsConfig::remote(Rc::clone(&clock)),
                )
                .await
                .unwrap_err();
                assert_eq!(err, Errno::EOPNOTSUPP);
                assert_eq!(mounted.current_head(), head_before);
                assert_eq!(hs.list_volumes().await.unwrap().len(), 1);
            }
            mounted.close_clean().await.unwrap();
        });
    }
}
