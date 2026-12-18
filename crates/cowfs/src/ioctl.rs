//! `/dev/vdN` [`VolumeDevice`] implementation and mounted-directory `COWFS_IOC_*` dispatch
//! (`contract.md` §2.16, §5, Blueprint §3.2, #79 `L2.5c`).

use crate::fs::{CowFs, CowFsClock, CowFsConfig, CowFsOpenMode};
use crate::oci_client::OciClient;
use crate::oci_snapshot::{
    OciPullOptions, OciPushOptions, pull_cowfs_snapshot_with_options, push_cowfs_snapshot_pinned,
};
use crate::oci_tar::{
    OciTarExportOptions, OciTarImportOptions, OciTarLayerInput, SetuidPolicy,
    export_cowfs_oci_tar_layer, import_oci_tar_layers,
};
use crate::send_recv::{
    ReceiveTarget, StreamSink, StreamSource, receive_snapshot, send_snapshot_with_crypto,
};
use abi::Errno;
use abi::contract::{Durability, WriterModel, cowfs_ioctl};
use abi::registry::{
    CowfsOciExportReq, CowfsOciExportResp, CowfsOciImportReq, CowfsOciImportResp, CowfsOciPullReq,
    CowfsOciPullResp, CowfsOciPushReq, CowfsOciPushResp,
};
use os_oci::{OciReference, REGISTRY_DEFAULT_MAX_BLOB_BYTES};
use abi::repart::RepartPartitionType;
use abi::volume::{
    BlkInfoResp, BlkLeaseResp, CowfsForkReq, CowfsForkResp, CowfsFsckReq, CowfsFsckResp,
    CowfsGcReq, CowfsGcResp, CowfsInfoResp, CowfsMkfsReq, CowfsReceiveReq, CowfsReceiveResp,
    CowfsSendReq, CowfsSendResp, CowfsSnapDeleteReq, CowfsSnapEntry, CowfsSnapListResp,
    CowfsSnapshotReq, CowfsSnapshotResp, CowfsSubvolReq, CowfsSubvolResp,
    RepartGrowReq, RepartGrowResp, RepartListResp, RepartVolumeInfo, VolumeRole,
};
use cowtree::{
    BLOCK_SIZE, COWFS_FORMAT_VERSION, HeadStore, PackStore, RootObject, VolumeEncryptionMode,
    VolumeHead, VolumeId, WriterMode, digest_to_hex, is_encrypted_envelope,
};
use std::rc::Rc;
use vfs::vblk::{OciTransport, VolumeDevice};
use vfs::{BoxFuture, Cred, Filesystem, Result};

async fn enforce_oci_tar_push_policy<H: HeadStore>(
    head_store: &H,
    head: &VolumeHead,
    mounted_encrypted: bool,
    mounted_locked: bool,
    allow_public_unencrypted: bool,
) -> Result<()> {
    if mounted_encrypted || mounted_locked {
        return Err(Errno::EACCES);
    }
    if let Some(ref meta) = head.encryption {
        meta.validate()?;
    }
    let raw_root = head_store.get_node(&head.root).await?;
    let root_is_cowe = is_encrypted_envelope(&raw_root);
    match (head.encryption.as_ref(), root_is_cowe) {
        (Some(meta), false) if meta.mode == VolumeEncryptionMode::Encrypted => Err(Errno::EACCES),
        (Some(meta), true) if meta.mode == VolumeEncryptionMode::PublicUnencrypted => {
            Err(Errno::EINVAL)
        }
        (_, true) => Err(Errno::EACCES),
        (Some(_pub_meta), false) => {
            if !allow_public_unencrypted {
                return Err(Errno::EACCES);
            }
            Ok(())
        }
        (None, false) => Err(Errno::EACCES),
    }
}

fn parse_fsck_req(payload: &[u8]) -> Result<CowfsFsckReq> {
    let trimmed = payload
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|start| {
            let end = payload
                .iter()
                .rposition(|b| !b.is_ascii_whitespace())
                .map_or(start, |e| e + 1);
            &payload[start..end]
        })
        .unwrap_or(&[]);
    if trimmed.is_empty() || trimmed == b"null" {
        return Ok(CowfsFsckReq::default());
    }
    let req: CowfsFsckReq = serde_json::from_slice(trimmed).map_err(|_| Errno::EINVAL)?;
    if let Some(ref v) = req.volume
        && (v.is_empty() || v.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    if let Some(ref s) = req.snapshot
        && (s.is_empty() || s.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    Ok(req)
}

async fn run_cowfs_fsck<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: &H,
    pack_store: &P,
    default_volume: &VolumeId,
    mounted: Option<&CowFs<H, P>>,
    req: &CowfsFsckReq,
) -> Result<CowfsFsckResp> {
    if let Some(ref v) = req.volume
        && (v.is_empty() || v.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    if let Some(ref s) = req.snapshot
        && (s.is_empty() || s.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    let target = req
        .volume
        .as_ref()
        .map(|v| VolumeId(v.clone()))
        .unwrap_or_else(|| default_volume.clone());
    let exact = mounted
        .filter(|fs| fs.is_read_only() && req.volume.is_none() && req.snapshot.is_none())
        .map(|fs| fs.current_head());
    let (head, report) = if target != *default_volume
        && let Some((head, packs)) = head_store.scoped_stores(&target)
    {
        crate::fsck::verify_view(&*head, &packs, &target, req.snapshot.as_deref(), None).await?
    } else {
        crate::fsck::verify_view(
            head_store,
            pack_store,
            &target,
            req.snapshot.as_deref(),
            exact.as_ref(),
        )
        .await?
    };
    Ok(CowfsFsckResp {
        ok: report.ok,
        volume: head.volume.0,
        format_version: head.format_version,
        epoch: head.epoch,
        root: digest_to_hex(&head.root),
        subvols_checked: report.subvols_checked,
        nodes_verified: report.nodes_verified,
        extents_verified: report.extents_verified,
        packs_verified: report.packs_verified,
        orphan_inodes: report.orphan_inodes,
        errors: report.errors,
    })
}

/// Read `systemd-repart` and DPS metadata xattrs from an open [`CowFs`] volume root.
pub async fn read_repart_volume_info_from_fs<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    mounted: bool,
) -> Result<RepartVolumeInfo> {
    let root = fs.root();
    let cred = Cred::root();
    let label = match fs
        .getxattr(&cred, &root, crate::fs::XATTR_COWFS_LABEL)
        .await
    {
        Ok(bytes) => String::from_utf8(bytes).ok(),
        Err(Errno::ENODATA | Errno::ENOENT) => None,
        Err(e) => return Err(e),
    };
    let role = fs
        .volume_role()
        .await?
        .and_then(|s| VolumeRole::parse(&s));
    let repart_type = fs
        .repart_type()
        .await?
        .and_then(|s| RepartPartitionType::parse(&s));
    let repart_uuid = fs.repart_uuid().await?;
    let factory_reset = fs.repart_factory_reset().await?.unwrap_or(false);
    let size_bytes = fs.repart_size_bytes().await?.unwrap_or(0);
    Ok(RepartVolumeInfo {
        volume: fs.volume_id().0.clone(),
        label,
        role,
        repart_type,
        repart_uuid,
        factory_reset,
        size_bytes,
        mounted,
        read_only: fs.is_read_only(),
    })
}

/// Apply logical `COWFS_IOC_REPART_GROW` metadata updates (`trusted.repart.*`) onto a writable
/// mounted [`CowFs`] instance, rejecting shrinks (`new_size_bytes < old_size_bytes`) with `EINVAL`.
pub async fn apply_repart_grow_on_fs<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    req: &RepartGrowReq,
) -> Result<RepartGrowResp> {
    req.validate().map_err(|_| Errno::EINVAL)?;
    if fs.is_read_only() {
        return Err(Errno::EROFS);
    }
    let existing_size = fs.repart_size_bytes().await?;
    let old_size = existing_size.unwrap_or(0);
    if req.new_size_bytes < old_size {
        return Err(Errno::EINVAL);
    }
    let grew = req.new_size_bytes > old_size;
    if grew || existing_size.is_none() {
        fs.set_repart_size_bytes(req.new_size_bytes).await?;
    }
    if let Some(rt) = req.repart_type {
        fs.set_repart_type(rt.as_str()).await?;
        if let Some(role) = rt.volume_role()
            && fs.volume_role().await?.is_none()
        {
            fs.setxattr(
                &Cred::root(),
                &fs.root(),
                abi::volume::XATTR_COWFS_ROLE,
                role.as_str().as_bytes(),
                vfs::XattrFlags::empty(),
            )
            .await?;
        }
    }
    if let Some(ref uuid) = req.repart_uuid {
        fs.set_repart_uuid(uuid).await?;
    }
    if let Some(fr) = req.factory_reset {
        fs.set_repart_factory_reset(fr).await?;
    }
    fs.commit_tx_group().await?;
    let factory_reset = fs.repart_factory_reset().await?.unwrap_or(false);
    Ok(RepartGrowResp {
        volume: fs.volume_id().0.clone(),
        old_size_bytes: old_size,
        new_size_bytes: req.new_size_bytes,
        grew,
        factory_reset,
    })
}

async fn list_repart_volumes_in_store<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: Rc<H>,
    pack_store: Rc<P>,
    clock: CowFsClock,
    mounted: Option<&CowFs<H, P>>,
) -> Result<RepartListResp> {
    let heads = head_store.list_volumes().await?;
    let mut volumes = Vec::with_capacity(heads.len());
    for head in heads {
        if let Some(fs) = mounted
            && fs.volume_id() == &head.volume
        {
            volumes.push(read_repart_volume_info_from_fs(fs, true).await?);
            continue;
        }
        let cfg = CowFsConfig::local_browser(Rc::clone(&clock)).with_defer_orphan_reap(true);
        match CowFs::open(
            Rc::clone(&head_store),
            Rc::clone(&pack_store),
            head.volume.clone(),
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await
        {
            Ok(ro_fs) => {
                let info = read_repart_volume_info_from_fs(&ro_fs, false).await;
                let _ = ro_fs.close_clean().await;
                if let Ok(mut info) = info {
                    // `CowFs::open(..., ReadOnly)` sets `is_read_only() == true`; an unmounted
                    // local volume itself is writable unless explicitly marked read-only.
                    info.read_only = false;
                    volumes.push(info);
                }
            }
            Err(_) => {
                // Skip unreadable/encrypted volumes that require external unlock keys.
                volumes.push(RepartVolumeInfo {
                    volume: head.volume.0,
                    label: None,
                    role: None,
                    repart_type: None,
                    repart_uuid: None,
                    factory_reset: false,
                    size_bytes: 0,
                    mounted: false,
                    read_only: false,
                });
            }
        }
    }
    volumes.sort_by(|a, b| a.volume.cmp(&b.volume));
    Ok(RepartListResp { volumes })
}

/// Dispatch `COWFS_IOC_*` directly against a mounted [`CowFs`] instance (non-fd ioctls).
pub async fn cowfs_ioctl_mounted<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    cred: &Cred,
    request: u32,
    payload: &[u8],
) -> Result<Vec<u8>> {
    match request {
        cowfs_ioctl::COWFS_IOC_INFO => {
            let info = fs.volume_info();
            serde_json::to_vec(&info).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_FSCK => {
            let req = parse_fsck_req(payload)?;
            let head_store = fs.head_store_rc();
            let pack_store = fs.pack_store_rc();
            let resp =
                run_cowfs_fsck(&*head_store, &*pack_store, fs.volume_id(), Some(fs), &req).await?;
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_SNAPSHOT => {
            if cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let req: CowfsSnapshotReq =
                serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
            let snap = fs.create_snapshot(&req.name).await?;
            let resp = CowfsSnapshotResp {
                volume: snap.volume.0,
                name: snap.name,
                root: digest_to_hex(&snap.root),
                epoch: snap.epoch,
            };
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_FORK => {
            if cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let req: CowfsForkReq = serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
            let forked = fs
                .fork_volume(
                    req.snapshot.as_deref(),
                    VolumeId(req.new_volume.clone()),
                    req.ephemeral_if_unmodified,
                )
                .await?;
            let resp = CowfsForkResp {
                volume: forked.volume.0,
                parent_volume: forked
                    .parent_volume
                    .map(|v| v.0)
                    .unwrap_or_else(|| fs.volume_id().0.clone()),
                root: digest_to_hex(&forked.root),
                epoch: forked.epoch,
            };
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_SUBVOL => {
            let req: CowfsSubvolReq = serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
            match &req {
                CowfsSubvolReq::List {} | CowfsSubvolReq::GetDefault {} => {}
                CowfsSubvolReq::Show { name } => {
                    if !fs.has_subvol(name) {
                        return Err(Errno::ENOENT);
                    }
                }
                CowfsSubvolReq::Create { name } => {
                    if cred.identity.id != 0 {
                        return Err(Errno::EPERM);
                    }
                    fs.create_subvol(name, 0o755).await?;
                }
                CowfsSubvolReq::Delete { name } => {
                    if cred.identity.id != 0 {
                        return Err(Errno::EPERM);
                    }
                    fs.delete_subvol(name).await?;
                }
                CowfsSubvolReq::Snapshot { source, dest, ro } => {
                    if cred.identity.id != 0 {
                        return Err(Errno::EPERM);
                    }
                    fs.snapshot_subvol(source, dest, *ro).await?;
                }
                CowfsSubvolReq::SetDefault { name, id } => {
                    if cred.identity.id != 0 {
                        return Err(Errno::EPERM);
                    }
                    fs.set_default_subvol(name.as_deref(), *id).await?;
                }
            }
            let (mut subvols, def_name, def_id) = fs.list_subvols_detailed();
            if let CowfsSubvolReq::Show { name } = &req {
                subvols.retain(|e| e.name == *name);
            }
            let resp = CowfsSubvolResp {
                volume: fs.volume_id().0.clone(),
                subvols,
                active_subvol: Some(fs.subvol().to_string()),
                default_subvol: Some(def_name),
                default_subvol_id: Some(def_id),
            };
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_SNAP_LIST => {
            let snaps = fs.list_snapshots().await?;
            let resp = CowfsSnapListResp {
                volume: fs.volume_id().0.clone(),
                snapshots: snaps
                    .into_iter()
                    .map(|s| CowfsSnapEntry {
                        name: s.name,
                        root: digest_to_hex(&s.root),
                        epoch: s.epoch,
                        created_ms: s
                            .created_at
                            .sec
                            .saturating_mul(1000)
                            .saturating_add(u64::from(s.created_at.nsec) / 1_000_000),
                    })
                    .collect(),
            };
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_SNAP_DELETE => {
            if cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let req: CowfsSnapDeleteReq =
                serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
            fs.delete_snapshot(&req.name).await?;
            Ok(b"null".to_vec())
        }
        cowfs_ioctl::COWFS_IOC_GC => {
            if cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            if fs.is_read_only() {
                return Err(Errno::EROFS);
            }
            let trimmed = payload
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|s| &payload[s..])
                .unwrap_or(&[]);
            let req: CowfsGcReq = if trimmed.is_empty() || trimmed == b"null" {
                CowfsGcReq::default()
            } else {
                serde_json::from_slice(trimmed).map_err(|_| Errno::EINVAL)?
            };
            let hs = fs.head_store_rc();
            let ps = fs.pack_store_rc();
            let now = (fs.clock_rc())();
            let report = match req.grace_window_secs {
                Some(g) => crate::gc::collect_garbage_with_grace(&*hs, &*ps, now, g).await?,
                None => crate::gc::collect_garbage(&*hs, &*ps, now).await?,
            };
            let resp = CowfsGcResp {
                live_roots: report.live_roots,
                live_nodes: report.live_nodes,
                live_blocks: report.live_blocks,
                live_packs: report.live_packs,
                swept_packs: report.swept_packs.into_iter().map(|p| p.0).collect(),
            };
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_REPART_LIST => {
            let resp = list_repart_volumes_in_store(
                fs.head_store_rc(),
                fs.pack_store_rc(),
                fs.clock_rc(),
                Some(fs),
            )
            .await?;
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_REPART_GROW => {
            if cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let req: RepartGrowReq =
                serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
            req.validate().map_err(|_| Errno::EINVAL)?;
            let targeting_same = req
                .volume
                .as_deref()
                .is_none_or(|v| v == fs.volume_id().0.as_str());
            let resp = if targeting_same {
                apply_repart_grow_on_fs(fs, &req).await?
            } else {
                let target_vol = VolumeId(req.volume.clone().expect("checked above"));
                let cfg = CowFsConfig::local_browser(fs.clock_rc());
                let other = CowFs::open(
                    fs.head_store_rc(),
                    fs.pack_store_rc(),
                    target_vol,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await?;
                let res = apply_repart_grow_on_fs(&other, &req).await;
                let close_res = other.close_clean().await;
                let resp = res?;
                close_res?;
                resp
            };
            serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
        }
        cowfs_ioctl::COWFS_IOC_MKFS => Err(Errno::ENOTBLK),
        _ => Err(Errno::ENOTTY),
    }
}

/// Managed `os-cowfs` volume device attachable at `/dev/vdN` via `vfs::vblk::VblkRegistry`
/// or attached to a mounted `FsType::Cowfs` [`vfs::MountBacking`].
pub struct CowFsVolumeDevice<H: HeadStore + 'static, P: PackStore + 'static> {
    volume: VolumeId,
    subvol: String,
    head_store: Rc<H>,
    pack_store: Rc<P>,
    mounted: Option<Rc<CowFs<H, P>>>,
    writer_model: WriterModel,
    durability: Durability,
    read_only: bool,
    clock: CowFsClock,
    explicit_source: Option<String>,
}

impl<H: HeadStore + 'static, P: PackStore + 'static> CowFsVolumeDevice<H, P> {
    /// Wrap a currently mounted [`CowFs`] volume as a `/dev/vdN` or mount-backed volume device,
    /// defaulting its mounted subvolume to `fs.subvol()`.
    pub fn from_mounted(fs: Rc<CowFs<H, P>>) -> Self {
        let subvol = fs.subvol().to_string();
        Self::from_mounted_subvol(fs, subvol)
    }

    /// Wrap a currently mounted [`CowFs`] volume as a mount-backed volume device scoped to an
    /// explicit mounted `subvol` (`#134` R5-H17). Secondary mounts created via
    /// [`CowFs::open_subvol_view`] share the primary `CowFs` instance, so callers must supply
    /// the secondary mount's subvolume name here to avoid exporting the primary mount's subvolume.
    pub fn from_mounted_subvol(fs: Rc<CowFs<H, P>>, subvol: impl Into<String>) -> Self {
        let caps = fs.capabilities();
        let volume = fs.volume_id().clone();
        let head_store = fs.head_store_rc();
        let pack_store = fs.pack_store_rc();
        let read_only = fs.is_read_only();
        let clock = fs.clock_rc();
        Self {
            volume,
            subvol: subvol.into(),
            head_store,
            pack_store,
            mounted: Some(fs),
            writer_model: caps.writer_model,
            durability: caps.durability,
            read_only,
            clock,
            explicit_source: None,
        }
    }

    /// Return the subvolume name bound to this volume device.
    pub fn subvol(&self) -> &str {
        &self.subvol
    }

    /// Attach an explicit mount source label (for example `oci:<repo>@sha256:<digest>`).
    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.explicit_source = Some(source.into());
        self
    }

    /// Wrap an unmounted volume slot backed by `head_store` / `pack_store` (supports `mkfs.cowfs`,
    /// `BLK_INFO`, `BLK_LEASE`, and `COWFS_IOC_*`).
    pub fn unmounted(
        volume: VolumeId,
        head_store: Rc<H>,
        pack_store: Rc<P>,
        writer_model: WriterModel,
        durability: Durability,
        clock: CowFsClock,
    ) -> Self {
        Self {
            volume,
            subvol: crate::fs::DEFAULT_SUBVOL.to_string(),
            head_store,
            pack_store,
            mounted: None,
            writer_model,
            durability,
            read_only: false,
            clock,
            explicit_source: None,
        }
    }

    async fn read_subvol_list(&self) -> Result<CowfsSubvolResp> {
        let (subvols, def_name, def_id) = if let Some(fs) = &self.mounted {
            fs.list_subvols_detailed()
        } else {
            let _gc = self.head_store.acquire_gc_lock(false).await?;
            let head = self.head_store.read_head(&self.volume).await?;
            let raw = self.head_store.get_node(&head.root).await?;
            let root_obj = RootObject::decode_verified(&head.root, &raw)?;
            CowFs::<H, P>::subvol_entries_from_root(&root_obj)
        };
        Ok(CowfsSubvolResp {
            volume: self.volume.0.clone(),
            subvols,
            active_subvol: Some(self.subvol.clone()),
            default_subvol: Some(def_name),
            default_subvol_id: Some(def_id),
        })
    }
}

impl<H: HeadStore + 'static, P: PackStore + 'static> VolumeDevice for CowFsVolumeDevice<H, P> {
    fn volume_id(&self) -> &str {
        &self.volume.0
    }

    fn remote_source(&self) -> Option<String> {
        if let Some(src) = &self.explicit_source {
            return Some(src.clone());
        }
        (self.durability == Durability::FencedCommit).then(|| {
            if let Some(name) = self.mounted.as_ref().and_then(|fs| fs.pinned_snapshot()) {
                format!("remote:snapshot:{}@{name}", self.volume.0)
            } else {
                format!("remote:volume:{}", self.volume.0)
            }
        })
    }

    fn pinned_remote_head(&self) -> Option<VolumeHead> {
        if self.explicit_source.is_some() {
            return None;
        }
        self.mounted
            .as_ref()
            .filter(|_| self.read_only && self.durability == Durability::FencedCommit)
            .map(|fs| fs.current_head())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
        Box::pin(async move {
            let formatted = if self.mounted.is_some() {
                true
            } else {
                self.head_store.read_head(&self.volume).await.is_ok()
            };
            Ok(BlkInfoResp {
                device: format!("/dev/{dev_name}"),
                volume: self.volume.0.clone(),
                size: 0,
                sector: BLOCK_SIZE,
                writer_model: self.writer_model,
                durability: self.durability,
                read_only: self.read_only,
                formatted,
            })
        })
    }

    fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
        Box::pin(async move {
            if let Some(fs) = &self.mounted {
                return Ok(fs.lease_status());
            }
            let head = self.head_store.read_head(&self.volume).await?;
            Ok(BlkLeaseResp {
                volume: head.volume.0,
                held: false,
                fenced: false,
                expired: false,
                lease_expires_at: None,
                incarnation: head.incarnation,
                fence: head.fence,
                epoch: head.epoch,
                read_only: self.read_only,
            })
        })
    }

    fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
        Box::pin(async move {
            if let Some(fs) = &self.mounted {
                return Ok(fs.volume_info());
            }
            let head = self.head_store.read_head(&self.volume).await?;
            Ok(CowfsInfoResp {
                snapshot: None,
                format_version: head.format_version,
                volume: head.volume.0,
                root: digest_to_hex(&head.root),
                incarnation: head.incarnation,
                fence: head.fence,
                epoch: head.epoch,
                writer_model: self.writer_model,
                durability: self.durability,
                read_only: self.read_only,
                parent_volume: head.parent_volume.map(|v| v.0),
            })
        })
    }

    fn cowfs_fsck<'a>(&'a self, req: &'a CowfsFsckReq) -> BoxFuture<'a, CowfsFsckResp> {
        Box::pin(async move {
            run_cowfs_fsck(
                &*self.head_store,
                &*self.pack_store,
                &self.volume,
                self.mounted.as_deref(),
                req,
            )
            .await
        })
    }

    fn cowfs_snapshot<'a>(&'a self, req: &'a CowfsSnapshotReq) -> BoxFuture<'a, CowfsSnapshotResp> {
        Box::pin(async move {
            if let Some(fs) = &self.mounted {
                let snap = fs.create_snapshot(&req.name).await?;
                return Ok(CowfsSnapshotResp {
                    volume: snap.volume.0,
                    name: snap.name,
                    root: digest_to_hex(&snap.root),
                    epoch: snap.epoch,
                });
            }
            let _gc_guard = self.head_store.acquire_gc_lock(false).await?;
            let head = self.head_store.read_head(&self.volume).await?;
            let now = (self.clock)();
            let snap = self
                .head_store
                .create_snapshot(&self.volume, &req.name, &head, now)
                .await?;
            Ok(CowfsSnapshotResp {
                volume: snap.volume.0,
                name: snap.name,
                root: digest_to_hex(&snap.root),
                epoch: snap.epoch,
            })
        })
    }

    fn cowfs_fork<'a>(&'a self, req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
        Box::pin(async move {
            if let Some(fs) = &self.mounted {
                let forked = fs
                    .fork_volume(
                        req.snapshot.as_deref(),
                        VolumeId(req.new_volume.clone()),
                        req.ephemeral_if_unmodified,
                    )
                    .await?;
                return Ok(CowfsForkResp {
                    volume: forked.volume.0,
                    parent_volume: forked
                        .parent_volume
                        .map(|v| v.0)
                        .unwrap_or_else(|| self.volume.0.clone()),
                    root: digest_to_hex(&forked.root),
                    epoch: forked.epoch,
                });
            }
            // Hold shared GC lock from root selection through fork publication so GC cannot sweep
            // the selected root concurrently.
            let _gc_guard = self.head_store.acquire_gc_lock(false).await?;
            let source_root = match &req.snapshot {
                Some(snap_name) => {
                    self.head_store
                        .get_snapshot(&self.volume, snap_name)
                        .await?
                        .root
                }
                None => self.head_store.read_head(&self.volume).await?.root,
            };
            let fork_req = cowtree::ForkRequest {
                source_volume: self.volume.clone(),
                source_snapshot: req.snapshot.clone(),
                source_root,
                new_volume: VolumeId(req.new_volume.clone()),
                ephemeral_if_unmodified: req.ephemeral_if_unmodified,
                created_at: (self.clock)(),
            };
            let forked = self.head_store.fork_volume(&fork_req).await?;
            Ok(CowfsForkResp {
                volume: forked.volume.0,
                parent_volume: forked
                    .parent_volume
                    .map(|v| v.0)
                    .unwrap_or_else(|| self.volume.0.clone()),
                root: digest_to_hex(&forked.root),
                epoch: forked.epoch,
            })
        })
    }

    fn mkfs(&self, force: bool) -> BoxFuture<'_, CowfsInfoResp> {
        Box::pin(async move {
            let req = CowfsMkfsReq {
                force,
                label: None,
                volume: None,
                role: None,
                repart_factory_reset: None,
            };
            self.cowfs_mkfs(&req).await
        })
    }

    fn cowfs_mkfs<'a>(&'a self, req: &'a CowfsMkfsReq) -> BoxFuture<'a, CowfsInfoResp> {
        Box::pin(async move {
            let target_vol = match &req.volume {
                Some(explicit) => VolumeId(explicit.clone()),
                None => self.volume.clone(),
            };
            if target_vol == self.volume && self.mounted.is_some() {
                return Err(Errno::EBUSY);
            }
            let _gc_guard = self.head_store.acquire_gc_lock(false).await?;
            let now = (self.clock)();
            // Refuse if another writer currently holds the volume lease (`EBUSY`).
            // On `--force`, replace the volume head, bump `incarnation`, and wipe prior snapshots
            // and receipts atomically WHILE holding the exclusive writer lease.
            let mut head = match self.head_store.read_head(&target_vol).await {
                Ok(_) => {
                    let lease = self
                        .head_store
                        .acquire_writer(&target_vol, WriterMode::Exclusive)
                        .await?;
                    if !req.force {
                        let readers = self.head_store.check_no_readers(&target_vol).await;
                        let _ = self.head_store.release_writer(lease).await;
                        readers?;
                        return Err(Errno::EEXIST);
                    }
                    let (new_head, initial_nodes) =
                        CowFs::<H, P>::build_initial_volume_nodes_with_role(
                            target_vol.clone(),
                            0,
                            0,
                            0o755,
                            now,
                            req.label.as_deref(),
                            req.role.map(|r| r.as_str()),
                        )?;
                    self.head_store
                        .reformat_volume_with_lease(lease, &new_head, &initial_nodes)
                        .await?
                }
                Err(Errno::ENOENT) => {
                    CowFs::format_volume_with_role(
                        &*self.head_store,
                        &*self.pack_store,
                        target_vol.clone(),
                        0,
                        0,
                        0o755,
                        now,
                        req.label.as_deref(),
                        req.role.map(|r| r.as_str()),
                    )
                    .await?
                }
                Err(e) => return Err(e),
            };
            if let Some(factory_reset) = req.repart_factory_reset {
                let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock));
                let fs = CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    target_vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await?;
                let stamp_res = async {
                    fs.set_repart_factory_reset(factory_reset).await?;
                    fs.commit_tx_group().await?;
                    Ok::<_, Errno>(fs.current_head())
                }
                .await;
                let close_res = fs.close_clean().await;
                head = stamp_res?;
                close_res?;
            }
            Ok(CowfsInfoResp {
                snapshot: None,
                format_version: COWFS_FORMAT_VERSION,
                volume: head.volume.0,
                root: digest_to_hex(&head.root),
                incarnation: head.incarnation,
                fence: head.fence,
                epoch: head.epoch,
                writer_model: self.writer_model,
                durability: self.durability,
                read_only: false,
                parent_volume: None,
            })
        })
    }

    fn cowfs_subvol<'a>(&'a self, req: &'a CowfsSubvolReq) -> BoxFuture<'a, CowfsSubvolResp> {
        Box::pin(async move {
            match req {
                CowfsSubvolReq::List {} | CowfsSubvolReq::GetDefault {} => {
                    self.read_subvol_list().await
                }
                CowfsSubvolReq::Show { name } => {
                    let mut resp = self.read_subvol_list().await?;
                    resp.subvols.retain(|e| e.name == *name);
                    if resp.subvols.is_empty() {
                        return Err(Errno::ENOENT);
                    }
                    Ok(resp)
                }
                CowfsSubvolReq::Create { name } => {
                    if let Some(fs) = &self.mounted {
                        fs.create_subvol(name, 0o755).await?;
                    } else {
                        let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock));
                        let fs = CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            self.volume.clone(),
                            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                            cfg,
                        )
                        .await?;
                        let op_res = fs.create_subvol(name, 0o755).await;
                        let close_res = fs.close_clean().await;
                        op_res?;
                        close_res?;
                    }
                    self.read_subvol_list().await
                }
                CowfsSubvolReq::Delete { name } => {
                    if let Some(fs) = &self.mounted {
                        fs.delete_subvol(name).await?;
                    } else {
                        let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock));
                        let fs = CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            self.volume.clone(),
                            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                            cfg,
                        )
                        .await?;
                        let op_res = fs.delete_subvol(name).await;
                        let close_res = fs.close_clean().await;
                        op_res?;
                        close_res?;
                    }
                    self.read_subvol_list().await
                }
                CowfsSubvolReq::Snapshot { source, dest, ro } => {
                    if let Some(fs) = &self.mounted {
                        fs.snapshot_subvol(source, dest, *ro).await?;
                    } else {
                        let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock));
                        let fs = CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            self.volume.clone(),
                            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                            cfg,
                        )
                        .await?;
                        let op_res = fs.snapshot_subvol(source, dest, *ro).await;
                        let close_res = fs.close_clean().await;
                        op_res?;
                        close_res?;
                    }
                    self.read_subvol_list().await
                }
                CowfsSubvolReq::SetDefault { name, id } => {
                    if let Some(fs) = &self.mounted {
                        fs.set_default_subvol(name.as_deref(), *id).await?;
                    } else {
                        let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock));
                        let fs = CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            self.volume.clone(),
                            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                            cfg,
                        )
                        .await?;
                        let op_res = fs.set_default_subvol(name.as_deref(), *id).await;
                        let close_res = fs.close_clean().await;
                        op_res?;
                        close_res?;
                    }
                    self.read_subvol_list().await
                }
            }
        })
    }

    fn cowfs_snap_list(&self) -> BoxFuture<'_, CowfsSnapListResp> {
        Box::pin(async move {
            let snaps = if let Some(fs) = &self.mounted {
                fs.list_snapshots().await?
            } else {
                self.head_store.list_snapshots(&self.volume).await?
            };
            Ok(CowfsSnapListResp {
                volume: self.volume.0.clone(),
                snapshots: snaps
                    .into_iter()
                    .map(|s| CowfsSnapEntry {
                        name: s.name,
                        root: digest_to_hex(&s.root),
                        epoch: s.epoch,
                        created_ms: s
                            .created_at
                            .sec
                            .saturating_mul(1000)
                            .saturating_add(u64::from(s.created_at.nsec) / 1_000_000),
                    })
                    .collect(),
            })
        })
    }

    fn cowfs_snap_delete<'a>(&'a self, req: &'a CowfsSnapDeleteReq) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Some(fs) = &self.mounted {
                return fs.delete_snapshot(&req.name).await;
            }
            if self.read_only {
                return Err(Errno::EROFS);
            }
            if req.name.is_empty() || req.name.contains(['/', '\0']) {
                return Err(Errno::EINVAL);
            }
            self.head_store
                .delete_snapshot(&self.volume, &req.name)
                .await
        })
    }

    fn refresh_ro(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.mounted
                .as_ref()
                .ok_or(Errno::EINVAL)?
                .refresh_ro()
                .await
                .map(|_| ())
        })
    }

    fn cowfs_send<'a>(
        &'a self,
        req: &'a CowfsSendReq,
        sink: &'a mut dyn StreamSink,
    ) -> BoxFuture<'a, CowfsSendResp> {
        Box::pin(async move {
            let mut pinned_head = None;
            let mut crypto = None;
            if let Some(fs) = &self.mounted {
                if fs.crypto_is_locked() {
                    return Err(Errno::EACCES);
                }
                if !fs.is_read_only() && (req.snapshot.is_empty() || req.snapshot == "@") {
                    fs.commit_tx_group().await?;
                }
                if fs.is_read_only() {
                    pinned_head = Some(fs.current_head());
                }
                crypto = fs.crypto();
            }
            send_snapshot_with_crypto(
                &*self.head_store,
                &*self.pack_store,
                &self.volume,
                pinned_head.as_ref(),
                &req.snapshot,
                req.parent.as_deref(),
                req.archive,
                crypto.as_ref(),
                sink,
            )
            .await
        })
    }

    fn cowfs_receive<'a>(
        &'a self,
        req: &'a CowfsReceiveReq,
        source: &'a mut dyn StreamSource,
    ) -> BoxFuture<'a, CowfsReceiveResp> {
        Box::pin(async move {
            let target_vol = match &req.target_volume {
                Some(explicit) => {
                    if explicit.is_empty() || explicit.contains(['/', '\0']) {
                        return Err(Errno::EINVAL);
                    }
                    VolumeId(explicit.clone())
                }
                None => self.volume.clone(),
            };
            if target_vol == self.volume
                && let Some(fs) = &self.mounted
            {
                return fs
                    .receive_into_mounted(req.snapshot_name.as_deref(), source)
                    .await;
            }
            let now = (self.clock)();
            if let Some((head, packs)) = self.head_store.scoped_stores(&target_vol) {
                return receive_snapshot(
                    &*head,
                    &packs,
                    ReceiveTarget::UnmountedVolume(&target_vol),
                    req.snapshot_name.as_deref(),
                    now,
                    source,
                )
                .await
                .map(|(_, resp)| resp);
            }
            let (_, resp) = receive_snapshot(
                &*self.head_store,
                &*self.pack_store,
                ReceiveTarget::UnmountedVolume(&target_vol),
                req.snapshot_name.as_deref(),
                now,
                source,
            )
            .await?;
            Ok(resp)
        })
    }

    fn cowfs_gc<'a>(&'a self, req: &'a CowfsGcReq) -> BoxFuture<'a, CowfsGcResp> {
        Box::pin(async move {
            if self.read_only {
                return Err(Errno::EROFS);
            }
            let now = (self.clock)();
            let report = match req.grace_window_secs {
                Some(g) => {
                    crate::gc::collect_garbage_with_grace(
                        &*self.head_store,
                        &*self.pack_store,
                        now,
                        g,
                    )
                    .await?
                }
                None => {
                    crate::gc::collect_garbage(&*self.head_store, &*self.pack_store, now).await?
                }
            };
            Ok(CowfsGcResp {
                live_roots: report.live_roots,
                live_nodes: report.live_nodes,
                live_blocks: report.live_blocks,
                live_packs: report.live_packs,
                swept_packs: report.swept_packs.into_iter().map(|p| p.0).collect(),
            })
        })
    }

    fn cowfs_oci_push<'a>(
        &'a self,
        req: &'a CowfsOciPushReq,
        transport: Rc<dyn OciTransport>,
    ) -> BoxFuture<'a, CowfsOciPushResp> {
        Box::pin(async move {
            let oci_ref = OciReference::parse(&req.reference).ok_or(Errno::EINVAL)?;
            let client = OciClient::new("", Rc::new(transport));
            // R2-H10 (#134): Reject any requested `--volume-id` that disagrees with the opened
            // device's volume so callers can never FSCK one volume and push another.
            if let Some(ref want_vol) = req.volume
                && (want_vol.is_empty()
                    || want_vol.contains(['/', '\0'])
                    || want_vol != &self.volume.0)
            {
                return Err(Errno::EINVAL);
            }
            // R2-B3 (#134): Attach a locally dual-signed `os.oci.artifact.v4` referrer without
            // sending private signing keys across the ioctl boundary.
            if let Some(ref sig) = req.attach_signature {
                if req.tar {
                    return Err(Errno::EINVAL);
                }
                let (ref_digest, _) = crate::oci_client::attach_pqc_signature(
                    &client,
                    &oci_ref.repo,
                    &sig.subject_digest,
                    &sig.subject_media_type,
                    sig.subject_size,
                    sig.signature_json.as_bytes(),
                )
                .await?;
                return Ok(CowfsOciPushResp {
                    repo: oci_ref.repo,
                    reference: sig.subject_digest.clone(),
                    manifest_digest: ref_digest,
                    media_type: os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4.into(),
                    shards: 0,
                    packs_pushed: 0,
                    bytes_pushed: sig.signature_json.len() as u64,
                    volume: Some(self.volume.0.clone()),
                    root_sha384: None,
                    manifest_size: None,
                    manifest_bytes_b64: None,
                });
            }
            let expected_root_digest = match req.expected_root_sha384.as_deref() {
                Some(raw) => {
                    let parsed = cowtree::Digest::from_hex(raw.trim()).map_err(|_| Errno::EINVAL)?;
                    if parsed == cowtree::Digest::ZERO {
                        return Err(Errno::EINVAL);
                    }
                    Some(parsed)
                }
                None => None,
            };
            if let Some(snap) = req.snapshot.as_deref()
                && (snap.is_empty() || snap.contains(['/', '\0']))
            {
                return Err(Errno::EINVAL);
            }
            let mounted_encrypted = self
                .mounted
                .as_ref()
                .is_some_and(|fs| fs.crypto().is_some_and(|c| c.is_encrypted()));
            let mounted_locked = self.mounted.as_ref().is_some_and(|fs| fs.crypto_is_locked());
            // Wave E H6: enforce encryption policy BEFORE branching into plaintext OCI tar push.
            // Private encrypted volumes MUST stay Option 2 encrypted and can NEVER be exported as
            // plaintext tar layers (even when `allow_public_unencrypted == true`).
            if mounted_locked {
                return Err(Errno::EACCES);
            }
            if mounted_encrypted && (req.tar || req.allow_public_unencrypted) {
                return Err(Errno::EACCES);
            }
            if req.tar {
                if let Some(fs) = &self.mounted
                    && req.snapshot.is_none()
                {
                    let cur_head = fs.current_head();
                    enforce_oci_tar_push_policy(
                        &*self.head_store,
                        &cur_head,
                        fs.crypto().is_some_and(|c| c.is_encrypted()),
                        fs.crypto_is_locked(),
                        req.allow_public_unencrypted,
                    )
                    .await?;
                    let committed_head = if !fs.is_read_only() {
                        fs.commit_tx_group().await?;
                        let ch = fs.current_head();
                        enforce_oci_tar_push_policy(
                            &*self.head_store,
                            &ch,
                            fs.crypto().is_some_and(|c| c.is_encrypted()),
                            fs.crypto_is_locked(),
                            req.allow_public_unencrypted,
                        )
                        .await?;
                        ch
                    } else {
                        cur_head
                    };
                    if let Some(exp) = expected_root_digest
                        && committed_head.root != exp
                    {
                        return Err(Errno::ESTALE);
                    }
                    if !fs.is_read_only() || self.subvol != fs.subvol() {
                        // R3-H16 / R4-H22 / R5-H17 (#134): Export from an immutable ReadOnly view
                        // matching both the exact committed head and `self.subvol` so concurrent
                        // writes cannot mutate the exported tar and primary or secondary non-`@`
                        // mounts never export `@`.
                        let mode = match fs.pinned_snapshot() {
                            Some(snap) => CowFsOpenMode::Snapshot(snap.to_string()),
                            None => CowFsOpenMode::ReadOnly,
                        };
                        let mut ro_cfg = CowFsConfig::local_browser(Rc::clone(&self.clock))
                            .with_subvol(&self.subvol);
                        if let Some(ctx) = fs.crypto() {
                            ro_cfg = ro_cfg.with_crypto(ctx.clone());
                        }
                        let ro_fs = CowFs::open(
                            Rc::clone(&self.head_store),
                            Rc::clone(&self.pack_store),
                            self.volume.clone(),
                            mode,
                            ro_cfg,
                        )
                        .await?;
                        let res = crate::oci_tar::export_and_push_oci_image_checked(
                            &ro_fs,
                            &client,
                            &oci_ref.repo,
                            &oci_ref.reference,
                            &OciTarExportOptions::default(),
                            "wasm32",
                            "wasi",
                            None,
                            Some(committed_head.root),
                        )
                        .await;
                        let _ = ro_fs.close_clean().await;
                        return res;
                    }
                    return crate::oci_tar::export_and_push_oci_image_checked(
                        fs,
                        &client,
                        &oci_ref.repo,
                        &oci_ref.reference,
                        &OciTarExportOptions::default(),
                        "wasm32",
                        "wasi",
                        None,
                        Some(committed_head.root),
                    )
                    .await;
                }
                {
                    let _gc = self.head_store.acquire_gc_lock(false).await?;
                    let (pinned_head, pin) = self
                        .head_store
                        .pin_view(&self.volume, req.snapshot.as_deref(), None)
                        .await?;
                    let policy_res = enforce_oci_tar_push_policy(
                        &*self.head_store,
                        &pinned_head,
                        mounted_encrypted,
                        mounted_locked,
                        req.allow_public_unencrypted,
                    )
                    .await;
                    let root_res = if let Some(exp) = expected_root_digest
                        && pinned_head.root != exp
                    {
                        Err(Errno::ESTALE)
                    } else {
                        Ok(())
                    };
                    if let Some(p) = pin {
                        let _ = self.head_store.unpin_ro_root(p).await;
                    }
                    policy_res?;
                    root_res?;
                }
                let mode = match req.snapshot.as_deref() {
                    Some(snap) => CowFsOpenMode::Snapshot(snap.to_string()),
                    None => CowFsOpenMode::ReadOnly,
                };
                let mut cfg =
                    CowFsConfig::local_browser(Rc::clone(&self.clock)).with_subvol(&self.subvol);
                if let Some(fs) = &self.mounted
                    && let Some(ctx) = fs.crypto()
                {
                    cfg = cfg.with_crypto(ctx.clone());
                }
                let ro_fs = CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    self.volume.clone(),
                    mode,
                    cfg,
                )
                .await?;
                let ro_head = ro_fs.current_head();
                if let Err(e) = enforce_oci_tar_push_policy(
                    &*self.head_store,
                    &ro_head,
                    ro_fs.crypto().is_some_and(|c| c.is_encrypted()),
                    ro_fs.crypto_is_locked(),
                    req.allow_public_unencrypted,
                )
                .await
                {
                    let _ = ro_fs.close_clean().await;
                    return Err(e);
                }
                let res = crate::oci_tar::export_and_push_oci_image_checked(
                    &ro_fs,
                    &client,
                    &oci_ref.repo,
                    &oci_ref.reference,
                    &OciTarExportOptions::default(),
                    "wasm32",
                    "wasi",
                    None,
                    expected_root_digest,
                )
                .await;
                let _ = ro_fs.close_clean().await;
                return res;
            }

            // R2-H10 (#134): Commit any pending tx group FIRST on a writable mount, then capture
            // and pin that exact committed cowtree head so verification and upload operate on the
            // exact same immutable revision and return its authoritative `root_sha384`.
            let mut pinned_head = None;
            if let Some(fs) = &self.mounted
                && req.snapshot.is_none()
            {
                if !fs.is_read_only() {
                    fs.commit_tx_group().await?;
                }
                let head = fs.current_head();
                if let Some(exp) = expected_root_digest
                    && head.root != exp
                {
                    return Err(Errno::ESTALE);
                }
                pinned_head = Some(head);
            }
            let opts = OciPushOptions {
                max_layers_per_shard: req.max_layers_per_shard.unwrap_or(128).max(1),
                allow_public_unencrypted: req.allow_public_unencrypted,
                strict_encryption_policy: true,
                expected_root_digest,
                ..OciPushOptions::default()
            };
            push_cowfs_snapshot_pinned(
                &*self.head_store,
                &*self.pack_store,
                &self.volume,
                pinned_head.as_ref(),
                req.snapshot.as_deref(),
                &client,
                &oci_ref.repo,
                &oci_ref.reference,
                opts,
            )
            .await
        })
    }

    fn cowfs_oci_pull<'a>(
        &'a self,
        req: &'a CowfsOciPullReq,
        transport: Rc<dyn OciTransport>,
    ) -> BoxFuture<'a, CowfsOciPullResp> {
        Box::pin(async move {
            let oci_ref = OciReference::parse(&req.reference).ok_or(Errno::EINVAL)?;
            let target_vol = match &req.target_volume {
                Some(explicit) => {
                    if explicit.is_empty() || explicit.contains(['/', '\0']) {
                        return Err(Errno::EINVAL);
                    }
                    VolumeId(explicit.clone())
                }
                None => self.volume.clone(),
            };
            if let Some(snap) = req.snapshot_name.as_deref()
                && (snap.is_empty() || snap.contains(['/', '\0']))
            {
                return Err(Errno::EINVAL);
            }
            if target_vol == self.volume && self.mounted.is_some() {
                return Err(Errno::EBUSY);
            }
            if let Some(ref upd) = req.initial_epoch {
                upd.validate()?;
            }
            let trust: Option<os_image::Trust> = req
                .trust_json
                .as_deref()
                .map(|raw| os_image::Trust::parse(raw.as_bytes()).map_err(|_| Errno::EINVAL))
                .transpose()?;
            let client = OciClient::new("", Rc::new(transport));
            let now = (self.clock)();
            let pull_opts = OciPullOptions {
                allow_public_unencrypted: req.allow_public_unencrypted,
                initial_epoch: req.initial_epoch.clone(),
                ..OciPullOptions::default()
            };
            if let Some((head, packs)) = self.head_store.scoped_stores(&target_vol) {
                return pull_cowfs_snapshot_with_options(
                    &client,
                    &oci_ref.repo,
                    &oci_ref.reference,
                    &*head,
                    &packs,
                    &target_vol,
                    req.snapshot_name.as_deref(),
                    now,
                    trust.as_ref(),
                    req.allow_unsigned_dev,
                    pull_opts,
                )
                .await;
            }
            pull_cowfs_snapshot_with_options(
                &client,
                &oci_ref.repo,
                &oci_ref.reference,
                &*self.head_store,
                &*self.pack_store,
                &target_vol,
                req.snapshot_name.as_deref(),
                now,
                trust.as_ref(),
                req.allow_unsigned_dev,
                pull_opts,
            )
            .await
        })
    }

    fn cowfs_oci_import<'a>(
        &'a self,
        req: &'a CowfsOciImportReq,
        source: &'a mut dyn StreamSource,
    ) -> BoxFuture<'a, CowfsOciImportResp> {
        Box::pin(async move {
            let target_vol = match &req.target_volume {
                Some(explicit) => {
                    if explicit.is_empty() || explicit.contains(['/', '\0']) {
                        return Err(Errno::EINVAL);
                    }
                    VolumeId(explicit.clone())
                }
                None => self.volume.clone(),
            };
            if let Some(snap) = req.snapshot_name.as_deref()
                && (snap.is_empty() || snap.contains(['/', '\0']))
            {
                return Err(Errno::EINVAL);
            }
            let expected_root_digest = match req.expected_root_sha384.as_deref() {
                Some(raw) => {
                    if raw.len() != 96
                        || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        return Err(Errno::EINVAL);
                    }
                    let parsed = cowtree::Digest::from_hex(raw).map_err(|_| Errno::EINVAL)?;
                    if parsed == cowtree::Digest::ZERO {
                        return Err(Errno::EINVAL);
                    }
                    Some(parsed)
                }
                None => None,
            };
            let mut raw = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            let limit = REGISTRY_DEFAULT_MAX_BLOB_BYTES as usize;
            loop {
                let n = source.read_chunk(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if raw.len().saturating_add(n) > limit {
                    return Err(Errno::EFBIG);
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let opts = OciTarImportOptions {
                setuid_policy: if req.strip_setuid {
                    SetuidPolicy::Strip
                } else {
                    SetuidPolicy::Reject
                },
                expected_root_digest,
                stage_timestamp_secs: req.stage_timestamp_secs,
                dry_run: req.dry_run,
                ..Default::default()
            };
            let layers = [OciTarLayerInput {
                bytes: &raw,
                expected_diff_id: req.expected_diff_id.as_deref(),
            }];
            let is_remote = self.durability == Durability::FencedCommit
                || self.writer_model == WriterModel::Fenced;
            let cfg = if is_remote {
                CowFsConfig::remote(Rc::clone(&self.clock))
                    .with_arena(cowtree::ArenaConfig::fixed_32mib())
            } else {
                CowFsConfig::local_browser(Rc::clone(&self.clock))
            };
            let report = if target_vol == self.volume
                && let Some(fs) = &self.mounted
            {
                crate::oci_tar::import_oci_tar_layers_into_mounted(
                    fs,
                    &layers,
                    &opts,
                    req.snapshot_name.as_deref(),
                    cfg,
                )
                .await?
            } else if let Some((head, packs)) = self.head_store.scoped_stores(&target_vol) {
                import_oci_tar_layers(
                    head,
                    Rc::new(packs),
                    target_vol,
                    &layers,
                    &opts,
                    req.snapshot_name.as_deref(),
                    cfg,
                )
                .await?
            } else if is_remote {
                return Err(Errno::EOPNOTSUPP);
            } else {
                import_oci_tar_layers(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    target_vol,
                    &layers,
                    &opts,
                    req.snapshot_name.as_deref(),
                    cfg,
                )
                .await?
            };
            Ok(CowfsOciImportResp {
                volume: report.volume,
                root: report.root,
                epoch: report.epoch,
                snapshot: report.snapshot,
                diff_id: report.diff_ids.into_iter().next().unwrap_or_default(),
                entries_imported: report.entries_imported,
                uncompressed_bytes: report.uncompressed_bytes,
            })
        })
    }

    fn cowfs_oci_export<'a>(
        &'a self,
        req: &'a CowfsOciExportReq,
        sink: &'a mut dyn StreamSink,
    ) -> BoxFuture<'a, CowfsOciExportResp> {
        Box::pin(async move {
            if let Some(snap) = req.snapshot.as_deref()
                && (snap.is_empty() || snap.contains(['/', '\0']))
            {
                return Err(Errno::EINVAL);
            }
            let mounted_encrypted = self
                .mounted
                .as_ref()
                .is_some_and(|fs| fs.crypto().is_some_and(|c| c.is_encrypted()));
            let mounted_locked = self.mounted.as_ref().is_some_and(|fs| fs.crypto_is_locked());
            // Wave E H6: enforce the same encryption mode policy as `cowfs_oci_push` BEFORE
            // committing or walking the tree — never emit decrypted plaintext tar streams from an
            // encrypted (unlocked or locked) volume.
            if mounted_encrypted || mounted_locked {
                return Err(Errno::EACCES);
            }
            let opts = OciTarExportOptions {
                compress: !req.uncompressed,
                reproducible: true,
                ..Default::default()
            };
            let (volume, root_hex, exported) = if let Some(fs) = &self.mounted
                && req.snapshot.is_none()
            {
                let cur_head = fs.current_head();
                enforce_oci_tar_push_policy(
                    &*self.head_store,
                    &cur_head,
                    fs.crypto().is_some_and(|c| c.is_encrypted()),
                    fs.crypto_is_locked(),
                    true,
                )
                .await?;
                if !fs.is_read_only() {
                    fs.commit_tx_group().await?;
                    let committed_head = fs.current_head();
                    enforce_oci_tar_push_policy(
                        &*self.head_store,
                        &committed_head,
                        fs.crypto().is_some_and(|c| c.is_encrypted()),
                        fs.crypto_is_locked(),
                        true,
                    )
                    .await?;
                }
                let head = fs.current_head();
                let layer = if !fs.is_read_only() || self.subvol != fs.subvol() {
                    let mode = match fs.pinned_snapshot() {
                        Some(snap) => CowFsOpenMode::Snapshot(snap.to_string()),
                        None => CowFsOpenMode::ReadOnly,
                    };
                    let mut ro_cfg = CowFsConfig::local_browser(Rc::clone(&self.clock))
                        .with_subvol(&self.subvol);
                    if let Some(ctx) = fs.crypto() {
                        ro_cfg = ro_cfg.with_crypto(ctx.clone());
                    }
                    let ro_fs = CowFs::open(
                        Rc::clone(&self.head_store),
                        Rc::clone(&self.pack_store),
                        self.volume.clone(),
                        mode,
                        ro_cfg,
                    )
                    .await?;
                    if ro_fs.current_head().root != head.root {
                        let _ = ro_fs.close_clean().await;
                        return Err(Errno::ESTALE);
                    }
                    let res = export_cowfs_oci_tar_layer(&ro_fs, &opts).await;
                    let _ = ro_fs.close_clean().await;
                    res?
                } else {
                    export_cowfs_oci_tar_layer(fs, &opts).await?
                };
                (head.volume.0, digest_to_hex(&head.root), layer)
            } else {
                {
                    let _gc = self.head_store.acquire_gc_lock(false).await?;
                    let (pinned_head, pin) = self
                        .head_store
                        .pin_view(&self.volume, req.snapshot.as_deref(), None)
                        .await?;
                    let policy_res = enforce_oci_tar_push_policy(
                        &*self.head_store,
                        &pinned_head,
                        mounted_encrypted,
                        mounted_locked,
                        true,
                    )
                    .await;
                    if let Some(p) = pin {
                        let _ = self.head_store.unpin_ro_root(p).await;
                    }
                    policy_res?;
                }
                let mode = match req.snapshot.as_deref() {
                    Some(snap) => CowFsOpenMode::Snapshot(snap.to_string()),
                    None => CowFsOpenMode::ReadOnly,
                };
                let mut cfg =
                    CowFsConfig::local_browser(Rc::clone(&self.clock)).with_subvol(&self.subvol);
                if let Some(fs) = &self.mounted
                    && let Some(ctx) = fs.crypto()
                {
                    cfg = cfg.with_crypto(ctx.clone());
                }
                let ro_fs = CowFs::open(
                    Rc::clone(&self.head_store),
                    Rc::clone(&self.pack_store),
                    self.volume.clone(),
                    mode,
                    cfg,
                )
                .await?;
                let head = ro_fs.current_head();
                if let Err(e) = enforce_oci_tar_push_policy(
                    &*self.head_store,
                    &head,
                    ro_fs.crypto().is_some_and(|c| c.is_encrypted()),
                    ro_fs.crypto_is_locked(),
                    true,
                )
                .await
                {
                    let _ = ro_fs.close_clean().await;
                    return Err(e);
                }
                let res = export_cowfs_oci_tar_layer(&ro_fs, &opts).await;
                let _ = ro_fs.close_clean().await;
                (head.volume.0, digest_to_hex(&head.root), res?)
            };
            let mut offset = 0usize;
            while offset < exported.bytes.len() {
                let end = (offset + 64 * 1024).min(exported.bytes.len());
                let written = sink.write_chunk(&exported.bytes[offset..end]).await?;
                if written == 0 {
                    return Err(Errno::EPIPE);
                }
                offset += written;
            }
            Ok(CowfsOciExportResp {
                volume,
                root: root_hex,
                media_type: exported.media_type,
                diff_id: exported.diff_id,
                blob_digest: exported.blob_digest,
                blob_size: exported.blob_size,
                uncompressed_size: exported.uncompressed_size,
                entries_exported: exported.entries_exported,
            })
        })
    }

    fn cowfs_repart_list(&self) -> BoxFuture<'_, RepartListResp> {
        Box::pin(async move {
            list_repart_volumes_in_store(
                Rc::clone(&self.head_store),
                Rc::clone(&self.pack_store),
                Rc::clone(&self.clock),
                self.mounted.as_deref(),
            )
            .await
        })
    }

    fn cowfs_repart_grow<'a>(&'a self, req: &'a RepartGrowReq) -> BoxFuture<'a, RepartGrowResp> {
        Box::pin(async move {
            req.validate().map_err(|_| Errno::EINVAL)?;
            let target_vol = match &req.volume {
                Some(explicit) => VolumeId(explicit.clone()),
                None => self.volume.clone(),
            };
            if target_vol == self.volume
                && let Some(fs) = &self.mounted
            {
                return apply_repart_grow_on_fs(fs, req).await;
            }
            let cfg = CowFsConfig::local_browser(Rc::clone(&self.clock));
            let fs = CowFs::open(
                Rc::clone(&self.head_store),
                Rc::clone(&self.pack_store),
                target_vol,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg,
            )
            .await?;
            let res = apply_repart_grow_on_fs(&fs, req).await;
            let close_res = fs.close_clean().await;
            let resp = res?;
            close_res?;
            Ok(resp)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::fs::Timespec;
    use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
    use cowtree::{
        LineageKeyring, VolumeCryptoContext, VolumeDek, generate_lineage_id,
    };
    use std::sync::Arc;
    use vfs::{OpenOptions, WriteAt};

    struct VecSink(Vec<u8>);

    impl StreamSink for VecSink {
        fn write_chunk<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, usize> {
            Box::pin(async move {
                self.0.extend_from_slice(data);
                Ok(data.len())
            })
        }
    }

    fn test_clock() -> CowFsClock {
        Rc::new(|| Timespec { sec: 1_700_000_000, nsec: 0 })
    }

    #[test]
    fn h6_oci_stream_export_rejects_encrypted_and_allows_public_unencrypted() {
        vfs::now_or_never(async {
            let now = (test_clock())();

            // 1. Unlocked encrypted mount -> MUST reject plaintext stream export with EACCES.
            let enc_hs = Rc::new(MemoryHeadStore::new());
            let enc_ps = Rc::new(MemoryPackStore::new());
            let enc_vol = VolumeId("h6-enc".into());
            let lin = generate_lineage_id().unwrap();
            let dek = VolumeDek::generate().unwrap();
            let mut kr = LineageKeyring::new();
            kr.insert(lin, 1, dek).unwrap();
            let enc_ctx = VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr)).unwrap();
            CowFs::format_volume_with_crypto(
                &*enc_hs,
                &*enc_ps,
                enc_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&enc_ctx),
            )
            .await
            .unwrap();
            let enc_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&enc_hs),
                    Rc::clone(&enc_ps),
                    enc_vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()).with_crypto(enc_ctx),
                )
                .await
                .unwrap(),
            );
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true);
            let (_, fh) = enc_fs
                .create(&Cred::root(), &enc_fs.root(), "secret.txt", 0o600, &wopts)
                .await
                .unwrap();
            enc_fs
                .write_at(&fh, b"top-secret-plaintext", WriteAt::Offset(0))
                .await
                .unwrap();
            enc_fs.release(&fh).await.unwrap();
            enc_fs.commit_tx_group().await.unwrap();
            enc_fs.create_snapshot("s1").await.unwrap();

            let enc_dev = CowFsVolumeDevice::from_mounted(Rc::clone(&enc_fs));
            let exp_req = CowfsOciExportReq {
                stream_fd: 1,
                snapshot: None,
                uncompressed: true,
            };
            let mut sink = VecSink(Vec::new());
            assert_eq!(
                enc_dev.cowfs_oci_export(&exp_req, &mut sink).await.unwrap_err(),
                Errno::EACCES
            );
            assert!(sink.0.is_empty(), "must not emit any bytes from encrypted mount");

            // Snapshot export on encrypted mount also rejected with EACCES.
            let snap_req = CowfsOciExportReq {
                stream_fd: 1,
                snapshot: Some("s1".into()),
                uncompressed: true,
            };
            assert_eq!(
                enc_dev.cowfs_oci_export(&snap_req, &mut sink).await.unwrap_err(),
                Errno::EACCES
            );
            assert!(sink.0.is_empty());

            // Unmounted encrypted volume device also rejected with EACCES.
            let unmounted_enc = CowFsVolumeDevice::unmounted(
                enc_vol.clone(),
                Rc::clone(&enc_hs),
                Rc::clone(&enc_ps),
                WriterModel::Local,
                Durability::TreeCommit,
                test_clock(),
            );
            assert_eq!(
                unmounted_enc
                    .cowfs_oci_export(&exp_req, &mut sink)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );
            assert!(sink.0.is_empty());

            // Locked encrypted mount also rejected with EACCES.
            enc_fs.lock_and_purge_plaintext_caches();
            assert_eq!(
                enc_dev.cowfs_oci_export(&exp_req, &mut sink).await.unwrap_err(),
                Errno::EACCES
            );
            assert!(sink.0.is_empty());

            // 2. Unannotated legacy volume (encryption == None) fails closed with EACCES.
            let leg_hs = Rc::new(MemoryHeadStore::new());
            let leg_ps = Rc::new(MemoryPackStore::new());
            let leg_vol = VolumeId("h6-legacy".into());
            CowFs::format_volume(&*leg_hs, &*leg_ps, leg_vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let leg_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&leg_hs),
                    Rc::clone(&leg_ps),
                    leg_vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()),
                )
                .await
                .unwrap(),
            );
            let leg_dev = CowFsVolumeDevice::from_mounted(leg_fs);
            assert_eq!(
                leg_dev.cowfs_oci_export(&exp_req, &mut sink).await.unwrap_err(),
                Errno::EACCES
            );
            assert!(sink.0.is_empty());

            // 3. Explicit PublicUnencrypted mount -> ALLOWED.
            let pub_hs = Rc::new(MemoryHeadStore::new());
            let pub_ps = Rc::new(MemoryPackStore::new());
            let pub_vol = VolumeId("h6-pub".into());
            let pub_ctx = VolumeCryptoContext::public_unencrypted();
            CowFs::format_volume_with_crypto(
                &*pub_hs,
                &*pub_ps,
                pub_vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&pub_ctx),
            )
            .await
            .unwrap();
            let pub_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&pub_hs),
                    Rc::clone(&pub_ps),
                    pub_vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()),
                )
                .await
                .unwrap(),
            );
            let (_, pfh) = pub_fs
                .create(&Cred::root(), &pub_fs.root(), "readme.txt", 0o644, &wopts)
                .await
                .unwrap();
            pub_fs
                .write_at(&pfh, b"public-artifact", WriteAt::Offset(0))
                .await
                .unwrap();
            pub_fs.release(&pfh).await.unwrap();
            pub_fs.commit_tx_group().await.unwrap();

            let pub_dev = CowFsVolumeDevice::from_mounted(pub_fs);
            let mut pub_sink = VecSink(Vec::new());
            let resp = pub_dev
                .cowfs_oci_export(&exp_req, &mut pub_sink)
                .await
                .unwrap();
            assert_eq!(resp.volume, "h6-pub");
            assert!(!pub_sink.0.is_empty());
            assert!(resp.entries_exported >= 1);
        })
        .unwrap();
    }

    #[test]
    fn r3_h16_tar_push_checks_expected_root_and_returns_pre_upload_head() {
        use std::cell::Cell;
        use vfs::vblk::OciHttpReply;

        struct MutatingRegistryTransport {
            fs: Rc<CowFs<MemoryHeadStore, MemoryPackStore>>,
            mutated: Cell<bool>,
        }
        impl OciTransport for MutatingRegistryTransport {
            fn request<'a>(
                &'a self,
                method: &'a str,
                url: &'a str,
                _headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, OciHttpReply> {
                Box::pin(async move {
                    if method == "HEAD" && url.contains("/blobs/") {
                        return Ok(OciHttpReply {
                            status: 404,
                            headers: Vec::new(),
                            body: Vec::new(),
                        });
                    }
                    if method == "POST" && url.contains("/blobs/uploads/") {
                        return Ok(OciHttpReply {
                            status: 202,
                            headers: vec![("location".into(), url.to_string())],
                            body: Vec::new(),
                        });
                    }
                    if method == "PUT" && url.contains("/blobs/uploads/") {
                        let dig = crate::oci_sha256(body).to_prefixed();
                        return Ok(OciHttpReply {
                            status: 201,
                            headers: vec![("docker-content-digest".into(), dig)],
                            body: Vec::new(),
                        });
                    }
                    if method == "PUT" && url.contains("/manifests/") {
                        // Simulate a concurrent write + commit on the live RW mount mid-upload.
                        if !self.mutated.replace(true) {
                            let mut wopts = OpenOptions::new();
                            wopts.write(true);
                            wopts.create(true);
                            let (_, fh) = self
                                .fs
                                .create(&Cred::root(), &self.fs.root(), "after.txt", 0o644, &wopts)
                                .await
                                .unwrap();
                            self.fs
                                .write_at(&fh, b"concurrent-write", WriteAt::Offset(0))
                                .await
                                .unwrap();
                            self.fs.release(&fh).await.unwrap();
                            self.fs.commit_tx_group().await.unwrap();
                        }
                        let dig = crate::oci_sha256(body).to_prefixed();
                        return Ok(OciHttpReply {
                            status: 201,
                            headers: vec![("docker-content-digest".into(), dig)],
                            body: Vec::new(),
                        });
                    }
                    Ok(OciHttpReply {
                        status: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    })
                })
            }
        }

        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("r3-h16-tar".into());
            let now = (test_clock())();
            let pub_ctx = VolumeCryptoContext::public_unencrypted();
            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&pub_ctx),
            )
            .await
            .unwrap();
            let fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()).with_crypto(pub_ctx),
                )
                .await
                .unwrap(),
            );
            let mut wopts = OpenOptions::new();
            wopts.write(true);
            wopts.create(true);
            let (_, fh) = fs
                .create(&Cred::root(), &fs.root(), "before.txt", 0o644, &wopts)
                .await
                .unwrap();
            fs.write_at(&fh, b"v1", WriteAt::Offset(0)).await.unwrap();
            fs.release(&fh).await.unwrap();
            fs.commit_tx_group().await.unwrap();
            let head_before = fs.current_head().root.to_hex();

            let dev = CowFsVolumeDevice::from_mounted(Rc::clone(&fs));
            let transport = Rc::new(MutatingRegistryTransport {
                fs: Rc::clone(&fs),
                mutated: Cell::new(false),
            });

            // 1. Wrong `expected_root_sha384` fails closed with ESTALE before touching registry.
            let wrong_req = CowfsOciPushReq {
                reference: "official/app:1.0.0".into(),
                volume: Some(vol.0.clone()),
                snapshot: None,
                tar: true,
                max_layers_per_shard: None,
                allow_public_unencrypted: true,
                expected_root_sha384: Some("ff".repeat(48)),
                tenant: None,
                attach_signature: None,
            };
            assert_eq!(
                dev.cowfs_oci_push(&wrong_req, Rc::clone(&transport) as Rc<dyn OciTransport>)
                    .await
                    .unwrap_err(),
                Errno::ESTALE
            );
            assert!(!transport.mutated.get());

            // 2. Matching `expected_root_sha384` succeeds and returns the exact pre-upload head
            //    even though a concurrent write committed during `PUT /manifests/...`!
            let ok_req = CowfsOciPushReq {
                expected_root_sha384: Some(head_before.clone()),
                ..wrong_req
            };
            let resp = dev
                .cowfs_oci_push(&ok_req, Rc::clone(&transport) as Rc<dyn OciTransport>)
                .await
                .unwrap();
            assert!(transport.mutated.get());
            let head_after = fs.current_head().root.to_hex();
            assert_ne!(head_after, head_before);
            assert_eq!(resp.root_sha384.as_deref(), Some(head_before.as_str()));
            assert_eq!(resp.volume.as_deref(), Some(vol.0.as_str()));

            // 3. Direct `export_and_push_oci_image_checked` on live RW `fs` also preserves pre-upload head!
            let transport2 = Rc::new(MutatingRegistryTransport {
                fs: Rc::clone(&fs),
                mutated: Cell::new(false),
            });
            let head_v2 = fs.current_head().root;
            let client = OciClient::new("https://registry.invalid", transport2);
            let resp2 = crate::oci_tar::export_and_push_oci_image_checked(
                &fs,
                &client,
                "official/app",
                "1.0.1",
                &OciTarExportOptions::default(),
                "wasm32",
                "wasi",
                None,
                Some(head_v2),
            )
            .await
            .unwrap();
            assert_eq!(resp2.root_sha384.as_deref(), Some(head_v2.to_hex().as_str()));
            let _ = fs.close_clean().await;
        })
        .unwrap();
    }

    #[test]
    fn r4_h22_writable_tar_push_preserves_non_default_subvolume() {
        use crate::oci_client::{OciHttpReply, OciTransport};
        use std::cell::RefCell;
        use std::io::Read;
        use vfs::{Cred, Filesystem, OpenOptions, WriteAt};

        struct CapturingRegistryTransport {
            blobs: RefCell<Vec<Vec<u8>>>,
        }
        impl OciTransport for CapturingRegistryTransport {
            fn request<'a>(
                &'a self,
                method: &'a str,
                url: &'a str,
                _headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, OciHttpReply> {
                Box::pin(async move {
                    if method == "HEAD" && url.contains("/blobs/") {
                        return Ok(OciHttpReply {
                            status: 404,
                            headers: Vec::new(),
                            body: Vec::new(),
                        });
                    }
                    if method == "POST" && url.contains("/blobs/uploads/") {
                        return Ok(OciHttpReply {
                            status: 202,
                            headers: vec![("location".into(), url.to_string())],
                            body: Vec::new(),
                        });
                    }
                    if method == "PUT" && url.contains("/blobs/uploads/") {
                        self.blobs.borrow_mut().push(body.to_vec());
                        let dig = crate::oci_sha256(body).to_prefixed();
                        return Ok(OciHttpReply {
                            status: 201,
                            headers: vec![("docker-content-digest".into(), dig)],
                            body: Vec::new(),
                        });
                    }
                    if method == "PUT" && url.contains("/manifests/") {
                        let dig = crate::oci_sha256(body).to_prefixed();
                        return Ok(OciHttpReply {
                            status: 201,
                            headers: vec![("docker-content-digest".into(), dig)],
                            body: Vec::new(),
                        });
                    }
                    Ok(OciHttpReply {
                        status: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    })
                })
            }
        }

        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("r4-h22-subvol-tar".into());
            let now = (test_clock())();
            let pub_ctx = VolumeCryptoContext::public_unencrypted();
            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&pub_ctx),
            )
            .await
            .unwrap();

            // Seed default `@` subvolume with `default-only.txt` and create `@app`.
            let default_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()).with_crypto(pub_ctx.clone()),
                )
                .await
                .unwrap(),
            );
            let mut wopts = OpenOptions::new();
            wopts.write(true);
            wopts.create(true);
            let (_, fh) = default_fs
                .create(&Cred::root(), &default_fs.root(), "default-only.txt", 0o644, &wopts)
                .await
                .unwrap();
            default_fs
                .write_at(&fh, b"from-default-subvol", WriteAt::Offset(0))
                .await
                .unwrap();
            default_fs.release(&fh).await.unwrap();
            default_fs.create_subvol("@app", 0o755).await.unwrap();
            default_fs.commit_tx_group().await.unwrap();
            default_fs.close_clean().await.unwrap();

            // Mount writable on non-default `@app`, write `app-only.txt`, commit, and tar-push.
            let app_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock())
                        .with_subvol("@app")
                        .with_crypto(pub_ctx),
                )
                .await
                .unwrap(),
            );
            assert_eq!(app_fs.subvol(), "@app");
            let (_, afh) = app_fs
                .create(&Cred::root(), &app_fs.root(), "app-only.txt", 0o644, &wopts)
                .await
                .unwrap();
            app_fs
                .write_at(&afh, b"from-app-subvol", WriteAt::Offset(0))
                .await
                .unwrap();
            app_fs.release(&afh).await.unwrap();
            app_fs.commit_tx_group().await.unwrap();
            let head_hex = app_fs.current_head().root.to_hex();

            let dev = CowFsVolumeDevice::from_mounted(Rc::clone(&app_fs));
            let transport = Rc::new(CapturingRegistryTransport {
                blobs: RefCell::new(Vec::new()),
            });
            let req = CowfsOciPushReq {
                reference: "official/subvol-app:1.0.0".into(),
                volume: Some(vol.0.clone()),
                snapshot: None,
                tar: true,
                max_layers_per_shard: None,
                allow_public_unencrypted: true,
                expected_root_sha384: Some(head_hex.clone()),
                tenant: None,
                attach_signature: None,
            };
            let resp = dev
                .cowfs_oci_push(&req, Rc::clone(&transport) as Rc<dyn OciTransport>)
                .await
                .unwrap();
            assert_eq!(resp.root_sha384.as_deref(), Some(head_hex.as_str()));

            // Collect raw + gunzipped uploaded blobs and verify `@app`'s file was exported, NOT `@`'s.
            let mut joined = Vec::new();
            for blob in transport.blobs.borrow().iter() {
                if blob.starts_with(&[0x1f, 0x8b]) {
                    let mut dec = flate2::read::GzDecoder::new(blob.as_slice());
                    let _ = dec.read_to_end(&mut joined);
                } else {
                    joined.extend_from_slice(blob);
                }
            }
            let text = String::from_utf8_lossy(&joined);
            assert!(
                text.contains("app-only.txt") && text.contains("from-app-subvol"),
                "tar export missing @app entry"
            );
            assert!(
                !text.contains("default-only.txt") && !text.contains("from-default-subvol"),
                "tar export leaked default @ subvolume entry"
            );
            let _ = app_fs.close_clean().await;
        })
        .unwrap();
    }

    /// R5-H17 (#134): Secondary writable mounts created via `CowFs::open_subvol_view` share the
    /// primary `CowFs` instance (`fs.subvol() == "@"`). Wrapping the secondary mount with
    /// `CowFsVolumeDevice::from_mounted_subvol(fs, "@app")` while BOTH `@` and `@app` are live
    /// concurrently must export ONLY `@app`'s files (never `@`'s) for live tar push, snapshot tar
    /// push, and `cowfs_oci_export`.
    #[test]
    fn r5_h17_concurrent_secondary_subvol_tar_push_and_export_isolate_subvol() {
        use cowtree::{VolumeCryptoContext, WriterMode};
        use std::cell::RefCell;
        use std::io::Read as _;
        use vfs::vblk::{OciHttpReply, OciTransport};
        use vfs::{OpenOptions, WriteAt};

        struct CapturingRegistryTransport {
            blobs: RefCell<Vec<Vec<u8>>>,
        }
        impl OciTransport for CapturingRegistryTransport {
            fn request<'a>(
                &'a self,
                method: &'a str,
                url: &'a str,
                _headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, OciHttpReply> {
                Box::pin(async move {
                    if method == "HEAD" && url.contains("/blobs/") {
                        return Ok(OciHttpReply {
                            status: 404,
                            headers: Vec::new(),
                            body: Vec::new(),
                        });
                    }
                    if method == "POST" && url.contains("/blobs/uploads/") {
                        return Ok(OciHttpReply {
                            status: 202,
                            headers: vec![("location".into(), url.to_string())],
                            body: Vec::new(),
                        });
                    }
                    if method == "PUT" && url.contains("/blobs/uploads/") {
                        self.blobs.borrow_mut().push(body.to_vec());
                        let dig = crate::oci_sha256(body).to_prefixed();
                        return Ok(OciHttpReply {
                            status: 201,
                            headers: vec![("docker-content-digest".into(), dig)],
                            body: Vec::new(),
                        });
                    }
                    if method == "PUT" && url.contains("/manifests/") {
                        let dig = crate::oci_sha256(body).to_prefixed();
                        return Ok(OciHttpReply {
                            status: 201,
                            headers: vec![("docker-content-digest".into(), dig)],
                            body: Vec::new(),
                        });
                    }
                    Ok(OciHttpReply {
                        status: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    })
                })
            }
        }

        struct VecSink(Vec<u8>);
        impl StreamSink for VecSink {
            fn write_chunk<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, usize> {
                self.0.extend_from_slice(data);
                let len = data.len();
                Box::pin(async move { Ok(len) })
            }
        }

        fn decode_blobs(blobs: &[Vec<u8>]) -> String {
            let mut joined = Vec::new();
            for blob in blobs {
                if blob.starts_with(&[0x1f, 0x8b]) {
                    let mut dec = flate2::read::GzDecoder::new(blob.as_slice());
                    let _ = dec.read_to_end(&mut joined);
                } else {
                    joined.extend_from_slice(blob);
                }
            }
            String::from_utf8_lossy(&joined).into_owned()
        }

        let hs = Rc::new(MemoryHeadStore::new());
        let ps = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-r5-h17-concurrent".into());
        let now = (test_clock())();
        let pub_ctx = VolumeCryptoContext::public_unencrypted();

        vfs::now_or_never(async {
            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&pub_ctx),
            )
            .await
            .unwrap();

            // Primary writable mount stays open on `@`.
            let primary_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()).with_crypto(pub_ctx.clone()),
                )
                .await
                .unwrap(),
            );
            assert_eq!(primary_fs.subvol(), "@");
            let mut wopts = OpenOptions::new();
            wopts.write(true);
            wopts.create(true);
            let (_, dfh) = primary_fs
                .create(&Cred::root(), &primary_fs.root(), "default-only.txt", 0o644, &wopts)
                .await
                .unwrap();
            primary_fs
                .write_at(&dfh, b"from-primary-at", WriteAt::Offset(0))
                .await
                .unwrap();
            primary_fs.release(&dfh).await.unwrap();

            // Create `@app` and mount it concurrently via `open_subvol_view` on the SAME `CowFs`!
            primary_fs.create_subvol("@app", 0o755).await.unwrap();
            let app_view = primary_fs.open_subvol_view("@app").unwrap();
            let app_root = app_view.root();
            let (_, afh) = app_view
                .create(&Cred::root(), &app_root, "app-only.txt", 0o644, &wopts)
                .await
                .unwrap();
            app_view
                .write_at(&afh, b"from-secondary-app", WriteAt::Offset(0))
                .await
                .unwrap();
            app_view.release(&afh).await.unwrap();
            primary_fs.commit_tx_group().await.unwrap();
            primary_fs.create_snapshot("snap1").await.unwrap();
            let head_hex = primary_fs.current_head().root.to_hex();

            // Both `@` (`primary_fs`) and `@app` (`app_view`) remain live concurrently!
            let dev_default = CowFsVolumeDevice::from_mounted(Rc::clone(&primary_fs));
            let dev_app = CowFsVolumeDevice::from_mounted_subvol(Rc::clone(&primary_fs), "@app");
            assert_eq!(dev_default.subvol(), "@");
            assert_eq!(dev_app.subvol(), "@app");

            // 1. Live tar push on `@app` device exports ONLY `@app`'s files.
            let t_app = Rc::new(CapturingRegistryTransport {
                blobs: RefCell::new(Vec::new()),
            });
            let req = CowfsOciPushReq {
                reference: "official/subvol-app:1.0.0".into(),
                volume: Some(vol.0.clone()),
                snapshot: None,
                tar: true,
                max_layers_per_shard: None,
                allow_public_unencrypted: true,
                expected_root_sha384: Some(head_hex.clone()),
                tenant: Some("org-personal-0".into()),
                attach_signature: None,
            };
            let resp_app = dev_app
                .cowfs_oci_push(&req, Rc::clone(&t_app) as Rc<dyn OciTransport>)
                .await
                .unwrap();
            assert_eq!(resp_app.root_sha384.as_deref(), Some(head_hex.as_str()));
            let app_text = decode_blobs(&t_app.blobs.borrow());
            assert!(
                app_text.contains("app-only.txt") && app_text.contains("from-secondary-app"),
                "secondary @app tar push missing @app entry"
            );
            assert!(
                !app_text.contains("default-only.txt") && !app_text.contains("from-primary-at"),
                "secondary @app tar push leaked primary @ entry"
            );

            // 2. Snapshot tar push on `@app` device also exports ONLY `@app`'s files.
            let t_snap = Rc::new(CapturingRegistryTransport {
                blobs: RefCell::new(Vec::new()),
            });
            let snap_req = CowfsOciPushReq {
                snapshot: Some("snap1".into()),
                ..req.clone()
            };
            dev_app
                .cowfs_oci_push(&snap_req, Rc::clone(&t_snap) as Rc<dyn OciTransport>)
                .await
                .unwrap();
            let snap_text = decode_blobs(&t_snap.blobs.borrow());
            assert!(snap_text.contains("app-only.txt") && !snap_text.contains("default-only.txt"));

            // 3. `cowfs_oci_export` on `@app` device also exports ONLY `@app`'s files.
            let mut sink = VecSink(Vec::new());
            dev_app
                .cowfs_oci_export(
                    &CowfsOciExportReq {
                        stream_fd: 1,
                        snapshot: None,
                        uncompressed: true,
                    },
                    &mut sink,
                )
                .await
                .unwrap();
            let exp_text = String::from_utf8_lossy(&sink.0);
            assert!(exp_text.contains("app-only.txt") && !exp_text.contains("default-only.txt"));

            // 4. Primary `@` device still exports ONLY `@`'s files.
            let t_def = Rc::new(CapturingRegistryTransport {
                blobs: RefCell::new(Vec::new()),
            });
            dev_default
                .cowfs_oci_push(&req, Rc::clone(&t_def) as Rc<dyn OciTransport>)
                .await
                .unwrap();
            let def_text = decode_blobs(&t_def.blobs.borrow());
            assert!(def_text.contains("default-only.txt") && !def_text.contains("app-only.txt"));

            // 5. Read-only primary `CowFs` wrapped with `from_mounted_subvol(..., "@app")` also
            //    exports ONLY `@app`'s files (never falling through to `fs.subvol() == "@"`).
            let ro_primary = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_browser(test_clock()).with_crypto(pub_ctx),
                )
                .await
                .unwrap(),
            );
            let ro_app_dev = CowFsVolumeDevice::from_mounted_subvol(Rc::clone(&ro_primary), "@app");
            let t_ro_app = Rc::new(CapturingRegistryTransport {
                blobs: RefCell::new(Vec::new()),
            });
            ro_app_dev
                .cowfs_oci_push(&req, Rc::clone(&t_ro_app) as Rc<dyn OciTransport>)
                .await
                .unwrap();
            let ro_app_text = decode_blobs(&t_ro_app.blobs.borrow());
            assert!(
                ro_app_text.contains("app-only.txt") && !ro_app_text.contains("default-only.txt")
            );

            drop(app_view);
            let _ = ro_primary.close_clean().await;
            let _ = primary_fs.close_clean().await;
        })
        .unwrap();
    }

    #[test]
    fn cowfs_mkfs_persists_repart_factory_reset_and_repart_list_grow_roundtrip() {
        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("var".into());
            let dev = CowFsVolumeDevice::unmounted(
                vol.clone(),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                test_clock(),
            );

            // 1. Format with `repart_factory_reset = Some(true)` and `role = Some(VolumeRole::Var)`.
            let mkfs_req = CowfsMkfsReq {
                volume: None,
                label: Some("system-var".into()),
                role: Some(VolumeRole::Var),
                repart_factory_reset: Some(true),
                force: false,
            };
            let mkfs_resp = dev.cowfs_mkfs(&mkfs_req).await.unwrap();
            assert_eq!(mkfs_resp.volume, "var");

            // 2. Unmounted `COWFS_IOC_REPART_LIST` reads persisted `factory_reset == true` & `role == Var`.
            let listed = dev.cowfs_repart_list().await.unwrap();
            assert_eq!(listed.volumes.len(), 1);
            let entry = &listed.volumes[0];
            assert_eq!(entry.volume, "var");
            assert_eq!(entry.label.as_deref(), Some("system-var"));
            assert_eq!(entry.role, Some(VolumeRole::Var));
            assert!(entry.factory_reset, "repart_factory_reset must persist across mkfs");
            assert_eq!(entry.size_bytes, 0);
            assert!(!entry.mounted);

            // 3. Mount RW and test `COWFS_IOC_REPART_GROW` through both `CowFsVolumeDevice` and
            //    mounted-directory `cowfs_ioctl_mounted`.
            let fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()),
                )
                .await
                .unwrap(),
            );
            let mounted_dev = CowFsVolumeDevice::from_mounted(Rc::clone(&fs));
            let grow_req = RepartGrowReq {
                volume: Some("var".into()),
                new_size_bytes: 8 * 1024 * 1024,
                repart_type: Some(RepartPartitionType::Var),
                repart_uuid: Some("4d21b016-b534-45c2-a9fb-5c16e091fd2d".into()),
                factory_reset: Some(true),
            };
            let grow_resp = mounted_dev.cowfs_repart_grow(&grow_req).await.unwrap();
            assert_eq!(grow_resp.volume, "var");
            assert_eq!(grow_resp.old_size_bytes, 0);
            assert_eq!(grow_resp.new_size_bytes, 8 * 1024 * 1024);
            assert!(grow_resp.grew);
            assert!(grow_resp.factory_reset);

            // 4. Idempotent second grow to the same size reports `grew: false`.
            let same_resp = mounted_dev.cowfs_repart_grow(&grow_req).await.unwrap();
            assert!(!same_resp.grew);
            assert_eq!(same_resp.old_size_bytes, 8 * 1024 * 1024);
            assert_eq!(same_resp.new_size_bytes, 8 * 1024 * 1024);

            // 5. Shrink request is rejected with `EINVAL`.
            let shrink_req = RepartGrowReq {
                volume: Some("var".into()),
                new_size_bytes: 4 * 1024 * 1024,
                repart_type: None,
                repart_uuid: None,
                factory_reset: None,
            };
            assert_eq!(
                mounted_dev.cowfs_repart_grow(&shrink_req).await.unwrap_err(),
                Errno::EINVAL
            );

            // 6. Mounted ioctl dispatch enforces root on GROW and serves LIST to unprivileged users.
            let non_root = Cred::new(vfs::Identity {
                id: 1000,
                group: 1000,
                groups: [1000].into_iter().collect(),
            });
            let grow_payload = serde_json::to_vec(&RepartGrowReq {
                volume: None,
                new_size_bytes: 16 * 1024 * 1024,
                repart_type: None,
                repart_uuid: None,
                factory_reset: None,
            })
            .unwrap();
            assert_eq!(
                cowfs_ioctl_mounted(
                    &fs,
                    &non_root,
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    &grow_payload,
                )
                .await
                .unwrap_err(),
                Errno::EPERM
            );
            let grow2_bytes = cowfs_ioctl_mounted(
                &fs,
                &Cred::root(),
                cowfs_ioctl::COWFS_IOC_REPART_GROW,
                &grow_payload,
            )
            .await
            .unwrap();
            let grow2: RepartGrowResp = serde_json::from_slice(&grow2_bytes).unwrap();
            assert!(grow2.grew);
            assert_eq!(grow2.old_size_bytes, 8 * 1024 * 1024);
            assert_eq!(grow2.new_size_bytes, 16 * 1024 * 1024);

            let list_bytes = cowfs_ioctl_mounted(
                &fs,
                &non_root,
                cowfs_ioctl::COWFS_IOC_REPART_LIST,
                b"",
            )
            .await
            .unwrap();
            let list_resp: RepartListResp = serde_json::from_slice(&list_bytes).unwrap();
            assert_eq!(list_resp.volumes.len(), 1);
            let v = &list_resp.volumes[0];
            assert_eq!(v.size_bytes, 16 * 1024 * 1024);
            assert_eq!(v.repart_type, Some(RepartPartitionType::Var));
            assert_eq!(
                v.repart_uuid.as_deref(),
                Some("4d21b016-b534-45c2-a9fb-5c16e091fd2d")
            );
            assert!(v.factory_reset);
            assert!(v.mounted);
            assert!(!v.read_only);

            fs.close_clean().await.unwrap();
        })
        .unwrap();
    }

    #[test]
    fn wave_e_encrypted_cowfs_send_archive_roundtrip_and_tamper_fail_closed() {
        use crate::archive_pack::{ArchiveHeadStore, SliceArchiveReader, open_archive_cowfs};
        use crate::fsck::verify_archive_file;
        use crate::send_recv::{SliceSource, send_snapshot};
        use abi::fs::XattrFlags;
        use cowtree::inspect_outer_envelope;

        vfs::now_or_never(async {
            let hs = Rc::new(MemoryHeadStore::new());
            let ps = Rc::new(MemoryPackStore::new());
            let vol = VolumeId("wave-e-send-archive".into());
            let now = (test_clock())();

            let lin = generate_lineage_id().unwrap();
            let dek1 = VolumeDek::generate().unwrap();
            let mut kr1 = LineageKeyring::new();
            kr1.insert(lin, 1, dek1.clone()).unwrap();
            let crypto1 = VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr1)).unwrap();

            CowFs::format_volume_with_crypto(
                &*hs,
                &*ps,
                vol.clone(),
                0,
                0,
                0o755,
                now,
                Some("wave-e-catalog"),
                Some(&crypto1),
            )
            .await
            .unwrap();

            let rw_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_browser(test_clock()).with_crypto(crypto1),
                )
                .await
                .unwrap(),
            );
            let root = Cred::root();
            let rh = rw_fs.root();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true).truncate(true);

            // Build nested directories, inline file with xattr, multi-block outline file,
            // symlink, and 80 files to force a multi-level (level >= 1) encrypted B+tree.
            let etc = rw_fs.mkdir(&root, &rh, "etc", 0o755).await.unwrap();
            let etc_app = rw_fs.mkdir(&root, &etc.handle, "app", 0o755).await.unwrap();
            let usr = rw_fs.mkdir(&root, &rh, "usr", 0o755).await.unwrap();
            let share = rw_fs.mkdir(&root, &usr.handle, "share", 0o755).await.unwrap();
            let share_app = rw_fs.mkdir(&root, &share.handle, "app", 0o755).await.unwrap();
            let items = rw_fs.mkdir(&root, &rh, "items", 0o755).await.unwrap();

            let inline_bytes = b"mode = \"wave-e-encrypted\"\nrelease = 42\n";
            let (cfg_entry, cfg_fh) = rw_fs
                .create(&root, &etc_app.handle, "config.toml", 0o644, &wopts)
                .await
                .unwrap();
            rw_fs
                .write_at(&cfg_fh, inline_bytes, WriteAt::Offset(0))
                .await
                .unwrap();
            rw_fs.release(&cfg_fh).await.unwrap();
            rw_fs
                .setxattr(
                    &root,
                    &cfg_entry.handle,
                    "user.channel",
                    b"org-signed",
                    XattrFlags::empty(),
                )
                .await
                .unwrap();

            let big_epoch1: Vec<u8> = (0..(1280 * 1024))
                .map(|i| ((i * 31 + 7) & 0xff) as u8)
                .collect();
            let (_, big_fh) = rw_fs
                .create(&root, &share_app.handle, "payload.bin", 0o644, &wopts)
                .await
                .unwrap();
            rw_fs
                .write_at(&big_fh, &big_epoch1, WriteAt::Offset(0))
                .await
                .unwrap();
            rw_fs.release(&big_fh).await.unwrap();

            rw_fs
                .symlink(
                    &root,
                    &etc_app.handle,
                    "current",
                    "../../usr/share/app/payload.bin",
                )
                .await
                .unwrap();

            for i in 0..80u32 {
                let name = format!("f{i:03}.dat");
                let body = vec![(i & 0xff) as u8; 512];
                let (_, fh) = rw_fs
                    .create(&root, &items.handle, &name, 0o644, &wopts)
                    .await
                    .unwrap();
                rw_fs.write_at(&fh, &body, WriteAt::Offset(0)).await.unwrap();
                rw_fs.release(&fh).await.unwrap();
            }
            rw_fs.commit_tx_group().await.unwrap();

            // Rotate live mount to key_epoch = 2 and write another multi-block outline file so the
            // exported tree spans both epoch 1 and epoch 2 COWE/COWP objects.
            let dek2 = VolumeDek::generate().unwrap();
            let mut kr2 = LineageKeyring::new();
            kr2.insert(lin, 1, dek1).unwrap();
            kr2.insert(lin, 2, dek2).unwrap();
            let kr2_arc = Arc::new(kr2);
            let crypto2 = VolumeCryptoContext::encrypted_rw(lin, 2, Arc::clone(&kr2_arc)).unwrap();
            rw_fs.set_crypto(crypto2);

            let big_epoch2: Vec<u8> = (0..(96 * 1024))
                .map(|i| ((i * 17 + 0x55) & 0xff) as u8)
                .collect();
            let (_, e2_fh) = rw_fs
                .create(&root, &share_app.handle, "epoch2.bin", 0o644, &wopts)
                .await
                .unwrap();
            rw_fs
                .write_at(&e2_fh, &big_epoch2, WriteAt::Offset(0))
                .await
                .unwrap();
            rw_fs.release(&e2_fh).await.unwrap();
            let committed = rw_fs.commit_tx_group().await.unwrap();

            // Confirm HeadStore carries an encrypted COWE root with a multi-level (level >= 1) tree.
            let enc_root_digest = committed.root;
            let enc_root_hex = digest_to_hex(&enc_root_digest);
            let raw_root = hs.get_node(&enc_root_digest).await.unwrap();
            assert!(is_encrypted_envelope(&raw_root));
            let root_meta = inspect_outer_envelope(&raw_root).unwrap();
            assert_eq!(root_meta.key_epoch, 2);
            let subvol_child_digest = root_meta.outer_edges[0].0;
            let subvol_child_meta =
                inspect_outer_envelope(&hs.get_node(&subvol_child_digest).await.unwrap()).unwrap();
            assert!(
                subvol_child_meta.node_level >= 1,
                "expected multi-level encrypted B+tree, got level {}",
                subvol_child_meta.node_level
            );

            // 1. Export via RW mounted `CowFsVolumeDevice::cowfs_send(archive: true)`.
            let rw_dev = CowFsVolumeDevice::from_mounted(Rc::clone(&rw_fs));
            let send_req = CowfsSendReq {
                snapshot: "@".into(),
                parent: None,
                stream_fd: 0,
                archive: true,
            };
            let mut rw_sink = VecSink(Vec::new());
            let rw_resp = rw_dev.cowfs_send(&send_req, &mut rw_sink).await.unwrap();
            assert_eq!(rw_resp.root, enc_root_hex);
            assert!(
                rw_resp.blocks_sent >= 3,
                "expected >=3 outline blocks across 1280 KiB + 96 KiB files, got {}",
                rw_resp.blocks_sent
            );
            assert!(rw_resp.nodes_sent >= 4);
            rw_fs.close_clean().await.unwrap();

            // 2. Export via RO encrypted mount (matching `remote:volume:{v}` `ro,tenant={t}`).
            let ro_crypto = VolumeCryptoContext::encrypted_ro(Arc::clone(&kr2_arc));
            let ro_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadOnly,
                    CowFsConfig::local_browser(test_clock()).with_crypto(ro_crypto),
                )
                .await
                .unwrap(),
            );
            let ro_dev = CowFsVolumeDevice::from_mounted(Rc::clone(&ro_fs));
            let mut ro_sink = VecSink(Vec::new());
            let ro_resp = ro_dev.cowfs_send(&send_req, &mut ro_sink).await.unwrap();
            assert_eq!(ro_resp.root, enc_root_hex);
            assert_eq!(ro_sink.0, rw_sink.0, "plaintext export must be deterministic");

            // 3. `verify_archive_file` passes natively on the exported plaintext archive bytes.
            let reader = Rc::new(SliceArchiveReader(Rc::new(ro_sink.0.clone())));
            let fsck_resp = verify_archive_file(Rc::clone(&reader), "wave-e-exported")
                .await
                .unwrap();
            assert!(
                fsck_resp.ok && fsck_resp.errors.is_empty(),
                "exported archive failed verify_archive_file: {:?}",
                fsck_resp.errors
            );
            assert_ne!(
                fsck_resp.root, enc_root_hex,
                "archive footer must carry plaintext RootObject digest, while CowfsSendResp.root carries encrypted COWE root"
            );

            // 4. Mounting via `open_archive_cowfs` yields exact plaintext contents, xattrs, and symlink.
            let archive_fs = open_archive_cowfs(
                Rc::clone(&reader),
                "wave-e-exported".into(),
                CowFsConfig::local_browser(test_clock()),
            )
            .await
            .unwrap();
            async fn read_file<F: Filesystem>(
                fs: &F,
                cred: &Cred,
                parts: &[&str],
                cap: usize,
            ) -> (abi::fs::Handle, Vec<u8>) {
                let mut ropts = OpenOptions::new();
                ropts.read(true);
                let mut cur = fs.root();
                for comp in parts {
                    cur = fs.lookup(cred, &cur, comp).await.unwrap().handle;
                }
                let fh = fs.open(cred, &cur, &ropts).await.unwrap();
                let mut out = vec![0u8; cap];
                let mut total = 0usize;
                while total < cap {
                    let n = fs
                        .read_at(&fh, &mut out[total..], total as u64)
                        .await
                        .unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                out.truncate(total);
                fs.release(&fh).await.unwrap();
                (cur, out)
            }

            let (cfg_h, got_inline) =
                read_file(&archive_fs, &root, &["etc", "app", "config.toml"], 1024).await;
            assert_eq!(got_inline, inline_bytes);
            assert_eq!(
                archive_fs
                    .getxattr(&root, &cfg_h, "user.channel")
                    .await
                    .unwrap(),
                b"org-signed"
            );
            let (_, got_big1) = read_file(
                &archive_fs,
                &root,
                &["usr", "share", "app", "payload.bin"],
                big_epoch1.len() + 64,
            )
            .await;
            assert_eq!(got_big1, big_epoch1);
            let (_, got_big2) = read_file(
                &archive_fs,
                &root,
                &["usr", "share", "app", "epoch2.bin"],
                big_epoch2.len() + 64,
            )
            .await;
            assert_eq!(got_big2, big_epoch2);
            let etc_d = archive_fs
                .lookup(&root, &archive_fs.root(), "etc")
                .await
                .unwrap();
            let app_d = archive_fs
                .lookup(&root, &etc_d.handle, "app")
                .await
                .unwrap();
            let sym_e = archive_fs
                .lookup(&root, &app_d.handle, "current")
                .await
                .unwrap();
            assert_eq!(
                archive_fs.read_link(&root, &sym_e.handle).await.unwrap(),
                "../../usr/share/app/payload.bin"
            );
            let (_, got_f79) = read_file(&archive_fs, &root, &["items", "f079.dat"], 1024).await;
            assert_eq!(got_f79, vec![79u8; 512]);

            // 5. Native `COWFS_IOC_RECEIVE` materialization from the exported archive into a local CowFs.
            let (arch_hs, arch_ps) =
                ArchiveHeadStore::open(Rc::clone(&reader), "slot-a".into())
                    .await
                    .unwrap();
            let arch_head = arch_hs.synthetic_head();
            let arch_vol = arch_hs.volume().clone();
            let mut stream_sink = crate::send_recv::VecSink::default();
            send_snapshot(
                &arch_hs,
                &arch_ps,
                &arch_vol,
                Some(&arch_head),
                "@",
                None,
                false,
                &mut stream_sink,
            )
            .await
            .unwrap();
            let local_hs = Rc::new(MemoryHeadStore::new());
            let local_ps = Rc::new(MemoryPackStore::new());
            let local_vol = VolumeId("slot-a".into());
            let local_dev = CowFsVolumeDevice::unmounted(
                local_vol.clone(),
                Rc::clone(&local_hs),
                Rc::clone(&local_ps),
                WriterModel::Local,
                Durability::TreeCommit,
                test_clock(),
            );
            let mut src = SliceSource::new(&stream_sink.0);
            let recv_resp = local_dev
                .cowfs_receive(
                    &CowfsReceiveReq {
                        stream_fd: 0,
                        snapshot_name: None,
                        target_volume: Some("slot-a".into()),
                    },
                    &mut src,
                )
                .await
                .unwrap();
            assert_eq!(recv_resp.root, fsck_resp.root);
            let local_fs = CowFs::open(
                local_hs,
                local_ps,
                local_vol,
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_browser(test_clock()),
            )
            .await
            .unwrap();
            let (_, local_big1) = read_file(
                &local_fs,
                &root,
                &["usr", "share", "app", "payload.bin"],
                big_epoch1.len() + 64,
            )
            .await;
            assert_eq!(local_big1, big_epoch1);
            let (_, local_big2) = read_file(
                &local_fs,
                &root,
                &["usr", "share", "app", "epoch2.bin"],
                big_epoch2.len() + 64,
            )
            .await;
            assert_eq!(local_big2, big_epoch2);

            // 6. Unmounted device without crypto fails closed with `EIO`.
            let unmounted_dev = CowFsVolumeDevice::unmounted(
                vol.clone(),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                test_clock(),
            );
            let mut fail_sink = VecSink(Vec::new());
            assert_eq!(
                unmounted_dev
                    .cowfs_send(&send_req, &mut fail_sink)
                    .await
                    .unwrap_err(),
                Errno::EIO
            );

            // 7. Tampering with encrypted COWP block ciphertext fails closed with `EIO`.
            let pack_ids = ps.list_packs().await.unwrap();
            assert!(!pack_ids.is_empty());
            assert!(ps.corrupt_pack_byte(&pack_ids[0], 32));
            let mut tamper_pack_sink = VecSink(Vec::new());
            assert_eq!(
                ro_dev
                    .cowfs_send(&send_req, &mut tamper_pack_sink)
                    .await
                    .unwrap_err(),
                Errno::EIO
            );
            // Restore the flipped byte so subsequent node-tamper tests isolate node verification.
            assert!(ps.corrupt_pack_byte(&pack_ids[0], 32));

            // 8. Tampering with child COWE B+tree node ciphertext fails closed with `EIO`.
            assert!(hs.corrupt_node_byte(&subvol_child_digest, 60));
            let mut tamper_node_sink = VecSink(Vec::new());
            assert_eq!(
                ro_dev
                    .cowfs_send(&send_req, &mut tamper_node_sink)
                    .await
                    .unwrap_err(),
                Errno::EIO
            );
            assert!(hs.corrupt_node_byte(&subvol_child_digest, 60));

            // 9. Tampering with root COWE envelope ciphertext fails closed with `EIO`.
            assert!(hs.corrupt_node_byte(&enc_root_digest, 50));
            let mut tamper_root_sink = VecSink(Vec::new());
            assert_eq!(
                ro_dev
                    .cowfs_send(&send_req, &mut tamper_root_sink)
                    .await
                    .unwrap_err(),
                Errno::EIO
            );
            assert!(hs.corrupt_node_byte(&enc_root_digest, 50));

            // 10. Locking the encrypted mount fails closed with `EACCES`.
            ro_fs.lock_and_purge_plaintext_caches();
            let mut locked_sink = VecSink(Vec::new());
            assert_eq!(
                ro_dev
                    .cowfs_send(&send_req, &mut locked_sink)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );
        })
        .unwrap();
    }
}
