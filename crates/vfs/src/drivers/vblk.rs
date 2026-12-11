//! `/dev/vdN` managed `cowfs` volume device registry, `BLK_INFO` / `BLK_LEASE` / `COWFS_IOC_*`
//! ioctl dispatch, and `mkfs.cowfs` target validation (`docs/architecture/contract.md` §2.7,
//! §2.16, §5; #77).

use crate::devfs::{DefaultDeviceBackend, DeviceBackend};
use crate::{
    Access, BoxFuture, Cred, Fd, FileRef, FileType, FsType, Result, StartAnchor, Vfs, WriteAt,
    Written,
};
use abi::Errno;
use abi::contract::cowfs_ioctl;
use abi::registry::{
    CowfsOciExportReq, CowfsOciExportResp, CowfsOciImportReq, CowfsOciImportResp, CowfsOciPullReq,
    CowfsOciPullResp, CowfsOciPushReq, CowfsOciPushResp,
};
use abi::volume::{
    BlkInfoResp, BlkLeaseResp, CowfsForkReq, CowfsForkResp, CowfsFsckReq, CowfsFsckResp,
    CowfsGcReq, CowfsGcResp, CowfsInfoResp, CowfsMkfsReq, CowfsReceiveReq, CowfsReceiveResp,
    CowfsSendReq, CowfsSendResp, CowfsSnapDeleteReq, CowfsSnapListResp, CowfsSnapshotReq,
    CowfsSnapshotResp, CowfsSubvolReq, CowfsSubvolResp, RepartGrowReq, RepartGrowResp,
    RepartListResp,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

/// Prefix carried in `Metadata::rdev` for `/dev/vdN` volume devices registered in `DevTmpFs`.
pub const VBLK_RDEV_PREFIX: &str = "vblk:";

/// Maximum JSON ioctl payload accepted by `/dev/vdN` (`10 MiB`, contract §2.16 bounded payloads;
/// sized to carry full ABI-permitted 512-recipient PQC `KeyEpochUpdate` manifests plus a sealed
/// keyring on `COWFS_IOC_OCI_PULL`).
pub const VBLK_IOCTL_PAYLOAD_MAX: usize = 10 * 1024 * 1024;

/// Format the `rdev` tag for a `/dev/vdN` node (`"vblk:vd0"`).
pub fn vblk_rdev(name: &str) -> String {
    format!("{VBLK_RDEV_PREFIX}{name}")
}

fn valid_slot(name: &str) -> bool {
    name.strip_prefix("vd")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// Preserve the registered instance suffix when forwarding a resolved device to a mounter.
pub(crate) fn mount_tag(rdev: &str) -> Option<&str> {
    let tag = rdev.strip_prefix(VBLK_RDEV_PREFIX)?;
    let name = match tag.split_once('@') {
        Some((name, generation)) if generation.parse::<u64>().ok()? > 1 => name,
        Some(_) => return None,
        None => tag,
    };
    valid_slot(name).then_some(tag)
}

/// Extract the device name (`"vd0"`) from a `vblk:` `rdev` string.
pub fn parse_vblk_rdev(rdev: &str) -> Option<&str> {
    mount_tag(rdev)?.split('@').next()
}

/// Returns `true` if `request` is one of the `BLK_*` or `COWFS_IOC_*` ioctls handled by `VblkRegistry`.
pub const fn is_cowfs_or_blk_ioctl(request: u32) -> bool {
    matches!(
        request,
        cowfs_ioctl::BLK_INFO
            | cowfs_ioctl::BLK_LEASE
            | cowfs_ioctl::COWFS_IOC_INFO
            | cowfs_ioctl::COWFS_IOC_SNAPSHOT
            | cowfs_ioctl::COWFS_IOC_FORK
            | cowfs_ioctl::COWFS_IOC_FSCK
            | cowfs_ioctl::COWFS_IOC_MKFS
            | cowfs_ioctl::COWFS_IOC_SUBVOL
            | cowfs_ioctl::COWFS_IOC_SNAP_LIST
            | cowfs_ioctl::COWFS_IOC_SNAP_DELETE
            | cowfs_ioctl::COWFS_IOC_SEND
            | cowfs_ioctl::COWFS_IOC_RECEIVE
            | cowfs_ioctl::COWFS_IOC_GC
            | cowfs_ioctl::COWFS_IOC_OCI_PUSH
            | cowfs_ioctl::COWFS_IOC_OCI_PULL
            | cowfs_ioctl::COWFS_IOC_OCI_IMPORT
            | cowfs_ioctl::COWFS_IOC_OCI_EXPORT
            | cowfs_ioctl::COWFS_IOC_REPART_LIST
            | cowfs_ioctl::COWFS_IOC_REPART_GROW
    )
}

/// Returns `true` if `source` names a non-block tree / host-folder / export target that
/// `mount -t cowfs` must refuse with `Errno::ENOTBLK` (contract §2.7, §4).
/// Allows `volume:`, `snapshot:`, `oci:`, `/dev/vdN`, and `/dev/loopN` (for read-only `.cowpack`
/// archive mounts; `mkfs.cowfs` separately refuses `/dev/loopN` with `EROFS`/`ENOTBLK`).
pub fn is_non_block_tree_source(source: &str) -> bool {
    let s = source.trim();
    if s.is_empty() {
        return true;
    }
    if s.starts_with("remote:volume:")
        || s.starts_with("remote:snapshot:")
        || s.starts_with("volume:")
        || s.starts_with("snapshot:")
        || s.starts_with("oci:")
        || s.starts_with("/dev/vd")
        || crate::loopdev::is_loop_device_path(s)
        || crate::dmcrypt::parse_dm_device_path(s).is_some()
    {
        return false;
    }
    true
}

/// Validate `mount -t cowfs` options (`subvol=<name>`, `ro`, `excl`, `refresh`,
/// `public_unencrypted`, contract §5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CowfsMountOptions {
    pub subvol: String,
    pub ro: bool,
    pub excl: bool,
    pub refresh: bool,
    pub remote: bool,
    pub takeover: bool,
    pub tenant: Option<String>,
    /// Explicit Wave E opt-in allowing read-only mount of an immutable signed
    /// `VolumeEncryptionMode::PublicUnencrypted` volume (e.g. `cowfs:sr` sysroot).
    /// Rejected unless `ro` is also set.
    pub public_unencrypted: bool,
}

impl CowfsMountOptions {
    pub fn parse(data: Option<&str>) -> Result<Self> {
        let mut opts = Self {
            subvol: "@".to_string(),
            ro: false,
            excl: false,
            ..Self::default()
        };
        let Some(raw) = data else {
            return Ok(opts);
        };
        for item in raw.split(',').filter(|s| !s.is_empty()) {
            match item {
                "ro" => opts.ro = true,
                "rw" => opts.ro = false,
                "excl" => opts.excl = true,
                "remote" => opts.remote = true,
                "takeover" => opts.takeover = true,
                "refresh" => opts.refresh = true,
                "public_unencrypted" => opts.public_unencrypted = true,
                other => {
                    let Some((key, val)) = other.split_once('=') else {
                        return Err(Errno::EINVAL);
                    };
                    match key {
                        "subvol" => {
                            if val.is_empty() || val.contains(['/', '\0']) {
                                return Err(Errno::EINVAL);
                            }
                            opts.subvol = val.to_string();
                        }
                        "tenant" => {
                            if !abi::cluster_state::valid_tenant_name(val) {
                                return Err(Errno::EINVAL);
                            }
                            opts.tenant = Some(val.to_string());
                        }
                        _ => return Err(Errno::EINVAL),
                    }
                }
            }
        }
        if opts.public_unencrypted && !opts.ro {
            return Err(Errno::EINVAL);
        }
        Ok(opts)
    }
}

pub trait StreamSink {
    fn write_chunk<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, usize>;
}
pub trait StreamSource {
    fn read_chunk<'a>(&'a mut self, bytes: &'a mut [u8]) -> BoxFuture<'a, usize>;
}
impl StreamSink for FileRef {
    fn write_chunk<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(self.write(bytes))
    }
}
impl StreamSource for FileRef {
    fn read_chunk<'a>(&'a mut self, bytes: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(self.read(bytes))
    }
}
/// HTTP reply returned by an [`OciTransport`] implementation.
#[derive(Clone, Debug)]
pub struct OciHttpReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl OciHttpReply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Pluggable async HTTP transport for OCI Distribution v1.1 operations.
pub trait OciTransport: 'static {
    /// Execute one HTTP request to `url` (either absolute `http(s)://...` or same-origin `/v2/...`).
    fn request<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, OciHttpReply>;

    /// Optional explicit credentials attached ONLY when calling the `realm` token endpoint
    /// (e.g. `Authorization: Basic ...` or `ServiceAuth v2` `X-Process-Token`/`X-OS-Instance`).
    fn token_auth_headers(&self) -> Vec<(String, String)> {
        Vec::new()
    }
}

impl OciTransport for Rc<dyn OciTransport> {
    fn request<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, OciHttpReply> {
        (**self).request(method, url, headers, body)
    }

    fn token_auth_headers(&self) -> Vec<(String, String)> {
        (**self).token_auth_headers()
    }
}

pub enum IoctlStream<'a> {
    KernelFds(&'a Vfs, u32),
    Sink(&'a mut dyn StreamSink),
    Source(&'a mut dyn StreamSource),
    Oci(Rc<dyn OciTransport>),
}

/// Portable backend trait implemented by managed `os-cowfs` volume devices attached at `/dev/vdN`
/// or attached to a mounted `FsType::Cowfs` [`crate::MountBacking`].
pub trait VolumeDevice {
    fn volume_id(&self) -> &str;
    fn remote_source(&self) -> Option<String> {
        None
    }
    fn pinned_remote_head(&self) -> Option<abi::remote_volume::VolumeHead> {
        None
    }
    fn is_read_only(&self) -> bool {
        false
    }
    fn is_raw_block(&self) -> bool {
        false
    }
    /// Synchronous live block capacity in bytes when known. Defaults to probing `blk_info`
    /// via `now_or_never` for raw block devices so `/dev/vdN` metadata reports live capacity.
    fn size_bytes(&self) -> Option<u64> {
        if !self.is_raw_block() {
            return None;
        }
        crate::now_or_never(self.blk_info("vd"))
            .and_then(|res| res.ok())
            .map(|info| info.size)
    }
    fn read_raw<'a>(&'a self, _buf: &'a mut [u8], _offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn write_raw<'a>(&'a self, _buf: &'a [u8], _offset: u64) -> BoxFuture<'a, usize> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn sync_raw(&self) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }
    fn trim_raw(&self, _offset: u64, _len: u64) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn refresh_ro(&self) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }
    fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp>;
    fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp>;
    fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp>;
    fn cowfs_fsck<'a>(&'a self, _req: &'a CowfsFsckReq) -> BoxFuture<'a, CowfsFsckResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_snapshot<'a>(&'a self, req: &'a CowfsSnapshotReq) -> BoxFuture<'a, CowfsSnapshotResp>;
    fn cowfs_fork<'a>(&'a self, req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp>;
    fn mkfs(&self, force: bool) -> BoxFuture<'_, CowfsInfoResp>;
    fn cowfs_mkfs<'a>(&'a self, req: &'a CowfsMkfsReq) -> BoxFuture<'a, CowfsInfoResp> {
        self.mkfs(req.force)
    }
    fn cowfs_subvol<'a>(&'a self, _req: &'a CowfsSubvolReq) -> BoxFuture<'a, CowfsSubvolResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_snap_list(&self) -> BoxFuture<'_, CowfsSnapListResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_snap_delete<'a>(&'a self, _req: &'a CowfsSnapDeleteReq) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_send<'a>(
        &'a self,
        _req: &'a CowfsSendReq,
        _sink: &'a mut dyn StreamSink,
    ) -> BoxFuture<'a, CowfsSendResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_receive<'a>(
        &'a self,
        _req: &'a CowfsReceiveReq,
        _source: &'a mut dyn StreamSource,
    ) -> BoxFuture<'a, CowfsReceiveResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_gc<'a>(&'a self, _req: &'a CowfsGcReq) -> BoxFuture<'a, CowfsGcResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_oci_push<'a>(
        &'a self,
        _req: &'a CowfsOciPushReq,
        _transport: Rc<dyn OciTransport>,
    ) -> BoxFuture<'a, CowfsOciPushResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_oci_pull<'a>(
        &'a self,
        _req: &'a CowfsOciPullReq,
        _transport: Rc<dyn OciTransport>,
    ) -> BoxFuture<'a, CowfsOciPullResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_oci_import<'a>(
        &'a self,
        _req: &'a CowfsOciImportReq,
        _source: &'a mut dyn StreamSource,
    ) -> BoxFuture<'a, CowfsOciImportResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_oci_export<'a>(
        &'a self,
        _req: &'a CowfsOciExportReq,
        _sink: &'a mut dyn StreamSink,
    ) -> BoxFuture<'a, CowfsOciExportResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_repart_list(&self) -> BoxFuture<'_, RepartListResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
    fn cowfs_repart_grow<'a>(&'a self, _req: &'a RepartGrowReq) -> BoxFuture<'a, RepartGrowResp> {
        Box::pin(async { Err(Errno::ENOTTY) })
    }
}

fn trim_json(payload: &[u8]) -> &[u8] {
    payload
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|start| {
            let end = payload
                .iter()
                .rposition(|b| !b.is_ascii_whitespace())
                .map_or(start, |e| e + 1);
            &payload[start..end]
        })
        .unwrap_or(&[])
}

fn parse_fsck_req(payload: &[u8]) -> Result<CowfsFsckReq> {
    let trimmed = trim_json(payload);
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

fn parse_mkfs_req(payload: &[u8]) -> Result<CowfsMkfsReq> {
    let trimmed = trim_json(payload);
    if trimmed.is_empty() || trimmed == b"null" {
        return Ok(CowfsMkfsReq::default());
    }
    let req: CowfsMkfsReq = serde_json::from_slice(trimmed).map_err(|_| Errno::EINVAL)?;
    if let Some(ref l) = req.label
        && (l.contains('\0') || l.len() > 64)
    {
        return Err(Errno::EINVAL);
    }
    if let Some(ref v) = req.volume
        && (v.is_empty() || v.contains(['/', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    Ok(req)
}

fn parse_gc_req(payload: &[u8]) -> Result<CowfsGcReq> {
    let trimmed = trim_json(payload);
    if trimmed.is_empty() || trimmed == b"null" {
        return Ok(CowfsGcReq::default());
    }
    serde_json::from_slice(trimmed).map_err(|_| Errno::EINVAL)
}

/// `DeviceBackend` wrapper that dispatches raw `read`/`write`/`fsync` on `/dev/vdN` devices to
/// their registered [`VolumeDevice`] (`read_raw`/`write_raw`/`sync_raw`, returning `EOPNOTSUPP`
/// for object-native `cowfs` devices and `EROFS` on write-open of read-only raw block devices)
/// while delegating all other character devices to `D`.
#[derive(Clone, Default)]
pub struct VblkDeviceBackend<D = DefaultDeviceBackend> {
    inner: D,
    registry: Option<Rc<VblkRegistry>>,
}

impl<D: std::fmt::Debug> std::fmt::Debug for VblkDeviceBackend<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VblkDeviceBackend")
            .field("inner", &self.inner)
            .field("has_registry", &self.registry.is_some())
            .finish()
    }
}

impl<D> VblkDeviceBackend<D> {
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            registry: None,
        }
    }

    pub fn with_registry(inner: D, registry: Rc<VblkRegistry>) -> Self {
        Self {
            inner,
            registry: Some(registry),
        }
    }
}

impl<D: DeviceBackend> DeviceBackend for VblkDeviceBackend<D> {
    fn open_device(&self, rdev: &str, cred: &Cred, open: &crate::OpenRef) -> Result<()> {
        if parse_vblk_rdev(rdev).is_some() {
            if let Some(reg) = &self.registry
                && let Ok(dev) = reg.device_for_rdev(rdev)
                && dev.is_raw_block()
                && dev.is_read_only()
                && open.access.writes()
            {
                return Err(Errno::EROFS);
            }
            return Ok(());
        }
        self.inner.open_device(rdev, cred, open)
    }

    fn release_device(&self, open: &crate::OpenRef) {
        self.inner.release_device(open);
    }

    fn poll_device(
        &self,
        rdev: &str,
        open: &crate::OpenRef,
        writing: bool,
    ) -> Result<Option<usize>> {
        if parse_vblk_rdev(rdev).is_some() {
            return Ok(None);
        }
        self.inner.poll_device(rdev, open, writing)
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<()> {
        self.inner.fill_random(buf)
    }

    fn read_open_device<'a>(
        &'a self,
        rdev: &'a str,
        open: &'a crate::OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        if parse_vblk_rdev(rdev).is_some() {
            return self.read_device(rdev, buf, offset);
        }
        self.inner.read_open_device(rdev, open, buf, offset)
    }

    fn write_open_device<'a>(
        &'a self,
        rdev: &'a str,
        open: &'a crate::OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        if parse_vblk_rdev(rdev).is_some() {
            return self.write_device(rdev, buf, at);
        }
        self.inner.write_open_device(rdev, open, buf, at)
    }

    fn read_device<'a>(
        &'a self,
        rdev: &'a str,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        if parse_vblk_rdev(rdev).is_some() {
            return Box::pin(async move {
                let Some(reg) = &self.registry else {
                    return Err(Errno::EOPNOTSUPP);
                };
                let dev = reg.device_for_rdev(rdev)?;
                dev.read_raw(buf, offset).await
            });
        }
        self.inner.read_device(rdev, buf, offset)
    }

    fn write_device<'a>(
        &'a self,
        rdev: &'a str,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        if parse_vblk_rdev(rdev).is_some() {
            return Box::pin(async move {
                let Some(reg) = &self.registry else {
                    return Err(Errno::EOPNOTSUPP);
                };
                let dev = reg.device_for_rdev(rdev)?;
                if !dev.is_raw_block() {
                    return Err(Errno::EOPNOTSUPP);
                }
                if dev.is_read_only() {
                    return Err(Errno::EROFS);
                }
                let WriteAt::Offset(off) = at else {
                    return Err(Errno::EINVAL);
                };
                let len = dev.write_raw(buf, off).await?;
                Ok(Written { offset: off, len })
            });
        }
        self.inner.write_device(rdev, buf, at)
    }

    fn sync_open_device<'a>(
        &'a self,
        rdev: &'a str,
        open: &'a crate::OpenRef,
    ) -> BoxFuture<'a, ()> {
        if parse_vblk_rdev(rdev).is_some() {
            self.sync_device(rdev)
        } else {
            self.inner.sync_open_device(rdev, open)
        }
    }

    fn sync_device<'a>(&'a self, rdev: &'a str) -> BoxFuture<'a, ()> {
        if parse_vblk_rdev(rdev).is_some() {
            return Box::pin(async move {
                let Some(reg) = &self.registry else {
                    return Err(Errno::EINVAL);
                };
                let dev = reg.device_for_rdev(rdev)?;
                dev.sync_raw().await
            });
        }
        self.inner.sync_device(rdev)
    }

    fn device_stat(&self, rdev: &str) -> Option<(u64, bool)> {
        if parse_vblk_rdev(rdev).is_some() {
            let reg = self.registry.as_ref()?;
            let dev = reg.device_for_rdev(rdev).ok()?;
            return Some((dev.size_bytes().unwrap_or(0), dev.is_read_only()));
        }
        self.inner.device_stat(rdev)
    }

    fn acquire_device_mount_guard(
        &self,
        rdev: &str,
        want_writable: bool,
    ) -> Result<Option<Box<dyn std::any::Any>>> {
        if parse_vblk_rdev(rdev).is_some() {
            let Some(reg) = &self.registry else {
                return Err(Errno::EOPNOTSUPP);
            };
            let guard = reg.acquire_lease(rdev, want_writable)?;
            return Ok(Some(Box::new(guard)));
        }
        self.inner.acquire_device_mount_guard(rdev, want_writable)
    }
}

/// RAII generation-pinned lease guard held by stacking consumers (such as `dm-crypt` or mounts)
/// on a `/dev/vdN` virtual block device so `VblkRegistry::detach` refuses with `EBUSY` until the
/// consumer tears down.
pub struct VblkLeaseGuard {
    registry: Rc<VblkRegistry>,
    slot: String,
    instance_id: u64,
}

impl Drop for VblkLeaseGuard {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.registry.devices.try_borrow_mut()
            && let Some(slot) = slots.get_mut(&self.slot)
            && slot.instance_id == self.instance_id
        {
            slot.active_leases = slot.active_leases.saturating_sub(1);
        }
    }
}

/// Registry mapping `/dev/vdN` device names to managed [`VolumeDevice`] instances.
#[derive(Default)]
struct Slot {
    instance_id: u64,
    active_leases: usize,
    device: Option<Rc<dyn VolumeDevice>>,
}
#[derive(Default)]
pub struct VblkRegistry {
    devices: RefCell<BTreeMap<String, Slot>>,
}

impl VblkRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a volume device under the next free name (`vd0`, `vd1`, ...).
    pub fn attach(&self, device: Rc<dyn VolumeDevice>) -> String {
        let name = (0u64..)
            .map(|i| format!("vd{i}"))
            .find(|n| self.get(n).is_none())
            .expect("free vblk slot");
        self.attach_named(&name, device).expect("free vblk slot");
        name
    }

    pub fn attach_named(&self, name: &str, device: Rc<dyn VolumeDevice>) -> Result<()> {
        if !valid_slot(name) {
            return Err(Errno::EINVAL);
        }
        let mut slots = self.devices.borrow_mut();
        let slot = slots.entry(name.to_owned()).or_default();
        if slot.device.is_some() {
            return Err(Errno::EEXIST);
        }
        slot.instance_id = slot.instance_id.checked_add(1).ok_or(Errno::ENOSPC)?;
        slot.device = Some(device);
        Ok(())
    }

    /// A local volume keeps its device identity as it switches between mounted and unmounted.
    pub fn replace_named(&self, name: &str, device: Rc<dyn VolumeDevice>) -> Result<()> {
        if let Some(slot) = self.devices.borrow_mut().get_mut(name)
            && let Some(old) = &slot.device
        {
            if old.volume_id() != device.volume_id() {
                return Err(Errno::EBUSY);
            }
            slot.device = Some(device);
            return Ok(());
        }
        self.attach_named(name, device)
    }

    /// Acquire a generation-pinned lease on a registered `/dev/vdN` device for stacking consumers
    /// (e.g., `dm-crypt`), refusing `VblkRegistry::detach` with `EBUSY` until the guard drops.
    pub fn acquire_lease(
        self: &Rc<Self>,
        rdev: &str,
        want_writable: bool,
    ) -> Result<VblkLeaseGuard> {
        let name = parse_vblk_rdev(rdev).ok_or(Errno::ENODEV)?;
        let dev = self.device_for_rdev(rdev)?;
        if want_writable && dev.is_read_only() {
            return Err(Errno::EROFS);
        }
        let mut slots = self.devices.borrow_mut();
        let slot = slots.get_mut(name).ok_or(Errno::ENODEV)?;
        if slot.device.is_none() {
            return Err(Errno::ENODEV);
        }
        let instance_id = slot.instance_id;
        slot.active_leases = slot.active_leases.saturating_add(1);
        Ok(VblkLeaseGuard {
            registry: Rc::clone(self),
            slot: name.to_owned(),
            instance_id,
        })
    }

    pub fn detach(&self, name: &str) -> Result<()> {
        let mut slots = self.devices.borrow_mut();
        let slot = slots.get_mut(name).ok_or(Errno::ENODEV)?;
        if slot.device.is_none() {
            return Err(Errno::ENODEV);
        }
        if slot.active_leases > 0 {
            return Err(Errno::EBUSY);
        }
        slot.device = None;
        Ok(())
    }
    pub fn get(&self, name: &str) -> Option<Rc<dyn VolumeDevice>> {
        self.devices.borrow().get(name)?.device.clone()
    }

    /// Snapshot all currently attached virtual block devices (`vd0`, `vd1`, ...) for `/sys/block`.
    pub fn list_devices(&self) -> Vec<(String, Rc<dyn VolumeDevice>)> {
        self.devices
            .borrow()
            .iter()
            .filter_map(|(name, slot)| slot.device.as_ref().map(|d| (name.clone(), Rc::clone(d))))
            .collect()
    }

    pub fn registered_rdev(&self, name: &str) -> Result<String> {
        let slots = self.devices.borrow();
        let slot = slots
            .get(name)
            .filter(|s| s.device.is_some())
            .ok_or(Errno::ENODEV)?;
        // The original rdev spelling identifies the first instance of a slot.
        let mut tag = vblk_rdev(name);
        if slot.instance_id > 1 {
            tag.push_str(&format!("@{}", slot.instance_id));
        }
        Ok(tag)
    }

    pub fn device_for_rdev(&self, tag: &str) -> Result<Rc<dyn VolumeDevice>> {
        let name = parse_vblk_rdev(tag).ok_or(Errno::ENOTTY)?;
        if self.registered_rdev(name)? != tag {
            return Err(Errno::ENODEV);
        }
        self.get(name).ok_or(Errno::ENODEV)
    }

    pub fn replace_for_rdev(&self, tag: &str, device: Rc<dyn VolumeDevice>) -> Result<()> {
        self.device_for_rdev(tag)?;
        self.replace_named(parse_vblk_rdev(tag).ok_or(Errno::ENODEV)?, device)
    }

    pub fn register_node<D: DeviceBackend>(
        &self,
        fs: &crate::devfs::DevTmpFs<D>,
        name: &str,
        mode: u16,
    ) -> Result<()> {
        use crate::Filesystem;
        let tag = self.registered_rdev(name)?;
        let mut cred = Cred::root();
        cred.umask = 0;
        let root = fs.root();
        if let Ok(entry) =
            crate::now_or_never(fs.lookup(&cred, &root, name)).expect("sync devtmpfs")
        {
            if entry.metadata.rdev.as_ref() == Some(&tag) {
                return Ok(());
            }
            if entry.metadata.rdev.as_deref().and_then(parse_vblk_rdev) != Some(name) {
                return Err(Errno::EEXIST);
            }
            crate::now_or_never(fs.unlink(&cred, &root, name)).expect("sync devtmpfs")?;
        }
        crate::now_or_never(fs.mknod(&cred, &root, name, mode, &tag))
            .expect("sync devtmpfs")
            .map(|_| ())
    }

    pub fn find_by_volume(&self, volume_id: &str) -> Option<(String, Rc<dyn VolumeDevice>)> {
        self.devices.borrow().iter().find_map(|(name, slot)| {
            let dev = slot.device.as_ref()?;
            (dev.remote_source().is_none() && dev.volume_id() == volume_id)
                .then(|| (name.clone(), dev.clone()))
        })
    }

    /// Dispatch a `BLK_*` / `COWFS_IOC_*` ioctl directly against a [`VolumeDevice`].
    ///
    /// - `dev_name`: `Some("vd0")` for `/dev/vdN` char device targets, `None` for mounted `FsType::Cowfs`
    ///   directory targets (which refuse `BLK_*` with `ENOTTY` and `COWFS_IOC_MKFS` with `ENOTBLK`).
    /// - `vfs_ctx`: `Some((vfs, pid))` when caller fd resolution is available (required for
    ///   `COWFS_IOC_SEND` and `COWFS_IOC_RECEIVE`).
    /// - `mount_rdonly`: `true` if the target mount/device is read-only (mutating ops fail `EROFS`).
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_volume_ioctl(
        dev: &dyn VolumeDevice,
        dev_name: Option<&str>,
        vfs_ctx: Option<(&Vfs, u32)>,
        cred: &Cred,
        fd_readable: bool,
        mount_rdonly: bool,
        request: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        Self::dispatch_stream_ioctl(
            dev,
            dev_name,
            vfs_ctx.map(|(v, p)| IoctlStream::KernelFds(v, p)),
            cred,
            fd_readable,
            mount_rdonly,
            request,
            payload,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_stream_ioctl(
        dev: &dyn VolumeDevice,
        dev_name: Option<&str>,
        stream: Option<IoctlStream<'_>>,
        cred: &Cred,
        fd_readable: bool,
        mount_rdonly: bool,
        request: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        if payload.len() > VBLK_IOCTL_PAYLOAD_MAX {
            return Err(Errno::E2BIG);
        }
        let effective_rdonly = mount_rdonly || dev.is_read_only();
        match request {
            cowfs_ioctl::BLK_INFO => {
                let name = dev_name.ok_or(Errno::ENOTTY)?;
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let resp = dev.blk_info(name).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::BLK_LEASE => {
                if dev_name.is_none() {
                    return Err(Errno::ENOTTY);
                }
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let resp = dev.blk_lease().await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_INFO => {
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let resp = dev.cowfs_info().await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_FSCK => {
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let req = parse_fsck_req(payload)?;
                let resp = dev.cowfs_fsck(&req).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_MKFS => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if dev_name.is_none() {
                    return Err(Errno::ENOTBLK);
                }
                let req = parse_mkfs_req(payload)?;
                if effective_rdonly && req.volume.is_none() {
                    return Err(Errno::EROFS);
                }
                let resp = dev.cowfs_mkfs(&req).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_SUBVOL => {
                let req: CowfsSubvolReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                match &req {
                    CowfsSubvolReq::List {} => {
                        if !fd_readable && cred.identity.id != 0 {
                            return Err(Errno::EBADF);
                        }
                    }
                    CowfsSubvolReq::Create { .. } | CowfsSubvolReq::Delete { .. } => {
                        if cred.identity.id != 0 {
                            return Err(Errno::EPERM);
                        }
                        if effective_rdonly {
                            return Err(Errno::EROFS);
                        }
                    }
                }
                let resp = dev.cowfs_subvol(&req).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_SNAP_LIST => {
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let resp = dev.cowfs_snap_list().await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_SNAP_DELETE => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if effective_rdonly {
                    return Err(Errno::EROFS);
                }
                let req: CowfsSnapDeleteReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                dev.cowfs_snap_delete(&req).await?;
                Ok(b"null".to_vec())
            }
            cowfs_ioctl::COWFS_IOC_SNAPSHOT => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if effective_rdonly {
                    return Err(Errno::EROFS);
                }
                let req: CowfsSnapshotReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let resp = dev.cowfs_snapshot(&req).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_FORK => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let req: CowfsForkReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let resp = dev.cowfs_fork(&req).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_SEND => {
                if dev_name.is_none() && cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let req: CowfsSendReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let mut file;
                let endpoint: &mut dyn StreamSink = match stream {
                    Some(IoctlStream::Sink(endpoint)) => endpoint,
                    Some(IoctlStream::KernelFds(vfs, pid)) => {
                        file = vfs.process_fds(pid)?.borrow().get(req.stream_fd)?;
                        if !file.access().writes() || file.is_virtual() {
                            return Err(Errno::EBADF);
                        }
                        &mut file
                    }
                    _ => return Err(Errno::EBADF),
                };
                let resp = dev.cowfs_send(&req, endpoint).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_RECEIVE => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let req: CowfsReceiveReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let targeting_same = req
                    .target_volume
                    .as_deref()
                    .is_none_or(|v| v == dev.volume_id());
                if effective_rdonly && targeting_same {
                    return Err(Errno::EROFS);
                }
                let mut file;
                let endpoint: &mut dyn StreamSource = match stream {
                    Some(IoctlStream::Source(endpoint)) => endpoint,
                    Some(IoctlStream::KernelFds(vfs, pid)) => {
                        file = vfs.process_fds(pid)?.borrow().get(req.stream_fd)?;
                        if !file.access().reads() || file.is_virtual() {
                            return Err(Errno::EBADF);
                        }
                        &mut file
                    }
                    _ => return Err(Errno::EBADF),
                };
                let resp = dev.cowfs_receive(&req, endpoint).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_GC => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if effective_rdonly {
                    return Err(Errno::EROFS);
                }
                let req = parse_gc_req(payload)?;
                let resp = dev.cowfs_gc(&req).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_OCI_PUSH => {
                if dev_name.is_none() && cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let req: CowfsOciPushReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let Some(IoctlStream::Oci(transport)) = stream else {
                    return Err(Errno::ENOTCONN);
                };
                let resp = dev.cowfs_oci_push(&req, transport).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_OCI_PULL => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let req: CowfsOciPullReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let targeting_same = req
                    .target_volume
                    .as_deref()
                    .is_none_or(|v| v == dev.volume_id());
                if effective_rdonly && targeting_same {
                    return Err(Errno::EROFS);
                }
                let Some(IoctlStream::Oci(transport)) = stream else {
                    return Err(Errno::ENOTCONN);
                };
                let resp = dev.cowfs_oci_pull(&req, transport).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_OCI_IMPORT => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let req: CowfsOciImportReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let targeting_same = req
                    .target_volume
                    .as_deref()
                    .is_none_or(|v| v == dev.volume_id());
                if effective_rdonly && targeting_same {
                    return Err(Errno::EROFS);
                }
                let mut file;
                let endpoint: &mut dyn StreamSource = match stream {
                    Some(IoctlStream::Source(endpoint)) => endpoint,
                    Some(IoctlStream::KernelFds(vfs, pid)) => {
                        file = vfs.process_fds(pid)?.borrow().get(req.stream_fd)?;
                        if !file.access().reads() || file.is_virtual() {
                            return Err(Errno::EBADF);
                        }
                        &mut file
                    }
                    _ => return Err(Errno::EBADF),
                };
                let resp = dev.cowfs_oci_import(&req, endpoint).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_OCI_EXPORT => {
                if dev_name.is_none() && cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let req: CowfsOciExportReq =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let mut file;
                let endpoint: &mut dyn StreamSink = match stream {
                    Some(IoctlStream::Sink(endpoint)) => endpoint,
                    Some(IoctlStream::KernelFds(vfs, pid)) => {
                        file = vfs.process_fds(pid)?.borrow().get(req.stream_fd)?;
                        if !file.access().writes() || file.is_virtual() {
                            return Err(Errno::EBADF);
                        }
                        &mut file
                    }
                    _ => return Err(Errno::EBADF),
                };
                let resp = dev.cowfs_oci_export(&req, endpoint).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            cowfs_ioctl::COWFS_IOC_REPART_LIST => {
                if !fd_readable && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let resp = dev.cowfs_repart_list().await?;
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
                    .is_none_or(|v| v == dev.volume_id());
                if effective_rdonly && targeting_same {
                    return Err(Errno::EROFS);
                }
                let resp = dev.cowfs_repart_grow(&req).await?;
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    /// Dispatch a `/dev/vdN` ioctl by `rdev` (`"vblk:vd0"`).
    pub async fn ioctl_rdev(
        &self,
        cred: &Cred,
        rdev: &str,
        request: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let Some(dev_name) = parse_vblk_rdev(rdev) else {
            return Err(Errno::ENOTTY);
        };
        let dev = self.device_for_rdev(rdev)?;
        Self::dispatch_volume_ioctl(
            &*dev,
            Some(dev_name),
            None,
            cred,
            true,
            false,
            request,
            payload,
        )
        .await
    }

    /// Dispatch a `BLK_*` or `COWFS_IOC_*` ioctl on an open file descriptor `fd` belonging to `pid`
    /// in `vfs`.
    ///
    /// Supports BOTH `/dev/vdN` char device fds AND open directory fds on a mounted `FsType::Cowfs`
    /// filesystem (`MountBacking::cowfs_volume_device()`). Rejects `O_PATH` (`EBADF`), non-readable
    /// fds on read ops (`EBADF`), non-root on mutating ops (`EPERM`), and read-only mounts (`EROFS`).
    pub async fn ioctl_fd(
        &self,
        vfs: &Vfs,
        pid: u32,
        fd: Fd,
        request: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        self.ioctl_fd_stream(
            vfs,
            pid,
            fd,
            request,
            payload,
            IoctlStream::KernelFds(vfs, pid),
        )
        .await
    }

    pub async fn ioctl_fd_stream(
        &self,
        vfs: &Vfs,
        pid: u32,
        fd: Fd,
        request: u32,
        payload: &[u8],
        stream: IoctlStream<'_>,
    ) -> Result<Vec<u8>> {
        let cred = vfs.process_cred(pid)?;
        let fds = vfs.process_fds(pid)?;
        let file = fds.borrow().get(fd)?;
        if file.access() == Access::Path {
            return Err(Errno::EBADF);
        }
        if file.is_virtual() {
            return Err(Errno::ENOTTY);
        }
        let fd_readable = file.access().reads();
        let meta = file.metadata_as(&cred).await?;
        if meta.file_type == FileType::CharDevice {
            let Some(rdev) = meta.rdev.as_deref() else {
                return Err(Errno::ENOTTY);
            };
            let Some(dev_name) = parse_vblk_rdev(rdev) else {
                return Err(Errno::ENOTTY);
            };
            let dev = self.device_for_rdev(rdev)?;
            return Self::dispatch_stream_ioctl(
                &*dev,
                Some(dev_name),
                Some(stream),
                &cred,
                fd_readable,
                false,
                request,
                payload,
            )
            .await;
        }
        if meta.file_type == FileType::Dir
            && let Some(pin) = file.mount_pin()
            && pin.fstype() == FsType::Cowfs
            && let Some(dev) = pin.backing().cowfs_volume_device()
        {
            let mutation = match request {
                cowfs_ioctl::COWFS_IOC_RECEIVE => {
                    serde_json::from_slice::<CowfsReceiveReq>(payload).is_ok_and(|req| {
                        req.target_volume
                            .as_deref()
                            .is_none_or(|v| v == dev.volume_id())
                    })
                }
                cowfs_ioctl::COWFS_IOC_OCI_PULL => {
                    serde_json::from_slice::<CowfsOciPullReq>(payload).is_ok_and(|req| {
                        req.target_volume
                            .as_deref()
                            .is_none_or(|v| v == dev.volume_id())
                    })
                }
                cowfs_ioctl::COWFS_IOC_OCI_IMPORT => {
                    serde_json::from_slice::<CowfsOciImportReq>(payload).is_ok_and(|req| {
                        req.target_volume
                            .as_deref()
                            .is_none_or(|v| v == dev.volume_id())
                    })
                }
                cowfs_ioctl::COWFS_IOC_SUBVOL => matches!(
                    serde_json::from_slice::<CowfsSubvolReq>(payload),
                    Ok(CowfsSubvolReq::Create { .. } | CowfsSubvolReq::Delete { .. })
                ),
                cowfs_ioctl::COWFS_IOC_REPART_GROW => {
                    serde_json::from_slice::<RepartGrowReq>(payload).is_ok_and(|req| {
                        req.volume
                            .as_deref()
                            .is_none_or(|v| v == dev.volume_id())
                    })
                }
                cowfs_ioctl::COWFS_IOC_SNAPSHOT
                | cowfs_ioctl::COWFS_IOC_SNAP_DELETE
                | cowfs_ioctl::COWFS_IOC_GC => true,
                _ => false,
            };
            let _write = if mutation && cred.identity.id == 0 {
                Some(pin.begin_write()?)
            } else {
                None
            };
            return Self::dispatch_stream_ioctl(
                &**dev,
                None,
                Some(stream),
                &cred,
                fd_readable,
                pin.effective_rdonly(),
                request,
                payload,
            )
            .await;
        }
        if request == cowfs_ioctl::COWFS_IOC_MKFS {
            return Err(Errno::ENOTBLK);
        }
        Err(Errno::ENOTTY)
    }

    /// Execute `mkfs.cowfs` against `target` (`"/dev/vdN"` or `"volume:<uuid>"`).
    ///
    /// Contract §2.7 & §4:
    /// - Requires instance root (`EPERM` otherwise).
    /// - Any directory, regular file, symlink, host folder, browser-storage tree, or export
    ///   target MUST fail with `Errno::ENOTBLK` — mounting or targeting a tree never formats it.
    /// - Mounted or leased volume fails with `Errno::EBUSY`; already-formatted volume without
    ///   `force` fails with `Errno::EEXIST`.
    pub async fn mkfs_cowfs(
        &self,
        vfs: &Vfs,
        pid: u32,
        target: &str,
        force: bool,
    ) -> Result<CowfsInfoResp> {
        let cred = vfs.process_cred(pid)?;
        if cred.identity.id != 0 {
            return Err(Errno::EPERM);
        }
        if target.is_empty() {
            return Err(Errno::ENOTBLK);
        }
        if let Some(vol_id) = target.strip_prefix("volume:") {
            if vol_id.is_empty() {
                return Err(Errno::EINVAL);
            }
            let (_, dev) = self.find_by_volume(vol_id).ok_or(Errno::ENODEV)?;
            return dev.mkfs(force).await;
        }
        // Reject explicit non-block tree prefixes (hostfs:, opfs:, helperfs:, sharefs:, cloud:)
        // and trailing slashes (never valid for a block device target).
        if (target.contains(':') && !target.starts_with('/')) || target.ends_with('/') {
            return Err(Errno::ENOTBLK);
        }
        // Resolve path inside `pid`'s namespace & chroot WITHOUT following a final symlink:
        // contract §2.7 / §4 mandates `ENOTBLK` for symlink targets.
        let stat = match vfs.statat(pid, StartAnchor::AtFdCwd, target, false).await {
            Ok(s) => s,
            Err(Errno::ENOENT) => {
                // Non-existent path: if it doesn't name a /dev/vdN block device, refuse ENOTBLK.
                if target.starts_with("/dev/vd") {
                    return Err(Errno::ENOENT);
                }
                return Err(Errno::ENOTBLK);
            }
            Err(e) => return Err(e),
        };
        if (stat.mode & abi::S_IFMT) == abi::S_IFLNK || !stat.is_device() {
            return Err(Errno::ENOTBLK);
        }
        let Some(rdev) = stat.rdev.as_deref() else {
            return Err(Errno::ENOTBLK);
        };
        let dev = self.device_for_rdev(rdev).map_err(|e| {
            if e == Errno::ENOTTY {
                Errno::ENOTBLK
            } else {
                e
            }
        })?;
        dev.mkfs(force).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyVolDev;

    impl VolumeDevice for DummyVolDev {
        fn volume_id(&self) -> &str {
            "vol-dummy"
        }
        fn is_read_only(&self) -> bool {
            false
        }
        fn blk_info<'a>(&'a self, _dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_fsck<'a>(&'a self, _req: &'a CowfsFsckReq) -> BoxFuture<'a, CowfsFsckResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn mkfs(&self, _force: bool) -> BoxFuture<'_, CowfsInfoResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_snapshot<'a>(
            &'a self,
            _req: &'a CowfsSnapshotReq,
        ) -> BoxFuture<'a, CowfsSnapshotResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_fork<'a>(&'a self, _req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_subvol<'a>(&'a self, _req: &'a CowfsSubvolReq) -> BoxFuture<'a, CowfsSubvolResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_snap_list(&self) -> BoxFuture<'_, CowfsSnapListResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_snap_delete<'a>(&'a self, _req: &'a CowfsSnapDeleteReq) -> BoxFuture<'a, ()> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
        fn cowfs_gc<'a>(&'a self, _req: &'a CowfsGcReq) -> BoxFuture<'a, CowfsGcResp> {
            Box::pin(async { Err(Errno::EOPNOTSUPP) })
        }
    }

    #[test]
    fn h8_vblk_ioctl_payload_limit_accepts_512_wrap_initial_epoch_and_caps_at_10mib() {
        assert_eq!(VBLK_IOCTL_PAYLOAD_MAX, 10 * 1024 * 1024);
        let lin = abi::LineageId([0x42; 16]);
        // Realistic ML-KEM-1024 ciphertext (2092 B b64) + ML-DSA-87 signature (6172 B b64) wraps
        // for all 512 ABI-permitted recipients (~4.5 MiB total JSON payload).
        let kem_ct_b64 = "k".repeat(2092);
        let sig_b64 = "s".repeat(6172);
        let wrap_json = format!(
            r#"{{"v":2,"alg":"ML-KEM-1024+AES-256-GCM+ML-DSA-87","ct":"{kem_ct_b64}","sig":"{sig_b64}"}}"#
        );
        let wraps: Vec<abi::StoredDekWrap> = (0..abi::remote_volume::MAX_DEK_WRAPS_PER_UPDATE)
            .map(|i| abi::StoredDekWrap {
                recipient_kid_hex: format!("{i:096x}"),
                granter_kid_hex: "b".repeat(96),
                origin_lineage_id: lin,
                key_epoch: 1,
                wrap_json: wrap_json.clone(),
            })
            .collect();
        let update = abi::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 1,
            wraps,
            sealed_keyring: vec![0xab; 4096],
        };
        assert!(update.validate().is_ok());
        let req = CowfsOciPullReq {
            reference: "org/app:v1".into(),
            snapshot_name: None,
            target_volume: None,
            trust_json: None,
            allow_unsigned_dev: true,
            allow_public_unencrypted: false,
            initial_epoch: Some(update),
        };
        let payload = serde_json::to_vec(&req).unwrap();
        assert!(
            payload.len() > 4 * 1024 * 1024 && payload.len() < VBLK_IOCTL_PAYLOAD_MAX,
            "expected 512-wrap payload in (4 MiB, 10 MiB), got {}",
            payload.len()
        );

        let dev = DummyVolDev;
        crate::now_or_never(async {
            // Passes size check & deserialization cleanly; fails ENOTCONN only because no OCI stream.
            let err = VblkRegistry::dispatch_volume_ioctl(
                &dev,
                Some("vd0"),
                None,
                &Cred::root(),
                true,
                false,
                cowfs_ioctl::COWFS_IOC_OCI_PULL,
                &payload,
            )
            .await
            .unwrap_err();
            assert_eq!(err, Errno::ENOTCONN);

            // Payload strictly above 10 MiB fails closed with E2BIG.
            let oversized = vec![b' '; VBLK_IOCTL_PAYLOAD_MAX + 1];
            let err = VblkRegistry::dispatch_volume_ioctl(
                &dev,
                Some("vd0"),
                None,
                &Cred::root(),
                true,
                false,
                cowfs_ioctl::COWFS_IOC_OCI_PULL,
                &oversized,
            )
            .await
            .unwrap_err();
            assert_eq!(err, Errno::E2BIG);
        })
        .unwrap();
    }

    #[test]
    fn repart_list_and_grow_ioctl_access_gates() {
        assert!(is_cowfs_or_blk_ioctl(cowfs_ioctl::COWFS_IOC_REPART_LIST));
        assert!(is_cowfs_or_blk_ioctl(cowfs_ioctl::COWFS_IOC_REPART_GROW));

        struct RepartStubDev;
        impl VolumeDevice for RepartStubDev {
            fn volume_id(&self) -> &str {
                "vol-repart"
            }
            fn blk_info<'a>(&'a self, _dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
                Box::pin(async { Err(Errno::EOPNOTSUPP) })
            }
            fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
                Box::pin(async { Err(Errno::EOPNOTSUPP) })
            }
            fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
                Box::pin(async { Err(Errno::EOPNOTSUPP) })
            }
            fn mkfs(&self, _force: bool) -> BoxFuture<'_, CowfsInfoResp> {
                Box::pin(async { Err(Errno::EOPNOTSUPP) })
            }
            fn cowfs_snapshot<'a>(
                &'a self,
                _req: &'a CowfsSnapshotReq,
            ) -> BoxFuture<'a, CowfsSnapshotResp> {
                Box::pin(async { Err(Errno::EOPNOTSUPP) })
            }
            fn cowfs_fork<'a>(&'a self, _req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
                Box::pin(async { Err(Errno::EOPNOTSUPP) })
            }
            fn cowfs_repart_list(&self) -> BoxFuture<'_, RepartListResp> {
                Box::pin(async { Ok(RepartListResp::default()) })
            }
            fn cowfs_repart_grow<'a>(
                &'a self,
                req: &'a RepartGrowReq,
            ) -> BoxFuture<'a, RepartGrowResp> {
                let sz = req.new_size_bytes;
                let fr = req.factory_reset.unwrap_or(false);
                Box::pin(async move {
                    Ok(RepartGrowResp {
                        volume: "vol-repart".into(),
                        old_size_bytes: 0,
                        new_size_bytes: sz,
                        grew: true,
                        factory_reset: fr,
                    })
                })
            }
        }

        let dev = RepartStubDev;
        let user_cred = Cred {
            identity: os_core::permissions::Identity {
                id: 1000,
                group: 1000,
                groups: [1000].into_iter().collect(),
            },
            umask: 0o022,
            token: None,
        };
        let grow_payload = serde_json::to_vec(&RepartGrowReq {
            volume: None,
            new_size_bytes: 8 * 1024 * 1024,
            repart_type: None,
            repart_uuid: None,
            factory_reset: Some(true),
        })
        .unwrap();

        crate::now_or_never(async {
            // LIST requires readable fd for non-root.
            assert_eq!(
                VblkRegistry::dispatch_volume_ioctl(
                    &dev,
                    Some("vd0"),
                    None,
                    &user_cred,
                    false,
                    false,
                    cowfs_ioctl::COWFS_IOC_REPART_LIST,
                    b"",
                )
                .await
                .unwrap_err(),
                Errno::EBADF
            );
            let list_raw = VblkRegistry::dispatch_volume_ioctl(
                &dev,
                Some("vd0"),
                None,
                &user_cred,
                true,
                true,
                cowfs_ioctl::COWFS_IOC_REPART_LIST,
                b"",
            )
            .await
            .unwrap();
            let list: RepartListResp = serde_json::from_slice(&list_raw).unwrap();
            assert!(list.volumes.is_empty());

            // GROW rejects non-root (EPERM), read-only (EROFS), and zero size (EINVAL).
            assert_eq!(
                VblkRegistry::dispatch_volume_ioctl(
                    &dev,
                    Some("vd0"),
                    None,
                    &user_cred,
                    true,
                    false,
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    &grow_payload,
                )
                .await
                .unwrap_err(),
                Errno::EPERM
            );
            assert_eq!(
                VblkRegistry::dispatch_volume_ioctl(
                    &dev,
                    Some("vd0"),
                    None,
                    &Cred::root(),
                    true,
                    true,
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    &grow_payload,
                )
                .await
                .unwrap_err(),
                Errno::EROFS
            );
            let bad_zero = serde_json::to_vec(&RepartGrowReq {
                volume: None,
                new_size_bytes: 0,
                repart_type: None,
                repart_uuid: None,
                factory_reset: None,
            })
            .unwrap();
            assert_eq!(
                VblkRegistry::dispatch_volume_ioctl(
                    &dev,
                    Some("vd0"),
                    None,
                    &Cred::root(),
                    true,
                    false,
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    &bad_zero,
                )
                .await
                .unwrap_err(),
                Errno::EINVAL
            );

            // Root RW GROW succeeds.
            let grown_raw = VblkRegistry::dispatch_volume_ioctl(
                &dev,
                Some("vd0"),
                None,
                &Cred::root(),
                true,
                false,
                cowfs_ioctl::COWFS_IOC_REPART_GROW,
                &grow_payload,
            )
            .await
            .unwrap();
            let grown: RepartGrowResp = serde_json::from_slice(&grown_raw).unwrap();
            assert_eq!(grown.volume, "vol-repart");
            assert_eq!(grown.new_size_bytes, 8 * 1024 * 1024);
            assert!(grown.grew);
            assert!(grown.factory_reset);
        })
        .unwrap();
    }
}
