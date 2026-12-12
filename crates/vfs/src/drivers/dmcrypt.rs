//! Kernel `dm-crypt` / LUKS2 device-mapper driver (`/dev/mapper/control`, `/dev/mapper/<name>`).
//!
//! Holds volume keys strictly in kernel memory inside [`DmCryptRegistry`] (as `XtsCipher`
//! instances whose AES round keys are auto-zeroized on `Drop`), performs on-the-fly
//! sector-level `aes-xts-plain64` encryption and decryption directly against each mapping's
//! pinned backing [`FileRef`], enforces root-only creation/removal and `EBUSY` while open or
//! mounted, and exposes non-secret metadata via `DM_DEV_STATUS`, `DM_LIST_DEVICES`, and
//! `/sys/block/dm-N`.

use crate::devfs::{DefaultDeviceBackend, DeviceBackend};
use crate::file::WaitQueue;
use crate::{
    Access, BoxFuture, Cred, Fd, FileRef, FileType, FsId, NodeId, OpenRef, Result, Vfs, WriteAt,
    Written,
};
use abi::Errno;
use abi::boot::{CryptMappingStatus, DEV_MAPPER_DIR, valid_mapper_name};
use abi::contract::dm_ioctl::{
    self, DmCreateRequest, DmListResponse, DmRemoveRequest, DmStatusRequest,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use os_luks2::UnlockedVolume;
use os_luks2::cipher::{XTS_AES256_KEY_LEN, XtsCipher, plain64_iv_sector, plain64_iv_step};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use zeroize::{Zeroize, Zeroizing};

/// Linux device-mapper major number (`253`, matching `/sys/block/dm-N/dev`).
pub const DM_MAJOR: u32 = 253;

/// `rdev` string for `/dev/mapper/control`.
pub const DM_CONTROL_RDEV: &str = "dm:control";

/// `rdev` prefix for `/dev/mapper/<name>` (`"dm:<name>"`).
pub const DM_RDEV_PREFIX: &str = "dm:";

/// Bounded per-chunk scratch buffer size (`64 KiB`, multiple of both 512 and 4096).
const IO_CHUNK_MAX: usize = 65_536;

/// Format the `rdev` tag for `/dev/mapper/<name>`.
pub fn dm_rdev(name: &str) -> String {
    format!("{DM_RDEV_PREFIX}{name}")
}

/// Returns `true` iff `rdev` identifies `/dev/mapper/control`.
pub fn is_dm_control_rdev(rdev: &str) -> bool {
    rdev == DM_CONTROL_RDEV
}

/// Extract the validated mapper name from a `"dm:<name>"` `rdev` tag.
pub fn parse_dm_rdev(rdev: &str) -> Option<&str> {
    let name = rdev.strip_prefix(DM_RDEV_PREFIX)?;
    valid_mapper_name(name).then_some(name)
}

/// Extract the validated mapper name from a `/dev/mapper/<name>` path.
pub fn parse_dm_device_path(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/dev/mapper/")?;
    valid_mapper_name(name).then_some(name)
}

/// Dynamic `/dev/mapper/<name>` node management hook backed by [`crate::devfs::DevTmpFs`].
pub trait DmNodeManager {
    /// Ensure `/dev/mapper/<name>` exists with the right permissions and reported block size.
    fn ensure_dm_node(&self, name: &str, read_only: bool, data_size: u64) -> Result<bool>;
    /// Remove `/dev/mapper/<name>` from `devtmpfs`.
    fn remove_dm_node(&self, name: &str) -> Result<()>;
}

impl<B: DeviceBackend> DmNodeManager for crate::devfs::DevTmpFs<B> {
    fn ensure_dm_node(&self, name: &str, read_only: bool, data_size: u64) -> Result<bool> {
        crate::devfs::DevTmpFs::ensure_dm_node(self, name, read_only, data_size)
    }

    fn remove_dm_node(&self, name: &str) -> Result<()> {
        crate::devfs::DevTmpFs::remove_dm_node(self, name)
    }
}

struct IoLockGuard<'a> {
    held: &'a Cell<bool>,
    waiters: &'a WaitQueue,
}

impl Drop for IoLockGuard<'_> {
    fn drop(&mut self) {
        self.held.set(false);
        self.waiters.wake_all();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BackingIdentity {
    fs: FsId,
    node: NodeId,
    rdev: Option<String>,
}

/// One active kernel `dm-crypt` device (`/dev/mapper/<name>` -> `/sys/block/dm-<minor>`).
pub struct DmCryptDevice {
    name: String,
    dm_minor: u32,
    backing: FileRef,
    backing_id: BackingIdentity,
    backing_lease: Option<Box<dyn std::any::Any>>,
    data_offset: u64,
    data_size: u64,
    sector_size: u32,
    iv_tweak: u64,
    read_only: bool,
    cipher: XtsCipher,
    status: CryptMappingStatus,
    open_count: AtomicUsize,
    mount_count: AtomicUsize,
    closing: AtomicBool,
    io_lock_held: Cell<bool>,
    io_lock_waiters: WaitQueue,
}

impl fmt::Debug for DmCryptDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmCryptDevice")
            .field("name", &self.name)
            .field("dm_minor", &self.dm_minor)
            .field("data_offset", &self.data_offset)
            .field("data_size", &self.data_size)
            .field("sector_size", &self.sector_size)
            .field("iv_tweak", &self.iv_tweak)
            .field("read_only", &self.read_only)
            .field("cipher", &self.cipher)
            .field("open_count", &self.open_count())
            .field("mount_count", &self.mount_count())
            .finish()
    }
}

impl DmCryptDevice {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn dm_minor(&self) -> u32 {
        self.dm_minor
    }

    pub fn data_offset(&self) -> u64 {
        self.data_offset
    }

    pub fn data_size(&self) -> u64 {
        self.data_size
    }

    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn open_count(&self) -> usize {
        self.open_count.load(Ordering::SeqCst)
    }

    pub fn mount_count(&self) -> usize {
        self.mount_count.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> CryptMappingStatus {
        self.status.clone()
    }

    async fn lock_io(&self) -> IoLockGuard<'_> {
        self.io_lock_waiters
            .wait(|| {
                if self.io_lock_held.replace(true) {
                    Poll::Pending
                } else {
                    Poll::Ready(IoLockGuard {
                        held: &self.io_lock_held,
                        waiters: &self.io_lock_waiters,
                    })
                }
            })
            .await
    }

    async fn read_backing_exact(&self, backing_off: u64, dst: &mut [u8]) -> Result<()> {
        let mut got = 0usize;
        while got < dst.len() {
            let n = self
                .backing
                .read_at(&mut dst[got..], backing_off + got as u64)
                .await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            got += n;
        }
        Ok(())
    }

    async fn write_backing_all(&self, backing_off: u64, src: &[u8]) -> Result<()> {
        let mut sent = 0usize;
        while sent < src.len() {
            let n = self
                .backing
                .write_positioned(
                    self.backing.cred(),
                    &src[sent..],
                    WriteAt::Offset(backing_off + sent as u64),
                )
                .await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            sent += n;
        }
        Ok(())
    }

    /// Decrypt and read bytes at decrypted logical byte `offset` into `dst`.
    ///
    /// Reads bounded sector-aligned chunks (`<= 64 KiB`) into a [`Zeroizing`] buffer, decrypts
    /// each sector with `aes-xts-plain64`, and copies the requested slice into `dst`.
    /// Reads at or past `data_size` return `Ok(0)`.
    pub async fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() || offset >= self.data_size {
            return Ok(0);
        }
        let want = dst
            .len()
            .min(usize::try_from(self.data_size - offset).unwrap_or(usize::MAX));
        let sector_sz = self.sector_size as usize;
        let sector_sz_u64 = self.sector_size as u64;
        let mut copied = 0usize;

        while copied < want {
            let cur_off = offset + copied as u64;
            let first_sector = cur_off / sector_sz_u64;
            let in_sector = (cur_off % sector_sz_u64) as usize;
            let rem = want - copied;
            let max_take = IO_CHUNK_MAX - in_sector;
            let take = rem.min(max_take);
            let sectors = (in_sector + take).div_ceil(sector_sz);
            let io_len = sectors * sector_sz;

            let byte_off = first_sector
                .checked_mul(sector_sz_u64)
                .ok_or(Errno::EIO)?;
            let first_iv_sector =
                plain64_iv_sector(byte_off, sector_sz).map_err(|_| Errno::EIO)?;
            let backing_off = self.data_offset.checked_add(byte_off).ok_or(Errno::EIO)?;

            let mut scratch = Zeroizing::new(vec![0u8; io_len]);
            self.read_backing_exact(backing_off, &mut scratch).await?;
            self.cipher
                .decrypt_area(first_iv_sector, self.iv_tweak, sector_sz, &mut scratch)
                .map_err(|_| Errno::EIO)?;

            dst[copied..copied + take].copy_from_slice(&scratch[in_sector..in_sector + take]);
            copied += take;
        }

        Ok(copied)
    }

    /// Encrypt and write plaintext `src` at decrypted logical byte `offset`.
    ///
    /// Enforces `EROFS` for read-only mappings and `ENOSPC` when `offset >= data_size`.
    /// Unaligned sub-sector writes perform serialized sector-level read-modify-write using
    /// [`Zeroizing`] scratch buffers; sector-aligned full-sector spans encrypt directly without
    /// reading old ciphertext first.
    pub async fn write_at(&self, offset: u64, src: &[u8]) -> Result<usize> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        if src.is_empty() {
            return Ok(0);
        }
        if offset >= self.data_size {
            return Err(Errno::ENOSPC);
        }
        let want = src
            .len()
            .min(usize::try_from(self.data_size - offset).unwrap_or(usize::MAX));
        let sector_sz = self.sector_size as usize;
        let sector_sz_u64 = self.sector_size as u64;

        let _io_guard = self.lock_io().await;
        let mut written = 0usize;

        while written < want {
            let cur_off = offset + written as u64;
            let first_sector = cur_off / sector_sz_u64;
            let in_sector = (cur_off % sector_sz_u64) as usize;
            let rem = want - written;
            let max_take = IO_CHUNK_MAX - in_sector;
            let take = rem.min(max_take);
            let end_in_chunk = in_sector + take;
            let sectors = end_in_chunk.div_ceil(sector_sz);
            let io_len = sectors * sector_sz;

            let byte_off = first_sector
                .checked_mul(sector_sz_u64)
                .ok_or(Errno::EIO)?;
            let first_iv_sector =
                plain64_iv_sector(byte_off, sector_sz).map_err(|_| Errno::EIO)?;
            let backing_off = self.data_offset.checked_add(byte_off).ok_or(Errno::EIO)?;

            let mut scratch = Zeroizing::new(vec![0u8; io_len]);

            let head_unaligned = in_sector != 0;
            let tail_unaligned = end_in_chunk != io_len;
            if sectors == 1 && (head_unaligned || tail_unaligned) {
                self.read_backing_exact(backing_off, &mut scratch[..sector_sz])
                    .await?;
                self.cipher
                    .decrypt_sector(first_iv_sector, self.iv_tweak, &mut scratch[..sector_sz])
                    .map_err(|_| Errno::EIO)?;
            } else {
                if head_unaligned {
                    self.read_backing_exact(backing_off, &mut scratch[..sector_sz])
                        .await?;
                    self.cipher
                        .decrypt_sector(first_iv_sector, self.iv_tweak, &mut scratch[..sector_sz])
                        .map_err(|_| Errno::EIO)?;
                }
                if tail_unaligned {
                    let last_byte_off = byte_off
                        .checked_add(((sectors - 1) * sector_sz) as u64)
                        .ok_or(Errno::EIO)?;
                    let last_iv_sector =
                        plain64_iv_sector(last_byte_off, sector_sz).map_err(|_| Errno::EIO)?;
                    let last_off = self
                        .data_offset
                        .checked_add(last_byte_off)
                        .ok_or(Errno::EIO)?;
                    let tail_slice = &mut scratch[io_len - sector_sz..io_len];
                    self.read_backing_exact(last_off, tail_slice).await?;
                    self.cipher
                        .decrypt_sector(last_iv_sector, self.iv_tweak, tail_slice)
                        .map_err(|_| Errno::EIO)?;
                }
            }

            scratch[in_sector..end_in_chunk].copy_from_slice(&src[written..written + take]);
            self.cipher
                .encrypt_area(first_iv_sector, self.iv_tweak, sector_sz, &mut scratch)
                .map_err(|_| Errno::EIO)?;
            self.write_backing_all(backing_off, &scratch).await?;
            written += take;
        }

        Ok(written)
    }

    /// Flush encrypted writes to the underlying backing file/device after acquiring the I/O write
    /// barrier so no concurrent sector RMW can race the flush.
    pub async fn sync_all(&self) -> Result<()> {
        let _io_guard = self.lock_io().await;
        self.backing.sync_all().await
    }
}

/// RAII mount-reference guard keeping [`DmCryptDevice::mount_count`] `> 0` while mounted so
/// `DM_DEV_REMOVE` returns `Errno::EBUSY` until unmounted.
pub struct DmMountGuard {
    device: Arc<DmCryptDevice>,
}

impl Drop for DmMountGuard {
    fn drop(&mut self) {
        self.device.mount_count.fetch_sub(1, Ordering::SeqCst);
    }
}

struct DmRegistryState {
    devices: BTreeMap<String, Arc<DmCryptDevice>>,
    opens: HashMap<OpenRef, Arc<DmCryptDevice>>,
}

/// Kernel registry holding all active `dm-crypt` mappings and open descriptor pins.
pub struct DmCryptRegistry {
    state: Mutex<DmRegistryState>,
    nodes: Mutex<Option<Weak<dyn DmNodeManager>>>,
}

impl fmt::Debug for DmCryptRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.state.lock().map(|s| s.devices.len()).unwrap_or(0);
        f.debug_struct("DmCryptRegistry")
            .field("active_devices", &count)
            .finish()
    }
}

impl Default for DmCryptRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn is_valid_backing_rdev(rdev: &str) -> bool {
    if is_dm_control_rdev(rdev) || crate::loopdev::is_loop_control_rdev(rdev) {
        return false;
    }
    parse_dm_rdev(rdev).is_some()
        || crate::loopdev::parse_loop_rdev(rdev).is_some()
        || crate::vblk::parse_vblk_rdev(rdev).is_some()
}

fn allocate_minor(devices: &BTreeMap<String, Arc<DmCryptDevice>>) -> u32 {
    let mut minor = 0u32;
    while devices.values().any(|d| d.dm_minor == minor) {
        minor = minor.saturating_add(1);
    }
    minor
}

impl DmCryptRegistry {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(DmRegistryState {
                devices: BTreeMap::new(),
                opens: HashMap::new(),
            }),
            nodes: Mutex::new(None),
        }
    }

    /// Construct a shared `Arc<DmCryptRegistry>` for VFS device backends and sysfs hooks.
    pub fn new_shared() -> Arc<Self> {
        // Public VFS/device-backend APIs (`DmCryptDeviceBackend::new`, `SysFs::with_dm`, and
        // cross-crate `os-cowfs`/`client-kernel`/`os-native` consumers) expect
        // `Arc<DmCryptRegistry>`, even though backing `FileRef`s and the weak `DevTmpFs` node
        // manager live on the single-threaded VFS event loop.
        #[allow(clippy::arc_with_non_send_sync)]
        Arc::new(Self::new())
    }

    /// Attach the `DevTmpFs` node manager (stored weakly to avoid a strong reference cycle with
    /// `DmCryptDeviceBackend`) so `DM_DEV_CREATE` and `DM_DEV_REMOVE` dynamically create and
    /// remove `/dev/mapper/<name>` nodes.
    pub fn attach_devfs(&self, mgr: Rc<dyn DmNodeManager>) {
        if let Ok(mut guard) = self.nodes.lock() {
            *guard = Some(Rc::downgrade(&mgr));
        }
    }

    fn upgrade_nodes(&self) -> Option<Rc<dyn DmNodeManager>> {
        self.nodes
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(Weak::upgrade))
    }

    /// Create an active mapping directly from an [`UnlockedVolume`] (used by Stage 1 boot
    /// `/etc/crypttab` auto-unlock without round-tripping key material through base64 or `/run`).
    pub async fn create_mapping_from_unlocked(
        &self,
        cred: &Cred,
        backing: FileRef,
        name: String,
        backing_path: String,
        unlocked: UnlockedVolume,
        read_only: bool,
    ) -> Result<CryptMappingStatus> {
        let info = unlocked.info;
        // Defense-in-depth fail-closed checks: refuse multi-segment, integrity-bearing,
        // flagged, or mandatory-requirement LUKS2 metadata before exposing `/dev/mapper/*`.
        if info
            .metadata
            .config
            .requirements
            .as_ref()
            .and_then(|r| r.mandatory.as_ref())
            .is_some_and(|m| !m.is_empty())
        {
            return Err(Errno::EOPNOTSUPP);
        }
        if info.metadata.segments.len() != 1 {
            return Err(Errno::EOPNOTSUPP);
        }
        let seg = info.metadata.segments.values().next().ok_or(Errno::EINVAL)?;
        if seg.segment_type != "crypt"
            || seg.integrity.is_some()
            || seg.flags.as_ref().is_some_and(|f| !f.is_empty())
        {
            return Err(Errno::EOPNOTSUPP);
        }

        let key_bits = u16::try_from(info.key_bits).map_err(|_| Errno::EINVAL)?;
        let key_bytes = Zeroizing::new(unlocked.volume_key.as_bytes().to_vec());
        self.create_mapping_inner(
            cred,
            backing,
            CreateParams {
                name,
                backing_path,
                cipher: info.cipher,
                key_bits,
                kdf: info.kdf,
                sector_size: info.sector_size,
                data_offset: info.data_offset,
                data_size: info.data_size.unwrap_or(0),
                iv_tweak: info.iv_tweak,
                read_only,
                uuid: info.uuid,
                label: info.label,
            },
            key_bytes,
        )
        .await
    }

    /// Create an active mapping from a [`DmCreateRequest`] payload (root `euid == 0` only).
    ///
    /// Decodes and immediately zeroizes `req.volume_key_b64` and the raw key slice after
    /// initializing the kernel [`XtsCipher`].
    pub async fn create_mapping_from_request(
        &self,
        cred: &Cred,
        backing: FileRef,
        mut req: DmCreateRequest,
    ) -> Result<CryptMappingStatus> {
        let decoded_res = BASE64
            .decode(req.volume_key_b64.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| Errno::EINVAL);
        req.volume_key_b64.zeroize();
        let key_bytes = decoded_res?;

        self.create_mapping_inner(
            cred,
            backing,
            CreateParams {
                name: req.name,
                backing_path: req.backing_path,
                cipher: req.cipher,
                key_bits: req.key_bits,
                kdf: req.kdf,
                sector_size: req.sector_size,
                data_offset: req.data_offset,
                data_size: req.data_size,
                iv_tweak: req.iv_tweak,
                read_only: req.read_only,
                uuid: req.uuid,
                label: req.label,
            },
            key_bytes,
        )
        .await
    }

    async fn create_mapping_inner(
        &self,
        cred: &Cred,
        backing: FileRef,
        params: CreateParams,
        key_bytes: Zeroizing<Vec<u8>>,
    ) -> Result<CryptMappingStatus> {
        if cred.identity.id != 0 {
            return Err(Errno::EPERM);
        }
        if !valid_mapper_name(&params.name) {
            return Err(Errno::EINVAL);
        }
        if !matches!(params.sector_size, 512 | 4096) {
            return Err(Errno::EINVAL);
        }
        let sector_sz = params.sector_size as u64;
        if !params.data_offset.is_multiple_of(sector_sz) {
            return Err(Errno::EINVAL);
        }
        if params.key_bits != 512 || key_bytes.len() != XTS_AES256_KEY_LEN {
            return Err(Errno::EINVAL);
        }

        // Fast duplicate check before touching backing I/O.
        {
            let state = self.state.lock().map_err(|_| Errno::EIO)?;
            if state.devices.contains_key(&params.name) {
                return Err(Errno::EEXIST);
            }
        }

        // Validate backing descriptor: pinned regular file or block device, never symlink/dir/pipe.
        if backing.access() == Access::Path || !backing.access().reads() {
            return Err(Errno::EBADF);
        }
        if !params.read_only && !backing.access().writes() {
            return Err(Errno::EROFS);
        }
        if backing.is_virtual() {
            return Err(Errno::EINVAL);
        }
        let meta = backing.metadata_as(cred).await?;
        let mut backing_rdev = None;
        match meta.file_type {
            FileType::File => {}
            FileType::CharDevice
                if meta.rdev.as_deref().is_some_and(is_valid_backing_rdev) =>
            {
                if !params.read_only && (meta.mode & 0o222 == 0) {
                    return Err(Errno::EROFS);
                }
                backing_rdev = meta.rdev.clone();
            }
            _ => return Err(Errno::EINVAL),
        }
        let backing_id = BackingIdentity {
            fs: backing.handle().fs.clone(),
            node: backing.handle().node,
            rdev: backing_rdev.clone(),
        };

        let backing_size = meta.size;
        let data_size = if params.data_size == 0 {
            let avail = backing_size
                .checked_sub(params.data_offset)
                .ok_or(Errno::EINVAL)?;
            let aligned = (avail / sector_sz) * sector_sz;
            if aligned == 0 {
                return Err(Errno::EINVAL);
            }
            aligned
        } else {
            if !params.data_size.is_multiple_of(sector_sz) {
                return Err(Errno::EINVAL);
            }
            let end = params
                .data_offset
                .checked_add(params.data_size)
                .ok_or(Errno::EINVAL)?;
            if end > backing_size {
                return Err(Errno::EINVAL);
            }
            params.data_size
        };

        let iv_step = plain64_iv_step(params.sector_size as usize).map_err(|_| Errno::EINVAL)?;
        let sector_count = data_size / sector_sz;
        let last_iv_delta = sector_count
            .checked_sub(1)
            .and_then(|last| last.checked_mul(iv_step))
            .ok_or(Errno::EINVAL)?;
        if params.iv_tweak.checked_add(last_iv_delta).is_none() {
            return Err(Errno::EINVAL);
        }

        let cipher = XtsCipher::new(&params.cipher, &key_bytes).map_err(|e| match e {
            os_luks2::Luks2Error::Unsupported(_) => Errno::EOPNOTSUPP,
            _ => Errno::EINVAL,
        })?;
        // Key material is now inside `cipher`; wipe temporary key buffer immediately.
        drop(key_bytes);

        // Pin any stacked backing device (`/dev/loopN`, `/dev/vdN`, `/dev/mapper/*`) with an
        // explicit generation lease so detach / `LOOP_CLR_FD` refuses `EBUSY` while active.
        let backing_lease = if let Some(rdev) = backing_rdev.as_deref() {
            backing
                .fs()
                .acquire_device_mount_guard(rdev, !params.read_only)?
        } else {
            None
        };

        let new_end = params
            .data_offset
            .checked_add(data_size)
            .ok_or(Errno::EINVAL)?;
        let device_path = format!("{DEV_MAPPER_DIR}/{}", params.name);
        let status = {
            let mut state = self.state.lock().map_err(|_| Errno::EIO)?;
            if state.devices.contains_key(&params.name) {
                return Err(Errno::EEXIST);
            }
            // Reject overlapping writable claims on the same backing identity so two RW mappers
            // can never race partial-sector RMW on the same underlying sectors (`KERNEL2-P2-04`).
            if !params.read_only {
                for existing in state.devices.values() {
                    if !existing.read_only && existing.backing_id == backing_id {
                        let existing_end = existing.data_offset.saturating_add(existing.data_size);
                        if existing.data_offset < new_end && params.data_offset < existing_end {
                            return Err(Errno::EBUSY);
                        }
                    }
                }
            }
            let dm_minor = allocate_minor(&state.devices);
            let status = CryptMappingStatus {
                name: params.name.clone(),
                type_name: "LUKS2".to_string(),
                device_path,
                backing_path: params.backing_path,
                cipher: params.cipher,
                key_bits: params.key_bits,
                kdf: params.kdf,
                sector_size: params.sector_size,
                data_offset: params.data_offset,
                data_size,
                read_only: params.read_only,
                uuid: params.uuid,
                label: params.label,
                dm_minor,
            };
            // Public API (`get_device`, `acquire_mount_guard`, `os_cowfs::DmCryptBlockBacking`)
            // returns `Arc<DmCryptDevice>` even though the VFS `FileRef` and `WaitQueue` live on
            // the single-threaded VFS event loop.
            #[allow(clippy::arc_with_non_send_sync)]
            let dev = Arc::new(DmCryptDevice {
                name: params.name.clone(),
                dm_minor,
                backing,
                backing_id,
                backing_lease,
                data_offset: params.data_offset,
                data_size,
                sector_size: params.sector_size,
                iv_tweak: params.iv_tweak,
                read_only: params.read_only,
                cipher,
                status: status.clone(),
                open_count: AtomicUsize::new(0),
                mount_count: AtomicUsize::new(0),
                closing: AtomicBool::new(false),
                io_lock_held: Cell::new(false),
                io_lock_waiters: WaitQueue::default(),
            });
            state.devices.insert(params.name.clone(), dev);
            status
        };

        if let Some(mgr) = self.upgrade_nodes()
            && let Err(e) = mgr.ensure_dm_node(&params.name, params.read_only, data_size)
        {
            if let Ok(mut state) = self.state.lock() {
                state.devices.remove(&params.name);
            }
            return Err(e);
        }

        Ok(status)
    }

    /// Remove an active `dm-crypt` mapping (root `euid == 0` only).
    ///
    /// Fails with `EBUSY` if any open descriptor, active mount, or concurrent removal pins the
    /// mapping. Transitions the mapping to a closing state (blocking new opens/mounts and
    /// preventing name reuse mid-flush), flushes the backing file via [`DmCryptDevice::sync_all`]
    /// (reverting to retryable state and propagating any flush error), unlinks
    /// `/dev/mapper/<name>`, removes the registry entry, and closes the pinned backing
    /// [`FileRef`] (dropping the [`DmCryptDevice`] and zeroizing AES-XTS round keys).
    pub async fn remove_mapping(&self, cred: &Cred, name: &str) -> Result<()> {
        if cred.identity.id != 0 {
            return Err(Errno::EPERM);
        }
        if !valid_mapper_name(name) {
            return Err(Errno::EINVAL);
        }

        struct ClosingGuard {
            dev: Arc<DmCryptDevice>,
            armed: bool,
        }

        impl Drop for ClosingGuard {
            fn drop(&mut self) {
                if self.armed {
                    self.dev.closing.store(false, Ordering::SeqCst);
                }
            }
        }

        let mut closing_guard = {
            let state = self.state.lock().map_err(|_| Errno::EIO)?;
            let dev = state.devices.get(name).ok_or(Errno::ENOENT)?;
            if dev.closing.load(Ordering::SeqCst)
                || dev.open_count() > 0
                || dev.mount_count() > 0
            {
                return Err(Errno::EBUSY);
            }
            dev.closing.store(true, Ordering::SeqCst);
            ClosingGuard {
                dev: Arc::clone(dev),
                armed: true,
            }
        };

        if !closing_guard.dev.read_only {
            closing_guard.dev.sync_all().await?;
        }

        if let Some(mgr) = self.upgrade_nodes() {
            match mgr.remove_dm_node(name) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }

        let removed = {
            let mut state = self.state.lock().map_err(|_| Errno::EIO)?;
            let removed = state.devices.remove(name);
            closing_guard.armed = false;
            removed
        };
        drop(closing_guard);
        if let Some(removed) = removed {
            match Arc::try_unwrap(removed) {
                Ok(mut dev) => {
                    let _lease = dev.backing_lease.take();
                    let close_res = dev.backing.close().await;
                    drop(_lease);
                    close_res?;
                }
                Err(arc) => {
                    drop(arc);
                }
            }
        }
        Ok(())
    }

    /// Query non-secret status for a single active mapping (any user).
    pub fn status(&self, name: &str) -> Result<CryptMappingStatus> {
        if !valid_mapper_name(name) {
            return Err(Errno::EINVAL);
        }
        let state = self.state.lock().map_err(|_| Errno::EIO)?;
        state
            .devices
            .get(name)
            .map(|d| d.status())
            .ok_or(Errno::ENOENT)
    }

    /// Snapshot all active mappings sorted by `dm_minor` (any user, non-secret).
    pub fn list_devices(&self) -> Vec<CryptMappingStatus> {
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        let mut out: Vec<CryptMappingStatus> =
            state.devices.values().map(|d| d.status()).collect();
        out.sort_by_key(|s| s.dm_minor);
        out
    }

    /// Look up an active [`DmCryptDevice`] by mapper name.
    pub fn get_device(&self, name: &str) -> Option<Arc<DmCryptDevice>> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.devices.get(name).cloned())
    }

    /// Acquire a mount pin on `/dev/mapper/<name>` so `DM_DEV_REMOVE` returns `EBUSY` until
    /// the returned [`DmMountGuard`] drops.
    pub fn acquire_mount(
        &self,
        name: &str,
        want_writable: bool,
    ) -> Result<(Arc<DmCryptDevice>, DmMountGuard)> {
        if !valid_mapper_name(name) {
            return Err(Errno::EINVAL);
        }
        let state = self.state.lock().map_err(|_| Errno::EIO)?;
        let dev = state.devices.get(name).cloned().ok_or(Errno::ENOENT)?;
        if dev.closing.load(Ordering::SeqCst) {
            return Err(Errno::EBUSY);
        }
        if dev.read_only && want_writable {
            return Err(Errno::EROFS);
        }
        dev.mount_count.fetch_add(1, Ordering::SeqCst);
        Ok((Arc::clone(&dev), DmMountGuard { device: dev }))
    }

    fn open_mapper(&self, name: &str, open: &OpenRef) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Errno::EIO)?;
        let dev = state.devices.get(name).cloned().ok_or(Errno::ENXIO)?;
        if dev.closing.load(Ordering::SeqCst) {
            return Err(Errno::EBUSY);
        }
        if dev.read_only && open.access.writes() {
            return Err(Errno::EROFS);
        }
        dev.open_count.fetch_add(1, Ordering::SeqCst);
        state.opens.insert(open.clone(), dev);
        Ok(())
    }

    fn release_open(&self, open: &OpenRef) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if let Some(dev) = state.opens.remove(open) {
            dev.open_count.fetch_sub(1, Ordering::SeqCst);
            return true;
        }
        false
    }

    fn device_for_open(&self, open: &OpenRef) -> Result<Arc<DmCryptDevice>> {
        let state = self.state.lock().map_err(|_| Errno::EIO)?;
        state.opens.get(open).cloned().ok_or(Errno::EBADF)
    }

    /// Dispatch `DM_DEV_CREATE`, `DM_DEV_REMOVE`, `DM_DEV_STATUS`, or `DM_LIST_DEVICES`
    /// on an open descriptor `fd` referring to `/dev/mapper/control`.
    pub async fn ioctl_fd(
        &self,
        vfs: &Vfs,
        pid: u32,
        fd: Fd,
        request: u32,
        payload: &[u8],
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
        let meta = file.metadata_as(&cred).await?;
        if meta.file_type != FileType::CharDevice {
            return Err(Errno::ENOTTY);
        }
        let Some(rdev) = meta.rdev.as_deref() else {
            return Err(Errno::ENOTTY);
        };
        if !is_dm_control_rdev(rdev) {
            return Err(Errno::ENOTTY);
        }

        match request {
            dm_ioctl::DM_DEV_CREATE => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let mut req: DmCreateRequest =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let backing_fd = req.backing_fd;
                let backing = match fds.borrow().get(backing_fd) {
                    Ok(f) => f,
                    Err(e) => {
                        req.volume_key_b64.zeroize();
                        return Err(e);
                    }
                };
                if req.backing_path.trim().is_empty() {
                    req.backing_path = vfs
                        .readlinkat(
                            pid,
                            crate::StartAnchor::Root,
                            &format!("/proc/self/fd/{backing_fd}"),
                        )
                        .await
                        .unwrap_or_else(|_| format!("fd:{backing_fd}"));
                }
                let status = self
                    .create_mapping_from_request(&cred, backing, req)
                    .await?;
                serde_json::to_vec(&status).map_err(|_| Errno::EIO)
            }
            dm_ioctl::DM_DEV_REMOVE => {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let req: DmRemoveRequest =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                self.remove_mapping(&cred, &req.name).await?;
                Ok(b"null".to_vec())
            }
            dm_ioctl::DM_DEV_STATUS => {
                if !file.access().reads() && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let req: DmStatusRequest =
                    serde_json::from_slice(payload).map_err(|_| Errno::EINVAL)?;
                let status = self.status(&req.name)?;
                serde_json::to_vec(&status).map_err(|_| Errno::EIO)
            }
            dm_ioctl::DM_LIST_DEVICES => {
                if !file.access().reads() && cred.identity.id != 0 {
                    return Err(Errno::EBADF);
                }
                let resp = DmListResponse {
                    devices: self.list_devices(),
                };
                serde_json::to_vec(&resp).map_err(|_| Errno::EIO)
            }
            _ => Err(Errno::ENOTTY),
        }
    }
}

struct CreateParams {
    name: String,
    backing_path: String,
    cipher: String,
    key_bits: u16,
    kdf: String,
    sector_size: u32,
    data_offset: u64,
    data_size: u64,
    iv_tweak: u64,
    read_only: bool,
    uuid: String,
    label: String,
}

/// `DeviceBackend` decorator handling `/dev/mapper/control` and `/dev/mapper/<name>` I/O.
#[derive(Clone)]
pub struct DmCryptDeviceBackend<D = DefaultDeviceBackend> {
    registry: Arc<DmCryptRegistry>,
    inner: D,
}

impl<D> DmCryptDeviceBackend<D> {
    pub fn new(registry: Arc<DmCryptRegistry>, inner: D) -> Self {
        Self { registry, inner }
    }

    pub fn registry(&self) -> &Arc<DmCryptRegistry> {
        &self.registry
    }

    pub fn inner(&self) -> &D {
        &self.inner
    }
}

impl<D: DeviceBackend> DeviceBackend for DmCryptDeviceBackend<D> {
    fn open_device(&self, rdev: &str, cred: &Cred, open: &OpenRef) -> Result<()> {
        if is_dm_control_rdev(rdev) {
            return Ok(());
        }
        if let Some(name) = parse_dm_rdev(rdev) {
            return self.registry.open_mapper(name, open);
        }
        self.inner.open_device(rdev, cred, open)
    }

    fn release_device(&self, open: &OpenRef) {
        if self.registry.release_open(open) {
            return;
        }
        self.inner.release_device(open);
    }

    fn poll_device(&self, rdev: &str, open: &OpenRef, writing: bool) -> Result<Option<usize>> {
        if is_dm_control_rdev(rdev) || parse_dm_rdev(rdev).is_some() {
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
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        if is_dm_control_rdev(rdev) {
            return Box::pin(async { Err(Errno::EINVAL) });
        }
        if parse_dm_rdev(rdev).is_some() {
            let dev_res = self.registry.device_for_open(open);
            return Box::pin(async move {
                let dev = dev_res?;
                dev.read_at(offset, buf).await
            });
        }
        self.inner.read_open_device(rdev, open, buf, offset)
    }

    fn write_open_device<'a>(
        &'a self,
        rdev: &'a str,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        if is_dm_control_rdev(rdev) {
            return Box::pin(async { Err(Errno::EINVAL) });
        }
        if parse_dm_rdev(rdev).is_some() {
            let dev_res = self.registry.device_for_open(open);
            return Box::pin(async move {
                let dev = dev_res?;
                let offset = match at {
                    WriteAt::Offset(o) => o,
                    WriteAt::End => dev.data_size(),
                };
                let len = dev.write_at(offset, buf).await?;
                Ok(Written { offset, len })
            });
        }
        self.inner.write_open_device(rdev, open, buf, at)
    }

    fn read_device<'a>(
        &'a self,
        rdev: &'a str,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        if is_dm_control_rdev(rdev) {
            return Box::pin(async { Err(Errno::EINVAL) });
        }
        if let Some(name) = parse_dm_rdev(rdev) {
            let dev_opt = self.registry.get_device(name);
            return Box::pin(async move {
                let dev = dev_opt.ok_or(Errno::ENXIO)?;
                dev.read_at(offset, buf).await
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
        if is_dm_control_rdev(rdev) {
            return Box::pin(async { Err(Errno::EINVAL) });
        }
        if let Some(name) = parse_dm_rdev(rdev) {
            let dev_opt = self.registry.get_device(name);
            return Box::pin(async move {
                let dev = dev_opt.ok_or(Errno::ENXIO)?;
                let offset = match at {
                    WriteAt::Offset(o) => o,
                    WriteAt::End => dev.data_size(),
                };
                let len = dev.write_at(offset, buf).await?;
                Ok(Written { offset, len })
            });
        }
        self.inner.write_device(rdev, buf, at)
    }

    fn sync_open_device<'a>(&'a self, rdev: &'a str, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        if is_dm_control_rdev(rdev) {
            return Box::pin(async { Err(Errno::EINVAL) });
        }
        if parse_dm_rdev(rdev).is_some() {
            let dev_res = self.registry.device_for_open(open);
            return Box::pin(async move {
                let dev = dev_res?;
                dev.sync_all().await
            });
        }
        self.inner.sync_open_device(rdev, open)
    }

    fn sync_device<'a>(&'a self, rdev: &'a str) -> BoxFuture<'a, ()> {
        if is_dm_control_rdev(rdev) {
            return Box::pin(async { Err(Errno::EINVAL) });
        }
        if let Some(name) = parse_dm_rdev(rdev) {
            let dev_opt = self.registry.get_device(name);
            return Box::pin(async move {
                let dev = dev_opt.ok_or(Errno::ENXIO)?;
                dev.sync_all().await
            });
        }
        self.inner.sync_device(rdev)
    }

    fn device_stat(&self, rdev: &str) -> Option<(u64, bool)> {
        if is_dm_control_rdev(rdev) {
            return None;
        }
        if let Some(name) = parse_dm_rdev(rdev) {
            return self
                .registry
                .get_device(name)
                .map(|dev| (dev.data_size(), dev.read_only()));
        }
        self.inner.device_stat(rdev)
    }

    fn acquire_device_mount_guard(
        &self,
        rdev: &str,
        want_writable: bool,
    ) -> Result<Option<Box<dyn std::any::Any>>> {
        if is_dm_control_rdev(rdev) {
            return Ok(None);
        }
        if let Some(name) = parse_dm_rdev(rdev) {
            let (_, guard) = self.registry.acquire_mount(name, want_writable)?;
            return Ok(Some(Box::new(guard)));
        }
        self.inner.acquire_device_mount_guard(rdev, want_writable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devfs::DevTmpFs;
    use crate::memfs::MemFs;
    use crate::sysfs::{RegistrySysFsProvider, new_sysfs};
    use crate::{
        DefaultFilesystemFactory, Filesystem, FsId, FsType, Identity, MountBacking, MountFlags,
        StartAnchor, Timespec, now_or_never,
    };
    use os_luks2::kdf::{KdfLimits, KdfParams};
    use os_luks2::{FormatOptions, format_to_writer, open_from_reader};
    use std::io::Cursor;

    fn run<F: std::future::Future>(f: F) -> F::Output {
        now_or_never(f).expect("synchronous test future")
    }

    async fn setup_vfs() -> (Vfs, Arc<DmCryptRegistry>) {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let root_fs = Rc::new(MemFs::new(
            FsId("memfs:dm-test".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
        let vfs = Vfs::boot(
            "dm-test",
            Rc::new(MountBacking::new(root_fs, FsType::TmpFs)),
            "tmpfs",
            factory,
        )
        .await
        .unwrap();

        vfs.mkdirat(1, StartAnchor::Root, "/dev", 0o755)
            .await
            .unwrap();
        vfs.mkdirat(1, StartAnchor::Root, "/sys", 0o555)
            .await
            .unwrap();
        vfs.mkdirat(1, StartAnchor::Root, "/var", 0o755)
            .await
            .unwrap();

        let dm_reg = DmCryptRegistry::new_shared();
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            DmCryptDeviceBackend::new(Arc::clone(&dm_reg), DefaultDeviceBackend),
        ));
        dev_fs.register_dm_devices().unwrap();
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);

        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(dev_fs, FsType::DevTmpFs)),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        let sys_provider = RegistrySysFsProvider::new().with_dm(Arc::clone(&dm_reg));
        let sys_fs = Rc::new(new_sysfs(
            FsId("sysfs".into()),
            Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            },
            sys_provider,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(sys_fs, FsType::SysFs)),
            None,
            "sysfs",
            "/sys",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        (vfs, dm_reg)
    }

    async fn write_all_vfs(vfs: &Vfs, path: &str, bytes: &[u8]) {
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                path,
                abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                0o600,
            )
            .await
            .unwrap();
        let mut off = 0usize;
        while off < bytes.len() {
            let n = vfs.pwrite(1, fd, &bytes[off..], off as u64).await.unwrap();
            off += n;
        }
        vfs.close(1, fd).await.unwrap();
    }

    async fn read_range_vfs(vfs: &Vfs, path: &str, off: u64, len: usize) -> Vec<u8> {
        let fd = vfs
            .openat(1, StartAnchor::Root, path, abi::O_RDONLY, 0)
            .await
            .unwrap();
        let mut buf = vec![0u8; len];
        let mut got = 0usize;
        while got < len {
            let n = vfs
                .pread(1, fd, &mut buf[got..], off + got as u64)
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        vfs.close(1, fd).await.unwrap();
        buf.truncate(got);
        buf
    }

    fn make_luks2_image(total_size: usize, sector_size: u32, key_bits: u32, pass: &[u8]) -> Vec<u8> {
        let mut cur = Cursor::new(vec![0u8; total_size]);
        let opts = FormatOptions {
            label: "dm-test-vol".into(),
            key_bits,
            sector_size,
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1000,
            },
            digest_iterations: 1000,
            device_size: Some(total_size as u64),
            ..Default::default()
        };
        format_to_writer(&mut cur, pass, &opts).unwrap();
        cur.into_inner()
    }

    #[test]
    fn dmcrypt_luks2_roundtrip_subsector_rmw_ciphertext_ro_ebusy_and_sysfs() {
        run(async {
            let (vfs, dm_reg) = setup_vfs().await;
            let img = make_luks2_image(2 * 1024 * 1024, 512, 512, b"vault-pass");
            write_all_vfs(&vfs, "/var/vault.luks", &img).await;

            let unlocked =
                open_from_reader(&mut Cursor::new(&img), b"vault-pass", &KdfLimits::default())
                    .unwrap();
            let data_offset = unlocked.info.data_offset;
            assert_eq!(data_offset, 1024 * 1024);

            // Create mapping via DM_DEV_CREATE ioctl on `/dev/mapper/control`.
            let ctl_fd = vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/control", abi::O_RDWR, 0)
                .await
                .unwrap();
            let backing_fd = vfs
                .openat(1, StartAnchor::Root, "/var/vault.luks", abi::O_RDWR, 0)
                .await
                .unwrap();
            let create_req = DmCreateRequest {
                name: "vault".into(),
                backing_fd,
                backing_path: "/var/vault.luks".into(),
                cipher: unlocked.info.cipher.clone(),
                key_bits: unlocked.info.key_bits as u16,
                kdf: unlocked.info.kdf.clone(),
                sector_size: unlocked.info.sector_size,
                data_offset,
                data_size: 0, // dynamic
                iv_tweak: unlocked.info.iv_tweak,
                read_only: false,
                uuid: unlocked.info.uuid.clone(),
                label: unlocked.info.label.clone(),
                volume_key_b64: BASE64.encode(unlocked.volume_key.as_bytes()),
            };
            let payload = serde_json::to_vec(&create_req).unwrap();
            let reply = dm_reg
                .ioctl_fd(&vfs, 1, ctl_fd, dm_ioctl::DM_DEV_CREATE, &payload)
                .await
                .unwrap();
            let st: CryptMappingStatus = serde_json::from_slice(&reply).unwrap();
            assert_eq!(st.name, "vault");
            assert_eq!(st.type_name, "LUKS2");
            assert_eq!(st.device_path, "/dev/mapper/vault");
            assert_eq!(st.data_size, 1024 * 1024);
            assert_eq!(st.dm_minor, 0);

            // Duplicate name must fail with EEXIST.
            assert_eq!(
                dm_reg
                    .ioctl_fd(&vfs, 1, ctl_fd, dm_ioctl::DM_DEV_CREATE, &payload)
                    .await
                    .unwrap_err(),
                Errno::EEXIST
            );
            vfs.close(1, backing_fd).await.unwrap();

            // Verify stat reports decrypted data_size and sysfs `/sys/block/dm-0/*` matches!
            let dm_stat = vfs
                .statat(1, StartAnchor::Root, "/dev/mapper/vault", false)
                .await
                .unwrap();
            assert_eq!(dm_stat.size, 1024 * 1024);
            assert_eq!(
                String::from_utf8(read_range_vfs(&vfs, "/sys/block/dm-0/size", 0, 64).await)
                    .unwrap(),
                format!("{}\n", (1024 * 1024) / 512)
            );
            assert_eq!(
                String::from_utf8(read_range_vfs(&vfs, "/sys/block/dm-0/ro", 0, 16).await)
                    .unwrap(),
                "0\n"
            );
            assert_eq!(
                String::from_utf8(read_range_vfs(&vfs, "/sys/block/dm-0/dm/name", 0, 64).await)
                    .unwrap(),
                "vault\n"
            );
            let dm_uuid =
                String::from_utf8(read_range_vfs(&vfs, "/sys/block/dm-0/dm/uuid", 0, 128).await)
                    .unwrap();
            assert!(dm_uuid.contains(&st.uuid));

            // Open `/dev/mapper/vault`, write sector-aligned + unaligned cross-sector sub-sector RMW.
            let mfd = vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/vault", abi::O_RDWR, 0)
                .await
                .unwrap();
            let block = vec![0x5Au8; 1024];
            assert_eq!(vfs.pwrite(1, mfd, &block, 0).await.unwrap(), 1024);

            // Sub-sector write straddling sector 0 / sector 1 boundary (offset 500, len 24).
            let marker = b"CROSS_SECTOR_SECRET_DATA";
            assert_eq!(vfs.pwrite(1, mfd, marker, 500).await.unwrap(), marker.len());

            // Read back across boundary: bytes before 500 and after 524 remain 0x5A!
            let mut readback = vec![0u8; 64];
            assert_eq!(vfs.pread(1, mfd, &mut readback, 480).await.unwrap(), 64);
            assert!(readback[..20].iter().all(|&b| b == 0x5A));
            assert_eq!(&readback[20..44], marker);
            assert!(readback[44..].iter().all(|&b| b == 0x5A));

            // Write past EOF returns ENOSPC; read at/past EOF returns 0.
            assert_eq!(
                vfs.pwrite(1, mfd, b"x", 1024 * 1024).await.unwrap_err(),
                Errno::ENOSPC
            );
            let mut eof_buf = [0u8; 16];
            assert_eq!(vfs.pread(1, mfd, &mut eof_buf, 1024 * 1024).await.unwrap(), 0);

            // Backing file MUST contain ciphertext, NEVER plaintext!
            let raw_sectors = read_range_vfs(&vfs, "/var/vault.luks", data_offset, 1024).await;
            assert!(!raw_sectors.windows(marker.len()).any(|w| w == marker));
            assert_ne!(&raw_sectors[..1024], &block[..]);

            // DM_DEV_REMOVE MUST fail EBUSY while `/dev/mapper/vault` is open!
            let rm_payload = serde_json::to_vec(&DmRemoveRequest {
                name: "vault".into(),
            })
            .unwrap();
            assert_eq!(
                dm_reg
                    .ioctl_fd(&vfs, 1, ctl_fd, dm_ioctl::DM_DEV_REMOVE, &rm_payload)
                    .await
                    .unwrap_err(),
                Errno::EBUSY
            );

            // Also check EBUSY when mount guard is held even after closing fd.
            vfs.close(1, mfd).await.unwrap();
            let (_dev, mnt_guard) = dm_reg.acquire_mount("vault", true).unwrap();
            assert_eq!(
                dm_reg
                    .ioctl_fd(&vfs, 1, ctl_fd, dm_ioctl::DM_DEV_REMOVE, &rm_payload)
                    .await
                    .unwrap_err(),
                Errno::EBUSY
            );
            drop(mnt_guard);

            // Now DM_DEV_REMOVE succeeds and unlinks `/dev/mapper/vault`.
            dm_reg
                .ioctl_fd(&vfs, 1, ctl_fd, dm_ioctl::DM_DEV_REMOVE, &rm_payload)
                .await
                .unwrap();
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, "/dev/mapper/vault", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // Re-open in read-only mode using the same LUKS2 image and verify persistence + EROFS!
            let backing_ro_fd = vfs
                .openat(1, StartAnchor::Root, "/var/vault.luks", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let backing_ro = vfs.process_fds(1).unwrap().borrow().get(backing_ro_fd).unwrap();
            let unlocked2 =
                open_from_reader(&mut Cursor::new(&img), b"vault-pass", &KdfLimits::default())
                    .unwrap();
            let ro_status = dm_reg
                .create_mapping_from_unlocked(
                    &Cred::root(),
                    backing_ro,
                    "vault".into(),
                    "/var/vault.luks".into(),
                    unlocked2,
                    true,
                )
                .await
                .unwrap();
            assert!(ro_status.read_only);
            vfs.close(1, backing_ro_fd).await.unwrap();

            // Write open on RO mapping must fail (EACCES from 0400 mode or EROFS from backend).
            let ro_write_err = vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/vault", abi::O_RDWR, 0)
                .await
                .unwrap_err();
            assert_eq!(ro_write_err, Errno::EROFS);

            // Read back exact persisted secret across close/re-open!
            let recovered = read_range_vfs(&vfs, "/dev/mapper/vault", 500, marker.len()).await;
            assert_eq!(recovered.as_slice(), marker);

            // Check Debug output never leaks key material.
            let dev = dm_reg.get_device("vault").unwrap();
            let dbg = format!("{dev:?}");
            assert!(dbg.contains("<redacted>"));

            vfs.close(1, ctl_fd).await.unwrap();
        });
    }

    #[test]
    fn dmcrypt_enforces_root_eperm_and_4096_sector_aes256_and_bad_backing_and_aes128_rejection() {
        run(async {
            let (vfs, dm_reg) = setup_vfs().await;
            let img = make_luks2_image(2 * 1024 * 1024, 4096, 512, b"pass4k");
            write_all_vfs(&vfs, "/var/v4k.luks", &img).await;

            let unlocked =
                open_from_reader(&mut Cursor::new(&img), b"pass4k", &KdfLimits::default()).unwrap();
            assert_eq!(unlocked.info.sector_size, 4096);
            assert_eq!(unlocked.info.key_bits, 512);

            // Spawn unprivileged user process (uid 1000).
            vfs.fork_process(1, 2, 0).unwrap();
            vfs.set_cred(
                2,
                Cred::new(Identity {
                    id: 1000,
                    group: 1000,
                    groups: std::collections::BTreeSet::from([1000]),
                }),
            )
            .unwrap();

            // Non-root can open `/dev/mapper/control` O_RDONLY and query DM_LIST_DEVICES / DM_DEV_STATUS,
            // but MUST get EPERM on DM_DEV_CREATE and DM_DEV_REMOVE!
            let user_ctl = vfs
                .openat(2, StartAnchor::Root, "/dev/mapper/control", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let list_bytes = dm_reg
                .ioctl_fd(&vfs, 2, user_ctl, dm_ioctl::DM_LIST_DEVICES, &[])
                .await
                .unwrap();
            let list: DmListResponse = serde_json::from_slice(&list_bytes).unwrap();
            assert!(list.devices.is_empty());

            let user_dir = vfs
                .openat(2, StartAnchor::Root, "/var", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let unpriv_create = DmCreateRequest {
                name: "nope".into(),
                backing_fd: user_dir,
                backing_path: "/var".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "pbkdf2".into(),
                sector_size: 4096,
                data_offset: 1024 * 1024,
                data_size: 4096,
                iv_tweak: 0,
                read_only: false,
                uuid: "u".into(),
                label: String::new(),
                volume_key_b64: BASE64.encode(unlocked.volume_key.as_bytes()),
            };
            assert_eq!(
                dm_reg
                    .ioctl_fd(
                        &vfs,
                        2,
                        user_ctl,
                        dm_ioctl::DM_DEV_CREATE,
                        &serde_json::to_vec(&unpriv_create).unwrap()
                    )
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
            assert_eq!(
                dm_reg
                    .ioctl_fd(
                        &vfs,
                        2,
                        user_ctl,
                        dm_ioctl::DM_DEV_REMOVE,
                        &serde_json::to_vec(&DmRemoveRequest {
                            name: "nope".into()
                        })
                        .unwrap()
                    )
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );

            // Root passing a directory as backing_fd MUST be rejected with EINVAL.
            let root_ctl = vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/control", abi::O_RDWR, 0)
                .await
                .unwrap();
            let root_dir = vfs
                .openat(1, StartAnchor::Root, "/var", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let bad_dir_req = DmCreateRequest {
                backing_fd: root_dir,
                read_only: true,
                ..unpriv_create.clone()
            };
            assert_eq!(
                dm_reg
                    .ioctl_fd(
                        &vfs,
                        1,
                        root_ctl,
                        dm_ioctl::DM_DEV_CREATE,
                        &serde_json::to_vec(&bad_dir_req).unwrap()
                    )
                    .await
                    .unwrap_err(),
                Errno::EINVAL
            );

            // AES-128-XTS (32-byte / 256-bit key) MUST be rejected with EINVAL!
            let bfd = vfs
                .openat(1, StartAnchor::Root, "/var/v4k.luks", abi::O_RDWR, 0)
                .await
                .unwrap();
            let aes128_req = DmCreateRequest {
                name: "v4k-aes128".into(),
                backing_fd: bfd,
                backing_path: "/var/v4k.luks".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 256,
                kdf: "pbkdf2".into(),
                sector_size: 4096,
                data_offset: unlocked.info.data_offset,
                data_size: 0,
                iv_tweak: 0,
                read_only: false,
                uuid: unlocked.info.uuid.clone(),
                label: unlocked.info.label.clone(),
                volume_key_b64: BASE64.encode([0x42u8; 32]),
            };
            assert_eq!(
                dm_reg
                    .ioctl_fd(
                        &vfs,
                        1,
                        root_ctl,
                        dm_ioctl::DM_DEV_CREATE,
                        &serde_json::to_vec(&aes128_req).unwrap(),
                    )
                    .await
                    .unwrap_err(),
                Errno::EINVAL
            );
            // Mismatched 32-byte key with key_bits=512 MUST also be rejected with EINVAL!
            let bad_keylen_req = DmCreateRequest {
                key_bits: 512,
                ..aes128_req
            };
            assert_eq!(
                dm_reg
                    .ioctl_fd(
                        &vfs,
                        1,
                        root_ctl,
                        dm_ioctl::DM_DEV_CREATE,
                        &serde_json::to_vec(&bad_keylen_req).unwrap(),
                    )
                    .await
                    .unwrap_err(),
                Errno::EINVAL
            );

            // Valid 4096-byte sector AES-256-XTS mapping + O_CREAT shell-redirection style write!
            let good_req = DmCreateRequest {
                name: "v4k".into(),
                backing_fd: bfd,
                backing_path: "/var/v4k.luks".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "pbkdf2".into(),
                sector_size: 4096,
                data_offset: unlocked.info.data_offset,
                data_size: 0,
                iv_tweak: 0,
                read_only: false,
                uuid: unlocked.info.uuid.clone(),
                label: unlocked.info.label.clone(),
                volume_key_b64: BASE64.encode(unlocked.volume_key.as_bytes()),
            };
            dm_reg
                .ioctl_fd(
                    &vfs,
                    1,
                    root_ctl,
                    dm_ioctl::DM_DEV_CREATE,
                    &serde_json::to_vec(&good_req).unwrap(),
                )
                .await
                .unwrap();
            vfs.close(1, bfd).await.unwrap();

            // Simulate shell `printf '...' > /dev/mapper/v4k` (O_CREAT | O_WRONLY | O_TRUNC).
            let redir_fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/v4k",
                    abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                    0o666,
                )
                .await
                .unwrap();
            assert_eq!(vfs.pwrite(1, redir_fd, b"HELLO_4K_XTS", 0).await.unwrap(), 12);
            vfs.close(1, redir_fd).await.unwrap();

            assert_eq!(
                read_range_vfs(&vfs, "/dev/mapper/v4k", 0, 12).await,
                b"HELLO_4K_XTS"
            );

            // Non-root can query DM_DEV_STATUS of active mapping.
            let st_bytes = dm_reg
                .ioctl_fd(
                    &vfs,
                    2,
                    user_ctl,
                    dm_ioctl::DM_DEV_STATUS,
                    &serde_json::to_vec(&DmStatusRequest { name: "v4k".into() }).unwrap(),
                )
                .await
                .unwrap();
            let st: CryptMappingStatus = serde_json::from_slice(&st_bytes).unwrap();
            assert_eq!(st.sector_size, 4096);
            assert_eq!(st.key_bits, 512);

            vfs.close(2, user_dir).await.unwrap();
            vfs.close(2, user_ctl).await.unwrap();
            vfs.close(1, root_dir).await.unwrap();
            vfs.close(1, root_ctl).await.unwrap();
        });
    }

    #[test]
    fn dmcrypt_4k_multi_sector_partial_rmw_and_nonzero_iv_tweak_use_512b_plain64_units() {
        run(async {
            let (vfs, dm_reg) = setup_vfs().await;
            let raw_img = make_luks2_image(2 * 1024 * 1024, 4096, 512, b"4k-iv-pass");
            let mut cur = Cursor::new(raw_img.clone());
            let unlocked =
                open_from_reader(&mut cur, b"4k-iv-pass", &KdfLimits::default()).unwrap();
            let data_offset = unlocked.info.data_offset;
            write_all_vfs(&vfs, "/var/v4k_iv.luks", &raw_img).await;

            let ctl_fd = vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/control", abi::O_RDWR, 0)
                .await
                .unwrap();
            let bfd = vfs
                .openat(1, StartAnchor::Root, "/var/v4k_iv.luks", abi::O_RDWR, 0)
                .await
                .unwrap();

            // Overflow check: 256 sectors of 4096 B -> last IV delta is 255 * 8 = 2040.
            // iv_tweak = u64::MAX - 2039 overflows and MUST be rejected with EINVAL.
            let overflow_req = DmCreateRequest {
                name: "ovf".into(),
                backing_fd: bfd,
                backing_path: "/var/v4k_iv.luks".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "pbkdf2".into(),
                sector_size: 4096,
                data_offset,
                data_size: 1024 * 1024,
                iv_tweak: u64::MAX - 2039,
                read_only: false,
                uuid: unlocked.info.uuid.clone(),
                label: "ovf".into(),
                volume_key_b64: BASE64.encode(unlocked.volume_key.as_bytes()),
            };
            assert_eq!(
                dm_reg
                    .ioctl_fd(
                        &vfs,
                        1,
                        ctl_fd,
                        dm_ioctl::DM_DEV_CREATE,
                        &serde_json::to_vec(&overflow_req).unwrap(),
                    )
                    .await
                    .unwrap_err(),
                Errno::EINVAL
            );

            // Activate with nonzero iv_tweak = 11.
            let iv_tweak = 11u64;
            let create_req = DmCreateRequest {
                name: "v4kiv".into(),
                backing_fd: bfd,
                backing_path: "/var/v4k_iv.luks".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "pbkdf2".into(),
                sector_size: 4096,
                data_offset,
                data_size: 1024 * 1024,
                iv_tweak,
                read_only: false,
                uuid: unlocked.info.uuid.clone(),
                label: "v4kiv".into(),
                volume_key_b64: BASE64.encode(unlocked.volume_key.as_bytes()),
            };
            dm_reg
                .ioctl_fd(
                    &vfs,
                    1,
                    ctl_fd,
                    dm_ioctl::DM_DEV_CREATE,
                    &serde_json::to_vec(&create_req).unwrap(),
                )
                .await
                .unwrap();
            vfs.close(1, bfd).await.unwrap();

            // Write 3 full 4 KiB sectors (offsets 0, 4096, 8192).
            let mut expected_plain: Vec<u8> = (0..3 * 4096)
                .map(|i| ((i * 41 + 9) & 0xff) as u8)
                .collect();
            let dm_fd = vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/v4kiv", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                vfs.pwrite(1, dm_fd, &expected_plain, 0).await.unwrap(),
                expected_plain.len()
            );

            // Partial head + middle + tail RMW spanning across sectors 0, 1, 2:
            // offset 3000..9000 touches tail of sector 0, all of sector 1, head of sector 2!
            let patch: Vec<u8> = (0..6000).map(|i| ((i * 19 + 0xa5) & 0xff) as u8).collect();
            assert_eq!(
                vfs.pwrite(1, dm_fd, &patch, 3000).await.unwrap(),
                patch.len()
            );
            expected_plain[3000..9000].copy_from_slice(&patch);

            // Read back through dm-crypt across unaligned boundaries.
            let mut read_back = vec![0u8; 3 * 4096];
            assert_eq!(
                vfs.pread(1, dm_fd, &mut read_back, 0).await.unwrap(),
                read_back.len()
            );
            assert_eq!(read_back, expected_plain);

            // Verify raw ciphertext on disk matches Linux dm-crypt plain64 512-byte IV units:
            // sector 0 -> IV = iv_tweak + 0 (11)
            // sector 1 -> IV = iv_tweak + 8 (19)
            // sector 2 -> IV = iv_tweak + 16 (27)
            let raw_ct = read_range_vfs(&vfs, "/var/v4k_iv.luks", data_offset, 3 * 4096).await;
            let ref_cipher = unlocked.cipher().unwrap();
            for (sec_idx, iv_unit) in [(0usize, 0u64), (1, 8), (2, 16)] {
                let mut expected_sec = expected_plain[sec_idx * 4096..(sec_idx + 1) * 4096].to_vec();
                ref_cipher
                    .encrypt_sector(iv_unit, iv_tweak, &mut expected_sec)
                    .unwrap();
                assert_eq!(
                    &raw_ct[sec_idx * 4096..(sec_idx + 1) * 4096],
                    expected_sec.as_slice(),
                    "backing ciphertext for 4 KiB sector {sec_idx} must use 512-byte plain64 IV {}",
                    iv_tweak + iv_unit
                );
            }

            vfs.close(1, dm_fd).await.unwrap();
            vfs.close(1, ctl_fd).await.unwrap();
        });
    }

    #[test]
    fn devtmpfs_live_capacity_ensure_dm_node_hardening_vfs_mount_guard_and_no_cycle() {
        use crate::loopdev::{LoopDeviceBackend, LoopNodeManager, LoopRegistry};
        use crate::vblk::{VblkDeviceBackend, VblkRegistry, VolumeDevice};
        use abi::contract::{mount_flags, umount_flags};
        use abi::volume::{
            BlkInfoResp, BlkLeaseResp, CowfsForkReq, CowfsForkResp, CowfsInfoResp,
            CowfsSnapshotReq, CowfsSnapshotResp,
        };

        struct FakeRawVblk {
            id: String,
            size: u64,
            ro: bool,
        }
        impl VolumeDevice for FakeRawVblk {
            fn volume_id(&self) -> &str {
                &self.id
            }
            fn is_read_only(&self) -> bool {
                self.ro
            }
            fn is_raw_block(&self) -> bool {
                true
            }
            fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
                let id = self.id.clone();
                let size = self.size;
                let ro = self.ro;
                let dev = format!("/dev/{dev_name}");
                Box::pin(async move {
                    Ok(BlkInfoResp {
                        device: dev,
                        volume: id,
                        size,
                        sector: 4096,
                        writer_model: abi::contract::WriterModel::Fenced,
                        durability: abi::contract::Durability::FencedCommit,
                        read_only: ro,
                        formatted: true,
                    })
                })
            }
            fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn cowfs_snapshot<'a>(
                &'a self,
                _req: &'a CowfsSnapshotReq,
            ) -> BoxFuture<'a, CowfsSnapshotResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn cowfs_fork<'a>(&'a self, _req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn mkfs(&self, _force: bool) -> BoxFuture<'_, CowfsInfoResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
        }

        run(async {
            let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
            let root_fs = Rc::new(MemFs::new(
                FsId("memfs:dm-mnt-test".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
            // Register a stub FsType::Cowfs mounter that accepts `/dev/mapper/<name>` sources.
            let mounted_sources: Rc<std::cell::RefCell<Vec<String>>> =
                Rc::new(std::cell::RefCell::new(Vec::new()));
            let ms_clone = Rc::clone(&mounted_sources);
            factory.register_system_mounter(FsType::Cowfs, move |_cred, src, _flags, _data| {
                ms_clone.borrow_mut().push(src.to_string());
                let fs = Rc::new(MemFs::new(
                    FsId(format!("cowfs-stub:{src}")),
                    1,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1_700_000_000, 0)),
                ));
                let root = fs.root();
                Ok(crate::MountedFs {
                    backing: Rc::new(MountBacking::new(fs, FsType::Cowfs)),
                    root,
                    root_in_fs: "/".into(),
                })
            });

            let vfs = Vfs::boot(
                "dm-mnt-test",
                Rc::new(MountBacking::new(root_fs, FsType::TmpFs)),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            for dir in ["/dev", "/var", "/mnt", "/mnt/crypt"] {
                vfs.mkdirat(1, StartAnchor::Root, dir, 0o755).await.unwrap();
            }

            let vblk_reg = Rc::new(VblkRegistry::new());
            vblk_reg
                .attach_named(
                    "vd0",
                    Rc::new(FakeRawVblk {
                        id: "raw-vol-0".into(),
                        size: 8 * 1024 * 1024,
                        ro: false,
                    }),
                )
                .unwrap();
            vblk_reg
                .attach_named(
                    "vd1",
                    Rc::new(FakeRawVblk {
                        id: "raw-vol-ro".into(),
                        size: 4 * 1024 * 1024,
                        ro: true,
                    }),
                )
                .unwrap();

            let loop_reg = LoopRegistry::new();
            let dm_reg = DmCryptRegistry::new_shared();
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs".into()),
                1,
                Box::new(|| (1_700_000_000, 0)),
                DmCryptDeviceBackend::new(
                    Arc::clone(&dm_reg),
                    LoopDeviceBackend::new(
                        loop_reg.clone(),
                        VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk_reg)),
                    ),
                ),
            ));
            vblk_reg.register_node(&dev_fs, "vd0", 0o600).unwrap();
            vblk_reg.register_node(&dev_fs, "vd1", 0o600).unwrap();
            dev_fs.register_loop_devices().unwrap();
            loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn LoopNodeManager>);
            dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            let dev_weak = Rc::downgrade(&dev_fs);

            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(dev_fs, FsType::DevTmpFs)),
                None,
                "devtmpfs",
                "/dev",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // 1. Live capacity & RO patching on `/dev/vd0` (RW, 8 MiB) and `/dev/vd1` (RO, 4 MiB).
            let vd0_st = vfs
                .statat(1, StartAnchor::Root, "/dev/vd0", false)
                .await
                .unwrap();
            assert_eq!(vd0_st.size, 8 * 1024 * 1024);
            assert_ne!(vd0_st.mode & 0o200, 0);
            let vd1_st = vfs
                .statat(1, StartAnchor::Root, "/dev/vd1", false)
                .await
                .unwrap();
            assert_eq!(vd1_st.size, 4 * 1024 * 1024);
            assert_eq!(vd1_st.mode & 0o222, 0);

            // 2. Live capacity & RO patching on `/dev/loop0`.
            let raw_img = make_luks2_image(2 * 1024 * 1024, 512, 512, b"mnt-pass");
            write_all_vfs(&vfs, "/var/loop.img", &raw_img).await;
            let idx = loop_reg.get_free(&root_cred).unwrap() as usize;
            assert_eq!(idx, 0);
            let ro_fd = vfs
                .openat(1, StartAnchor::Root, "/var/loop.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            loop_reg.set_fd(&vfs, 1, 0, ro_fd).await.unwrap();
            vfs.close(1, ro_fd).await.unwrap();
            let loop_st = vfs
                .statat(1, StartAnchor::Root, "/dev/loop0", false)
                .await
                .unwrap();
            assert_eq!(loop_st.size, 2 * 1024 * 1024);
            assert_eq!(loop_st.mode & 0o222, 0);

            // 3. Harden `ensure_dm_node`: pre-existing bogus regular file at `/dev/mapper/vault`
            //    MUST be replaced with the real char device with mode 0400 (RO)!
            write_all_vfs(&vfs, "/dev/mapper/vault", b"bogus-regular-file").await;
            let bogus_st = vfs
                .statat(1, StartAnchor::Root, "/dev/mapper/vault", false)
                .await
                .unwrap();
            assert_eq!(bogus_st.mode & 0o170000, 0o100000); // S_IFREG

            let mut cur = Cursor::new(raw_img);
            let unlocked =
                open_from_reader(&mut cur, b"mnt-pass", &KdfLimits::default()).unwrap();
            let loop_backing = vfs
                .openat(1, StartAnchor::Root, "/dev/loop0", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let fds = vfs.process_fds(1).unwrap();
            let backing_ref = fds.borrow().get(loop_backing).unwrap();
            // RW activation over RO `/dev/loop0` fails EROFS!
            assert_eq!(
                dm_reg
                    .create_mapping_from_unlocked(
                        &root_cred,
                        backing_ref.clone(),
                        "vault".into(),
                        "/dev/loop0".into(),
                        UnlockedVolume {
                            info: unlocked.info.clone(),
                            volume_key: unlocked.volume_key.clone(),
                            keyslot_id: unlocked.keyslot_id.clone(),
                        },
                        false,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            // RO activation over `/dev/loop0` succeeds and replaces bogus `/dev/mapper/vault`!
            dm_reg
                .create_mapping_from_unlocked(
                    &root_cred,
                    backing_ref,
                    "vault".into(),
                    "/dev/loop0".into(),
                    unlocked,
                    true,
                )
                .await
                .unwrap();
            vfs.close(1, loop_backing).await.unwrap();

            let dm_st = vfs
                .statat(1, StartAnchor::Root, "/dev/mapper/vault", false)
                .await
                .unwrap();
            assert_eq!(dm_st.mode & 0o170000, 0o020000); // S_IFCHR
            assert_eq!(dm_st.mode & 0o777, 0o400);
            assert_eq!(dm_st.size, 1024 * 1024);

            // 4. `Vfs::mount` on `/dev/mapper/vault`: RW mount of RO mapper fails EROFS;
            //    RO mount succeeds, holds `DmMountGuard` (blocking DM_DEV_REMOVE with EBUSY even
            //    after MNT_DETACH while a file pin exists), and releases once unmounted & closed!
            assert_eq!(
                vfs.mount(1, "/dev/mapper/vault", "/mnt/crypt", Some("cowfs"), 0, None)
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            vfs.mount(
                1,
                "/dev/mapper/vault",
                "/mnt/crypt",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                Some("ro"),
            )
            .await
            .unwrap();
            assert_eq!(mounted_sources.borrow().as_slice(), &["/dev/mapper/vault"]);
            assert_eq!(
                dm_reg.remove_mapping(&root_cred, "vault").await.unwrap_err(),
                Errno::EBUSY
            );

            // Pin the mount with an open directory fd, then lazily detach (`MNT_DETACH`).
            let pin_fd = vfs
                .openat(1, StartAnchor::Root, "/mnt/crypt", abi::O_RDONLY | abi::O_DIRECTORY, 0)
                .await
                .unwrap();
            vfs.umount2(1, "/mnt/crypt", umount_flags::MNT_DETACH)
                .await
                .unwrap();
            assert_eq!(
                dm_reg.remove_mapping(&root_cred, "vault").await.unwrap_err(),
                Errno::EBUSY
            );
            vfs.close(1, pin_fd).await.unwrap();
            // Now mount backing dropped -> DmMountGuard released -> remove_mapping succeeds!
            dm_reg.remove_mapping(&root_cred, "vault").await.unwrap();

            // 5. Detaching loop0 and unmounting `/dev` releases `DevTmpFs` immediately even while
            //    `dm_reg`, `loop_reg`, and `vfs` stay alive (proving zero Rc ref cycle!).
            loop_reg.clr_fd(&root_cred, 0).await.unwrap();
            drop(fds);
            drop(sys_ns);
            vfs.umount2(1, "/dev", 0).await.unwrap();
            assert!(
                dev_weak.upgrade().is_none(),
                "DevTmpFs leaked via strong reference cycle with DmCryptRegistry/LoopRegistry"
            );
            drop(vfs);
        });
    }

    #[test]
    fn rw_backing_exclusion_and_vblk_loop_stacking_leases() {
        use crate::loopdev::{LoopDeviceBackend, LoopNodeManager, LoopRegistry};
        use crate::vblk::{VblkDeviceBackend, VblkRegistry, VolumeDevice};
        use abi::contract::loop_ioctl;
        use abi::volume::{
            BlkInfoResp, BlkLeaseResp, CowfsForkReq, CowfsForkResp, CowfsInfoResp,
            CowfsSnapshotReq, CowfsSnapshotResp,
        };

        struct FakeRawVblk {
            id: String,
            size: u64,
            ro: bool,
        }
        impl VolumeDevice for FakeRawVblk {
            fn volume_id(&self) -> &str {
                &self.id
            }
            fn is_read_only(&self) -> bool {
                self.ro
            }
            fn is_raw_block(&self) -> bool {
                true
            }
            fn size_bytes(&self) -> Option<u64> {
                Some(self.size)
            }
            fn sync_raw(&self) -> BoxFuture<'_, ()> {
                Box::pin(async { Ok(()) })
            }
            fn blk_info<'a>(&'a self, dev_name: &'a str) -> BoxFuture<'a, BlkInfoResp> {
                let id = self.id.clone();
                let size = self.size;
                let ro = self.ro;
                let dev = format!("/dev/{dev_name}");
                Box::pin(async move {
                    Ok(BlkInfoResp {
                        device: dev,
                        volume: id,
                        size,
                        sector: 4096,
                        writer_model: abi::contract::WriterModel::Fenced,
                        durability: abi::contract::Durability::FencedCommit,
                        read_only: ro,
                        formatted: true,
                    })
                })
            }
            fn blk_lease(&self) -> BoxFuture<'_, BlkLeaseResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn cowfs_info(&self) -> BoxFuture<'_, CowfsInfoResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn cowfs_snapshot<'a>(
                &'a self,
                _req: &'a CowfsSnapshotReq,
            ) -> BoxFuture<'a, CowfsSnapshotResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn cowfs_fork<'a>(&'a self, _req: &'a CowfsForkReq) -> BoxFuture<'a, CowfsForkResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
            fn mkfs(&self, _force: bool) -> BoxFuture<'_, CowfsInfoResp> {
                Box::pin(async { Err(Errno::ENOTTY) })
            }
        }

        run(async {
            let root_fs = Rc::new(MemFs::new(
                FsId("mem:root".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let factory = Rc::new(DefaultFilesystemFactory::new(Rc::new(|| (1_700_000_000, 0))));
            let vfs = Vfs::boot(
                "inst-lease-test",
                Rc::new(MountBacking::new(root_fs, FsType::TmpFs)),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            for dir in ["/dev", "/var"] {
                vfs.mkdirat(1, StartAnchor::Root, dir, 0o755).await.unwrap();
            }

            let vblk_reg = Rc::new(VblkRegistry::new());
            vblk_reg
                .attach_named(
                    "vd0",
                    Rc::new(FakeRawVblk {
                        id: "raw-vol-0".into(),
                        size: 4 * 1024 * 1024,
                        ro: false,
                    }),
                )
                .unwrap();

            let loop_reg = LoopRegistry::new();
            let dm_reg = DmCryptRegistry::new_shared();
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs".into()),
                1,
                Box::new(|| (1_700_000_000, 0)),
                DmCryptDeviceBackend::new(
                    Arc::clone(&dm_reg),
                    LoopDeviceBackend::new(
                        loop_reg.clone(),
                        VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk_reg)),
                    ),
                ),
            ));
            vblk_reg.register_node(&dev_fs, "vd0", 0o600).unwrap();
            dev_fs.register_loop_devices().unwrap();
            loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn LoopNodeManager>);
            dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);

            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(MountBacking::new(dev_fs, FsType::DevTmpFs)),
                None,
                "devtmpfs",
                "/dev",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // 1. Overlapping RW mappings over the same regular backing file fail with EBUSY;
            //    non-overlapping RW ranges and concurrent RO mappings succeed!
            let raw_img = make_luks2_image(4 * 1024 * 1024, 512, 512, b"excl-pass");
            write_all_vfs(&vfs, "/var/disk.img", &raw_img).await;
            let key = Zeroizing::new(vec![0x5Au8; 64]);
            let make_params = |name: &str, data_offset: u64, data_size: u64, read_only: bool| {
                CreateParams {
                    name: name.into(),
                    backing_path: "/var/disk.img".into(),
                    cipher: "aes-xts-plain64".into(),
                    key_bits: 512,
                    kdf: "pbkdf2".into(),
                    sector_size: 512,
                    data_offset,
                    data_size,
                    iv_tweak: 0,
                    read_only,
                    uuid: "11111111-2222-4333-8444-555555555555".into(),
                    label: String::new(),
                }
            };
            let open_disk = |flags: u32| {
                let vfs = &vfs;
                async move {
                    let fd = vfs
                        .openat(1, StartAnchor::Root, "/var/disk.img", flags, 0)
                        .await
                        .unwrap();
                    let f = vfs.process_fds(1).unwrap().borrow().get(fd).unwrap();
                    vfs.close(1, fd).await.unwrap();
                    f
                }
            };

            dm_reg
                .create_mapping_inner(
                    &root_cred,
                    open_disk(abi::O_RDWR).await,
                    make_params("rw_a", 1024 * 1024, 1024 * 1024, false),
                    key.clone(),
                )
                .await
                .unwrap();
            // Overlapping RW claim -> EBUSY!
            assert_eq!(
                dm_reg
                    .create_mapping_inner(
                        &root_cred,
                        open_disk(abi::O_RDWR).await,
                        make_params("rw_overlap", 1024 * 1024 + 512, 1024 * 1024, false),
                        key.clone(),
                    )
                    .await
                    .unwrap_err(),
                Errno::EBUSY
            );
            // Disjoint RW range succeeds!
            dm_reg
                .create_mapping_inner(
                    &root_cred,
                    open_disk(abi::O_RDWR).await,
                    make_params("rw_b", 2 * 1024 * 1024, 1024 * 1024, false),
                    key.clone(),
                )
                .await
                .unwrap();
            // Concurrent RO view on same range succeeds!
            dm_reg
                .create_mapping_inner(
                    &root_cred,
                    open_disk(abi::O_RDONLY).await,
                    make_params("ro_a", 1024 * 1024, 1024 * 1024, true),
                    key.clone(),
                )
                .await
                .unwrap();
            dm_reg.remove_mapping(&root_cred, "rw_a").await.unwrap();
            dm_reg.remove_mapping(&root_cred, "rw_b").await.unwrap();
            dm_reg.remove_mapping(&root_cred, "ro_a").await.unwrap();
            // After removal, range is free again.
            dm_reg
                .create_mapping_inner(
                    &root_cred,
                    open_disk(abi::O_RDWR).await,
                    make_params("rw_reopen", 1024 * 1024, 1024 * 1024, false),
                    key.clone(),
                )
                .await
                .unwrap();
            dm_reg.remove_mapping(&root_cred, "rw_reopen").await.unwrap();

            // 2. Stacking dm-crypt over `/dev/loop0` refuses `LOOP_CLR_FD` even through the SAME
            //    open file description (`KERNEL2-P2-05`), and allows detach once removed.
            let img_fd = vfs
                .openat(1, StartAnchor::Root, "/var/disk.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            loop_reg.set_fd(&vfs, 1, 0, img_fd).await.unwrap();
            vfs.close(1, img_fd).await.unwrap();
            let loop_fd = vfs
                .openat(1, StartAnchor::Root, "/dev/loop0", abi::O_RDWR, 0)
                .await
                .unwrap();
            let loop_file = vfs.process_fds(1).unwrap().borrow().get(loop_fd).unwrap();
            dm_reg
                .create_mapping_inner(
                    &root_cred,
                    loop_file,
                    CreateParams {
                        backing_path: "/dev/loop0".into(),
                        ..make_params("loop_crypt", 1024 * 1024, 1024 * 1024, false)
                    },
                    key.clone(),
                )
                .await
                .unwrap();
            // Same `loop_fd` calling `LOOP_CLR_FD` must fail EBUSY because dm-crypt holds a lease!
            assert_eq!(
                loop_reg
                    .ioctl_fd(&vfs, 1, loop_fd, loop_ioctl::LOOP_CLR_FD, b"")
                    .await
                    .unwrap_err(),
                Errno::EBUSY
            );
            dm_reg.remove_mapping(&root_cred, "loop_crypt").await.unwrap();
            loop_reg
                .ioctl_fd(&vfs, 1, loop_fd, loop_ioctl::LOOP_CLR_FD, b"")
                .await
                .unwrap();
            vfs.close(1, loop_fd).await.unwrap();

            // 3. Stacking dm-crypt over `/dev/vd0` refuses `vblk.detach("vd0")` with EBUSY until
            //    the dm-crypt mapping is removed (`KERNEL2-P2-05`).
            let vd_fd = vfs
                .openat(1, StartAnchor::Root, "/dev/vd0", abi::O_RDWR, 0)
                .await
                .unwrap();
            let vd_file = vfs.process_fds(1).unwrap().borrow().get(vd_fd).unwrap();
            vfs.close(1, vd_fd).await.unwrap();
            dm_reg
                .create_mapping_inner(
                    &root_cred,
                    vd_file,
                    CreateParams {
                        backing_path: "/dev/vd0".into(),
                        ..make_params("vd_crypt", 1024 * 1024, 1024 * 1024, false)
                    },
                    key,
                )
                .await
                .unwrap();
            assert_eq!(vblk_reg.detach("vd0"), Err(Errno::EBUSY));
            dm_reg.remove_mapping(&root_cred, "vd_crypt").await.unwrap();
            vblk_reg.detach("vd0").unwrap();
        });
    }

    #[test]
    fn remove_mapping_cancellation_mid_sync_clears_closing_flag() {
        use crate::{
            BoxFuture, Conflict, DirEntry, Entry, Filesystem, FsId, Handle, LockFamily, LockKind,
            LockRange, Metadata, OpenOptions, OpenRef, RenameFlags, SetAttr, StatFs, Walked,
            WriteAt, Written, XattrFlags,
        };
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        struct GatedSyncFs {
            inner: Rc<MemFs>,
            hold_sync: Rc<Cell<bool>>,
            sync_started: Rc<Cell<usize>>,
        }

        impl Filesystem for GatedSyncFs {
            fn id(&self) -> &FsId {
                self.inner.id()
            }
            fn capabilities(&self) -> abi::contract::FsCapabilities {
                self.inner.capabilities()
            }
            fn root(&self) -> Handle {
                self.inner.root()
            }
            fn lookup<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
                name: &'a str,
            ) -> BoxFuture<'a, Entry> {
                self.inner.lookup(cred, dir, name)
            }
            fn walk<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
                names: &'a [String],
            ) -> BoxFuture<'a, Walked> {
                self.inner.walk(cred, dir, names)
            }
            fn parent<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
            ) -> BoxFuture<'a, Option<(Entry, String)>> {
                self.inner.parent(cred, dir)
            }
            fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
                self.inner.metadata(cred, handle)
            }
            fn setattr<'a>(
                &'a self,
                cred: &'a Cred,
                handle: &'a Handle,
                attr: &'a SetAttr,
            ) -> BoxFuture<'a, Metadata> {
                self.inner.setattr(cred, handle, attr)
            }
            fn read_dir<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
            ) -> BoxFuture<'a, Vec<DirEntry>> {
                self.inner.read_dir(cred, dir)
            }
            fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
                self.inner.read_link(cred, link)
            }
            fn create<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
                name: &'a str,
                mode: u16,
                options: &'a OpenOptions,
            ) -> BoxFuture<'a, (Entry, OpenRef)> {
                self.inner.create(cred, dir, name, mode, options)
            }
            fn mkdir<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
                name: &'a str,
                mode: u16,
            ) -> BoxFuture<'a, Entry> {
                self.inner.mkdir(cred, dir, name, mode)
            }
            fn mknod<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
                name: &'a str,
                mode: u16,
                rdev: &'a str,
            ) -> BoxFuture<'a, Entry> {
                self.inner.mknod(cred, dir, name, mode, rdev)
            }
            fn symlink<'a>(
                &'a self,
                cred: &'a Cred,
                dir: &'a Handle,
                name: &'a str,
                target: &'a str,
            ) -> BoxFuture<'a, Entry> {
                self.inner.symlink(cred, dir, name, target)
            }
            fn link<'a>(
                &'a self,
                cred: &'a Cred,
                target: &'a Handle,
                dir: &'a Handle,
                name: &'a str,
            ) -> BoxFuture<'a, Entry> {
                self.inner.link(cred, target, dir, name)
            }
            fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
                self.inner.unlink(cred, dir, name)
            }
            fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
                self.inner.rmdir(cred, dir, name)
            }
            fn rename<'a>(
                &'a self,
                cred: &'a Cred,
                from_dir: &'a Handle,
                from: &'a str,
                to_dir: &'a Handle,
                to: &'a str,
                flags: RenameFlags,
            ) -> BoxFuture<'a, ()> {
                self.inner.rename(cred, from_dir, from, to_dir, to, flags)
            }
            fn getxattr<'a>(
                &'a self,
                cred: &'a Cred,
                handle: &'a Handle,
                name: &'a str,
            ) -> BoxFuture<'a, Vec<u8>> {
                self.inner.getxattr(cred, handle, name)
            }
            fn setxattr<'a>(
                &'a self,
                cred: &'a Cred,
                handle: &'a Handle,
                name: &'a str,
                value: &'a [u8],
                flags: XattrFlags,
            ) -> BoxFuture<'a, ()> {
                self.inner.setxattr(cred, handle, name, value, flags)
            }
            fn listxattr<'a>(
                &'a self,
                cred: &'a Cred,
                handle: &'a Handle,
            ) -> BoxFuture<'a, Vec<String>> {
                self.inner.listxattr(cred, handle)
            }
            fn removexattr<'a>(
                &'a self,
                cred: &'a Cred,
                handle: &'a Handle,
                name: &'a str,
            ) -> BoxFuture<'a, ()> {
                self.inner.removexattr(cred, handle, name)
            }
            fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, StatFs> {
                self.inner.statfs(cred)
            }
            fn open<'a>(
                &'a self,
                cred: &'a Cred,
                handle: &'a Handle,
                options: &'a OpenOptions,
            ) -> BoxFuture<'a, OpenRef> {
                self.inner.open(cred, handle, options)
            }
            fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
                self.inner.open_metadata(open)
            }
            fn read_at<'a>(
                &'a self,
                open: &'a OpenRef,
                buf: &'a mut [u8],
                offset: u64,
            ) -> BoxFuture<'a, usize> {
                self.inner.read_at(open, buf, offset)
            }
            fn write_at<'a>(
                &'a self,
                open: &'a OpenRef,
                buf: &'a [u8],
                at: WriteAt,
            ) -> BoxFuture<'a, Written> {
                self.inner.write_at(open, buf, at)
            }
            fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
                self.inner.set_len(open, size)
            }
            fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
                let hold = Rc::clone(&self.hold_sync);
                let started = Rc::clone(&self.sync_started);
                if hold.get() {
                    Box::pin(async move {
                        started.set(started.get() + 1);
                        std::future::poll_fn(move |_| {
                            if hold.get() {
                                Poll::Pending
                            } else {
                                Poll::Ready(Ok(()))
                            }
                        })
                        .await
                    })
                } else {
                    self.inner.sync_all(open)
                }
            }
            fn lock<'a>(
                &'a self,
                open: &'a OpenRef,
                family: LockFamily,
                kind: LockKind,
                range: LockRange,
            ) -> BoxFuture<'a, ()> {
                self.inner.lock(open, family, kind, range)
            }
            fn try_lock<'a>(
                &'a self,
                open: &'a OpenRef,
                family: LockFamily,
                kind: LockKind,
                range: LockRange,
            ) -> BoxFuture<'a, ()> {
                self.inner.try_lock(open, family, kind, range)
            }
            fn unlock<'a>(
                &'a self,
                open: &'a OpenRef,
                family: LockFamily,
                range: LockRange,
            ) -> BoxFuture<'a, ()> {
                self.inner.unlock(open, family, range)
            }
            fn test_lock<'a>(
                &'a self,
                open: &'a OpenRef,
                kind: LockKind,
                range: LockRange,
            ) -> BoxFuture<'a, Option<Conflict>> {
                self.inner.test_lock(open, kind, range)
            }
            fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
                self.inner.release(open)
            }
        }

        let hold_sync = Rc::new(Cell::new(false));
        let sync_started = Rc::new(Cell::new(0usize));
        let inner = Rc::new(MemFs::new(
            FsId("gated-root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let gated: Rc<dyn Filesystem> = Rc::new(GatedSyncFs {
            inner,
            hold_sync: Rc::clone(&hold_sync),
            sync_started: Rc::clone(&sync_started),
        });
        let root_cred = Cred::root();
        let releases = crate::ReleaseQueue::new();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        let (entry, open) = run(gated.create(&root_cred, &gated.root(), "disk.img", 0o600, &opts))
            .unwrap();
        run(gated.set_len(&open, 2 * 1024 * 1024)).unwrap();
        let backing = FileRef::new(
            gated,
            open,
            entry.handle,
            root_cred.clone(),
            &opts,
            &releases,
        );

        let dm_reg = DmCryptRegistry::new_shared();
        let key = Zeroizing::new(vec![0x33u8; 64]);
        run(dm_reg.create_mapping_inner(
            &root_cred,
            backing,
            CreateParams {
                name: "cancel_me".into(),
                backing_path: "/disk.img".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "pbkdf2".into(),
                sector_size: 512,
                data_offset: 1024 * 1024,
                data_size: 1024 * 1024,
                iv_tweak: 0,
                read_only: false,
                uuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
                label: String::new(),
            },
            key,
        ))
        .unwrap();

        // Park `remove_mapping` mid-`sync_all()` and verify `closing` is true while in flight.
        hold_sync.set(true);
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut remove_fut = std::pin::pin!(dm_reg.remove_mapping(&root_cred, "cancel_me"));
            assert!(matches!(remove_fut.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(sync_started.get(), 1);
            assert!(dm_reg.acquire_mount("cancel_me", false).is_err());
            assert_eq!(
                run(dm_reg.remove_mapping(&root_cred, "cancel_me")).unwrap_err(),
                Errno::EBUSY
            );
            // Dropping `remove_fut` cancels the removal mid-`sync_all()`.
        }

        // RAII `ClosingGuard` MUST have cleared `closing = false` so the device is NOT wedged!
        let (_dev, mnt_guard) = dm_reg.acquire_mount("cancel_me", true).unwrap();
        drop(mnt_guard);

        // Once `sync_all()` is allowed to finish, a subsequent `remove_mapping` succeeds cleanly.
        hold_sync.set(false);
        run(dm_reg.remove_mapping(&root_cred, "cancel_me")).unwrap();
        assert_eq!(dm_reg.status("cancel_me").unwrap_err(), Errno::ENOENT);
    }
}
