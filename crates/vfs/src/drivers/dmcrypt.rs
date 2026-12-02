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
use crate::{Access, BoxFuture, Cred, Fd, FileRef, FileType, OpenRef, Result, Vfs, WriteAt, Written};
use abi::Errno;
use abi::boot::{CryptMappingStatus, DEV_MAPPER_DIR, valid_mapper_name};
use abi::contract::dm_ioctl::{
    self, DmCreateRequest, DmListResponse, DmRemoveRequest, DmStatusRequest,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use os_luks2::UnlockedVolume;
use os_luks2::cipher::XtsCipher;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// One active kernel `dm-crypt` device (`/dev/mapper/<name>` -> `/sys/block/dm-<minor>`).
pub struct DmCryptDevice {
    name: String,
    dm_minor: u32,
    backing: FileRef,
    data_offset: u64,
    data_size: u64,
    sector_size: u32,
    iv_tweak: u64,
    read_only: bool,
    cipher: XtsCipher,
    status: CryptMappingStatus,
    open_count: AtomicUsize,
    mount_count: AtomicUsize,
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
            let backing_off = self.data_offset.checked_add(byte_off).ok_or(Errno::EIO)?;

            let mut scratch = Zeroizing::new(vec![0u8; io_len]);
            self.read_backing_exact(backing_off, &mut scratch).await?;
            self.cipher
                .decrypt_area(first_sector, self.iv_tweak, sector_sz, &mut scratch)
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
            let backing_off = self.data_offset.checked_add(byte_off).ok_or(Errno::EIO)?;

            let mut scratch = Zeroizing::new(vec![0u8; io_len]);

            let head_unaligned = in_sector != 0;
            let tail_unaligned = end_in_chunk != io_len;
            if sectors == 1 && (head_unaligned || tail_unaligned) {
                self.read_backing_exact(backing_off, &mut scratch[..sector_sz])
                    .await?;
                self.cipher
                    .decrypt_sector(first_sector, self.iv_tweak, &mut scratch[..sector_sz])
                    .map_err(|_| Errno::EIO)?;
            } else {
                if head_unaligned {
                    self.read_backing_exact(backing_off, &mut scratch[..sector_sz])
                        .await?;
                    self.cipher
                        .decrypt_sector(first_sector, self.iv_tweak, &mut scratch[..sector_sz])
                        .map_err(|_| Errno::EIO)?;
                }
                if tail_unaligned {
                    let last_sector = first_sector + (sectors as u64 - 1);
                    let last_off = backing_off
                        .checked_add(((sectors - 1) * sector_sz) as u64)
                        .ok_or(Errno::EIO)?;
                    let tail_slice = &mut scratch[io_len - sector_sz..io_len];
                    self.read_backing_exact(last_off, tail_slice).await?;
                    self.cipher
                        .decrypt_sector(last_sector, self.iv_tweak, tail_slice)
                        .map_err(|_| Errno::EIO)?;
                }
            }

            scratch[in_sector..end_in_chunk].copy_from_slice(&src[written..written + take]);
            self.cipher
                .encrypt_area(first_sector, self.iv_tweak, sector_sz, &mut scratch)
                .map_err(|_| Errno::EIO)?;
            self.write_backing_all(backing_off, &scratch).await?;
            written += take;
        }

        Ok(written)
    }

    /// Flush encrypted writes to the underlying backing file/device.
    pub async fn sync_all(&self) -> Result<()> {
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
    nodes: Mutex<Option<Rc<dyn DmNodeManager>>>,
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

    /// Attach the `DevTmpFs` node manager so `DM_DEV_CREATE` and `DM_DEV_REMOVE` dynamically
    /// create and remove `/dev/mapper/<name>` nodes.
    pub fn attach_devfs(&self, mgr: Rc<dyn DmNodeManager>) {
        if let Ok(mut guard) = self.nodes.lock() {
            *guard = Some(mgr);
        }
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
        if !matches!(params.key_bits, 256 | 512)
            || key_bytes.len() * 8 != usize::from(params.key_bits)
        {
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
        match meta.file_type {
            FileType::File => {}
            FileType::CharDevice
                if meta.rdev.as_deref().is_some_and(is_valid_backing_rdev) => {}
            _ => return Err(Errno::EINVAL),
        }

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

        let sector_count = data_size / sector_sz;
        if sector_count == 0
            || params
                .iv_tweak
                .checked_add(sector_count - 1)
                .is_none()
        {
            return Err(Errno::EINVAL);
        }

        let cipher = XtsCipher::new(&params.cipher, &key_bytes).map_err(|e| match e {
            os_luks2::Luks2Error::Unsupported(_) => Errno::EOPNOTSUPP,
            _ => Errno::EINVAL,
        })?;
        // Key material is now inside `cipher`; wipe temporary key buffer immediately.
        drop(key_bytes);

        let device_path = format!("{DEV_MAPPER_DIR}/{}", params.name);
        let status = {
            let mut state = self.state.lock().map_err(|_| Errno::EIO)?;
            if state.devices.contains_key(&params.name) {
                return Err(Errno::EEXIST);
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
            let dev = Arc::new(DmCryptDevice {
                name: params.name.clone(),
                dm_minor,
                backing,
                data_offset: params.data_offset,
                data_size,
                sector_size: params.sector_size,
                iv_tweak: params.iv_tweak,
                read_only: params.read_only,
                cipher,
                status: status.clone(),
                open_count: AtomicUsize::new(0),
                mount_count: AtomicUsize::new(0),
                io_lock_held: Cell::new(false),
                io_lock_waiters: WaitQueue::default(),
            });
            state.devices.insert(params.name.clone(), dev);
            status
        };

        let node_mgr = self.nodes.lock().ok().and_then(|g| g.clone());
        if let Some(mgr) = node_mgr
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
    /// Fails with `EBUSY` if any open descriptor or active mount pins the mapping.
    /// Otherwise removes `/dev/mapper/<name>`, syncs & closes the pinned backing [`FileRef`],
    /// and drops the [`DmCryptDevice`] (zeroizing AES-XTS round keys).
    pub async fn remove_mapping(&self, cred: &Cred, name: &str) -> Result<()> {
        if cred.identity.id != 0 {
            return Err(Errno::EPERM);
        }
        if !valid_mapper_name(name) {
            return Err(Errno::EINVAL);
        }

        let removed = {
            let mut state = self.state.lock().map_err(|_| Errno::EIO)?;
            let dev = state.devices.get(name).ok_or(Errno::ENOENT)?;
            if dev.open_count() > 0 || dev.mount_count() > 0 {
                return Err(Errno::EBUSY);
            }
            state.devices.remove(name).ok_or(Errno::ENOENT)?
        };

        let node_mgr = self.nodes.lock().ok().and_then(|g| g.clone());
        if let Some(mgr) = node_mgr {
            let _ = mgr.remove_dm_node(name);
        }

        if !removed.read_only {
            let _ = removed.sync_all().await;
        }
        match Arc::try_unwrap(removed) {
            Ok(dev) => {
                let _ = dev.backing.close().await;
            }
            Err(arc) => {
                drop(arc);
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
        if dev.read_only && want_writable {
            return Err(Errno::EROFS);
        }
        dev.mount_count.fetch_add(1, Ordering::SeqCst);
        Ok((Arc::clone(&dev), DmMountGuard { device: dev }))
    }

    fn open_mapper(&self, name: &str, open: &OpenRef) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Errno::EIO)?;
        let dev = state.devices.get(name).cloned().ok_or(Errno::ENXIO)?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devfs::DevTmpFs;
    use crate::memfs::MemFs;
    use crate::sysfs::{RegistrySysFsProvider, new_sysfs};
    use crate::{
        DefaultFilesystemFactory, FsId, FsType, Identity, MountBacking, MountFlags, StartAnchor,
        Timespec, now_or_never,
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

        let dm_reg = Arc::new(DmCryptRegistry::new());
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
                hash: "sha256".into(),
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
    fn dmcrypt_enforces_root_eperm_and_4096_sector_aes128_and_bad_backing_rejection() {
        run(async {
            let (vfs, dm_reg) = setup_vfs().await;
            let img = make_luks2_image(2 * 1024 * 1024, 4096, 256, b"pass4k");
            write_all_vfs(&vfs, "/var/v4k.luks", &img).await;

            let unlocked =
                open_from_reader(&mut Cursor::new(&img), b"pass4k", &KdfLimits::default()).unwrap();
            assert_eq!(unlocked.info.sector_size, 4096);
            assert_eq!(unlocked.info.key_bits, 256);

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
                key_bits: 256,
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

            // Valid 4096-byte sector AES-128-XTS mapping + O_CREAT shell-redirection style write!
            let bfd = vfs
                .openat(1, StartAnchor::Root, "/var/v4k.luks", abi::O_RDWR, 0)
                .await
                .unwrap();
            let good_req = DmCreateRequest {
                name: "v4k".into(),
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
            assert_eq!(st.key_bits, 256);

            vfs.close(2, user_dir).await.unwrap();
            vfs.close(2, user_ctl).await.unwrap();
            vfs.close(1, root_dir).await.unwrap();
            vfs.close(1, root_ctl).await.unwrap();
        });
    }
}
