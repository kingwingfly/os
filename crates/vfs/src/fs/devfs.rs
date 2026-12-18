//! Device filesystems (`devtmpfs` at `/dev` and `devpts` at `/dev/pts`, contract §2.7, §5).

use crate::memfs::{Clock, MemFs};
use crate::{
    Access, BoxFuture, Conflict, Cred, DirEntry, Entry, FILE_MAX, FileType, Filesystem, FsId,
    Handle, LockFamily, LockKind, LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags,
    Result, SetAttr, StatFs, Stop, Timespec, Walked, WriteAt, Written, XattrFlags, check_component,
    now_or_never, profiles,
};
use abi::Errno;
use abi::contract::FsCapabilities;
use os_core::inode;
use os_core::permissions::{EXEC, Node, READ};
use os_core::xattr;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

/// Host backend for character devices beyond the built-in byte devices (`null`, `zero`, `full`).
pub trait DeviceBackend {
    fn open_device(&self, _rdev: &str, _cred: &Cred, _open: &OpenRef) -> Result<()> {
        Ok(())
    }
    fn release_device(&self, _open: &OpenRef) {}
    fn poll_device(&self, _rdev: &str, _open: &OpenRef, _writing: bool) -> Result<Option<usize>> {
        Ok(None)
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<()> {
        #[cfg(any(unix, target_os = "wasi"))]
        if buf.is_empty() {
            return Ok(());
        }
        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            use std::io::Read;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(buf))
                .map_err(|_| Errno::EIO)
        }
        #[cfg(target_os = "wasi")]
        {
            #[link(wasm_import_module = "wasi_snapshot_preview1")]
            unsafe extern "C" {
                fn random_get(buf: *mut u8, len: usize) -> u16;
            }
            // SAFETY: the buffer is writable for its entire length.
            match unsafe { random_get(buf.as_mut_ptr(), buf.len()) } {
                0 => Ok(()),
                _ => Err(Errno::EIO),
            }
        }
        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = buf;
            Err(Errno::EIO)
        }
    }

    fn read_open_device<'a>(
        &'a self,
        rdev: &'a str,
        _open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        self.read_device(rdev, buf, offset)
    }

    fn write_open_device<'a>(
        &'a self,
        rdev: &'a str,
        _open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        self.write_device(rdev, buf, at)
    }

    fn read_device<'a>(
        &'a self,
        _rdev: &'a str,
        _buf: &'a mut [u8],
        _offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async { Err(Errno::ENXIO) })
    }

    fn write_device<'a>(
        &'a self,
        _rdev: &'a str,
        _buf: &'a [u8],
        _at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async { Err(Errno::ENXIO) })
    }

    fn sync_open_device<'a>(&'a self, rdev: &'a str, _open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.sync_device(rdev)
    }

    fn sync_device<'a>(&'a self, _rdev: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    /// Optional live block-device capacity and read-only status `(size_bytes, read_only)`
    /// patched onto `DevTmpFs` metadata for `/dev/mapper/*`, `/dev/loopN`, and `/dev/vdN`.
    fn device_stat(&self, _rdev: &str) -> Option<(u64, bool)> {
        None
    }

    /// Acquire a mount-reference guard for a device node backed by this backend (for example,
    /// `DmMountGuard` for `/dev/mapper/<name>`).
    fn acquire_device_mount_guard(
        &self,
        _rdev: &str,
        _want_writable: bool,
    ) -> Result<Option<Box<dyn std::any::Any>>> {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultDeviceBackend;
impl DeviceBackend for DefaultDeviceBackend {}

/// Remote character device drivers that require explicit credentialed attachment
/// (`docs/architecture/contract.md` §2.7). None of these are seeded at standalone boot.
pub const REMOTE_DEVICE_DRIVERS: [&str; 3] = ["archive", "media", "snd"];

/// Optional per-caller authorization hook invoked when opening an attached remote device node.
pub type RemoteDeviceOpenHook = Rc<dyn Fn(&Cred, &str) -> Result<()>>;

/// `/dev` filesystem (`devtmpfs` fstype).
pub struct DevTmpFs<D = DefaultDeviceBackend> {
    inner: MemFs,
    backend: D,
    attached_remotes: RefCell<HashMap<String, String>>,
    remote_open_hook: RefCell<Option<RemoteDeviceOpenHook>>,
    dm_sizes: RefCell<HashMap<String, u64>>,
}

impl<D: DeviceBackend> DevTmpFs<D> {
    pub fn new(id: FsId, generation: u64, clock: Clock, backend: D) -> Self {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let inner = MemFs::new(id, generation, 0, 0, 0o755, clock);
        let root = inner.root();

        // Seed ONLY instance-local devices at boot (Contract §2.7). Remote drivers
        // (`archive`, `media`, `snd`) are attached explicitly with a verified
        // remote credential via `attach_remote`.
        for (name, mode, rdev) in [
            ("null", 0o666, "null"),
            ("zero", 0o666, "zero"),
            ("full", 0o666, "full"),
            ("random", 0o666, "random"),
            ("urandom", 0o666, "urandom"),
            ("tty", 0o666, "tty"),
            ("console", 0o600, "console"),
            ("ptmx", 0o666, "ptmx"),
            ("system", 0o644, "system"),
            ("cloud-ctl", 0o600, "cloud-ctl"),
            ("ext-ctl", 0o644, "ext-ctl"),
            ("homed-ctl", 0o644, "homed-ctl"),
            ("boot-ctl", 0o644, "boot-ctl"),
            ("tpm-ctl", 0o644, "tpm-ctl"),
            ("io-uring", 0o666, "io-uring"),
        ] {
            now_or_never(inner.mknod(&root_cred, &root, name, mode, rdev))
                .expect("sync memfs mknod")
                .expect("seed dev node");
        }

        for (name, mode) in [("pts", 0o755), ("shm", 0o1777), ("mqueue", 0o1777)] {
            let entry = now_or_never(inner.mkdir(&root_cred, &root, name, mode))
                .expect("sync memfs mkdir")
                .expect("seed dev dir");
            if mode == 0o1777 {
                now_or_never(inner.setattr(
                    &root_cred,
                    &entry.handle,
                    &SetAttr {
                        mode: Some(0o1777),
                        ..SetAttr::default()
                    },
                ))
                .expect("sync memfs setattr")
                .expect("seed shm sticky");
            }
        }

        for (name, target) in [
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ] {
            now_or_never(inner.symlink(&root_cred, &root, name, target))
                .expect("sync memfs symlink")
                .expect("seed dev symlink");
        }

        Self {
            inner,
            backend,
            attached_remotes: RefCell::new(HashMap::new()),
            remote_open_hook: RefCell::new(None),
            dm_sizes: RefCell::new(HashMap::new()),
        }
    }

    fn patch_metadata(&self, mut meta: Metadata) -> Metadata {
        if let Some(ref rdev) = meta.rdev {
            if let Some((size, read_only)) = self.backend.device_stat(rdev) {
                meta.size = size;
                if read_only {
                    meta.mode &= !0o222;
                }
            } else if let Some(&size) = self.dm_sizes.borrow().get(rdev) {
                meta.size = size;
            }
        }
        meta
    }

    /// Install a per-caller authorization check for opening attached remote device nodes
    /// (`archive`, `media`, `snd`). `stat`/`lookup` remain permitted on attached nodes.
    pub fn set_remote_open_hook(&self, hook: RemoteDeviceOpenHook) {
        *self.remote_open_hook.borrow_mut() = Some(hook);
    }

    pub fn backend(&self) -> &D {
        &self.backend
    }

    pub fn register_gui_devices(&self) -> Result<()> {
        let mut cred = Cred::root();
        cred.umask = 0;
        for (name, rdev) in [("display", "gui:display"), ("input", "gui:input")] {
            now_or_never(
                self.inner
                    .mknod(&cred, &self.inner.root(), name, 0o600, rdev),
            )
            .expect("synchronous devtmpfs")?;
        }
        Ok(())
    }

    /// Register a `/dev/vdN` managed volume device node (contract §2.16, #77).
    pub fn register_vblk(&self, name: &str, mode: u16) -> Result<Entry> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        let rdev = crate::vblk::vblk_rdev(name);
        now_or_never(self.inner.mknod(&root_cred, &root, name, mode, &rdev))
            .expect("sync memfs mknod")
    }

    /// Ensure `/dev/<name>` (`vdN` or `vdNpM`) exists with exact `rdev` and `mode`, replacing any
    /// stale node belonging to an earlier generation of the same slot.
    pub fn ensure_vblk_node(&self, name: &str, rdev: &str, mode: u16) -> Result<()> {
        if crate::vblk::parse_vblk_name(name).is_none() {
            return Err(Errno::EINVAL);
        }
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        match now_or_never(self.inner.lookup(&root_cred, &root, name)).expect("sync memfs lookup") {
            Ok(existing) => {
                if existing.metadata.file_type == FileType::CharDevice
                    && existing.metadata.rdev.as_deref() == Some(rdev)
                {
                    now_or_never(self.inner.setattr(
                        &root_cred,
                        &existing.handle,
                        &SetAttr {
                            uid: Some(0),
                            gid: Some(0),
                            mode: Some(mode & 0o777),
                            ..SetAttr::default()
                        },
                    ))
                    .expect("sync memfs setattr")?;
                    return Ok(());
                }
                if existing.metadata.file_type == FileType::Dir {
                    return Err(Errno::EEXIST);
                }
                now_or_never(self.inner.unlink(&root_cred, &root, name))
                    .expect("sync memfs unlink")?;
            }
            Err(Errno::ENOENT) => {}
            Err(e) => return Err(e),
        }
        now_or_never(self.inner.mknod(&root_cred, &root, name, mode & 0o777, rdev))
            .expect("sync memfs mknod")?;
        Ok(())
    }

    /// Remove `/dev/<name>` (`vdN` or `vdNpM`) from `devtmpfs`; ignores `ENOENT`.
    pub fn remove_vblk_node(&self, name: &str) -> Result<()> {
        if crate::vblk::parse_vblk_name(name).is_none() {
            return Err(Errno::EINVAL);
        }
        let root_cred = Cred::root();
        let root = self.inner.root();
        match now_or_never(self.inner.unlink(&root_cred, &root, name)).expect("sync memfs unlink") {
            Ok(()) | Err(Errno::ENOENT) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn ensure_subdir(&self, parent: &Handle, name: &str) -> Result<Handle> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        match now_or_never(self.inner.lookup(&root_cred, parent, name)).expect("sync memfs lookup") {
            Ok(entry) => {
                if entry.metadata.file_type != FileType::Dir {
                    return Err(Errno::ENOTDIR);
                }
                Ok(entry.handle)
            }
            Err(Errno::ENOENT) => {
                let entry = now_or_never(self.inner.mkdir(&root_cred, parent, name, 0o755))
                    .expect("sync memfs mkdir")?;
                Ok(entry.handle)
            }
            Err(e) => Err(e),
        }
    }

    fn sync_symlink_dir(
        &self,
        dir: &Handle,
        desired: &BTreeMap<String, Option<String>>,
    ) -> Result<()> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let entries = now_or_never(self.inner.read_dir(&root_cred, dir))
            .expect("sync memfs read_dir")?;
        let existing: Vec<String> = entries
            .into_iter()
            .filter(|ent| ent.name != "." && ent.name != "..")
            .map(|ent| ent.name)
            .collect();
        for name in existing {
            let _ = now_or_never(self.inner.unlink(&root_cred, dir, &name))
                .expect("sync memfs unlink");
        }
        for (key, target_opt) in desired {
            let Some(dev_name) = target_opt else {
                continue;
            };
            if key.is_empty() || key.contains(['/', '\0']) || key == "." || key == ".." {
                continue;
            }
            let target = format!("../../{dev_name}");
            now_or_never(self.inner.symlink(&root_cred, dir, key, &target))
                .expect("sync memfs symlink")?;
        }
        Ok(())
    }

    /// Synchronize `/dev/disk/by-{uuid,partuuid,label,partlabel}` symlinks from the authoritative
    /// [`crate::vblk::DiskSymlinks`] snapshot, omitting ambiguous duplicates.
    pub fn sync_disk_symlinks(&self, links: &crate::vblk::DiskSymlinks) -> Result<()> {
        let root = self.inner.root();
        let disk_dir = self.ensure_subdir(&root, "disk")?;
        for (sub, map) in [
            ("by-uuid", &links.by_uuid),
            ("by-partuuid", &links.by_partuuid),
            ("by-label", &links.by_label),
            ("by-partlabel", &links.by_partlabel),
        ] {
            let sub_handle = self.ensure_subdir(&disk_dir, sub)?;
            self.sync_symlink_dir(&sub_handle, map)?;
        }
        Ok(())
    }

    /// Register `/dev/loop-control` (`0660`, rdev `loop:control`, contract §2.16, #79).
    pub fn register_loop_control(&self) -> Result<Entry> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        now_or_never(self.inner.mknod(
            &root_cred,
            &root,
            "loop-control",
            0o660,
            crate::loopdev::LOOP_CONTROL_RDEV,
        ))
        .expect("sync memfs mknod")
    }

    /// Register a `/dev/loopN` loop device node (`0660`, rdev `loop:loopN`, contract §2.16, #79).
    pub fn register_loop(&self, name: &str) -> Result<Entry> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        let rdev = crate::loopdev::loop_rdev(name);
        now_or_never(self.inner.mknod(&root_cred, &root, name, 0o660, &rdev))
            .expect("sync memfs mknod")
    }

    /// Ensure `/dev/loop{idx}` exists; returns `Ok(true)` if newly created, `Ok(false)` if already present.
    pub fn ensure_loop_node(&self, idx: usize) -> Result<bool> {
        if idx >= crate::loopdev::LOOP_COUNT {
            return Err(Errno::ENODEV);
        }
        let name = format!("loop{idx}");
        let root_cred = Cred::root();
        let root = self.inner.root();
        if now_or_never(self.inner.lookup(&root_cred, &root, &name))
            .expect("sync memfs lookup")
            .is_ok()
        {
            return Ok(false);
        }
        self.register_loop(&name)?;
        Ok(true)
    }

    /// Remove `/dev/loop{idx}` from `devtmpfs`; returns `Err(Errno::ENOENT)` if absent.
    pub fn remove_loop_node(&self, idx: usize) -> Result<()> {
        if idx >= crate::loopdev::LOOP_COUNT {
            return Err(Errno::ENODEV);
        }
        let name = format!("loop{idx}");
        let root_cred = Cred::root();
        let root = self.inner.root();
        now_or_never(self.inner.unlink(&root_cred, &root, &name)).expect("sync memfs unlink")
    }

    /// Register `/dev/net` (`0755`, root) and `/dev/net/tun` (`0600`, root, rdev `"net:tun"`,
    /// contract §2.16, #87) strictly locally with zero network calls.
    pub fn register_tun_device(&self) -> Result<()> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        let net_dir = match now_or_never(self.inner.lookup(&root_cred, &root, "net"))
            .expect("sync memfs lookup")
        {
            Ok(entry) => entry,
            Err(Errno::ENOENT) => now_or_never(self.inner.mkdir(&root_cred, &root, "net", 0o755))
                .expect("sync memfs mkdir")?,
            Err(e) => return Err(e),
        };
        if now_or_never(self.inner.lookup(&root_cred, &net_dir.handle, "tun"))
            .expect("sync memfs lookup")
            .is_err()
        {
            now_or_never(self.inner.mknod(
                &root_cred,
                &net_dir.handle,
                "tun",
                0o600,
                abi::overlay::TUN_RDEV,
            ))
            .expect("sync memfs mknod")?;
        }
        Ok(())
    }

    /// Register `/dev/loop-control` (`0660`). `/dev/loopN` nodes are created dynamically on demand
    /// via `LOOP_CTL_GET_FREE` / `LOOP_CTL_ADD` (matching Linux `CONFIG_BLK_DEV_LOOP_MIN_COUNT=0`).
    pub fn register_loop_devices(&self) -> Result<()> {
        let _ = self.register_loop_control();
        Ok(())
    }

    fn ensure_mapper_dir(&self) -> Result<Entry> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        match now_or_never(self.inner.lookup(&root_cred, &root, "mapper")).expect("sync memfs lookup") {
            Ok(entry) => {
                if entry.metadata.file_type != FileType::Dir {
                    return Err(Errno::ENOTDIR);
                }
                Ok(entry)
            }
            Err(Errno::ENOENT) => {
                now_or_never(self.inner.mkdir(&root_cred, &root, "mapper", 0o755))
                    .expect("sync memfs mkdir")
            }
            Err(e) => Err(e),
        }
    }

    /// Register `/dev/mapper` (`0755`, root) and `/dev/mapper/control` (`0644`, root,
    /// rdev `"dm:control"`). Non-root callers may open `O_RDONLY` for non-secret
    /// `DM_DEV_STATUS`/`DM_LIST_DEVICES`, while `DM_DEV_CREATE`/`DM_DEV_REMOVE` enforce
    /// `euid == 0` (`EPERM`) in [`crate::dmcrypt::DmCryptRegistry`].
    pub fn register_dm_devices(&self) -> Result<()> {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mapper_dir = self.ensure_mapper_dir()?;
        if now_or_never(self.inner.lookup(&root_cred, &mapper_dir.handle, "control"))
            .expect("sync memfs lookup")
            .is_err()
        {
            now_or_never(self.inner.mknod(
                &root_cred,
                &mapper_dir.handle,
                "control",
                0o644,
                crate::dmcrypt::DM_CONTROL_RDEV,
            ))
            .expect("sync memfs mknod")?;
        }
        Ok(())
    }

    /// Ensure `/dev/mapper/<name>` exists as a root-owned character device with the exact `rdev`
    /// (`"dm:<name>"`) and RO/RW mode (`0400` RO / `0600` RW).
    ///
    /// If a pre-existing node has the wrong file type or `rdev`, it is replaced. If it is already
    /// the right device node, its ownership and RO/RW mode are enforced.
    /// Returns `Ok(true)` if newly created/replaced, `Ok(false)` if updated in place.
    pub fn ensure_dm_node(&self, name: &str, read_only: bool, data_size: u64) -> Result<bool> {
        if !abi::boot::valid_mapper_name(name) {
            return Err(Errno::EINVAL);
        }
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mapper_dir = self.ensure_mapper_dir()?;
        let rdev = crate::dmcrypt::dm_rdev(name);
        let mode = if read_only { 0o400 } else { 0o600 };

        match now_or_never(self.inner.lookup(&root_cred, &mapper_dir.handle, name))
            .expect("sync memfs lookup")
        {
            Ok(existing) => {
                if existing.metadata.file_type == FileType::CharDevice
                    && existing.metadata.rdev.as_deref() == Some(rdev.as_str())
                {
                    now_or_never(self.inner.setattr(
                        &root_cred,
                        &existing.handle,
                        &SetAttr {
                            uid: Some(0),
                            gid: Some(0),
                            mode: Some(mode),
                            ..SetAttr::default()
                        },
                    ))
                    .expect("sync memfs setattr")?;
                    self.dm_sizes.borrow_mut().insert(rdev, data_size);
                    return Ok(false);
                }
                if existing.metadata.file_type == FileType::Dir {
                    now_or_never(self.inner.rmdir(&root_cred, &mapper_dir.handle, name))
                        .expect("sync memfs rmdir")?;
                } else {
                    now_or_never(self.inner.unlink(&root_cred, &mapper_dir.handle, name))
                        .expect("sync memfs unlink")?;
                }
            }
            Err(Errno::ENOENT) => {}
            Err(e) => return Err(e),
        }

        now_or_never(
            self.inner
                .mknod(&root_cred, &mapper_dir.handle, name, mode, &rdev),
        )
        .expect("sync memfs mknod")?;
        self.dm_sizes.borrow_mut().insert(rdev, data_size);
        Ok(true)
    }

    /// Remove `/dev/mapper/<name>` from `devtmpfs`; returns `Err(Errno::ENOENT)` if absent.
    pub fn remove_dm_node(&self, name: &str) -> Result<()> {
        if !abi::boot::valid_mapper_name(name) {
            return Err(Errno::EINVAL);
        }
        let rdev = crate::dmcrypt::dm_rdev(name);
        self.dm_sizes.borrow_mut().remove(&rdev);
        let root_cred = Cred::root();
        let root = self.inner.root();
        let mapper_dir = now_or_never(self.inner.lookup(&root_cred, &root, "mapper"))
            .expect("sync memfs lookup")?;
        now_or_never(self.inner.unlink(&root_cred, &mapper_dir.handle, name))
            .expect("sync memfs unlink")
    }

    /// Explicitly attach a remote device driver (`archive`, `media`, or `snd`)
    /// after verifying a non-empty remote credential/scope handle.
    pub fn attach_remote(&self, driver: &str, mode: u16, credential_scope: &str) -> Result<()> {
        if !REMOTE_DEVICE_DRIVERS.contains(&driver) {
            return Err(Errno::ENODEV);
        }
        if credential_scope.trim().is_empty() {
            return Err(Errno::EACCES);
        }
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        match driver {
            "archive" | "media" => {
                if now_or_never(self.inner.lookup(&root_cred, &root, driver))
                    .expect("sync memfs lookup")
                    .is_err()
                {
                    now_or_never(
                        self.inner
                            .mknod(&root_cred, &root, driver, mode & 0o777, driver),
                    )
                    .expect("sync memfs mknod")?;
                }
            }
            "snd" => {
                if now_or_never(self.inner.lookup(&root_cred, &root, driver))
                    .expect("sync memfs lookup")
                    .is_err()
                {
                    now_or_never(self.inner.mkdir(&root_cred, &root, driver, mode & 0o777))
                        .expect("sync memfs mkdir")?;
                }
            }
            _ => return Err(Errno::ENODEV),
        }
        self.attached_remotes
            .borrow_mut()
            .insert(driver.to_string(), credential_scope.to_string());
        Ok(())
    }

    /// Seed or update a named remote device node inside an attached `/dev/snd`
    /// directory. Refuses with `ENOTCONN` if the driver has not been explicitly attached.
    pub fn attach_remote_node(
        &self,
        driver: &str,
        name: &str,
        uid: u32,
        gid: u32,
        mode: u16,
    ) -> Result<()> {
        if driver != "snd" {
            return Err(Errno::ENODEV);
        }
        if !self.is_remote_attached(driver) {
            return Err(Errno::ENOTCONN);
        }
        check_component(name)?;
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        let dir = now_or_never(self.inner.lookup(&root_cred, &root, driver))
            .expect("sync memfs lookup")?;
        if now_or_never(self.inner.lookup(&root_cred, &dir.handle, name))
            .expect("sync memfs lookup")
            .is_ok()
        {
            let _ = now_or_never(self.inner.unlink(&root_cred, &dir.handle, name))
                .expect("sync memfs unlink");
        }
        let entry =
            now_or_never(
                self.inner
                    .mknod(&root_cred, &dir.handle, name, mode & 0o777, driver),
            )
            .expect("sync memfs mknod")?;
        let _ = now_or_never(self.inner.setattr(
            &root_cred,
            &entry.handle,
            &SetAttr {
                uid: Some(uid),
                gid: Some(gid),
                mode: Some(mode & 0o777),
                ..SetAttr::default()
            },
        ))
        .expect("sync memfs setattr");
        Ok(())
    }

    /// Detach a remote device driver and remove its device node(s) from `/dev`.
    pub fn detach_remote(&self, driver: &str) -> Result<()> {
        if !REMOTE_DEVICE_DRIVERS.contains(&driver) {
            return Err(Errno::ENODEV);
        }
        self.attached_remotes.borrow_mut().remove(driver);
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root = self.inner.root();
        match driver {
            "archive" | "media" => {
                match now_or_never(self.inner.unlink(&root_cred, &root, driver))
                    .expect("sync memfs unlink")
                {
                    Ok(()) | Err(Errno::ENOENT) => Ok(()),
                    Err(e) => Err(e),
                }
            }
            "snd" => {
                if let Ok(dir) = now_or_never(self.inner.lookup(&root_cred, &root, driver))
                    .expect("sync memfs lookup")
                {
                    if let Ok(entries) = now_or_never(self.inner.read_dir(&root_cred, &dir.handle))
                        .expect("sync memfs readdir")
                    {
                        for child in entries {
                            let _ = now_or_never(self.inner.unlink(
                                &root_cred,
                                &dir.handle,
                                &child.name,
                            ))
                            .expect("sync memfs unlink");
                        }
                    }
                    let _ = now_or_never(self.inner.rmdir(&root_cred, &root, driver))
                        .expect("sync memfs rmdir");
                }
                Ok(())
            }
            _ => Err(Errno::ENODEV),
        }
    }

    pub fn is_remote_attached(&self, driver: &str) -> bool {
        self.attached_remotes.borrow().contains_key(driver)
    }

    pub fn remote_credential_scope(&self, driver: &str) -> Option<String> {
        self.attached_remotes.borrow().get(driver).cloned()
    }
}

impl<D: DeviceBackend> crate::vblk::VblkNodeSync for DevTmpFs<D> {
    fn ensure_vblk_node(&self, name: &str, rdev: &str, mode: u16) -> Result<()> {
        DevTmpFs::ensure_vblk_node(self, name, rdev, mode)
    }

    fn remove_vblk_node(&self, name: &str) -> Result<()> {
        DevTmpFs::remove_vblk_node(self, name)
    }

    fn sync_disk_symlinks(&self, links: &crate::vblk::DiskSymlinks) -> Result<()> {
        DevTmpFs::sync_disk_symlinks(self, links)
    }
}

impl<D: DeviceBackend> Filesystem for DevTmpFs<D> {
    fn id(&self) -> &FsId {
        self.inner.id()
    }
    fn capabilities(&self) -> FsCapabilities {
        profiles::DEVTMPFS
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
        Box::pin(async move {
            let mut entry = self.inner.lookup(cred, dir, name).await?;
            entry.metadata = self.patch_metadata(entry.metadata);
            Ok(entry)
        })
    }
    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            let mut walked = self.inner.walk(cred, dir, names).await?;
            for entry in &mut walked.entries {
                entry.metadata = self.patch_metadata(entry.metadata.clone());
            }
            Ok(walked)
        })
    }
    fn parent<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        self.inner.parent(cred, dir)
    }
    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let meta = self.inner.metadata(cred, handle).await?;
            Ok(self.patch_metadata(meta))
        })
    }
    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        self.inner.setattr(cred, handle, attr)
    }
    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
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
        Box::pin(async move {
            let (mut entry, open) = self.inner.create(cred, dir, name, mode, options).await?;
            if let Some(driver) = entry.metadata.rdev.as_deref() {
                if REMOTE_DEVICE_DRIVERS.contains(&driver) {
                    if !self.is_remote_attached(driver) {
                        let _ = self.inner.release(&open).await;
                        return Err(Errno::ENOTCONN);
                    }
                    let hook = self.remote_open_hook.borrow().clone();
                    if let Some(hook) = hook
                        && let Err(err) = hook(cred, driver)
                    {
                        let _ = self.inner.release(&open).await;
                        return Err(err);
                    }
                }
                if let Err(error) = self.backend.open_device(driver, cred, &open) {
                    let _ = self.inner.release(&open).await;
                    return Err(error);
                }
            }
            entry.metadata = self.patch_metadata(entry.metadata);
            Ok((entry, open))
        })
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
    fn mksock<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, Entry> {
        self.inner.mksock(cred, dir, name, mode)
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
    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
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
        Box::pin(async move {
            let meta = self.inner.metadata(cred, handle).await?;
            if let Some(driver) = meta.rdev.as_deref()
                && REMOTE_DEVICE_DRIVERS.contains(&driver)
            {
                if !self.is_remote_attached(driver) {
                    return Err(Errno::ENOTCONN);
                }
                if let Some(hook) = self.remote_open_hook.borrow().clone() {
                    hook(cred, driver)?;
                }
            }
            let open = self.inner.open(cred, handle, options).await?;
            if let Some(rdev) = meta.rdev.as_deref()
                && let Err(error) = self.backend.open_device(rdev, cred, &open)
            {
                self.inner.release(&open).await?;
                return Err(error);
            }
            Ok(open)
        })
    }
    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let meta = self.inner.open_metadata(open).await?;
            Ok(self.patch_metadata(meta))
        })
    }
    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let meta = self.inner.open_metadata(open).await?;
            if meta.file_type == FileType::CharDevice {
                if !open.access.reads() {
                    return Err(Errno::EBADF);
                }
                if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                    return Err(Errno::EINVAL);
                }
                let rdev = meta.rdev.unwrap_or_default();
                self.backend.poll_device(&rdev, open, false)?;
                return match rdev.as_str() {
                    "null" => Ok(0),
                    "zero" | "full" => {
                        buf.fill(0);
                        Ok(buf.len())
                    }
                    "random" | "urandom" => {
                        self.backend.fill_random(buf)?;
                        Ok(buf.len())
                    }
                    other => {
                        self.backend
                            .read_open_device(other, open, buf, offset)
                            .await
                    }
                };
            }
            self.inner.read_at(open, buf, offset).await
        })
    }
    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            let meta = self.inner.open_metadata(open).await?;
            if meta.file_type == FileType::CharDevice {
                if !open.access.writes() {
                    return Err(Errno::EBADF);
                }
                if let WriteAt::Offset(off) = at
                    && (off > FILE_MAX || buf.len() as u64 > FILE_MAX - off)
                {
                    return Err(Errno::EINVAL);
                }
                let rdev = meta.rdev.unwrap_or_default();
                self.backend.poll_device(&rdev, open, true)?;
                return match rdev.as_str() {
                    "null" | "zero" | "random" | "urandom" => Ok(Written {
                        offset: 0,
                        len: buf.len(),
                    }),
                    "full" => Err(Errno::ENOSPC),
                    other => self.backend.write_open_device(other, open, buf, at).await,
                };
            }
            self.inner.write_at(open, buf, at).await
        })
    }
    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        self.inner.set_len(open, size)
    }
    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let meta = self.inner.open_metadata(open).await?;
            if meta.file_type == FileType::CharDevice {
                if open.access == Access::Path {
                    return Err(Errno::EBADF);
                }
                let rdev = meta.rdev.unwrap_or_default();
                return self.backend.sync_open_device(&rdev, open).await;
            }
            self.inner.sync_all(open).await
        })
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
        self.backend.release_device(open);
        self.inner.release(open)
    }
    fn is_nonseekable_open(&self, open: &OpenRef) -> bool {
        crate::now_or_never(self.inner.open_metadata(open))
            .and_then(std::result::Result::ok)
            .and_then(|m| m.rdev)
            .as_deref()
            == Some(abi::overlay::TUN_RDEV)
    }
    fn acquire_device_mount_guard(
        &self,
        rdev: &str,
        want_writable: bool,
    ) -> Result<Option<Box<dyn std::any::Any>>> {
        self.backend.acquire_device_mount_guard(rdev, want_writable)
    }
}

const PTS_ROOT_INO: u64 = 1;
const PTS_PTMX_INO: u64 = 2;
const PTS_BASE_INO: u64 = 100;

struct PtyEntry {
    meta: Node,
    atime: (u64, u32),
    mtime: (u64, u32),
    ctime: (u64, u32),
}

struct PtsState {
    ptys: BTreeMap<u32, PtyEntry>,
    opens: HashMap<u64, (u64, Access)>,
    next_open: u64,
    ptmx: PtyEntry,
    root_meta: Node,
    created: (u64, u32),
}

/// `/dev/pts` slave PTY registry filesystem (`devpts` fstype).
pub struct DevPtsFs<D = DefaultDeviceBackend> {
    fs_id: FsId,
    generation: u64,
    clock: Clock,
    backend: D,
    state: RefCell<PtsState>,
}

impl DevPtsFs<DefaultDeviceBackend> {
    pub fn with_default_backend(id: FsId, generation: u64, clock: Clock) -> Self {
        Self::new(id, generation, clock, DefaultDeviceBackend)
    }
}

impl<D: DeviceBackend> DevPtsFs<D> {
    pub fn new(id: FsId, generation: u64, clock: Clock, backend: D) -> Self {
        let now = clock();
        let mut root_meta = Node::directory(0, 0, 0o755);
        root_meta.ino = PTS_ROOT_INO;
        let mut ptmx_meta = Node::device(0, 0, 0o666, "ptmx");
        ptmx_meta.ino = PTS_PTMX_INO;
        Self {
            fs_id: id,
            generation,
            clock,
            backend,
            state: RefCell::new(PtsState {
                ptys: BTreeMap::new(),
                opens: HashMap::new(),
                next_open: 1,
                ptmx: PtyEntry {
                    meta: ptmx_meta,
                    atime: now,
                    mtime: now,
                    ctime: now,
                },
                root_meta,
                created: now,
            }),
        }
    }

    pub fn allocate_pty(&self, uid: u32, gid: u32, mode: u16) -> u32 {
        let mut state = self.state.borrow_mut();
        let mut idx = 0u32;
        while state.ptys.contains_key(&idx) {
            idx = idx.saturating_add(1);
        }
        let now = (self.clock)();
        let rdev = format!("pts:{idx}");
        let mut meta = Node::device(uid, gid, mode & 0o7777, &rdev);
        meta.ino = PTS_BASE_INO + u64::from(idx);
        state.ptys.insert(
            idx,
            PtyEntry {
                meta,
                atime: now,
                mtime: now,
                ctime: now,
            },
        );
        idx
    }

    pub fn register_pty(&self, index: u32, uid: u32, gid: u32, mode: u16) {
        let mut state = self.state.borrow_mut();
        let now = (self.clock)();
        let rdev = format!("pts:{index}");
        let mut meta = Node::device(uid, gid, mode & 0o7777, &rdev);
        meta.ino = PTS_BASE_INO + u64::from(index);
        state.ptys.insert(
            index,
            PtyEntry {
                meta,
                atime: now,
                mtime: now,
                ctime: now,
            },
        );
    }

    pub fn close_pty(&self, index: u32) -> bool {
        self.state.borrow_mut().ptys.remove(&index).is_some()
    }

    pub fn active_ptys(&self) -> Vec<u32> {
        self.state.borrow().ptys.keys().copied().collect()
    }

    fn handle(&self, ino: u64) -> Handle {
        Handle {
            fs: self.fs_id.clone(),
            node: NodeId {
                ino,
                generation: self.generation,
            },
            proof: String::new(),
        }
    }

    fn check_handle(&self, state: &PtsState, handle: &Handle) -> Result<u64> {
        if handle.fs != self.fs_id || !handle.proof.is_empty() {
            return Err(Errno::EACCES);
        }
        if handle.node.generation != self.generation {
            return Err(Errno::ESTALE);
        }
        let ino = handle.node.ino;
        if ino == PTS_ROOT_INO || ino == PTS_PTMX_INO {
            return Ok(ino);
        }
        if ino >= PTS_BASE_INO
            && let Ok(idx) = u32::try_from(ino - PTS_BASE_INO)
            && state.ptys.contains_key(&idx)
        {
            return Ok(ino);
        }
        Err(Errno::ESTALE)
    }

    fn metadata_of(state: &PtsState, ino: u64) -> Option<Metadata> {
        if ino == PTS_ROOT_INO {
            return Some(Metadata {
                file_type: FileType::Dir,
                mode: state.root_meta.mode & 0o7777,
                nlink: 2,
                uid: state.root_meta.owner,
                gid: state.root_meta.group,
                size: 4096,
                atime: Timespec::from(state.created),
                mtime: Timespec::from(state.created),
                ctime: Timespec::from(state.created),
                rdev: None,
                acl: false,
            });
        }
        let pty = if ino == PTS_PTMX_INO {
            &state.ptmx
        } else {
            let idx = u32::try_from(ino.checked_sub(PTS_BASE_INO)?).ok()?;
            state.ptys.get(&idx)?
        };
        Some(Metadata {
            file_type: FileType::CharDevice,
            mode: pty.meta.mode & 0o7777,
            nlink: 1,
            uid: pty.meta.owner,
            gid: pty.meta.group,
            size: 0,
            atime: Timespec::from(pty.atime),
            mtime: Timespec::from(pty.mtime),
            ctime: Timespec::from(pty.ctime),
            rdev: pty.meta.rdev.clone(),
            acl: false,
        })
    }

    fn entry(&self, state: &PtsState, ino: u64) -> Result<Entry> {
        let metadata = Self::metadata_of(state, ino).ok_or(Errno::ESTALE)?;
        Ok(Entry {
            handle: self.handle(ino),
            metadata,
        })
    }

    fn lookup_child(state: &PtsState, name: &str) -> Option<u64> {
        if name == "ptmx" {
            return Some(PTS_PTMX_INO);
        }
        let idx: u32 = name.parse().ok()?;
        if idx.to_string() != name {
            return None;
        }
        state
            .ptys
            .contains_key(&idx)
            .then_some(PTS_BASE_INO + u64::from(idx))
    }
}

impl<D: DeviceBackend> Filesystem for DevPtsFs<D> {
    fn id(&self) -> &FsId {
        &self.fs_id
    }
    fn capabilities(&self) -> FsCapabilities {
        profiles::DEVPTS
    }
    fn root(&self) -> Handle {
        self.handle(PTS_ROOT_INO)
    }

    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let state = self.state.borrow();
            let dir_ino = self.check_handle(&state, dir)?;
            check_component(name)?;
            if dir_ino != PTS_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            inode::require(&cred.identity, &state.root_meta, EXEC)?;
            let child_ino = Self::lookup_child(&state, name).ok_or(Errno::ENOENT)?;
            self.entry(&state, child_ino)
        })
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            let state = self.state.borrow();
            let mut cur_ino = self.check_handle(&state, dir)?;
            for name in names {
                check_component(name)?;
            }
            let mut entries = Vec::new();
            for (idx, name) in names.iter().enumerate() {
                if idx > 0 && cur_ino != PTS_ROOT_INO {
                    return Ok(Walked {
                        entries,
                        stop: Some(Stop::NotDirectory(idx - 1)),
                    });
                }
                if cur_ino != PTS_ROOT_INO {
                    return Err(Errno::ENOTDIR);
                }
                inode::require(&cred.identity, &state.root_meta, EXEC)?;
                match Self::lookup_child(&state, name) {
                    Some(child_ino) => {
                        cur_ino = child_ino;
                        entries.push(self.entry(&state, child_ino)?);
                    }
                    None => {
                        return Ok(Walked {
                            entries,
                            stop: Some(Stop::Missing(idx)),
                        });
                    }
                }
            }
            Ok(Walked {
                entries,
                stop: None,
            })
        })
    }

    fn parent<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async move {
            let state = self.state.borrow();
            let ino = self.check_handle(&state, dir)?;
            if ino != PTS_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            Ok(None)
        })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let state = self.state.borrow();
            let ino = self.check_handle(&state, handle)?;
            Self::metadata_of(&state, ino).ok_or(Errno::ESTALE)
        })
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let mut state = self.state.borrow_mut();
            let ino = self.check_handle(&state, handle)?;
            if *attr == SetAttr::default() {
                return Self::metadata_of(&state, ino).ok_or(Errno::ESTALE);
            }
            if attr.size.is_some() {
                return Err(if ino == PTS_ROOT_INO {
                    Errno::EISDIR
                } else {
                    Errno::EINVAL
                });
            }
            let who = &cred.identity;
            let now = (self.clock)();
            if ino == PTS_ROOT_INO {
                let mut meta = state.root_meta.clone();
                if let Some(mode) = attr.mode {
                    inode::chmod(who, &mut meta, mode)?;
                }
                inode::chown(who, &mut meta, attr.uid, attr.gid)?;
                inode::may_set_times(who, &state.root_meta, attr.atime, attr.mtime)?;
                state.root_meta = meta;
                return Self::metadata_of(&state, ino).ok_or(Errno::ESTALE);
            }
            let pty = if ino == PTS_PTMX_INO {
                &mut state.ptmx
            } else {
                let idx = u32::try_from(ino - PTS_BASE_INO).map_err(|_| Errno::ESTALE)?;
                state.ptys.get_mut(&idx).ok_or(Errno::ESTALE)?
            };
            let mut meta = pty.meta.clone();
            if let Some(mode) = attr.mode {
                inode::chmod(who, &mut meta, mode)?;
            }
            inode::chown(who, &mut meta, attr.uid, attr.gid)?;
            inode::may_set_times(who, &pty.meta, attr.atime, attr.mtime)?;
            pty.meta = meta;
            if let Some(at) = inode::time(attr.atime, now) {
                pty.atime = at;
            }
            if let Some(mt) = inode::time(attr.mtime, now) {
                pty.mtime = mt;
            }
            pty.ctime = now;
            Self::metadata_of(&state, ino).ok_or(Errno::ESTALE)
        })
    }

    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let state = self.state.borrow();
            let ino = self.check_handle(&state, dir)?;
            if ino != PTS_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            inode::require(&cred.identity, &state.root_meta, READ)?;
            let mut out = Vec::with_capacity(1 + state.ptys.len());
            out.push(DirEntry {
                name: "ptmx".into(),
                node: NodeId {
                    ino: PTS_PTMX_INO,
                    generation: self.generation,
                },
                file_type: FileType::CharDevice,
            });
            for &idx in state.ptys.keys() {
                out.push(DirEntry {
                    name: idx.to_string(),
                    node: NodeId {
                        ino: PTS_BASE_INO + u64::from(idx),
                        generation: self.generation,
                    },
                    file_type: FileType::CharDevice,
                });
            }
            Ok(out)
        })
    }

    fn read_link<'a>(&'a self, _cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, link)?;
            Err(Errno::EINVAL)
        })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async move {
            let child_entry = {
                let state = self.state.borrow();
                let dir_ino = self.check_handle(&state, dir)?;
                check_component(name)?;
                if dir_ino != PTS_ROOT_INO {
                    return Err(Errno::ENOTDIR);
                }
                inode::require(&cred.identity, &state.root_meta, EXEC)?;
                match Self::lookup_child(&state, name) {
                    Some(ino) => Some(self.entry(&state, ino)?),
                    None => None,
                }
            };
            if let Some(entry) = child_entry {
                if options.is_create_new() {
                    return Err(Errno::EEXIST);
                }
                let open = self.open(cred, &entry.handle, options).await?;
                return Ok((entry, open));
            }
            Err(Errno::EPERM)
        })
    }

    fn mkdir<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, dir)?;
            check_component(name)?;
            Err(Errno::EPERM)
        })
    }

    fn mknod<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
        _rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, dir)?;
            check_component(name)?;
            Err(Errno::EPERM)
        })
    }

    fn symlink<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, dir)?;
            check_component(name)?;
            inode::check_link_target(target)?;
            Err(Errno::EPERM)
        })
    }

    fn link<'a>(
        &'a self,
        _cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, target)?;
            let _ = self.check_handle(&state, dir)?;
            check_component(name)?;
            Err(Errno::EPERM)
        })
    }

    fn unlink<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, dir)?;
            check_component(name)?;
            Err(Errno::EPERM)
        })
    }

    fn rmdir<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, dir)?;
            check_component(name)?;
            Err(Errno::EPERM)
        })
    }

    fn rename<'a>(
        &'a self,
        _cred: &'a Cred,
        from_dir: &'a Handle,
        from: &'a str,
        to_dir: &'a Handle,
        to: &'a str,
        _flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, from_dir)?;
            let _ = self.check_handle(&state, to_dir)?;
            check_component(from)?;
            check_component(to)?;
            Err(Errno::EPERM)
        })
    }

    fn getxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, handle)?;
            let _ = xattr::space(name)?;
            Err(Errno::ENODATA)
        })
    }

    fn setxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        _value: &'a [u8],
        _flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, handle)?;
            let _ = xattr::space(name)?;
            Err(Errno::EOPNOTSUPP)
        })
    }

    fn listxattr<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, handle)?;
            Ok(Vec::new())
        })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let _ = self.check_handle(&state, handle)?;
            let _ = xattr::space(name)?;
            Err(Errno::EOPNOTSUPP)
        })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            let state = self.state.borrow();
            Ok(StatFs {
                block_size: 4096,
                blocks: 0,
                blocks_free: 0,
                files: (2 + state.ptys.len()) as u64,
                files_free: 0,
                name_max: abi::NAME_MAX as u64,
            })
        })
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            let mut state = self.state.borrow_mut();
            let ino = self.check_handle(&state, handle)?;
            let access = options.access()?;
            if access != Access::Path {
                let meta = if ino == PTS_ROOT_INO {
                    &state.root_meta
                } else if ino == PTS_PTMX_INO {
                    &state.ptmx.meta
                } else {
                    let idx = u32::try_from(ino - PTS_BASE_INO).map_err(|_| Errno::ESTALE)?;
                    &state.ptys.get(&idx).ok_or(Errno::ESTALE)?.meta
                };
                let mut mask = access.mask();
                if options.is_truncate() {
                    mask |= os_core::permissions::WRITE;
                }
                inode::may_open(&cred.identity, meta, mask)?;
            }
            let id = state.next_open;
            state.next_open += 1;
            state.opens.insert(id, (ino, access));
            Ok(OpenRef {
                fs: self.fs_id.clone(),
                id,
                node: NodeId {
                    ino,
                    generation: self.generation,
                },
                access,
            })
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let state = self.state.borrow();
            let &(ino, _) = state
                .opens
                .get(&open.id)
                .filter(|&&(i, _)| open.fs == self.fs_id && open.node.ino == i)
                .ok_or(Errno::EBADF)?;
            Self::metadata_of(&state, ino).ok_or(Errno::ESTALE)
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let (ino, access, rdev) = {
                let state = self.state.borrow();
                let &(ino, access) = state
                    .opens
                    .get(&open.id)
                    .filter(|&&(i, _)| open.fs == self.fs_id && open.node.ino == i)
                    .ok_or(Errno::EBADF)?;
                let meta = Self::metadata_of(&state, ino).ok_or(Errno::ESTALE)?;
                (ino, access, meta.rdev)
            };
            if ino == PTS_ROOT_INO {
                return Err(Errno::EISDIR);
            }
            if !access.reads() {
                return Err(Errno::EBADF);
            }
            let rdev = rdev.unwrap_or_default();
            self.backend.read_device(&rdev, buf, offset).await
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            let (ino, access, rdev) = {
                let state = self.state.borrow();
                let &(ino, access) = state
                    .opens
                    .get(&open.id)
                    .filter(|&&(i, _)| open.fs == self.fs_id && open.node.ino == i)
                    .ok_or(Errno::EBADF)?;
                let meta = Self::metadata_of(&state, ino).ok_or(Errno::ESTALE)?;
                (ino, access, meta.rdev)
            };
            if ino == PTS_ROOT_INO {
                return Err(Errno::EBADF);
            }
            if !access.writes() {
                return Err(Errno::EBADF);
            }
            let rdev = rdev.unwrap_or_default();
            self.backend.write_device(&rdev, buf, at).await
        })
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, _size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            if !state
                .opens
                .get(&open.id)
                .is_some_and(|&(i, _)| open.fs == self.fs_id && open.node.ino == i)
            {
                return Err(Errno::EBADF);
            }
            Err(Errno::EINVAL)
        })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let &(_, access) = state
                .opens
                .get(&open.id)
                .filter(|&&(i, _)| open.fs == self.fs_id && open.node.ino == i)
                .ok_or(Errno::EBADF)?;
            if access == Access::Path {
                return Err(Errno::EBADF);
            }
            Err(Errno::EINVAL)
        })
    }

    fn lock<'a>(
        &'a self,
        open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let &(_, access) = state
                .opens
                .get(&open.id)
                .filter(|&&(i, _)| open.fs == self.fs_id && open.node.ino == i)
                .ok_or(Errno::EBADF)?;
            if access == Access::Path {
                return Err(Errno::EBADF);
            }
            Err(Errno::ENOLCK)
        })
    }

    fn try_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.lock(open, family, kind, range)
    }

    fn unlock<'a>(
        &'a self,
        open: &'a OpenRef,
        _family: LockFamily,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let state = self.state.borrow();
            let &(_, access) = state
                .opens
                .get(&open.id)
                .filter(|&&(i, _)| open.fs == self.fs_id && open.node.ino == i)
                .ok_or(Errno::EBADF)?;
            if access == Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn test_lock<'a>(
        &'a self,
        open: &'a OpenRef,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        Box::pin(async move {
            let state = self.state.borrow();
            let &(_, access) = state
                .opens
                .get(&open.id)
                .filter(|&&(i, _)| open.fs == self.fs_id && open.node.ino == i)
                .ok_or(Errno::EBADF)?;
            if access == Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(None)
        })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.borrow_mut();
            if state
                .opens
                .get(&open.id)
                .is_none_or(|&(i, _)| open.fs != self.fs_id || open.node.ino != i)
            {
                return Err(Errno::EBADF);
            }
            state.opens.remove(&open.id);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urandom<D: DeviceBackend>(backend: D) -> Result<[u8; 16]> {
        let dev = DevTmpFs::new(FsId("test".into()), 1, Box::new(|| (0, 0)), backend);
        let cred = Cred::root();
        let entry = now_or_never(dev.lookup(&cred, &dev.root(), "urandom")).unwrap()?;
        let open =
            now_or_never(dev.open(&cred, &entry.handle, OpenOptions::new().read(true))).unwrap()?;
        let mut bytes = [0; 16];
        assert_eq!(
            now_or_never(dev.read_at(&open, &mut bytes, 0)).unwrap()?,
            bytes.len()
        );
        Ok(bytes)
    }

    #[test]
    fn urandom_propagates_entropy_failure() {
        struct Fails;
        impl DeviceBackend for Fails {
            fn fill_random(&self, _: &mut [u8]) -> Result<()> {
                Err(Errno::EIO)
            }
        }
        assert_eq!(urandom(Fails), Err(Errno::EIO));
    }

    #[cfg(unix)]
    #[test]
    fn urandom_uses_system_entropy() {
        struct Inherited;
        impl DeviceBackend for Inherited {}
        assert_ne!(
            urandom(Inherited).unwrap(),
            [
                56, 105, 235, 132, 20, 112, 81, 248, 109, 95, 190, 206, 126, 186, 210, 25
            ]
        );
        assert_ne!(
            urandom(DefaultDeviceBackend).unwrap(),
            [
                33, 162, 190, 74, 159, 246, 176, 44, 137, 137, 20, 35, 71, 3, 23, 148
            ]
        );
    }

    #[test]
    fn boot_seeding_omits_remote_devices_and_attach_requires_credential() {
        let dev = DevTmpFs::new(
            FsId("devtmpfs:test".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            DefaultDeviceBackend,
        );
        let root_cred = Cred::root();
        let root = dev.root();

        // Local boot devices exist.
        for local in [
            "null", "zero", "full", "random", "urandom", "tty", "console", "ptmx", "system", "pts",
            "shm", "fd",
        ] {
            assert!(
                now_or_never(dev.lookup(&root_cred, &root, local))
                    .unwrap()
                    .is_ok(),
                "expected boot device /dev/{local}"
            );
        }
        // Remote drivers are absent at standalone boot.
        for remote in REMOTE_DEVICE_DRIVERS {
            assert_eq!(
                now_or_never(dev.lookup(&root_cred, &root, remote))
                    .unwrap()
                    .unwrap_err(),
                Errno::ENOENT,
                "remote driver /dev/{remote} must not exist at boot"
            );
            assert!(!dev.is_remote_attached(remote));
        }

        // Empty credential scope is refused with EACCES; unknown driver -> ENODEV.
        assert_eq!(dev.attach_remote("archive", 0o666, ""), Err(Errno::EACCES));
        assert_eq!(
            dev.attach_remote("bogus", 0o666, "cred"),
            Err(Errno::ENODEV)
        );
        assert_eq!(
            dev.attach_remote_node("snd", "voice", 1000, 1000, 0o644),
            Err(Errno::ENOTCONN)
        );
        assert_eq!(
            dev.attach_remote("present", 0o755, "scope:ann"),
            Err(Errno::ENODEV)
        );

        // Explicit credentialed attach creates device nodes and detach removes them cleanly.
        dev.attach_remote("archive", 0o666, "scope:ann").unwrap();
        dev.attach_remote("snd", 0o755, "scope:ann").unwrap();
        dev.attach_remote_node("snd", "voice", 1000, 1000, 0o644)
            .unwrap();
        assert!(dev.is_remote_attached("archive"));
        assert!(dev.is_remote_attached("snd"));
        assert!(
            now_or_never(dev.lookup(&root_cred, &root, "archive"))
                .unwrap()
                .is_ok()
        );
        let snd_dir = now_or_never(dev.lookup(&root_cred, &root, "snd"))
            .unwrap()
            .unwrap();
        assert!(
            now_or_never(dev.lookup(&root_cred, &snd_dir.handle, "voice"))
                .unwrap()
                .is_ok()
        );

        dev.detach_remote("archive").unwrap();
        dev.detach_remote("snd").unwrap();
        assert!(!dev.is_remote_attached("archive"));
        assert!(!dev.is_remote_attached("snd"));
        assert_eq!(
            now_or_never(dev.lookup(&root_cred, &root, "archive"))
                .unwrap()
                .unwrap_err(),
            Errno::ENOENT
        );
        assert_eq!(
            now_or_never(dev.lookup(&root_cred, &root, "snd"))
                .unwrap()
                .unwrap_err(),
            Errno::ENOENT
        );
    }

    #[test]
    fn remote_device_open_hook_enforces_per_caller_scope_while_allowing_stat() {
        let dev = DevTmpFs::new(
            FsId("devtmpfs:scope".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            DefaultDeviceBackend,
        );
        dev.set_remote_open_hook(Rc::new(|cred, driver| {
            if cred.token.as_deref() == Some("tok-archive") && driver == "archive" {
                Ok(())
            } else {
                Err(Errno::EACCES)
            }
        }));
        dev.attach_remote("archive", 0o666, "scope:archive")
            .unwrap();
        dev.attach_remote("media", 0o666, "scope:media").unwrap();

        let root = dev.root();
        let denied = Cred {
            identity: os_core::permissions::Identity {
                id: 1000,
                group: 1000,
                groups: std::collections::BTreeSet::from([1000]),
            },
            umask: 0o022,
            token: None,
        };
        let allowed = Cred {
            token: Some("tok-archive".into()),
            ..denied.clone()
        };

        // Lookup/stat succeeds for both callers on attached devices.
        let arch = now_or_never(dev.lookup(&denied, &root, "archive"))
            .unwrap()
            .unwrap();
        let media = now_or_never(dev.lookup(&allowed, &root, "media"))
            .unwrap()
            .unwrap();

        let opts = OpenOptions::from_flags(0).unwrap();
        // Caller without remote token/scope is denied EACCES on open.
        assert_eq!(
            now_or_never(dev.open(&denied, &arch.handle, &opts))
                .unwrap()
                .unwrap_err(),
            Errno::EACCES
        );
        // Caller with archive scope can open /dev/archive but NOT /dev/media.
        assert!(
            now_or_never(dev.open(&allowed, &arch.handle, &opts))
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            now_or_never(dev.open(&allowed, &media.handle, &opts))
                .unwrap()
                .unwrap_err(),
            Errno::EACCES
        );
    }

    #[test]
    fn cloud_ctl_device_is_0600_root_only() {
        let dev = DevTmpFs::new(
            FsId("devtmpfs:cloud-ctl".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            DefaultDeviceBackend,
        );
        let root = dev.root();
        let root_cred = Cred::root();
        let entry = now_or_never(dev.lookup(&root_cred, &root, "cloud-ctl"))
            .unwrap()
            .expect("cloud-ctl seeded");
        let meta = now_or_never(dev.metadata(&root_cred, &entry.handle))
            .unwrap()
            .unwrap();
        assert_eq!(meta.uid, 0);
        assert_eq!(meta.gid, 0);
        assert_eq!(meta.mode & 0o777, 0o600);

        let user_cred = Cred {
            identity: os_core::permissions::Identity {
                id: 1000,
                group: 1000,
                groups: std::collections::BTreeSet::from([1000]),
            },
            umask: 0o022,
            token: None,
        };
        let opts = OpenOptions::from_flags(abi::O_RDWR).unwrap();
        assert_eq!(
            now_or_never(dev.open(&user_cred, &entry.handle, &opts))
                .unwrap()
                .unwrap_err(),
            Errno::EACCES
        );
        assert!(
            now_or_never(dev.open(&root_cred, &entry.handle, &opts))
                .unwrap()
                .is_ok()
        );
    }

    #[test]
    fn boot_ctl_device_is_0644_char_device() {
        let dev = DevTmpFs::new(
            FsId("devtmpfs:boot-ctl".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            DefaultDeviceBackend,
        );
        let root = dev.root();
        let root_cred = Cred::root();
        let entry = now_or_never(dev.lookup(&root_cred, &root, "boot-ctl"))
            .unwrap()
            .expect("boot-ctl seeded");
        let meta = now_or_never(dev.metadata(&root_cred, &entry.handle))
            .unwrap()
            .unwrap();
        assert_eq!(meta.file_type, FileType::CharDevice);
        assert_eq!(meta.rdev.as_deref(), Some("boot-ctl"));
        assert_eq!(meta.uid, 0);
        assert_eq!(meta.gid, 0);
        assert_eq!(meta.mode & 0o777, 0o644);

        let user_cred = Cred {
            identity: os_core::permissions::Identity {
                id: 1000,
                group: 1000,
                groups: std::collections::BTreeSet::from([1000]),
            },
            umask: 0o022,
            token: None,
        };
        let ro_opts = OpenOptions::from_flags(abi::O_RDONLY).unwrap();
        let rw_opts = OpenOptions::from_flags(abi::O_RDWR).unwrap();
        assert!(
            now_or_never(dev.open(&user_cred, &entry.handle, &ro_opts))
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            now_or_never(dev.open(&user_cred, &entry.handle, &rw_opts))
                .unwrap()
                .unwrap_err(),
            Errno::EACCES
        );
        assert!(
            now_or_never(dev.open(&root_cred, &entry.handle, &rw_opts))
                .unwrap()
                .is_ok()
        );
    }

    #[test]
    fn tpm_ctl_device_is_0644_char_device() {
        let dev = DevTmpFs::new(
            FsId("devtmpfs:tpm-ctl".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            DefaultDeviceBackend,
        );
        let root = dev.root();
        let root_cred = Cred::root();
        let entry = now_or_never(dev.lookup(&root_cred, &root, "tpm-ctl"))
            .unwrap()
            .expect("tpm-ctl seeded");
        let meta = now_or_never(dev.metadata(&root_cred, &entry.handle))
            .unwrap()
            .unwrap();
        assert_eq!(meta.file_type, FileType::CharDevice);
        assert_eq!(meta.rdev.as_deref(), Some("tpm-ctl"));
        assert_eq!(meta.uid, 0);
        assert_eq!(meta.gid, 0);
        assert_eq!(meta.mode & 0o777, 0o644);

        let user_cred = Cred {
            identity: os_core::permissions::Identity {
                id: 1000,
                group: 1000,
                groups: std::collections::BTreeSet::from([1000]),
            },
            umask: 0o022,
            token: None,
        };
        let ro_opts = OpenOptions::from_flags(abi::O_RDONLY).unwrap();
        let rw_opts = OpenOptions::from_flags(abi::O_RDWR).unwrap();
        assert!(
            now_or_never(dev.open(&user_cred, &entry.handle, &ro_opts))
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            now_or_never(dev.open(&user_cred, &entry.handle, &rw_opts))
                .unwrap()
                .unwrap_err(),
            Errno::EACCES
        );
        assert!(
            now_or_never(dev.open(&root_cred, &entry.handle, &rw_opts))
                .unwrap()
                .is_ok()
        );
    }
}
