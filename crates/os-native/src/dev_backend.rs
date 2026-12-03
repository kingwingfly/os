//! OS CSPRNG (`libc::getrandom`) and native `/dev` character device backend stack.

use abi::Errno;
use std::rc::Rc;
use std::sync::Arc;
use vfs::devfs::DeviceBackend;
use vfs::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry};
use vfs::guidev::{GuiDeviceBackend, GuiDeviceRegistry};
use vfs::loopdev::{LoopDeviceBackend, LoopRegistry};
use vfs::tundev::{TunDeviceBackend, TunRegistry};
use vfs::vblk::{VblkDeviceBackend, VblkRegistry};
use vfs::{BoxFuture, Cred, OpenRef, WriteAt, Written};

#[cfg(test)]
thread_local! { static FAIL_ENTROPY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

/// Fill `buf` from the Linux kernel CSPRNG (`getrandom(2)`).
pub fn fill_os_random(buf: &mut [u8]) -> Result<(), Errno> {
    #[cfg(test)]
    if FAIL_ENTROPY.get() {
        return Err(Errno::EIO);
    }
    let mut off = 0usize;
    while off < buf.len() {
        let slice = &mut buf[off..];
        let rc = unsafe { libc::getrandom(slice.as_mut_ptr().cast(), slice.len(), 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(crate::errno::io_err_to_abi(&err));
        }
        if rc == 0 {
            return Err(Errno::EIO);
        }
        off += rc as usize;
    }
    Ok(())
}

/// Generate `n_bytes` of OS CSPRNG entropy encoded as lowercase hex (`2 * n_bytes` chars).
pub fn try_random_hex(n_bytes: usize) -> Result<String, Errno> {
    let mut raw = vec![0; n_bytes];
    fill_os_random(&mut raw)?;
    Ok(os_image::hex(&raw))
}

pub fn random_hex(n_bytes: usize) -> String {
    try_random_hex(n_bytes).expect("OS entropy unavailable")
}

pub fn new_uuid_v4() -> String {
    try_new_uuid_v4().expect("OS entropy unavailable")
}

pub fn try_new_uuid_v4() -> Result<String, Errno> {
    let mut b = [0; 16];
    fill_os_random(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = os_image::hex(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Base `DeviceBackend` using Linux `getrandom(2)` for `/dev/urandom` & `/dev/random`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeRandomBackend;

impl DeviceBackend for NativeRandomBackend {
    fn fill_random(&self, buf: &mut [u8]) -> vfs::Result<()> {
        fill_os_random(buf)
    }
}

/// Complete stacked `/dev` backend for `os-native` (ZERO remote devices at boot):
/// `TunDeviceBackend` -> `GuiDeviceBackend` -> `DmCryptDeviceBackend` -> `LoopDeviceBackend` -> `VblkDeviceBackend` -> `NativeRandomBackend`.
type NativeDevStack = TunDeviceBackend<
    GuiDeviceBackend<
        DmCryptDeviceBackend<LoopDeviceBackend<VblkDeviceBackend<NativeRandomBackend>>>,
    >,
>;

pub struct NativeDevBackend {
    stack: NativeDevStack,
    pub registry: Rc<TunRegistry>,
    dm_reg: Arc<DmCryptRegistry>,
}

impl NativeDevBackend {
    pub fn inner(
        &self,
    ) -> &GuiDeviceBackend<
        DmCryptDeviceBackend<LoopDeviceBackend<VblkDeviceBackend<NativeRandomBackend>>>,
    > {
        self.stack.inner()
    }

    pub fn dm_reg(&self) -> &Arc<DmCryptRegistry> {
        &self.dm_reg
    }
}

impl DeviceBackend for NativeDevBackend {
    fn open_device(&self, rdev: &str, cred: &Cred, open: &OpenRef) -> vfs::Result<()> {
        self.stack.open_device(rdev, cred, open)
    }

    fn release_device(&self, open: &OpenRef) {
        self.stack.release_device(open)
    }

    fn poll_device(&self, rdev: &str, open: &OpenRef, writing: bool) -> vfs::Result<Option<usize>> {
        self.stack.poll_device(rdev, open, writing)
    }

    fn fill_random(&self, buf: &mut [u8]) -> vfs::Result<()> {
        self.stack.fill_random(buf)
    }

    fn read_open_device<'a>(
        &'a self,
        rdev: &'a str,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        self.stack.read_open_device(rdev, open, buf, offset)
    }

    fn write_open_device<'a>(
        &'a self,
        rdev: &'a str,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        self.stack.write_open_device(rdev, open, buf, at)
    }

    fn read_device<'a>(
        &'a self,
        rdev: &'a str,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        self.stack.read_device(rdev, buf, offset)
    }

    fn write_device<'a>(
        &'a self,
        rdev: &'a str,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        self.stack.write_device(rdev, buf, at)
    }

    fn sync_open_device<'a>(&'a self, rdev: &'a str, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.stack.sync_open_device(rdev, open)
    }

    fn sync_device<'a>(&'a self, rdev: &'a str) -> BoxFuture<'a, ()> {
        self.stack.sync_device(rdev)
    }

    fn device_stat(&self, rdev: &str) -> Option<(u64, bool)> {
        self.stack.device_stat(rdev)
    }

    fn acquire_device_mount_guard(
        &self,
        rdev: &str,
        want_writable: bool,
    ) -> vfs::Result<Option<Box<dyn std::any::Any>>> {
        self.stack.acquire_device_mount_guard(rdev, want_writable)
    }
}

pub fn build_native_dev_backend(
    loop_reg: LoopRegistry,
    gui_reg: GuiDeviceRegistry,
    tun_reg: Rc<TunRegistry>,
) -> NativeDevBackend {
    let dm_reg = Arc::new(DmCryptRegistry::new());
    let vblk = VblkDeviceBackend::new(NativeRandomBackend);
    let loop_b = LoopDeviceBackend::new(loop_reg, vblk);
    let dm_b = DmCryptDeviceBackend::new(Arc::clone(&dm_reg), loop_b);
    let gui_b = GuiDeviceBackend::new(dm_b, gui_reg);
    let stack = TunDeviceBackend::new(gui_b, Rc::clone(&tun_reg));
    NativeDevBackend {
        stack,
        registry: tun_reg,
        dm_reg,
    }
}

pub fn build_native_dev_backend_with_vblk(
    loop_reg: LoopRegistry,
    gui_reg: GuiDeviceRegistry,
    vblk_reg: Rc<VblkRegistry>,
    tun_reg: Rc<TunRegistry>,
) -> NativeDevBackend {
    build_native_dev_backend_with_vblk_and_dm(
        loop_reg,
        gui_reg,
        vblk_reg,
        tun_reg,
        Arc::new(DmCryptRegistry::new()),
    )
}

pub fn build_native_dev_backend_with_vblk_and_dm(
    loop_reg: LoopRegistry,
    gui_reg: GuiDeviceRegistry,
    vblk_reg: Rc<VblkRegistry>,
    tun_reg: Rc<TunRegistry>,
    dm_reg: Arc<DmCryptRegistry>,
) -> NativeDevBackend {
    let vblk = VblkDeviceBackend::with_registry(NativeRandomBackend, vblk_reg);
    let loop_b = LoopDeviceBackend::new(loop_reg, vblk);
    let dm_b = DmCryptDeviceBackend::new(Arc::clone(&dm_reg), loop_b);
    let gui_b = GuiDeviceBackend::new(dm_b, gui_reg);
    let stack = TunDeviceBackend::new(gui_b, Rc::clone(&tun_reg));
    NativeDevBackend {
        stack,
        registry: tun_reg,
        dm_reg,
    }
}

/// Durably publish a private state file, anchoring temp creation, rename, error cleanup, and
/// parent directory `fsync` to the same pinned parent directory descriptor.
pub(crate) fn atomic_replace(path: &std::path::Path, bytes: &[u8]) -> Result<(), Errno> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let target_name = path.file_name().ok_or(Errno::EINVAL)?;
    if target_name == "." || target_name == ".." {
        return Err(Errno::EINVAL);
    }
    let parent = path.parent().ok_or(Errno::EINVAL)?;
    let parent = if parent.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        parent
    };
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|e| crate::errno::io_err_to_abi(&e))?;
    atomic_replace_in_dir(&dir, target_name, bytes)
}

fn atomic_replace_in_dir(
    dir: &std::fs::File,
    target_name: &std::ffi::OsStr,
    bytes: &[u8],
) -> Result<(), Errno> {
    use std::ffi::CString;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    if target_name.is_empty()
        || target_name == "."
        || target_name == ".."
        || target_name.as_bytes().contains(&b'/')
    {
        return Err(Errno::EINVAL);
    }
    let target_c = CString::new(target_name.as_bytes()).map_err(|_| Errno::EINVAL)?;
    let tmp_c =
        CString::new(format!(".tmp-{}", try_random_hex(16)?)).map_err(|_| Errno::EINVAL)?;
    let dir_fd = dir.as_raw_fd();

    let tmp_fd = unsafe {
        libc::openat(
            dir_fd,
            tmp_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if tmp_fd < 0 {
        return Err(crate::errno::io_err_to_abi(&std::io::Error::last_os_error()));
    }
    let mut file = unsafe { File::from_raw_fd(tmp_fd) };

    let write_res = (|| -> std::io::Result<()> {
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        unsafe {
            libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
        }
        return Err(crate::errno::io_err_to_abi(&err));
    }

    if unsafe { libc::renameat(dir_fd, tmp_c.as_ptr(), dir_fd, target_c.as_ptr()) } < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
        }
        return Err(crate::errno::io_err_to_abi(&err));
    }
    dir.sync_all().map_err(|e| crate::errno::io_err_to_abi(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn entropy_failure_cannot_issue_identifiers_or_replace_state() {
        let dir = std::env::temp_dir().join(new_uuid_v4());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("store");
        std::fs::write(&path, b"original").unwrap();
        FAIL_ENTROPY.set(true);
        let hex = try_random_hex(32);
        let uuid = try_new_uuid_v4();
        let replaced = atomic_replace(&path, b"new");
        FAIL_ENTROPY.set(false);
        assert_eq!(hex, Err(Errno::EIO));
        assert_eq!(uuid, Err(Errno::EIO));
        assert_eq!(replaced, Err(Errno::EIO));
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn random_identifiers_and_private_durable_replacement() {
        assert_ne!(try_random_hex(32).unwrap(), try_random_hex(32).unwrap());
        let uuid = try_new_uuid_v4().unwrap();
        assert_eq!(uuid.as_bytes()[14], b'4');
        assert!(b"89ab".contains(&uuid.as_bytes()[19]));
        let dir = std::env::temp_dir().join(uuid);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("state");
        atomic_replace(&path, b"first").unwrap();
        let old = std::fs::File::open(&path).unwrap();
        atomic_replace(&path, b"second").unwrap();
        assert_eq!(old.metadata().unwrap().len(), 5);
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn atomic_replace_stays_anchored_to_pinned_dirfd_across_parent_rename() {
        use std::ffi::OsStr;
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        let root = std::env::temp_dir().join(new_uuid_v4());
        let orig = root.join("orig");
        let moved = root.join("moved");
        std::fs::create_dir_all(&orig).unwrap();

        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&orig)
            .unwrap();

        // Simulate a concurrent parent directory rename + decoy directory at the old path.
        std::fs::rename(&orig, &moved).unwrap();
        std::fs::create_dir(&orig).unwrap();
        std::fs::write(orig.join("state"), b"decoy").unwrap();

        atomic_replace_in_dir(&dir_fd, OsStr::new("state"), b"pinned-durable").unwrap();

        assert_eq!(std::fs::read(moved.join("state")).unwrap(), b"pinned-durable");
        assert_eq!(
            std::fs::metadata(moved.join("state"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_dir(&moved).unwrap().count(), 1);
        assert_eq!(std::fs::read(orig.join("state")).unwrap(), b"decoy");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_dev_backend_delegates_loop_stat_dm_create_and_busy_detach_guard() {
        use abi::contract::dm_ioctl::DmCreateRequest;
        use base64::Engine;
        use std::cell::Cell;
        use vfs::devfs::DevTmpFs;
        use vfs::guidev::GuiDeviceRegistry;
        use vfs::loopdev::{LoopNodeManager, LoopRegistry};
        use vfs::memfs::MemFs;
        use vfs::tundev::{TunPolicy, TunRegistry};
        use vfs::{Cred, Filesystem, FsId, MountBacking, StartAnchor, Vfs};

        struct DummyGuiSink;
        impl os_gui_proto::GuiHostSink for DummyGuiSink {
            fn display(&self, _cmd: os_gui_proto::DisplayCmd) {}
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let loop_reg = LoopRegistry::new();
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let caller = Rc::new(Cell::new(Some(1u32)));
            let gui_reg = GuiDeviceRegistry::new(
                Rc::new(DummyGuiSink) as Rc<dyn os_gui_proto::GuiHostSink>,
                Rc::clone(&caller),
            );
            let tun_reg = Rc::new(TunRegistry::with_policy(
                Rc::new(vfs::tundev::QueueOnlyTunSink),
                Rc::clone(&caller),
                TunPolicy {
                    allow_root_open: true,
                },
            ));
            let vblk_reg = Rc::new(VblkRegistry::new());
            let backend = build_native_dev_backend_with_vblk_and_dm(
                loop_reg.clone(),
                gui_reg,
                vblk_reg,
                tun_reg,
                Arc::clone(&dm_reg),
            );
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs".into()),
                2,
                Box::new(|| (1_700_000_000, 0)),
                backend,
            ));
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            dev_fs
                .mknod(
                    &root_cred,
                    &dev_fs.root(),
                    "loop-control",
                    0o660,
                    "loop:control",
                )
                .await
                .unwrap();
            loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn LoopNodeManager>);
            dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn vfs::dmcrypt::DmNodeManager>);

            let mem = Rc::new(MemFs::new(
                FsId("tmpfs:root".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| {
                (1_700_000_000, 0)
            })));
            let vfs = Vfs::boot(
                "native-dev-test",
                Rc::new(MountBacking::new(mem as Rc<dyn Filesystem>, vfs::FsType::TmpFs)),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            vfs.mkdirat(1, StartAnchor::Root, "/dev", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(
                    Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                    vfs::FsType::DevTmpFs,
                )),
                None,
                "devtmpfs",
                "/dev",
                vfs::MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            // Create a 2 MiB backing image file in `/` and attach it via `/dev/loop0`.
            let total_size: usize = 2 * 1024 * 1024;
            let img = vec![0u8; total_size];
            let fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/luks.img",
                    abi::O_CREAT | abi::O_RDWR,
                    0o600,
                )
                .await
                .unwrap();
            let mut off = 0usize;
            while off < img.len() {
                let n = vfs.pwrite(1, fd, &img[off..], off as u64).await.unwrap();
                off += n;
            }
            let _ = vfs.close(1, fd).await;

            // Attach read-only first to verify `device_stat` reports exact size AND strips write bits.
            let loop_idx = loop_reg.get_free(&root_cred).unwrap() as usize;
            assert_eq!(loop_idx, 0);
            let fd_ro = vfs
                .openat(1, StartAnchor::Root, "/luks.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            loop_reg.set_fd(&vfs, 1, loop_idx, fd_ro).await.unwrap();
            let _ = vfs.close(1, fd_ro).await;
            let st_ro = vfs
                .statat(1, StartAnchor::Root, "/dev/loop0", false)
                .await
                .unwrap();
            assert_eq!(st_ro.size, total_size as u64);
            assert_eq!(st_ro.mode & 0o222, 0, "RO loop0 must strip write mode bits");
            loop_reg.clr_fd(&root_cred, loop_idx).await.unwrap();

            // Re-attach read-write and verify full capacity + write bits + DM_DEV_CREATE over /dev/loop0.
            let fd_rw = vfs
                .openat(1, StartAnchor::Root, "/luks.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            loop_reg.set_fd(&vfs, 1, loop_idx, fd_rw).await.unwrap();
            let _ = vfs.close(1, fd_rw).await;
            let st_rw = vfs
                .statat(1, StartAnchor::Root, "/dev/loop0", false)
                .await
                .unwrap();
            assert_eq!(st_rw.size, total_size as u64);
            assert_ne!(st_rw.mode & 0o200, 0, "RW loop0 must expose write mode bit");

            // Open `/dev/loop0` and create a dm-crypt mapping over it (requires live `device_stat` > 0
            // and pins the loop backing via `acquire_device_mount_guard`).
            let loop_fd = vfs
                .openat(1, StartAnchor::Root, "/dev/loop0", abi::O_RDWR, 0)
                .await
                .unwrap();
            let loop_file = vfs.process_fds(1).unwrap().borrow().get(loop_fd).unwrap();
            let _ = vfs.close(1, loop_fd).await;

            let req = DmCreateRequest {
                name: "vault0".into(),
                backing_fd: 0,
                backing_path: "/dev/loop0".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "pbkdf2".into(),
                sector_size: 512,
                data_offset: 1024 * 1024,
                data_size: 0,
                iv_tweak: 0,
                read_only: false,
                uuid: "11111111-2222-4333-8444-555555555555".into(),
                label: "vault0".into(),
                volume_key_b64: base64::engine::general_purpose::STANDARD.encode([0x5au8; 64]),
            };
            let dm_status = dm_reg
                .create_mapping_from_request(&root_cred, loop_file, req)
                .await
                .unwrap();
            assert_eq!(dm_status.data_size, 1024 * 1024);
            let dm_st = vfs
                .statat(1, StartAnchor::Root, "/dev/mapper/vault0", false)
                .await
                .unwrap();
            assert_eq!(dm_st.size, dm_status.data_size);

            // Detaching `/dev/loop0` (`LOOP_CLR_FD`) while mapped by `dm-crypt` MUST fail `EBUSY`!
            assert_eq!(
                loop_reg.clr_fd(&root_cred, loop_idx).await,
                Err(Errno::EBUSY)
            );

            // Removing the dm-crypt mapping releases the backing guard so `LOOP_CLR_FD` succeeds.
            dm_reg.remove_mapping(&root_cred, "vault0").await.unwrap();
            loop_reg.clr_fd(&root_cred, loop_idx).await.unwrap();
        });
    }
}
