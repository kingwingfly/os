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

/// Durably publish a private state file, including its parent directory entry.
pub(crate) fn atomic_replace(path: &std::path::Path, bytes: &[u8]) -> Result<(), Errno> {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path.parent().ok_or(Errno::EINVAL)?;
    let parent = if parent.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        parent
    };
    let dir = File::open(parent).map_err(|e| crate::errno::io_err_to_abi(&e))?;
    let temp = parent.join(format!(".tmp-{}", try_random_hex(16)?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)
        .map_err(|e| crate::errno::io_err_to_abi(&e))?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temp, path));
    if let Err(err) = result {
        let _ = fs::remove_file(&temp);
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
}
