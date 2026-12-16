//! `os-strap` & `genfstab` — Linux-style explicit sysroot bootstrapper and fstab generator (`#128`).
//!
//! Mirrors Arch Linux's `pacstrap` + `genfstab` workflow for an immutable `/usr` DDI OS:
//! - A freshly formatted local `os-cowfs` volume/subvolume or Cloud sysroot is a plain data disk
//!   until explicitly bootstrapped with an OS layout (`/etc/*`, `/bin -> usr/bin`, `/etc/fstab`
//!   declaring `/boot` ESP + immutable `/usr` DDI) or a native `/usr/bin/init`.
//! - `os-strap <target-dir> ...` initializes `<target-dir>` cleanly and non-destructively (unless
//!   `--force`), and can optionally write a BLS Type #1 entry into `/boot/loader/entries/`.
//! - `genfstab [-U] <target-dir>` inspects `/proc/self/mountinfo` for mounts rooted at
//!   `<target-dir>` and emits standard 6-column `fstab(5)` lines.

use abi::boot::{
    BOOT_DEFAULT_INITRD_PATH, BOOT_DEFAULT_KERNEL_PATH, BlsEntry, BlsEntrySource, ESP_VOLUME_ID,
    FstabEntry, OS_USR_IMAGE_CURRENT, RootTarget, default_crypttab, format_bls_entry, format_fstab,
    format_loader_conf, format_qualified_bls_id, parse_loader_conf, parse_root_target_from_cmdline,
    valid_bls_entry_id,
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{fs, io};

const OS_STRAP_USAGE: &str = "\
Usage:
  os-strap <TARGET_DIR> [OPTIONS]

Initialize a mounted local volume/subvolume or Cloud sysroot as a bootable OS root.

Options:
  --root <SPEC>          Root spec for /etc/fstab and optional BLS entry
                         (e.g. cowfs:UUID=..., cloudfs:sr:org:ns:slug, cowfs:sr:org:ns:slug)
  --fstype <TYPE>        Root filesystem type in /etc/fstab (auto-detected from --root; default cowfs)
  --subvol <NAME>        Subvolume name for cowfs root (default: @)
  --usr <SPEC|none>      Immutable /usr DDI selector (default: current; 'none' omits /usr fstab entry)
  --hostname <NAME>      Hostname written to /etc/hostname (default: os)
  --user <NAME>          Initial local user in /etc/passwd & wheel (default: user)
  --boot-entry <ID>      Also create /boot/loader/entries/<ID> (e.g. os-alt.conf)
  --title <TITLE>        BLS title for --boot-entry
  --set-default          Set --boot-entry as default in /boot/loader/loader.conf
  --esp-path <PATH>      ESP mountpoint for --boot-entry (default: /boot)
  --ro                   Mark root as read-only in /etc/fstab & BLS options
  --force                Overwrite existing /etc/fstab and /etc/os-release
  --verify-bootable      Verify installed /etc/fstab /usr DDI or native /usr/bin/init before succeeding
  -h, --help             Show this help";

const GENFSTAB_USAGE: &str = "\
Usage:
  genfstab [-U] [-f <MOUNTINFO>] <TARGET_DIR>

Generate Linux /etc/fstab entries from active mounts rooted under <TARGET_DIR>.

Options:
  -U                     Prefer UUID=<id> specs for cowfs volumes when available
  -f <MOUNTINFO>         Alternate mountinfo source (default: /proc/self/mountinfo)
  -h, --help             Show this help";

#[derive(Clone, Debug)]
pub struct StrapOptions {
    pub target_dir: PathBuf,
    pub root_spec: Option<String>,
    pub fstype: Option<String>,
    pub subvol: String,
    pub usr_spec: Option<String>,
    pub hostname: String,
    pub user: String,
    pub boot_entry: Option<String>,
    pub title: Option<String>,
    pub set_default: bool,
    pub esp_path: PathBuf,
    pub read_only: bool,
    pub force: bool,
    pub verify_bootable: bool,
}

impl Default for StrapOptions {
    fn default() -> Self {
        Self {
            target_dir: PathBuf::new(),
            root_spec: None,
            fstype: None,
            subvol: "@".into(),
            usr_spec: Some(OS_USR_IMAGE_CURRENT.into()),
            hostname: "os".into(),
            user: "user".into(),
            boot_entry: None,
            title: None,
            set_default: false,
            esp_path: PathBuf::from("/boot"),
            read_only: false,
            force: false,
            verify_bootable: false,
        }
    }
}

fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(super) fn validate_usr_spec(usr: &str) -> Result<(), String> {
    let valid = if let Some(digest) = usr.strip_prefix("sha256:") {
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        !usr.eq_ignore_ascii_case("none")
            && valid_token(usr.strip_prefix("release:").unwrap_or(usr))
    };
    if valid {
        Ok(())
    } else {
        Err("invalid /usr image spec".into())
    }
}

impl StrapOptions {
    fn validate(&self) -> Result<Option<String>, String> {
        let user = self.user.as_str();
        if user.is_empty()
            || user.len() > 32
            || !user.as_bytes()[0].is_ascii_lowercase()
            || !user
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
            || matches!(
                user,
                "root" | "nobody" | "exportd" | "wheel" | "users" | "nogroup" | "guest"
            )
            || user.starts_with("guest-")
        {
            return Err("invalid or reserved local username".into());
        }
        if self.hostname.len() > 253
            || !self.hostname.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid hostname".into());
        }
        if self.subvol != "@" && !valid_token(self.subvol.strip_prefix('@').unwrap_or(&self.subvol))
        {
            return Err("invalid subvolume name".into());
        }
        if let Some(root) = &self.root_spec {
            if root
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b".-_=:".contains(&b)))
            {
                return Err("invalid root spec".into());
            }
            abi::boot::parse_root_target_from_cmdline(&format!("root={root}"))?;
            if let Some(uuid) = root
                .strip_prefix("cowfs:UUID=")
                .or_else(|| root.strip_prefix("UUID="))
                && !valid_token(uuid)
            {
                return Err("invalid root UUID".into());
            }
        }
        if let Some(usr) = &self.usr_spec {
            validate_usr_spec(usr)?;
        }
        if self.fstype.as_deref().is_some_and(|s| !valid_token(s)) {
            return Err("invalid filesystem type".into());
        }
        if self
            .title
            .as_deref()
            .is_some_and(|s| s.chars().any(char::is_control))
        {
            return Err("invalid BLS title".into());
        }
        self.boot_entry
            .as_ref()
            .map(|name| {
                let id = if name.ends_with(".conf") {
                    name.clone()
                } else {
                    format!("{name}.conf")
                };
                if !valid_bls_entry_id(&id) {
                    return Err(format!("invalid BLS entry id '{id}'"));
                }
                if self.root_spec.is_none() {
                    return Err("--boot-entry requires --root <SPEC>".into());
                }
                Ok(id)
            })
            .transpose()
    }
}

// All operations below the selected root and ESP use single names relative to pinned
// directories. Even a concurrent rename cannot redirect the next operation through a symlink.
#[derive(Clone, Copy)]
enum Open {
    Directory,
    Regular,
    Create(u16),
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
mod anchored {
    use super::*;
    use std::ffi::{CString, c_char, c_int};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{PermissionsExt, fchown};

    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    type NativeMode = u16;
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly"
    )))]
    type NativeMode = u32;

    unsafe extern "C" {
        #[cfg(test)]
        fn geteuid() -> u32;
        fn openat(fd: c_int, name: *const c_char, flags: c_int, ...) -> c_int;
        fn mkdirat(fd: c_int, name: *const c_char, mode: NativeMode) -> c_int;
        fn symlinkat(target: *const c_char, fd: c_int, name: *const c_char) -> c_int;
        fn readlinkat(fd: c_int, name: *const c_char, buf: *mut u8, len: usize) -> isize;
        fn renameat(fd: c_int, old: *const c_char, dest: c_int, new: *const c_char) -> c_int;
        fn linkat(
            fd: c_int,
            old: *const c_char,
            dest: c_int,
            new: *const c_char,
            flags: c_int,
        ) -> c_int;
        fn unlinkat(fd: c_int, name: *const c_char, flags: c_int) -> c_int;
    }
    fn result(rc: c_int) -> io::Result<c_int> {
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    }
    fn name(s: &OsStr) -> io::Result<CString> {
        Ok(CString::new(s.as_encoded_bytes())?)
    }

    pub(super) struct Node(fs::File);
    impl Node {
        pub(super) fn anchor(absolute: bool) -> io::Result<Self> {
            fs::File::open(if absolute { "/" } else { "." }).map(Self)
        }
        pub(super) fn open(&self, child: &OsStr, how: Open) -> io::Result<Self> {
            // The guest's Linux flags cannot be passed to native openat on every architecture.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let (nofollow, nonblock, create, excl, cloexec) = if cfg!(any(
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
            )) {
                (0x8000, 0x800, 0x40, 0x80, 0x80000)
            } else if cfg!(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "mips32r6",
                target_arch = "mips64r6"
            )) {
                (0x20000, 0x80, 0x100, 0x400, 0x80000)
            } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
                (0x20000, 0x4000, 0x200, 0x800, 0x400000)
            } else {
                (0x20000, 0x800, 0x40, 0x80, 0x80000)
            };
            #[cfg(target_vendor = "apple")]
            let (nofollow, nonblock, create, excl, cloexec) = (0x100, 4, 0x200, 0x800, 0x01000000);
            #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
            let (nofollow, nonblock, create, excl, cloexec) = (0x100, 4, 0x200, 0x800, 0);
            let (flags, mode) = match how {
                Open::Create(mode) => (1 | create | excl, mode),
                _ => (0, 0),
            };
            let child = name(child)?;
            // SAFETY: live directory and C string; mode is promoted for variadic openat.
            let fd = result(unsafe {
                openat(
                    self.0.as_raw_fd(),
                    child.as_ptr(),
                    flags | nofollow | nonblock | cloexec,
                    u32::from(mode),
                )
            })?;
            // SAFETY: openat returned a new owned file descriptor.
            let file = unsafe { fs::File::from_raw_fd(fd) };
            let ty = file.metadata()?.file_type();
            let expected = match how {
                Open::Directory => ty.is_dir(),
                Open::Regular | Open::Create(_) => ty.is_file(),
            };
            if !expected {
                return Err(io::Error::other("unexpected sysroot entry type"));
            }
            Ok(Self(file))
        }
        pub(super) fn mkdir(&self, child: &str, mode: u16) -> io::Result<()> {
            let child = name(child.as_ref())?;
            // SAFETY: fd and C string remain live for mkdirat.
            result(unsafe { mkdirat(self.0.as_raw_fd(), child.as_ptr(), NativeMode::from(mode)) })
                .map(|_| ())
        }
        pub(super) fn chmod(&self, mode: u16) -> io::Result<()> {
            self.0
                .set_permissions(fs::Permissions::from_mode(u32::from(mode)))
        }
        pub(super) fn chown_home(&self) -> io::Result<()> {
            let result = fchown(&self.0, Some(1000), Some(1000));
            // Native unit tests construct guest trees without CAP_CHOWN (or inside a single-UID
            // user namespace where uid 1000 is unmapped and Linux returns EINVAL).
            #[cfg(test)]
            if result.as_ref().is_err_and(|e| {
                matches!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
                )
            })
                // SAFETY: geteuid takes no arguments and cannot fail.
                && unsafe { geteuid() } != 0
            {
                return Ok(());
            }
            result
        }
        pub(super) fn symlink(&self, child: &str, target: &str) -> io::Result<()> {
            let (child, target) = (name(child.as_ref())?, name(target.as_ref())?);
            let fd = self.0.as_raw_fd();
            // SAFETY: both C strings and the directory fd are live.
            let created = result(unsafe { symlinkat(target.as_ptr(), fd, child.as_ptr()) });
            if created
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
            {
                let mut buf = vec![0; target.as_bytes().len() + 1];
                // SAFETY: readlinkat writes at most buf.len() bytes.
                let n = unsafe { readlinkat(fd, child.as_ptr(), buf.as_mut_ptr(), buf.len()) };
                if n >= 0 && &buf[..n as usize] == target.as_bytes() {
                    return Ok(());
                }
            }
            created.map(|_| ())
        }
        pub(super) fn publish(&self, tmp: &str, dst: &str, replace: bool) -> io::Result<()> {
            let (src, dst) = (name(tmp.as_ref())?, name(dst.as_ref())?);
            let fd = self.0.as_raw_fd();
            // SAFETY: both names are relative to the same live directory.
            if replace {
                result(unsafe { renameat(fd, src.as_ptr(), fd, dst.as_ptr()) })?;
            } else {
                result(unsafe { linkat(fd, src.as_ptr(), fd, dst.as_ptr(), 0) })?;
                self.unlink(tmp)?;
            }
            Ok(())
        }
        pub(super) fn unlink(&self, child: &str) -> io::Result<()> {
            let child = name(child.as_ref())?;
            // SAFETY: child is a live C string relative to this descriptor.
            result(unsafe { unlinkat(self.0.as_raw_fd(), child.as_ptr(), 0) }).map(|_| ())
        }
        pub(super) fn write(mut self, content: &[u8]) -> io::Result<()> {
            self.0.write_all(content)?;
            self.0.sync_all()
        }
        pub(super) fn read(&self, limit: usize) -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            (&self.0).take(limit as u64).read_to_end(&mut bytes)?;
            Ok(bytes)
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
mod anchored {
    use super::*;
    use abi::{Call, Errno};

    fn call(call: Call) -> io::Result<serde_json::Value> {
        os_posix::batch(&[call])?
            .results
            .remove(0)
            .into_result()
            .map_err(|e| {
                let kind = match e.errno {
                    Errno::ENOENT => io::ErrorKind::NotFound,
                    Errno::EEXIST => io::ErrorKind::AlreadyExists,
                    _ => io::ErrorKind::Other,
                };
                io::Error::new(kind, os_posix::OsCallError(e))
            })
    }

    pub(super) struct Node(u32);
    impl Drop for Node {
        fn drop(&mut self) {
            let _ = call(Call::Close { fd: self.0.into() });
        }
    }
    impl Node {
        fn open_at(fd: u32, path: &OsStr, how: Open) -> io::Result<Self> {
            let path = path
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 path"))?;
            let (flags, mode) = match how {
                Open::Directory => (abi::O_DIRECTORY, 0),
                Open::Regular => {
                    if !os_posix::statat(Some(fd), Path::new(path), false)?.is_file() {
                        return Err(io::Error::other("expected a regular sysroot file"));
                    }
                    (abi::O_RDONLY, 0)
                }
                Open::Create(mode) => (abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL, mode),
            };
            let opened: abi::Opened = serde_json::from_value(call(Call::OpenAt {
                dirfd: fd.into(),
                path: path.into(),
                flags: flags | abi::O_NOFOLLOW,
                mode,
            })?)?;
            Ok(Self(opened.fd))
        }
        pub(super) fn anchor(absolute: bool) -> io::Result<Self> {
            let fd = if absolute {
                abi::OS_FD_ROOT
            } else {
                abi::OS_FD_CWD
            };
            Self::open_at(fd as u32, ".".as_ref(), Open::Directory)
        }
        pub(super) fn open(&self, name: &OsStr, how: Open) -> io::Result<Self> {
            Self::open_at(self.0, name, how)
        }
        pub(super) fn mkdir(&self, name: &str, mode: u16) -> io::Result<()> {
            os_posix::mkdirat(Some(self.0), Path::new(name), mode.into())
        }
        pub(super) fn chmod(&self, mode: u16) -> io::Result<()> {
            os_posix::fchmod(self.0, mode.into())
        }
        pub(super) fn chown_home(&self) -> io::Result<()> {
            // Chown has no dirfd operand. Pin cwd for this call and restore it even on error.
            let saved = Self::anchor(false)?;
            call(Call::Fchdir { fd: self.0.into() })?;
            let owned = call(Call::Chown {
                path: "/proc/self/cwd/.".into(),
                uid: Some(1000),
                gid: Some(1000),
                nofollow: true,
            });
            call(Call::Fchdir { fd: saved.0.into() })?;
            owned.map(|_| ())
        }
        pub(super) fn symlink(&self, name: &str, target: &str) -> io::Result<()> {
            let (name, target) = (Path::new(name), Path::new(target));
            match os_posix::symlinkat(target, Some(self.0), name) {
                Err(e)
                    if e.kind() == io::ErrorKind::AlreadyExists
                        && os_posix::readlinkat(Some(self.0), name)? == target =>
                {
                    Ok(())
                }
                result => result,
            }
        }
        pub(super) fn publish(&self, tmp: &str, dst: &str, replace: bool) -> io::Result<()> {
            os_posix::renameat(
                Some(self.0),
                Path::new(tmp),
                Some(self.0),
                Path::new(dst),
                !replace,
            )
        }
        pub(super) fn unlink(&self, name: &str) -> io::Result<()> {
            os_posix::unlinkat(Some(self.0), Path::new(name), false)
        }
        pub(super) fn write(self, content: &[u8]) -> io::Result<()> {
            for (i, chunk) in content.chunks(abi::INLINE_MAX as usize).enumerate() {
                let res = call(Call::Pwrite {
                    fd: self.0.into(),
                    index: i as u64,
                    data: chunk.to_vec().into(),
                })?;
                if res["written"].as_u64() != Some(chunk.len() as u64) {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short sysroot write",
                    ));
                }
            }
            let fd = self.0;
            std::mem::forget(self);
            call(Call::Close { fd: fd.into() }).map(|_| ())
        }
        pub(super) fn read(&self, limit: usize) -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            while bytes.len() < limit {
                let data: abi::Data = serde_json::from_value(call(Call::Pread {
                    fd: Some(self.0.into()),
                    path: None,
                    offset: bytes.len() as u64,
                    count: ((limit - bytes.len()) as u64).min(abi::INLINE_MAX),
                })?)?;
                if data.data.is_empty() {
                    break;
                }
                bytes.extend_from_slice(&data.data);
            }
            Ok(bytes)
        }
    }
}

use anchored::Node;

fn open_root(path: &Path) -> io::Result<Node> {
    use std::path::Component;
    if path.as_os_str().is_empty() {
        return Err(io::Error::other("missing root path"));
    }
    let mut dir = Node::anchor(path.is_absolute())?;
    for component in path.components() {
        match component {
            Component::Normal(name) => dir = dir.open(name, Open::Directory)?,
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => dir = dir.open("..".as_ref(), Open::Directory)?,
            Component::Prefix(_) => return Err(io::Error::other("unsupported root path")),
        }
    }
    Ok(dir)
}

fn ensure_dir(parent: &Node, name: &str, mode: u16) -> io::Result<Node> {
    match parent.mkdir(name, mode) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        result => result?,
    }
    let dir = parent.open(name.as_ref(), Open::Directory)?;
    dir.chmod(mode)?;
    Ok(dir)
}

fn write_if_needed(
    dir: &Node,
    name: &str,
    content: &str,
    mode: u16,
    force: bool,
) -> io::Result<()> {
    match dir.open(name.as_ref(), Open::Regular) {
        Ok(_) if !force => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Publish a fresh inode so a forced overwrite cannot modify an external hard link.
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let (tmp, file) = loop {
        let tmp = format!(".os-strap-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        match dir.open(tmp.as_ref(), Open::Create(mode)) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.chmod(mode)?;
        file.write(content.as_bytes())?;
        match dir.publish(&tmp, name, force) {
            Err(e) if !force && e.kind() == io::ErrorKind::AlreadyExists => {
                dir.open(name.as_ref(), Open::Regular)?;
                dir.unlink(&tmp)
            }
            result => result,
        }
    })();
    if result.is_err() {
        let _ = dir.unlink(&tmp);
    }
    result
}

fn read_config(dir: &Node, name: &str) -> io::Result<String> {
    let limit = 256 * 1024;
    let bytes = dir.open(name.as_ref(), Open::Regular)?.read(limit + 1)?;
    if bytes.len() > limit {
        return Err(io::Error::other("boot configuration is too large"));
    }
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

struct RootFstabSpec {
    spec: String,
    vfstype: String,
    uses_subvol: bool,
    is_net: bool,
    parsed: Option<RootTarget>,
}

fn format_sr_fstab_spec(org_slug: &str, namespace_slug: &str, slug: &str) -> String {
    if org_slug == "default" && namespace_slug == "default" && slug == "default" {
        "default".to_string()
    } else {
        format!("sr:{org_slug}:{namespace_slug}:{slug}")
    }
}

fn infer_fstype_and_fstab_spec(opts: &StrapOptions) -> RootFstabSpec {
    let raw = opts.root_spec.as_deref().unwrap_or("cowfs:UUID=auto");
    let parsed = parse_root_target_from_cmdline(&format!("root={raw}")).ok();
    match &parsed {
        Some(RootTarget::Ephemeral) => {
            let vfstype = opts.fstype.clone().unwrap_or_else(|| "tmpfs".into());
            RootFstabSpec {
                spec: "tmpfs".into(),
                uses_subvol: vfstype == "cowfs",
                is_net: false,
                vfstype,
                parsed,
            }
        }
        Some(RootTarget::CowfsLocal { volume_uuid, .. }) => {
            let vfstype = opts.fstype.clone().unwrap_or_else(|| "cowfs".into());
            let uuid = volume_uuid.as_deref().unwrap_or("auto");
            RootFstabSpec {
                spec: format!("UUID={uuid}"),
                uses_subvol: vfstype == "cowfs",
                is_net: vfstype == "cloudfs",
                vfstype,
                parsed,
            }
        }
        Some(RootTarget::CloudFs {
            org_slug,
            namespace_slug,
            slug,
            ..
        }) => {
            let vfstype = opts.fstype.clone().unwrap_or_else(|| "cloudfs".into());
            RootFstabSpec {
                spec: format_sr_fstab_spec(org_slug, namespace_slug, slug),
                uses_subvol: vfstype == "cowfs",
                is_net: true,
                vfstype,
                parsed,
            }
        }
        Some(
            RootTarget::RemoteCowfs {
                org_slug,
                namespace_slug,
                slug,
                ..
            }
            | RootTarget::Oci {
                org_slug,
                namespace_slug,
                slug,
                ..
            },
        ) => {
            let vfstype = opts.fstype.clone().unwrap_or_else(|| "cowfs".into());
            RootFstabSpec {
                spec: format_sr_fstab_spec(org_slug, namespace_slug, slug),
                uses_subvol: vfstype == "cowfs",
                is_net: true,
                vfstype,
                parsed,
            }
        }
        None => {
            let vfstype = opts.fstype.clone().unwrap_or_else(|| "cowfs".into());
            let is_net = vfstype == "cloudfs";
            RootFstabSpec {
                spec: raw.to_string(),
                uses_subvol: vfstype == "cowfs",
                is_net,
                vfstype,
                parsed: None,
            }
        }
    }
}

/// Core reusable `os-strap` routine (also called by `sysrootctl bootstrap`).
pub fn bootstrap_sysroot(opts: &StrapOptions) -> Result<Vec<String>, String> {
    bootstrap_layout(opts, opts.validate()?, opts.verify_bootable)
        .map_err(|e| format!("bootstrap {}: {e}", opts.target_dir.display()))
}

pub(super) fn bootstrap_bootable_sysroot(opts: &StrapOptions) -> Result<Vec<String>, String> {
    bootstrap_layout(opts, opts.validate()?, true)
        .map_err(|e| format!("bootstrap {}: {e}", opts.target_dir.display()))
}

fn bootstrap_layout(
    opts: &StrapOptions,
    boot_entry: Option<String>,
    verify_bootable: bool,
) -> io::Result<Vec<String>> {
    let root = open_root(&opts.target_dir)?;
    let mut summary = Vec::new();

    // 1. Standard Linux FHS directory hierarchy.
    for (rel, mode) in [
        ("etc", 0o755),
        ("etc/cryptsetup-keys.d", 0o700),
        ("boot", 0o755),
        ("usr", 0o755),
        ("proc", 0o555),
        ("sys", 0o555),
        ("dev", 0o755),
        ("run", 0o755),
        ("tmp", 0o1777),
        ("var", 0o755),
        ("var/lib", 0o755),
        ("var/log", 0o755),
        ("var/tmp", 0o1777),
        ("srv", 0o755),
        ("home", 0o755),
        ("root", 0o700),
        ("mnt", 0o755),
        ("mnt/local", 0o755),
        ("mnt/shared", 0o755),
        ("mnt/public", 0o755),
        ("mnt/sysroots", 0o755),
        ("opt", 0o755),
        ("opt/private", 0o755),
    ] {
        if let Some((parent, name)) = rel.split_once('/') {
            let parent = root.open(parent.as_ref(), Open::Directory)?;
            ensure_dir(&parent, name, mode)?;
        } else {
            ensure_dir(&root, rel, mode)?;
        }
    }

    // 2. Usr-merge compatibility symlinks.
    for (name, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
    ] {
        root.symlink(name, target)?;
    }

    // 3. Base `/etc` files (accounts, sudoers, os-release, hostname, fuse.conf, crypttab).
    let etc = root.open("etc".as_ref(), Open::Directory)?;
    let user = &opts.user;
    let user_home = format!("/home/{user}");
    let home = root.open("home".as_ref(), Open::Directory)?;
    ensure_dir(&home, user, 0o750)?.chown_home()?;

    let passwd_text = format!(
        "root:x:0:0:root:/root:/bin/sh\n{user}:x:1000:1000:{user}:{user_home}:/bin/sh\nexportd:x:998:998:Export service:/nonexistent:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n"
    );
    let group_text = format!(
        "root:x:0:\nwheel:x:10:root,{user}\nusers:x:100:{user}\n{user}:x:1000:\nexportd:x:998:\nnogroup:x:65534:\n"
    );
    let shadow_text = format!(
        "root:!:19000:0:99999:7:::\n{user}:!:19000:0:99999:7:::\nexportd:*:19000:0:99999:7:::\nnobody:!:19000:0:99999:7:::\n"
    );
    let sudoers_text = "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n";
    let os_release_text =
        "NAME=\"OS\"\nID=os\nVERSION=\"2.0\"\nPRETTY_NAME=\"OS 2.0 (Bootstrapped Sysroot)\"\n";
    let hostname_text = format!("{}\n", opts.hostname);
    let fuse_conf_text =
        "# Allow non-root shared FUSE mounts when explicitly configured.\n# user_allow_other\n";

    write_if_needed(&etc, "os-release", os_release_text, 0o644, opts.force)?;
    write_if_needed(&etc, "hostname", &hostname_text, 0o644, opts.force)?;
    write_if_needed(&etc, "passwd", &passwd_text, 0o644, false)?;
    write_if_needed(&etc, "group", &group_text, 0o644, false)?;
    write_if_needed(&etc, "shadow", &shadow_text, 0o600, false)?;
    write_if_needed(&etc, "sudoers", sudoers_text, 0o440, false)?;
    write_if_needed(&etc, "fuse.conf", fuse_conf_text, 0o644, false)?;
    write_if_needed(&etc, "crypttab", &default_crypttab(), 0o600, false)?;

    // 4. Generate `/etc/fstab` referencing `/`, independent `/boot` ESP, and optional immutable `/usr` DDI.
    let root_fstab = infer_fstype_and_fstab_spec(opts);
    let mut root_opts = vec![if opts.read_only { "ro" } else { "rw" }.to_string()];
    if root_fstab.uses_subvol {
        root_opts.push("relatime".into());
        root_opts.push(format!("subvol={}", opts.subvol));
    }
    if root_fstab.is_net {
        root_opts.push("_netdev".into());
    }
    let mut fstab_entries = vec![
        FstabEntry {
            spec: root_fstab.spec.clone(),
            file: "/".into(),
            vfstype: root_fstab.vfstype.clone(),
            options: root_opts.join(","),
            freq: 0,
            passno: 1,
        },
        FstabEntry {
            spec: format!("UUID={ESP_VOLUME_ID}"),
            file: "/boot".into(),
            vfstype: "cowfs".into(),
            options: "rw,relatime,subvol=@".into(),
            freq: 0,
            passno: 2,
        },
    ];
    if let Some(ref usr_spec) = opts.usr_spec {
        fstab_entries.push(FstabEntry {
            spec: "os-base".into(),
            file: "/usr".into(),
            vfstype: "image".into(),
            options: format!("ro,os.usr={usr_spec}"),
            freq: 0,
            passno: 0,
        });
    }
    fstab_entries.push(FstabEntry {
        spec: "tmpfs".into(),
        file: "/tmp".into(),
        vfstype: "tmpfs".into(),
        options: "rw,nosuid,nodev,mode=1777".into(),
        freq: 0,
        passno: 0,
    });
    fstab_entries.push(FstabEntry {
        spec: "cloud-public".into(),
        file: "/mnt/public".into(),
        vfstype: "sharefs".into(),
        options: "ro,nosuid,nodev,nofail,_netdev".into(),
        freq: 0,
        passno: 0,
    });
    write_if_needed(
        &etc,
        "fstab",
        &format_fstab(&fstab_entries),
        0o644,
        opts.force,
    )?;
    if verify_bootable {
        let fstab = read_config(&etc, "fstab")?;
        let declared = abi::boot::parse_usr_image_spec("", Some(&fstab));
        if declared != opts.usr_spec {
            return Err(io::Error::other(
                "installed /etc/fstab does not declare the requested /usr image",
            ));
        }
        if declared.is_none() {
            crate::switch_root::validate_native_init(&opts.target_dir)?;
        }
    }
    summary.push(format!(
        "bootstrapped OS layout in {}",
        opts.target_dir.display()
    ));

    // 5. Optionally write a BLS entry into the shared `/boot` ESP.
    if let Some(id) = boot_entry {
        let root_arg = opts
            .root_spec
            .as_deref()
            .expect("validated boot entry root");
        let mut cmd_parts = vec![
            format!("root={root_arg}"),
            if opts.read_only { "ro" } else { "rw" }.to_string(),
        ];
        if matches!(
            root_fstab.parsed,
            Some(
                RootTarget::CowfsLocal { .. }
                    | RootTarget::RemoteCowfs { .. }
                    | RootTarget::Oci { .. }
            )
        ) {
            cmd_parts.push(format!("rootflags=subvol={}", opts.subvol));
        }
        if let Some(ref usr_spec) = opts.usr_spec {
            cmd_parts.push(format!("os.usr={usr_spec}"));
        }
        cmd_parts.push("init=/usr/bin/init".into());

        let entry = BlsEntry {
            id: id.clone(),
            source: BlsEntrySource::Local,
            qualified_id: format_qualified_bls_id(&BlsEntrySource::Local, &id)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            title: opts
                .title
                .clone()
                .unwrap_or_else(|| format!("OS ({})", id.trim_end_matches(".conf"))),
            version: Some("2.0.0-os".into()),
            machine_id: None,
            sort_key: Some(
                if matches!(
                    root_fstab.parsed,
                    Some(
                        RootTarget::CloudFs { .. }
                            | RootTarget::RemoteCowfs { .. }
                            | RootTarget::Oci { .. }
                    )
                ) {
                    "os-cloud".into()
                } else {
                    "os".into()
                },
            ),
            linux: BOOT_DEFAULT_KERNEL_PATH
                .strip_prefix("/boot")
                .unwrap_or(BOOT_DEFAULT_KERNEL_PATH)
                .into(),
            initrd: vec![
                BOOT_DEFAULT_INITRD_PATH
                    .strip_prefix("/boot")
                    .unwrap_or(BOOT_DEFAULT_INITRD_PATH)
                    .into(),
            ],
            options: vec![cmd_parts.join(" ")],
            architecture: Some("wasm32".into()),
        };

        let esp = open_root(&opts.esp_path)?;
        let loader = ensure_dir(&esp, "loader", 0o755)?;
        let entries = ensure_dir(&loader, "entries", 0o755)?;
        write_if_needed(&entries, &id, &format_bls_entry(&entry), 0o644, true)?;
        summary.push(format!(
            "wrote BLS entry {}",
            opts.esp_path.join("loader/entries").join(&id).display()
        ));

        if opts.set_default {
            let mut cfg = match read_config(&loader, "loader.conf") {
                Ok(s) => parse_loader_conf(&s),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Default::default(),
                Err(e) => return Err(e),
            };
            cfg.default = Some(id.clone());
            write_if_needed(
                &loader,
                "loader.conf",
                &format_loader_conf(&cfg),
                0o644,
                true,
            )?;
            summary.push(format!("set default boot entry to {id}"));
        }
    }

    Ok(summary)
}

pub fn run_os_strap(args: &[String]) -> i32 {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{OS_STRAP_USAGE}");
        return 0;
    }
    let mut opts = StrapOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --root requires a value");
                    return 2;
                };
                opts.root_spec = Some(v.clone());
            }
            "--fstype" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --fstype requires a value");
                    return 2;
                };
                opts.fstype = Some(v.clone());
            }
            "--subvol" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --subvol requires a value");
                    return 2;
                };
                opts.subvol = v.clone();
            }
            "--usr" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --usr requires a value");
                    return 2;
                };
                opts.usr_spec = if v == "none" { None } else { Some(v.clone()) };
            }
            "--hostname" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --hostname requires a value");
                    return 2;
                };
                opts.hostname = v.clone();
            }
            "--user" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --user requires a value");
                    return 2;
                };
                opts.user = v.clone();
            }
            "--boot-entry" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --boot-entry requires a value");
                    return 2;
                };
                opts.boot_entry = Some(v.clone());
            }
            "--title" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --title requires a value");
                    return 2;
                };
                opts.title = Some(v.clone());
            }
            "--esp-path" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --esp-path requires a value");
                    return 2;
                };
                opts.esp_path = PathBuf::from(v);
            }
            "--set-default" => opts.set_default = true,
            "--ro" => opts.read_only = true,
            "--force" => opts.force = true,
            "--verify-bootable" => opts.verify_bootable = true,
            other if other.starts_with('-') => {
                eprintln!("os-strap: unknown option '{other}'");
                return 2;
            }
            pos => {
                if opts.target_dir.as_os_str().is_empty() {
                    opts.target_dir = PathBuf::from(pos);
                } else {
                    eprintln!("os-strap: unexpected positional argument '{pos}'");
                    return 2;
                }
            }
        }
        i += 1;
    }
    if opts.target_dir.as_os_str().is_empty() {
        eprintln!("os-strap: missing <TARGET_DIR>\n{OS_STRAP_USAGE}");
        return 2;
    }
    match bootstrap_sysroot(&opts) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(err) => {
            eprintln!("os-strap: {err}");
            1
        }
    }
}

fn normalize_abs_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn strip_mount_root_prefix<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    if base == "/" {
        return Some(path.trim_start_matches('/'));
    }
    if path == base {
        return Some("");
    }
    path.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
}

fn join_abs_path(base: &str, suffix: &str) -> String {
    let suffix = suffix.trim_start_matches('/');
    if suffix.is_empty() {
        normalize_abs_path(base)
    } else if base == "/" {
        format!("/{suffix}")
    } else {
        format!("{}/{suffix}", base.trim_end_matches('/'))
    }
}

fn option_key(opt: &str) -> &str {
    opt.split_once('=').map(|(k, _)| k).unwrap_or(opt)
}

fn merge_mount_and_super_opts(mount_opts: &str, super_opts: &str) -> Vec<String> {
    let mount_toks: Vec<&str> = mount_opts
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let super_toks: Vec<&str> = super_opts
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let is_ro = mount_toks.contains(&"ro") || super_toks.contains(&"ro");
    let is_rw = !is_ro && (mount_toks.contains(&"rw") || super_toks.contains(&"rw"));

    let mut merged = Vec::new();
    if is_ro {
        merged.push("ro".to_string());
    } else if is_rw {
        merged.push("rw".to_string());
    }

    for tok in mount_toks.into_iter().chain(super_toks) {
        if tok == "ro" || tok == "rw" {
            continue;
        }
        let key = option_key(tok);
        let duplicate = if tok.contains('=') {
            merged.iter().any(|existing| option_key(existing) == key)
        } else {
            merged.iter().any(|existing| existing == tok)
        };
        if !duplicate {
            merged.push(tok.to_string());
        }
    }
    merged
}

struct ParsedMountinfo {
    dev: String,
    mount_root: String,
    target: String,
    mount_opts: String,
    fstype: String,
    source: String,
    super_opts: String,
    rel_target: Option<String>,
}

fn is_pseudo_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup2"
            | "securityfs"
            | "debugfs"
            | "mqueue"
    )
}

/// Generate Linux `fstab(5)` text from a `mountinfo` snapshot rooted at `target_root`.
pub fn generate_fstab_from_mountinfo(
    mountinfo: &str,
    target_root: &str,
    prefer_uuid: bool,
) -> String {
    let norm_root = normalize_abs_path(target_root);
    let mut all_mounts = Vec::new();
    for line in mountinfo.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = cols.iter().position(|c| *c == "-") else {
            continue;
        };
        if cols.len() < sep + 4 || sep < 6 {
            continue;
        }
        let dev = cols[2].to_string();
        let mount_root = normalize_abs_path(&abi::mount_ctl::unescape_mountinfo(cols[3]));
        let target = normalize_abs_path(&abi::mount_ctl::unescape_mountinfo(cols[4]));
        let mount_opts = cols[5].to_string();
        let fstype = cols[sep + 1].to_string();
        let source = abi::mount_ctl::unescape_mountinfo(cols[sep + 2]);
        let super_opts = cols[sep + 3].to_string();

        let rel_target = if norm_root == "/" {
            Some(target.clone())
        } else if target == norm_root {
            Some("/".to_string())
        } else {
            target
                .strip_prefix(&format!("{norm_root}/"))
                .map(|rest| format!("/{rest}"))
        };

        all_mounts.push(ParsedMountinfo {
            dev,
            mount_root,
            target,
            mount_opts,
            fstype,
            source,
            super_opts,
            rel_target,
        });
    }

    let mut entries = Vec::new();
    let mut notes = Vec::new();

    for (idx, m) in all_mounts.iter().enumerate() {
        let Some(ref rel_target) = m.rel_target else {
            continue;
        };
        if is_pseudo_fstype(&m.fstype) {
            continue;
        }

        let super_subvol = m
            .super_opts
            .split(',')
            .find_map(|tok| tok.trim().strip_prefix("subvol="))
            .map(|sv| sv.trim_start_matches('/'))
            .filter(|sv| !sv.is_empty());

        let is_cowfs_subvol_root = if m.fstype == "cowfs" && m.mount_root != "/" {
            let trimmed = m.mount_root.trim_start_matches('/');
            if let Some(sv) = super_subvol {
                trimmed == sv
            } else {
                !trimmed.contains('/') && trimmed.starts_with('@')
            }
        } else {
            false
        };

        let is_bind = m.mount_root != "/" && !is_cowfs_subvol_root;
        if is_bind {
            let mut best: Option<(usize, bool, String, String)> = None;
            for (bidx, base) in all_mounts.iter().enumerate() {
                if bidx == idx
                    || base.dev != m.dev
                    || base.fstype != m.fstype
                    || base.target == m.target
                {
                    continue;
                }
                let Some(ref base_rel) = base.rel_target else {
                    continue;
                };
                if let Some(suffix) = strip_mount_root_prefix(&m.mount_root, &base.mount_root) {
                    let score = base.mount_root.len();
                    let same_src = base.source == m.source;
                    let replace = match &best {
                        None => true,
                        Some((best_score, best_same, _, _)) => {
                            (same_src, score) > (*best_same, *best_score)
                        }
                    };
                    if replace {
                        best = Some((score, same_src, base_rel.clone(), suffix.to_string()));
                    }
                }
            }

            if let Some((_, _, base_rel, suffix)) = best {
                let bind_spec = join_abs_path(&base_rel, &suffix);
                let super_ro = m
                    .super_opts
                    .split(',')
                    .map(str::trim)
                    .any(|tok| tok == "ro");
                let mut bind_opts =
                    merge_mount_and_super_opts(&m.mount_opts, if super_ro { "ro" } else { "" });
                if !bind_opts.iter().any(|o| o == "bind" || o == "rbind") {
                    bind_opts.push("bind".into());
                }
                entries.push(FstabEntry {
                    spec: bind_spec,
                    file: rel_target.clone(),
                    vfstype: "none".into(),
                    options: bind_opts.join(","),
                    freq: 0,
                    passno: 0,
                });
            } else {
                notes.push(format!(
                    "# genfstab: skipped unresolvable bind mount {rel_target} (root={}, source={}, type={})\n",
                    m.mount_root, m.source, m.fstype
                ));
            }
            continue;
        }

        let spec = if prefer_uuid {
            if let Some(rest) = m
                .source
                .strip_prefix("cowfs:")
                .or_else(|| m.source.strip_prefix("volume:"))
            {
                if rest.starts_with("sr:") {
                    rest.to_string()
                } else {
                    let base_uuid = rest.split(':').next().unwrap_or(rest);
                    format!("UUID={base_uuid}")
                }
            } else {
                m.source.clone()
            }
        } else {
            m.source.clone()
        };

        let passno = if rel_target == "/" {
            1
        } else if rel_target == "/boot" {
            2
        } else {
            0
        };

        let mut opts_list = merge_mount_and_super_opts(&m.mount_opts, &m.super_opts);

        if m.fstype == "cowfs" && !opts_list.iter().any(|o| o.starts_with("subvol=")) {
            if is_cowfs_subvol_root {
                opts_list.push(format!("subvol={}", m.mount_root.trim_start_matches('/')));
            } else if let Some(rest) = m.source.strip_prefix("cowfs:")
                && !rest.starts_with("sr:")
                && let Some((_, sv)) = rest.split_once(':')
                && !sv.is_empty()
            {
                opts_list.push(format!("subvol={}", sv.trim_start_matches('/')));
            }
        }

        if (m.fstype == "cloud"
            || m.fstype == "cloudfs"
            || m.source.starts_with("cloud")
            || m.source.starts_with("cowfs:sr:")
            || m.source.starts_with("sr:"))
            && !opts_list.iter().any(|o| o == "_netdev")
        {
            opts_list.push("_netdev".into());
        }
        if m.fstype == "image"
            && rel_target == "/usr"
            && !opts_list.iter().any(|o| o.starts_with("os.usr="))
        {
            opts_list.push(format!("os.usr={OS_USR_IMAGE_CURRENT}"));
        }

        entries.push(FstabEntry {
            spec,
            file: rel_target.clone(),
            vfstype: if m.fstype == "cloud" {
                "cloudfs".into()
            } else {
                m.fstype.clone()
            },
            options: opts_list.join(","),
            freq: 0,
            passno,
        });
    }

    let mut out = format_fstab(&entries);
    for note in notes {
        out.push_str(&note);
    }
    out
}

pub fn run_genfstab(args: &[String]) -> i32 {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{GENFSTAB_USAGE}");
        return 0;
    }
    let mut prefer_uuid = false;
    let mut mountinfo_path = "/proc/self/mountinfo".to_string();
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-U" => prefer_uuid = true,
            "-f" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("genfstab: -f requires a path");
                    return 2;
                };
                mountinfo_path = p.clone();
            }
            other if other.starts_with('-') => {
                eprintln!("genfstab: unknown option '{other}'");
                return 2;
            }
            pos => {
                if target.is_none() {
                    target = Some(pos.to_string());
                } else {
                    eprintln!("genfstab: unexpected argument '{pos}'");
                    return 2;
                }
            }
        }
        i += 1;
    }
    let Some(target) = target else {
        eprintln!("genfstab: missing <TARGET_DIR>\n{GENFSTAB_USAGE}");
        return 2;
    };
    let raw = match fs::read_to_string(&mountinfo_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("genfstab: read {mountinfo_path}: {e}");
            return 1;
        }
    };
    print!("{}", generate_fstab_from_mountinfo(&raw, &target, prefer_uuid));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_strap_creates_bootable_fhs_fstab_and_bls_entry() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("os-strap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let target = base.join("mnt-root");
        let esp = base.join("esp");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&esp).unwrap();

        let opts = StrapOptions {
            target_dir: target.clone(),
            root_spec: Some("cloudfs:sr:acme:prod:app".into()),
            fstype: None,
            subvol: "@".into(),
            usr_spec: Some("current".into()),
            hostname: "acme-app".into(),
            user: "alice".into(),
            boot_entry: Some("os-cloud-acme-prod-app.conf".into()),
            title: Some("Acme Prod App".into()),
            set_default: true,
            esp_path: esp.clone(),
            read_only: false,
            force: true,
            verify_bootable: false,
        };
        let lines = bootstrap_sysroot(&opts).unwrap();
        assert!(lines.len() >= 3);

        assert!(target.join("etc/os-release").is_file());
        assert_eq!(fs::read_to_string(target.join("etc/hostname")).unwrap(), "acme-app\n");
        let fstab = fs::read_to_string(target.join("etc/fstab")).unwrap();
        assert!(fstab.contains("sr:acme:prod:app"));
        assert!(fstab.contains("UUID=os-esp-boot-v1"));
        assert!(fstab.contains("/usr"));
        assert_eq!(
            abi::boot::parse_usr_image_spec("root=cloudfs:sr:acme:prod:app rw", Some(&fstab))
                .as_deref(),
            Some("current")
        );
        assert_eq!(
            fs::read_link(target.join("bin")).unwrap().to_str(),
            Some("usr/bin")
        );

        let bls_text = fs::read_to_string(esp.join("loader/entries/os-cloud-acme-prod-app.conf")).unwrap();
        let bls = abi::boot::parse_bls_entry("os-cloud-acme-prod-app.conf", &bls_text).unwrap();
        assert_eq!(bls.title, "Acme Prod App");
        assert!(bls.cmdline().contains("root=cloudfs:sr:acme:prod:app"));
        assert!(bls.cmdline().contains("os.usr=current"));

        let loader = parse_loader_conf(&fs::read_to_string(esp.join("loader/loader.conf")).unwrap());
        assert_eq!(loader.default.as_deref(), Some("os-cloud-acme-prod-app.conf"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn invalid_bootstrap_inputs_are_rejected_before_any_writes() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("os-strap-invalid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let base = StrapOptions {
            target_dir: dir.clone(),
            ..Default::default()
        };
        for bad in [
            "",
            "/outside",
            "../escape",
            "a:b",
            "bad\nentry",
            "a b",
            "a\0b",
        ] {
            for opts in [
                StrapOptions {
                    user: bad.into(),
                    ..base.clone()
                },
                StrapOptions {
                    hostname: bad.into(),
                    ..base.clone()
                },
                StrapOptions {
                    subvol: bad.into(),
                    ..base.clone()
                },
                StrapOptions {
                    root_spec: Some(format!("cowfs:UUID={bad}")),
                    ..base.clone()
                },
                StrapOptions {
                    usr_spec: Some(bad.into()),
                    ..base.clone()
                },
            ] {
                assert!(bootstrap_sysroot(&opts).is_err(), "{opts:?}");
            }
        }
        for user in [
            "root",
            "wheel",
            "exportd",
            "nobody",
            "guest-one",
            "Alice",
            "-uid",
        ] {
            assert!(
                bootstrap_sysroot(&StrapOptions {
                    user: user.into(),
                    ..base.clone()
                })
                .is_err()
            );
        }
        assert!(
            bootstrap_sysroot(&StrapOptions {
                boot_entry: Some("../x".into()),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            bootstrap_sysroot(&StrapOptions {
                title: Some("x\noptions init=bad".into()),
                ..base
            })
            .is_err()
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bootability_without_a_usr_image_checks_the_installed_executable() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("os-strap-init-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let opts = StrapOptions {
            target_dir: root.clone(),
            usr_spec: None,
            ..Default::default()
        };
        assert!(bootstrap_bootable_sysroot(&opts).is_err());
        fs::create_dir(root.join("usr/bin")).unwrap();
        let init = root.join("usr/bin/init");
        fs::write(&init, b"\x7fELFignored").unwrap();
        fs::set_permissions(&init, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bootstrap_bootable_sysroot(&opts).is_err());
        fs::write(&init, b"\0asm\x01\0\0\0").unwrap();
        bootstrap_bootable_sysroot(&opts).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sysroot_and_esp_writes_refuse_symlinks_and_preserve_external_inodes() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("os-strap-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        let opts = StrapOptions {
            target_dir: root.clone(),
            force: true,
            ..Default::default()
        };
        symlink(&outside, root.join("etc")).unwrap();
        assert!(bootstrap_sysroot(&opts).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        fs::remove_file(root.join("etc")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        symlink(&outside, root.join("home/user")).unwrap();
        assert!(bootstrap_sysroot(&opts).is_err());
        fs::remove_file(root.join("home/user")).unwrap();
        let sentinel = outside.join("sentinel");
        fs::write(&sentinel, "outside").unwrap();
        for name in ["shadow", "fstab"] {
            let dst = root.join("etc").join(name);
            symlink(&sentinel, &dst).unwrap();
            assert!(bootstrap_sysroot(&opts).is_err());
            fs::remove_file(dst).unwrap();
        }
        fs::hard_link(&sentinel, root.join("etc/fstab")).unwrap();
        bootstrap_sysroot(&opts).unwrap();
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "outside");
        for (name, mode) in [("shadow", 0o600), ("crypttab", 0o600), ("sudoers", 0o440)] {
            assert_eq!(
                fs::metadata(root.join("etc").join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                mode
            );
        }
        let esp = base.join("esp");
        fs::create_dir(&esp).unwrap();
        symlink(&outside, esp.join("loader")).unwrap();
        let opts = StrapOptions {
            esp_path: esp,
            boot_entry: Some("local".into()),
            root_spec: Some("UUID=data".into()),
            ..opts
        };
        assert!(bootstrap_sysroot(&opts).is_err());
        assert!(!outside.join("entries").exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn genfstab_filters_pseudo_fs_and_rebases_mountpoints() {
        let mi = "\
1 1 0:1 / / rw - cowfs cowfs:vol-main rw
2 1 0:2 / /proc rw,nosuid,nodev,noexec - proc proc rw
3 1 0:3 / /mnt/newroot rw,relatime - cowfs cowfs:vol-alt rw
4 3 0:4 / /mnt/newroot/boot rw,relatime - cowfs cowfs:os-esp-boot-v1 rw
5 3 0:5 / /mnt/newroot/usr ro,nodev - image usr ro
6 3 0:6 / /mnt/newroot/proc rw - proc proc rw
";
        let out = generate_fstab_from_mountinfo(mi, "/mnt/newroot", true);
        let parsed = abi::boot::parse_fstab(&out);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].spec, "UUID=vol-alt");
        assert_eq!(parsed[0].file, "/");
        assert_eq!(parsed[0].passno, 1);
        assert_eq!(parsed[1].spec, "UUID=os-esp-boot-v1");
        assert_eq!(parsed[1].file, "/boot");
        assert_eq!(parsed[1].passno, 2);
        assert_eq!(parsed[2].file, "/usr");
        assert_eq!(parsed[2].vfstype, "image");
        assert!(parsed[2].options.contains("os.usr=current"));
    }

    #[test]
    fn run_os_strap_verify_bootable_enforces_fstab_usr_and_native_init() {
        let base = std::env::temp_dir().join(format!(
            "os-strap-verify-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let good = base.join("good");
        fs::create_dir_all(&good).unwrap();

        // 1. Fresh dir with `--verify-bootable` succeeds (writes /etc/fstab with os.usr=current).
        assert_eq!(
            run_os_strap(&[
                good.to_string_lossy().into_owned(),
                "--verify-bootable".into(),
            ]),
            0
        );

        // 2. Pre-existing `/etc/fstab` without `/usr` DDI fails `--verify-bootable` (without --force).
        let stale = base.join("stale");
        fs::create_dir_all(stale.join("etc")).unwrap();
        fs::write(
            stale.join("etc/fstab"),
            "UUID=auto / cowfs rw,subvol=@ 0 1\n",
        )
        .unwrap();
        assert_ne!(
            run_os_strap(&[
                stale.to_string_lossy().into_owned(),
                "--verify-bootable".into(),
            ]),
            0
        );

        // 3. `--usr none --verify-bootable` without native `/usr/bin/init` fails!
        let no_init = base.join("no-init");
        fs::create_dir_all(&no_init).unwrap();
        assert_ne!(
            run_os_strap(&[
                no_init.to_string_lossy().into_owned(),
                "--usr".into(),
                "none".into(),
                "--verify-bootable".into(),
            ]),
            0
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn os_strap_maps_tmpfs_ephemeral_root_without_cowfs_or_subvol() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("os-strap-ephemeral-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let target = base.join("root");
        let esp = base.join("esp");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&esp).unwrap();

        let opts = StrapOptions {
            target_dir: target.clone(),
            root_spec: Some("tmpfs:ephemeral".into()),
            boot_entry: Some("os-ephemeral.conf".into()),
            esp_path: esp.clone(),
            force: true,
            ..Default::default()
        };
        bootstrap_sysroot(&opts).unwrap();

        let fstab = fs::read_to_string(target.join("etc/fstab")).unwrap();
        let entries = abi::boot::parse_fstab(&fstab);
        let root_entry = entries.iter().find(|e| e.file == "/").unwrap();
        assert_eq!(root_entry.spec, "tmpfs");
        assert_eq!(root_entry.vfstype, "tmpfs");
        assert_eq!(root_entry.options, "rw");
        assert!(!root_entry.options.contains("subvol="));

        let bls_text = fs::read_to_string(esp.join("loader/entries/os-ephemeral.conf")).unwrap();
        let bls = abi::boot::parse_bls_entry("os-ephemeral.conf", &bls_text).unwrap();
        assert!(bls.cmdline().contains("root=tmpfs:ephemeral"));
        assert!(!bls.cmdline().contains("rootflags=subvol="));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn genfstab_preserves_mount_root_super_options_and_bind_mounts() {
        let mi = "\
1 1 0:1 / / rw,relatime - cowfs cowfs:vol-host rw,subvol=@
2 1 0:9 / /outside rw - tmpfs tmpfs rw
3 1 0:3 /@alt /mnt/newroot rw,relatime - cowfs cowfs:vol-alt rw,subvol=@alt
4 3 0:4 / /mnt/newroot/boot rw,relatime - cowfs cowfs:os-esp-boot-v1:@boot ro
5 3 0:5 / /mnt/newroot/usr ro,nodev - image os-base ro,os.usr=release:2.1
6 3 0:6 / /mnt/newroot/tmp rw,nosuid,nodev - tmpfs tmpfs rw,mode=1777
7 3 0:3 /@alt/srv/data /mnt/newroot/var/data ro,nosuid - cowfs cowfs:vol-alt rw,subvol=@alt
8 3 0:9 /secret /mnt/newroot/var/unresolvable rw - tmpfs tmpfs rw
";
        let out = generate_fstab_from_mountinfo(mi, "/mnt/newroot", true);
        let parsed = abi::boot::parse_fstab(&out);
        assert_eq!(parsed.len(), 5, "out=\n{out}");

        // Root preserves subvol=@alt from mount_root/super_opts.
        assert_eq!(parsed[0].spec, "UUID=vol-alt");
        assert_eq!(parsed[0].file, "/");
        assert_eq!(parsed[0].vfstype, "cowfs");
        assert!(parsed[0].options.contains("subvol=@alt"));

        // /boot respects superblock `ro` ceiling AND preserves subvol=@boot from source!
        assert_eq!(parsed[1].spec, "UUID=os-esp-boot-v1");
        assert_eq!(parsed[1].file, "/boot");
        assert!(parsed[1].options.split(',').any(|o| o == "ro"));
        assert!(!parsed[1].options.split(',').any(|o| o == "rw"));
        assert!(parsed[1].options.contains("subvol=@boot"));

        // /usr preserves os.usr=release:2.1 from super_opts (never overwritten with current).
        assert_eq!(parsed[2].file, "/usr");
        assert!(parsed[2].options.contains("os.usr=release:2.1"));
        assert!(!parsed[2].options.contains("os.usr=current"));

        // /tmp preserves mode=1777 from super_opts without duplicating rw.
        assert_eq!(parsed[3].file, "/tmp");
        assert!(parsed[3].options.contains("mode=1777"));
        assert_eq!(
            parsed[3].options.split(',').filter(|o| *o == "rw").count(),
            1
        );

        // Bind mount /@alt/srv/data -> /var/data reconstructed as none + bind from /srv/data!
        assert_eq!(parsed[4].spec, "/srv/data");
        assert_eq!(parsed[4].file, "/var/data");
        assert_eq!(parsed[4].vfstype, "none");
        assert!(parsed[4].options.split(',').any(|o| o == "bind"));
        assert!(parsed[4].options.split(',').any(|o| o == "ro"));
        assert!(!parsed[4].options.split(',').any(|o| o == "rw"));

        // Unresolvable cross-root bind mount is commented instead of emitted as bogus whole-fs mount.
        assert!(out.contains("skipped unresolvable bind mount /var/unresolvable"));
    }
}
