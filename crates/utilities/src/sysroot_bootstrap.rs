//! Root-only DDI sysroot layout initializer used internally by `sysrootctl bootstrap` and
//! `sysrootctl init-root`.
//!
//! Initializes a mounted writable volume/subvolume or Cloud sysroot with the standard FHS
//! hierarchy, usr-merge symlinks (`/bin -> usr/bin`), root-only `/etc/{passwd,group,shadow,sudoers}`
//! (zero pre-seeded UID 1000 accounts and zero `NOPASSWD` sudoers — human accounts live in
//! `systemd-homed` `60001..=60513`), `/etc/fstab` declaring `/boot` ESP + immutable `/usr` DDI,
//! and an optional BLS Type #1 entry under `/boot/loader/entries/`.

use abi::boot::{
    BOOT_DEFAULT_INITRD_PATH, BOOT_DEFAULT_KERNEL_PATH, BlsEntry, BlsEntrySource, ESP_VOLUME_ID,
    FstabEntry, OS_USR_IMAGE_CURRENT, RootTarget, default_crypttab, format_bls_entry, format_fstab,
    format_loader_conf, format_qualified_bls_id, parse_loader_conf, parse_root_target_from_cmdline,
    valid_bls_entry_id,
};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(any(not(target_os = "wasi"), test))]
use std::fs;
use std::io;

const ROOT_ONLY_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
exportd:x:998:998:Export service:/nonexistent:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
";

const ROOT_ONLY_GROUP: &str = "\
root:x:0:
wheel:x:10:
exportd:x:998:
nogroup:x:65534:
";

const ROOT_ONLY_SHADOW: &str = "\
root::0:0:99999:7:::
exportd:*:0:0:99999:7:::
nobody:*:0:0:99999:7:::
";

const ROOT_ONLY_SUDOERS: &str = "\
root ALL=(ALL:ALL) ALL
%wheel ALL=(ALL:ALL) ALL
";

#[derive(Clone, Debug)]
pub(super) struct BootstrapOptions {
    pub target_dir: PathBuf,
    pub root_spec: Option<String>,
    pub fstype: Option<String>,
    pub subvol: String,
    pub usr_spec: Option<String>,
    pub hostname: String,
    pub boot_entry: Option<String>,
    pub title: Option<String>,
    pub set_default: bool,
    pub esp_path: PathBuf,
    pub read_only: bool,
    pub force: bool,
    pub verify_bootable: bool,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        Self {
            target_dir: PathBuf::new(),
            root_spec: None,
            fstype: None,
            subvol: "@".into(),
            usr_spec: Some(OS_USR_IMAGE_CURRENT.into()),
            hostname: "os".into(),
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

impl BootstrapOptions {
    fn validate(&self) -> Result<Option<String>, String> {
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
    use std::os::unix::fs::PermissionsExt;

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
        let tmp = format!(".sysroot-bootstrap-{}", NEXT.fetch_add(1, Ordering::Relaxed));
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
    format!("sr:{org_slug}:{namespace_slug}:{slug}")
}

fn infer_fstype_and_fstab_spec(opts: &BootstrapOptions) -> RootFstabSpec {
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

/// Core root-only sysroot bootstrap routine.
pub(super) fn bootstrap_sysroot(opts: &BootstrapOptions) -> Result<Vec<String>, String> {
    bootstrap_layout(opts, opts.validate()?, opts.verify_bootable)
        .map_err(|e| format!("bootstrap {}: {e}", opts.target_dir.display()))
}

pub(super) fn bootstrap_bootable_sysroot(opts: &BootstrapOptions) -> Result<Vec<String>, String> {
    bootstrap_layout(opts, opts.validate()?, true)
        .map_err(|e| format!("bootstrap {}: {e}", opts.target_dir.display()))
}

fn bootstrap_layout(
    opts: &BootstrapOptions,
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

    // 3. Base root-only `/etc` files (no pre-seeded UID 1000 user or NOPASSWD sudoers).
    let etc = root.open("etc".as_ref(), Open::Directory)?;
    let os_release_text = "NAME=\"OS\"\nID=os\nPRETTY_NAME=\"OS (Bootstrapped Sysroot)\"\n";
    let hostname_text = format!("{}\n", opts.hostname);
    let fuse_conf_text =
        "# Allow non-root shared FUSE mounts when explicitly configured.\n# user_allow_other\n";

    write_if_needed(&etc, "os-release", os_release_text, 0o644, opts.force)?;
    write_if_needed(&etc, "hostname", &hostname_text, 0o644, opts.force)?;
    write_if_needed(&etc, "passwd", ROOT_ONLY_PASSWD, 0o644, false)?;
    write_if_needed(&etc, "group", ROOT_ONLY_GROUP, 0o644, false)?;
    write_if_needed(&etc, "shadow", ROOT_ONLY_SHADOW, 0o600, false)?;
    write_if_needed(&etc, "sudoers", ROOT_ONLY_SUDOERS, 0o440, false)?;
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
            version: None,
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

/// Parse `sysrootctl init-root <TARGET_DIR> [OPTIONS]` and initialize the mounted directory.
pub(super) fn run_init_root(args: &[String]) -> Result<Vec<String>, String> {
    let mut opts = BootstrapOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let v = args.get(i).ok_or("--root requires a value")?;
                opts.root_spec = Some(v.clone());
            }
            "--fstype" => {
                i += 1;
                let v = args.get(i).ok_or("--fstype requires a value")?;
                opts.fstype = Some(v.clone());
            }
            "--subvol" => {
                i += 1;
                let v = args.get(i).ok_or("--subvol requires a value")?;
                opts.subvol = v.clone();
            }
            "--usr" => {
                i += 1;
                let v = args.get(i).ok_or("--usr requires a value")?;
                opts.usr_spec = if v == "none" { None } else { Some(v.clone()) };
            }
            "--hostname" => {
                i += 1;
                let v = args.get(i).ok_or("--hostname requires a value")?;
                opts.hostname = v.clone();
            }
            "--boot-entry" => {
                i += 1;
                let v = args.get(i).ok_or("--boot-entry requires a value")?;
                opts.boot_entry = Some(v.clone());
            }
            "--title" => {
                i += 1;
                let v = args.get(i).ok_or("--title requires a value")?;
                opts.title = Some(v.clone());
            }
            "--esp-path" => {
                i += 1;
                let v = args.get(i).ok_or("--esp-path requires a value")?;
                opts.esp_path = PathBuf::from(v);
            }
            "--set-default" => opts.set_default = true,
            "--ro" => opts.read_only = true,
            "--force" => opts.force = true,
            "--verify-bootable" => opts.verify_bootable = true,
            other if other.starts_with('-') => {
                return Err(format!("init-root: unknown option '{other}'"));
            }
            pos => {
                if opts.target_dir.as_os_str().is_empty() {
                    opts.target_dir = PathBuf::from(pos);
                } else {
                    return Err(format!("init-root: unexpected positional argument '{pos}'"));
                }
            }
        }
        i += 1;
    }
    if opts.target_dir.as_os_str().is_empty() {
        return Err("usage: sysrootctl init-root <TARGET_DIR> [--root <SPEC>] [--hostname <NAME>] [--usr <SPEC|none>] [--verify-bootable]".into());
    }
    bootstrap_sysroot(&opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_creates_root_only_fhs_fstab_and_bls_entry() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("sysroot-bootstrap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let target = base.join("mnt-root");
        let esp = base.join("esp");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&esp).unwrap();

        let opts = BootstrapOptions {
            target_dir: target.clone(),
            root_spec: Some("cloudfs:sr:acme:prod:app".into()),
            fstype: None,
            subvol: "@".into(),
            usr_spec: Some("current".into()),
            hostname: "acme-app".into(),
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
        assert_eq!(
            fs::read_to_string(target.join("etc/hostname")).unwrap(),
            "acme-app\n"
        );
        // Core Invariant #1: root-only /etc accounts (no UID 1000 user, no /home/user, no NOPASSWD).
        let passwd = fs::read_to_string(target.join("etc/passwd")).unwrap();
        assert!(!passwd.contains(":1000:"));
        assert!(!target.join("home/user").exists());
        let group = fs::read_to_string(target.join("etc/group")).unwrap();
        assert!(group.contains("wheel:x:10:\n"));
        let sudoers = fs::read_to_string(target.join("etc/sudoers")).unwrap();
        assert!(!sudoers.contains("NOPASSWD"));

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

        let bls_text =
            fs::read_to_string(esp.join("loader/entries/os-cloud-acme-prod-app.conf")).unwrap();
        let bls = abi::boot::parse_bls_entry("os-cloud-acme-prod-app.conf", &bls_text).unwrap();
        assert_eq!(bls.title, "Acme Prod App");
        assert!(bls.cmdline().contains("root=cloudfs:sr:acme:prod:app"));
        assert!(bls.cmdline().contains("os.usr=current"));

        let loader =
            parse_loader_conf(&fs::read_to_string(esp.join("loader/loader.conf")).unwrap());
        assert_eq!(loader.default.as_deref(), Some("os-cloud-acme-prod-app.conf"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn invalid_bootstrap_inputs_are_rejected_before_any_writes() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("sysroot-bootstrap-invalid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let base = BootstrapOptions {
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
                BootstrapOptions {
                    hostname: bad.into(),
                    ..base.clone()
                },
                BootstrapOptions {
                    subvol: bad.into(),
                    ..base.clone()
                },
                BootstrapOptions {
                    root_spec: Some(format!("cowfs:UUID={bad}")),
                    ..base.clone()
                },
                BootstrapOptions {
                    usr_spec: Some(bad.into()),
                    ..base.clone()
                },
            ] {
                assert!(bootstrap_sysroot(&opts).is_err(), "{opts:?}");
            }
        }
        assert!(
            bootstrap_sysroot(&BootstrapOptions {
                boot_entry: Some("../x".into()),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            bootstrap_sysroot(&BootstrapOptions {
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
            .join(format!("sysroot-bootstrap-init-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let opts = BootstrapOptions {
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
            .join(format!("sysroot-bootstrap-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        let opts = BootstrapOptions {
            target_dir: root.clone(),
            force: true,
            ..Default::default()
        };
        symlink(&outside, root.join("etc")).unwrap();
        assert!(bootstrap_sysroot(&opts).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        fs::remove_file(root.join("etc")).unwrap();
        fs::create_dir(root.join("etc")).unwrap();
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
        let opts = BootstrapOptions {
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
    fn run_init_root_verify_bootable_enforces_fstab_usr_and_native_init() {
        let base = std::env::temp_dir().join(format!(
            "sysroot-init-root-verify-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let good = base.join("good");
        fs::create_dir_all(&good).unwrap();

        // 1. Fresh dir with `--verify-bootable` succeeds (writes /etc/fstab with os.usr=current).
        assert!(
            run_init_root(&[
                good.to_string_lossy().into_owned(),
                "--verify-bootable".into(),
            ])
            .is_ok()
        );

        // 2. Pre-existing `/etc/fstab` without `/usr` DDI fails `--verify-bootable` (without --force).
        let stale = base.join("stale");
        fs::create_dir_all(stale.join("etc")).unwrap();
        fs::write(
            stale.join("etc/fstab"),
            "UUID=auto / cowfs rw,subvol=@ 0 1\n",
        )
        .unwrap();
        assert!(
            run_init_root(&[
                stale.to_string_lossy().into_owned(),
                "--verify-bootable".into(),
            ])
            .is_err()
        );

        // 3. `--usr none --verify-bootable` without native `/usr/bin/init` fails!
        let no_init = base.join("no-init");
        fs::create_dir_all(&no_init).unwrap();
        assert!(
            run_init_root(&[
                no_init.to_string_lossy().into_owned(),
                "--usr".into(),
                "none".into(),
                "--verify-bootable".into(),
            ])
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bootstrap_maps_tmpfs_ephemeral_root_without_cowfs_or_subvol() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("sysroot-bootstrap-ephemeral-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let target = base.join("root");
        let esp = base.join("esp");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&esp).unwrap();

        let opts = BootstrapOptions {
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
}
