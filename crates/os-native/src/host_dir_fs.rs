//! Contained native host directory driver backing `FsType::HostFs` on `os-native` (#148 Phase 5).
//!
//! Implements [`vfs::hostfs::HostTree`] directly over a canonicalized Linux host directory while
//! reusing `vfs::hostfs::HostFs::directory` for full POSIX permission, ACL, xattr, fingerprint,
//! and advisory lock semantics without adding any GUI or browser dependencies to `os-native`.
//!
//! Security invariants:
//! - Root directory is canonicalized at registration time and verified to be a directory.
//! - Every relative path component is validated (`abi::fs::check_component`) and walked step by
//!   step with `std::fs::symlink_metadata`; any symlink component along the path or at the leaf
//!   fails closed with `Errno::ELOOP` so guest processes can never escape the granted host folder.
//! - Mutating operations enforce `read_only` (`Errno::EROFS`) at the driver boundary in addition
//!   to VFS mount ceilings.

use abi::Errno;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::UNIX_EPOCH;
use vfs::hostfs::mem::SimProfile;
use vfs::hostfs::{Backing, Clock, Fingerprint, HostEntry, HostFs, HostGrant, HostTree};
use vfs::{BoxFuture, FileType, Filesystem, Result, Timespec, Written};

const WASM_MAGIC: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

/// Map a host `std::io::Error` into the closest OS `Errno`.
fn map_io_err(err: &std::io::Error) -> Errno {
    if let Some(code) = err.raw_os_error() {
        return match code {
            libc::ENOENT => Errno::ENOENT,
            libc::EACCES => Errno::EACCES,
            libc::EPERM => Errno::EPERM,
            libc::EEXIST => Errno::EEXIST,
            libc::ENOTDIR => Errno::ENOTDIR,
            libc::EISDIR => Errno::EISDIR,
            libc::ENOTEMPTY => Errno::ENOTEMPTY,
            libc::EROFS => Errno::EROFS,
            libc::ELOOP => Errno::ELOOP,
            libc::ENOSPC => Errno::ENOSPC,
            libc::EDQUOT => Errno::EDQUOT,
            libc::EINVAL => Errno::EINVAL,
            libc::ENAMETOOLONG => Errno::ENAMETOOLONG,
            libc::EXDEV => Errno::EXDEV,
            libc::EBUSY => Errno::EBUSY,
            _ => Errno::EIO,
        };
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => Errno::ENOENT,
        std::io::ErrorKind::PermissionDenied => Errno::EACCES,
        std::io::ErrorKind::AlreadyExists => Errno::EEXIST,
        std::io::ErrorKind::InvalidInput => Errno::EINVAL,
        _ => Errno::EIO,
    }
}

fn meta_mtime_ns(meta: &fs::Metadata) -> (Timespec, u64) {
    let dur = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let sec = dur.as_secs();
    let nsec = dur.subsec_nanos();
    let total_ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec as u64);
    (Timespec { sec, nsec }, total_ns)
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_identity(meta: &fs::Metadata) -> (u64, u64) {
    let (_, mtime_ns) = meta_mtime_ns(meta);
    (meta.len(), mtime_ns)
}

#[cfg(unix)]
fn is_host_executable(path: &Path, meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o111 != 0 {
        return true;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && magic == WASM_MAGIC
}

#[cfg(not(unix))]
fn is_host_executable(path: &Path, _meta: &fs::Metadata) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).is_ok() && magic == WASM_MAGIC
}

fn meta_to_host_entry(path: &Path, meta: &fs::Metadata) -> Result<HostEntry> {
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(Errno::ELOOP);
    }
    let (mtime, mtime_ns) = meta_mtime_ns(meta);
    if ft.is_dir() {
        Ok(HostEntry {
            file_type: FileType::Dir,
            size: 0,
            mtime,
            fingerprint: Fingerprint { size: 0, mtime_ns },
            executable: false,
        })
    } else if ft.is_file() {
        let size = meta.len();
        Ok(HostEntry {
            file_type: FileType::File,
            size,
            mtime,
            fingerprint: Fingerprint { size, mtime_ns },
            executable: is_host_executable(path, meta),
        })
    } else {
        Err(Errno::EACCES)
    }
}

/// Contained Linux host directory backend implementing [`HostTree`].
pub struct NativeHostTree {
    root: PathBuf,
    read_only: bool,
    retained: RefCell<BTreeMap<u64, (u64, u64)>>,
}

impl NativeHostTree {
    /// Open a canonicalized, verified host directory root for `HostFs::directory`.
    pub fn new(root: &Path, read_only: bool) -> Result<Self> {
        let canon = fs::canonicalize(root).map_err(|e| map_io_err(&e))?;
        let meta = fs::symlink_metadata(&canon).map_err(|e| map_io_err(&e))?;
        if !meta.file_type().is_dir() {
            return Err(Errno::ENOTDIR);
        }
        Ok(Self {
            root: canon,
            read_only,
            retained: RefCell::new(BTreeMap::new()),
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    fn require_writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Errno::EROFS);
        }
        Ok(())
    }

    /// Resolve a mount-relative path strictly inside `self.root`, verifying at every existing
    /// path prefix that no symlink is traversed (preventing symlink escapes outside `self.root`).
    fn resolve_contained(&self, rel_path: &str, allow_missing_leaf: bool) -> Result<PathBuf> {
        if rel_path.is_empty() {
            return Ok(self.root.clone());
        }
        if rel_path.starts_with('/') || rel_path.ends_with('/') || rel_path.contains('\0') {
            return Err(Errno::EINVAL);
        }
        let parts: Vec<&str> = rel_path.split('/').collect();
        let mut cur = self.root.clone();
        for (idx, part) in parts.iter().enumerate() {
            abi::fs::check_component(part)?;
            if part.contains('\\') {
                return Err(Errno::EINVAL);
            }
            cur.push(part);
            let is_last = idx + 1 == parts.len();
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(Errno::ELOOP);
                    }
                    if !is_last && !meta.file_type().is_dir() {
                        return Err(Errno::ENOTDIR);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if is_last && allow_missing_leaf {
                        return Ok(cur);
                    }
                    return Err(Errno::ENOENT);
                }
                Err(err) => return Err(map_io_err(&err)),
            }
        }
        Ok(cur)
    }

    fn backing_path(&self, backing: &Backing) -> Result<PathBuf> {
        match backing {
            Backing::Path(p) => self.resolve_contained(p, false),
            Backing::Orphan(_) | Backing::MetaOnly => Err(Errno::ESTALE),
        }
    }

    fn verify_meta_for_io(
        &self,
        meta: &fs::Metadata,
        expected_fp: Option<Fingerprint>,
        expected_ino: Option<u64>,
    ) -> Result<()> {
        if meta.file_type().is_symlink() {
            return Err(Errno::ELOOP);
        }
        if !meta.file_type().is_file() {
            return Err(Errno::EISDIR);
        }
        if let Some(fp) = expected_fp {
            let (_, mtime_ns) = meta_mtime_ns(meta);
            let actual = Fingerprint {
                size: meta.len(),
                mtime_ns,
            };
            if actual != fp {
                return Err(Errno::ESTALE);
            }
        }
        if let Some(ino) = expected_ino {
            let id = file_identity(meta);
            if self.retained.borrow().get(&ino) != Some(&id) {
                return Err(Errno::ESTALE);
            }
        }
        Ok(())
    }

    fn open_no_follow(path: &Path, write: bool, create_new: bool, truncate: bool) -> Result<File> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        if write {
            opts.write(true);
        }
        if create_new {
            opts.create_new(true);
        } else if write {
            opts.create(true);
        }
        if truncate {
            opts.truncate(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(path).map_err(|e| map_io_err(&e))
    }

    fn collect_moved_files(&self, base_rel: &str, abs: &Path, out: &mut Vec<(String, Fingerprint)>) {
        let Ok(entries) = fs::read_dir(abs) else {
            return;
        };
        for item in entries.flatten() {
            let Ok(name) = item.file_name().into_string() else {
                continue;
            };
            let child_abs = item.path();
            let Ok(meta) = fs::symlink_metadata(&child_abs) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let child_rel = if base_rel.is_empty() {
                name
            } else {
                format!("{base_rel}/{name}")
            };
            if meta.file_type().is_dir() {
                self.collect_moved_files(&child_rel, &child_abs, out);
            } else if meta.file_type().is_file() {
                let (_, mtime_ns) = meta_mtime_ns(&meta);
                out.push((
                    child_rel,
                    Fingerprint {
                        size: meta.len(),
                        mtime_ns,
                    },
                ));
            }
        }
    }
}

impl HostTree for NativeHostTree {
    fn stat_path<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Option<HostEntry>> {
        Box::pin(async move {
            let abs = match self.resolve_contained(path, false) {
                Ok(p) => p,
                Err(Errno::ENOENT) => return Ok(None),
                Err(e) => return Err(e),
            };
            let meta = match fs::symlink_metadata(&abs) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(map_io_err(&e)),
            };
            meta_to_host_entry(&abs, &meta).map(Some)
        })
    }

    fn list_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Vec<(String, HostEntry)>> {
        Box::pin(async move {
            let abs = self.resolve_contained(path, false)?;
            let meta = fs::symlink_metadata(&abs).map_err(|e| map_io_err(&e))?;
            if meta.file_type().is_symlink() {
                return Err(Errno::ELOOP);
            }
            if !meta.file_type().is_dir() {
                return Err(Errno::ENOTDIR);
            }
            let mut entries = Vec::new();
            for item in fs::read_dir(&abs).map_err(|e| map_io_err(&e))? {
                let item = item.map_err(|e| map_io_err(&e))?;
                let Ok(name) = item.file_name().into_string() else {
                    continue;
                };
                if abi::fs::check_component(&name).is_err() {
                    continue;
                }
                let child_path = item.path();
                let Ok(child_meta) = fs::symlink_metadata(&child_path) else {
                    continue;
                };
                // Skip symlinks and special device/socket nodes on the host tree so they
                // cannot be followed or forged inside OS.
                if let Ok(entry) = meta_to_host_entry(&child_path, &child_meta) {
                    entries.push((name, entry));
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(entries)
        })
    }

    fn create_file<'a>(
        &'a self,
        path: &'a str,
        create_new: bool,
        truncate: bool,
    ) -> BoxFuture<'a, HostEntry> {
        Box::pin(async move {
            self.require_writable()?;
            let abs = self.resolve_contained(path, true)?;
            let file = Self::open_no_follow(&abs, true, create_new, truncate)?;
            let meta = file.metadata().map_err(|e| map_io_err(&e))?;
            meta_to_host_entry(&abs, &meta)
        })
    }

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, HostEntry> {
        Box::pin(async move {
            self.require_writable()?;
            let abs = self.resolve_contained(path, true)?;
            fs::create_dir(&abs).map_err(|e| map_io_err(&e))?;
            let meta = fs::symlink_metadata(&abs).map_err(|e| map_io_err(&e))?;
            meta_to_host_entry(&abs, &meta)
        })
    }

    fn read_file<'a>(
        &'a self,
        backing: &'a Backing,
        offset: u64,
        len: usize,
        expected_fp: Option<Fingerprint>,
        expected_ino: Option<u64>,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let abs = self.backing_path(backing)?;
            let mut file = Self::open_no_follow(&abs, false, false, false)?;
            let meta = file.metadata().map_err(|e| map_io_err(&e))?;
            self.verify_meta_for_io(&meta, expected_fp, expected_ino)?;
            if offset >= meta.len() || len == 0 {
                return Ok(Vec::new());
            }
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| map_io_err(&e))?;
            let want = (meta.len() - offset).min(len as u64) as usize;
            let mut buf = vec![0u8; want];
            let mut total = 0usize;
            while total < want {
                let n = file.read(&mut buf[total..]).map_err(|e| map_io_err(&e))?;
                if n == 0 {
                    break;
                }
                total += n;
            }
            buf.truncate(total);
            Ok(buf)
        })
    }

    fn write_file<'a>(
        &'a self,
        backing: &'a Backing,
        offset: u64,
        data: &'a [u8],
        append: bool,
        expected_fp: Option<Fingerprint>,
        expected_ino: Option<u64>,
    ) -> BoxFuture<'a, (Written, Fingerprint)> {
        Box::pin(async move {
            self.require_writable()?;
            let abs = self.backing_path(backing)?;
            let mut file = Self::open_no_follow(&abs, true, false, false)?;
            let meta = file.metadata().map_err(|e| map_io_err(&e))?;
            self.verify_meta_for_io(&meta, expected_fp, expected_ino)?;
            let pos = if append { meta.len() } else { offset };
            file.seek(SeekFrom::Start(pos))
                .map_err(|e| map_io_err(&e))?;
            file.write_all(data).map_err(|e| map_io_err(&e))?;
            let after = file.metadata().map_err(|e| map_io_err(&e))?;
            let (_, mtime_ns) = meta_mtime_ns(&after);
            Ok((
                Written {
                    offset: pos,
                    len: data.len(),
                },
                Fingerprint {
                    size: after.len(),
                    mtime_ns,
                },
            ))
        })
    }

    fn set_file_len<'a>(
        &'a self,
        backing: &'a Backing,
        size: u64,
        expected_fp: Option<Fingerprint>,
        expected_ino: Option<u64>,
    ) -> BoxFuture<'a, Fingerprint> {
        Box::pin(async move {
            self.require_writable()?;
            let abs = self.backing_path(backing)?;
            let file = Self::open_no_follow(&abs, true, false, false)?;
            let meta = file.metadata().map_err(|e| map_io_err(&e))?;
            self.verify_meta_for_io(&meta, expected_fp, expected_ino)?;
            file.set_len(size).map_err(|e| map_io_err(&e))?;
            let after = file.metadata().map_err(|e| map_io_err(&e))?;
            let (_, mtime_ns) = meta_mtime_ns(&after);
            Ok(Fingerprint {
                size: after.len(),
                mtime_ns,
            })
        })
    }

    fn flush_file<'a>(
        &'a self,
        backing: &'a Backing,
        data_only: bool,
        expected_fp: Option<Fingerprint>,
        expected_ino: Option<u64>,
    ) -> BoxFuture<'a, Fingerprint> {
        Box::pin(async move {
            let abs = self.backing_path(backing)?;
            let file = Self::open_no_follow(&abs, !self.read_only, false, false)?;
            let meta = file.metadata().map_err(|e| map_io_err(&e))?;
            self.verify_meta_for_io(&meta, expected_fp, expected_ino)?;
            if data_only {
                file.sync_data().map_err(|e| map_io_err(&e))?;
            } else {
                file.sync_all().map_err(|e| map_io_err(&e))?;
            }
            let after = file.metadata().map_err(|e| map_io_err(&e))?;
            let (_, mtime_ns) = meta_mtime_ns(&after);
            Ok(Fingerprint {
                size: after.len(),
                mtime_ns,
            })
        })
    }

    fn retain_host_entry<'a>(&'a self, ino: u64, path: &'a str, is_dir: bool) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let abs = self.resolve_contained(path, false)?;
            let meta = fs::symlink_metadata(&abs).map_err(|e| map_io_err(&e))?;
            if meta.file_type().is_symlink() {
                return Err(Errno::ELOOP);
            }
            if is_dir != meta.file_type().is_dir() {
                return Err(Errno::ESTALE);
            }
            self.retained.borrow_mut().insert(ino, file_identity(&meta));
            Ok(())
        })
    }

    fn verify_host_entry<'a>(
        &'a self,
        ino: u64,
        path: &'a str,
        is_dir: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(&expected) = self.retained.borrow().get(&ino) else {
                return Ok(true);
            };
            let Ok(abs) = self.resolve_contained(path, false) else {
                return Ok(false);
            };
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                return Ok(false);
            };
            if meta.file_type().is_symlink() || is_dir != meta.file_type().is_dir() {
                return Ok(false);
            }
            Ok(file_identity(&meta) == expected)
        })
    }

    fn forget_host_entry<'a>(&'a self, ino: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.retained.borrow_mut().remove(&ino);
            Ok(())
        })
    }

    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.require_writable()?;
            let abs = self.resolve_contained(path, false)?;
            let meta = fs::symlink_metadata(&abs).map_err(|e| map_io_err(&e))?;
            if meta.file_type().is_symlink() {
                return Err(Errno::ELOOP);
            }
            if meta.file_type().is_dir() {
                return Err(Errno::EISDIR);
            }
            fs::remove_file(&abs).map_err(|e| map_io_err(&e))
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.require_writable()?;
            let abs = self.resolve_contained(path, false)?;
            if abs == self.root {
                return Err(Errno::EBUSY);
            }
            let meta = fs::symlink_metadata(&abs).map_err(|e| map_io_err(&e))?;
            if meta.file_type().is_symlink() {
                return Err(Errno::ELOOP);
            }
            if !meta.file_type().is_dir() {
                return Err(Errno::ENOTDIR);
            }
            fs::remove_dir(&abs).map_err(|e| map_io_err(&e))
        })
    }

    fn move_entry<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
        is_dir: bool,
    ) -> BoxFuture<'a, Vec<(String, Fingerprint)>> {
        Box::pin(async move {
            self.require_writable()?;
            let from_abs = self.resolve_contained(from, false)?;
            let to_abs = self.resolve_contained(to, true)?;
            if from_abs == self.root || to_abs == self.root {
                return Err(Errno::EBUSY);
            }
            fs::rename(&from_abs, &to_abs).map_err(|e| map_io_err(&e))?;
            let mut moved = Vec::new();
            if is_dir {
                self.collect_moved_files(to, &to_abs, &mut moved);
            } else if let Ok(meta) = fs::symlink_metadata(&to_abs)
                && meta.file_type().is_file()
            {
                let (_, mtime_ns) = meta_mtime_ns(&meta);
                moved.push((
                    to.to_string(),
                    Fingerprint {
                        size: meta.len(),
                        mtime_ns,
                    },
                ));
            }
            Ok(moved)
        })
    }

    fn move_to_orphan<'a>(&'a self, _path: &'a str, _ino: u64) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn restore_orphan<'a>(&'a self, _ino: u64, _to: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn remove_orphan(&self, _ino: u64) -> BoxFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn list_orphans(&self) -> BoxFuture<'_, Vec<u64>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// Mount a real canonicalized host Linux directory as a POSIX [`vfs::Filesystem`] backed by
/// [`vfs::hostfs::HostFs::directory`] and [`NativeHostTree`].
pub async fn mount_native_host_directory(
    root_dir: &Path,
    grant: HostGrant,
    generation: u64,
    clock: Clock,
) -> Result<Rc<dyn Filesystem>> {
    let tree = NativeHostTree::new(root_dir, grant.read_only)?;
    let sim = SimProfile::new();
    let fs = HostFs::directory(
        grant,
        generation,
        tree,
        sim.meta_handle(),
        sim.locks_handle(1),
        clock,
    )
    .await?;
    Ok(Rc::new(fs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_core::permissions::Identity;
    use vfs::{Cred, OpenOptions};

    fn test_tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "os-native-host-dir-{tag}-{}-{}",
            std::process::id(),
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn host_directory_reads_writes_and_blocks_symlink_escape() {
        let dir = test_tempdir("rw-escape");
        let outside = test_tempdir("outside");
        fs::write(dir.join("hello.txt"), b"from-linux-host").unwrap();
        fs::write(outside.join("secret.txt"), b"outside-secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("escape.txt")).unwrap();

        let grant = HostGrant {
            owner: Identity::root(),
            read_only: false,
            execute: false,
        };
        let fs = mount_native_host_directory(&dir, grant, 1, Box::new(|| (1_700_000_000, 0)))
            .await
            .unwrap();
        let cred = Cred::root();
        let root = fs.root();

        // Read existing host file.
        let entry = fs.lookup(&cred, &root, "hello.txt").await.unwrap();
        let open = fs
            .open(&cred, &entry.handle, OpenOptions::new().read(true))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = fs.read_at(&open, &mut buf, 0).await.unwrap();
        assert_eq!(&buf[..n], b"from-linux-host");

        // Create and write a new file back to the Linux host directory.
        let (created, wopen) = fs
            .create(
                &cred,
                &root,
                "created.txt",
                0o644,
                OpenOptions::new().read(true).write(true).create_new(true),
            )
            .await
            .unwrap();
        assert_eq!(created.metadata.file_type, FileType::File);
        fs.write_at(&wopen, b"written-from-os", vfs::WriteAt::Offset(0))
            .await
            .unwrap();
        assert_eq!(
            fs::read(dir.join("created.txt")).unwrap(),
            b"written-from-os"
        );

        // Symlink escape must NEVER resolve through HostFs (fail closed with ELOOP or ENOENT).
        #[cfg(unix)]
        {
            let esc = fs.lookup(&cred, &root, "escape.txt").await;
            assert!(
                matches!(esc, Err(Errno::ELOOP | Errno::ENOENT)),
                "expected symlink escape rejection, got {esc:?}"
            );
            // Listing directory omits host symlinks.
            let entries = fs.read_dir(&cred, &root).await.unwrap();
            assert!(!entries.iter().any(|e| e.name == "escape.txt"));
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[tokio::test]
    async fn host_directory_read_only_rejects_writes_and_traversal() {
        let dir = test_tempdir("ro");
        fs::write(dir.join("note.txt"), b"readonly").unwrap();
        let tree = NativeHostTree::new(&dir, true).unwrap();
        assert_eq!(
            tree.resolve_contained("../etc/passwd", false).unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            tree.resolve_contained("/etc/passwd", false).unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            tree.create_file("new.txt", true, false).await.unwrap_err(),
            Errno::EROFS
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
