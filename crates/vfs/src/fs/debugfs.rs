//! `/sys/kernel/debug` virtual filesystem (`debugfs` fstype, `DEBUGFS_MAGIC`, mirroring Linux
//! `fs/debugfs/`), built on [`crate::fs::kernfs::Kernfs`].
//!
//! Root-only (`0700`, `EACCES` for non-root callers) kernel diagnostics tree exposing live
//! [`crate::fs::KernMounts`] pseudo-inode counts (`pipefs`, `sockfs`, `nsfs`, `anon_inodefs`).

use crate::fs::KernMounts;
use crate::fs::kernfs::{Kernfs, KernfsNode, KernfsOps};
use crate::{Cred, FileType, FsId, Result, Timespec, profiles};
use abi::Errno;
use abi::contract::FsCapabilities;

/// Live kernel diagnostics provider for [`DebugFs`].
#[derive(Clone)]
pub struct DebugFsOps {
    kern_mounts: Option<KernMounts>,
}

impl DebugFsOps {
    pub fn new(kern_mounts: Option<KernMounts>) -> Self {
        Self { kern_mounts }
    }
}

impl KernfsOps for DebugFsOps {
    fn capabilities(&self) -> FsCapabilities {
        profiles::DEBUGFS
    }

    fn check_access(&self, cred: &Cred, _path: &str) -> Result<()> {
        if cred.identity.id != 0 {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    fn resolve(&self, path: &str) -> Option<KernfsNode> {
        match path {
            "" => Some(KernfsNode::Dir {
                mode: 0o700,
                children: vec![
                    ("kern_mounts".into(), FileType::File),
                    ("vfs_info".into(), FileType::File),
                ],
            }),
            "kern_mounts" => {
                let text = if let Some(km) = &self.kern_mounts {
                    format!(
                        "pipefs\t{}\nsockfs\t{}\nnsfs\t{}\nanon_inodefs\t{}\n",
                        km.pipefs.live_inodes(),
                        km.sockfs.live_inodes(),
                        km.nsfs.live_inodes(),
                        km.anon_inodefs.live_inodes()
                    )
                } else {
                    "pipefs\t0\nsockfs\t0\nnsfs\t0\nanon_inodefs\t0\n".into()
                };
                Some(KernfsNode::File {
                    mode: 0o400,
                    writable: false,
                    bytes: text.into_bytes(),
                })
            }
            "vfs_info" => Some(KernfsNode::File {
                mode: 0o400,
                writable: false,
                bytes: b"vfs=os-vfs\njs_safe_bits=53\npseudo_fs=unified\n".to_vec(),
            }),
            _ => None,
        }
    }
}

/// `/sys/kernel/debug` root-only diagnostics filesystem (`debugfs`).
pub type DebugFs = Kernfs<DebugFsOps>;

pub fn new_debugfs(id: FsId, mounted_at: Timespec, kern_mounts: Option<KernMounts>) -> DebugFs {
    Kernfs::new(id, mounted_at, DebugFsOps::new(kern_mounts))
}
