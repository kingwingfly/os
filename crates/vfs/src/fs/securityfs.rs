//! `/sys/kernel/security` virtual filesystem (`securityfs` fstype, `SECURITYFS_MAGIC`, mirroring
//! Linux `security/inode.c`), built on [`crate::fs::kernfs::Kernfs`].
//!
//! Exposes the active OS security posture (`lsm`, `capabilities`, `sandbox`, `cloud_auth`).

use crate::fs::kernfs::{Kernfs, KernfsNode, KernfsOps};
use crate::{FileType, FsId, Timespec, profiles};
use abi::contract::FsCapabilities;

/// Security posture provider for [`SecurityFs`].
pub struct SecurityFsOps;

impl KernfsOps for SecurityFsOps {
    fn capabilities(&self) -> FsCapabilities {
        profiles::SECURITYFS
    }

    fn resolve(&self, path: &str) -> Option<KernfsNode> {
        match path {
            "" => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![
                    ("capabilities".into(), FileType::File),
                    ("cloud_auth".into(), FileType::File),
                    ("lsm".into(), FileType::File),
                    ("sandbox".into(), FileType::File),
                ],
            }),
            "lsm" => Some(KernfsNode::File {
                mode: 0o444,
                writable: false,
                bytes: b"os_dac,posix_acl,service_auth_v2,gui_sandbox\n".to_vec(),
            }),
            "capabilities" => Some(KernfsNode::File {
                mode: 0o444,
                writable: false,
                bytes: b"local_root_confined=1\nremote_scope_monotonic=1\nstrict_wasm_exec=1\n"
                    .to_vec(),
            }),
            "sandbox" => Some(KernfsNode::File {
                mode: 0o444,
                writable: false,
                bytes: b"gui_iframe_opaque_origin=1\nportal_ipc=1\nelf_exec=0\n".to_vec(),
            }),
            "cloud_auth" => Some(KernfsNode::File {
                mode: 0o444,
                writable: false,
                bytes: b"protocol=ServiceAuth/2\noffline_default=1\n".to_vec(),
            }),
            _ => None,
        }
    }
}

/// `/sys/kernel/security` virtual filesystem (`securityfs`).
pub type SecurityFs = Kernfs<SecurityFsOps>;

pub fn new_securityfs(id: FsId, mounted_at: Timespec) -> SecurityFs {
    Kernfs::new(id, mounted_at, SecurityFsOps)
}
