//! Kernel-internal `nsfs` (`NSFS_MAGIC`, mirroring Linux `fs/nsfs.c`).
//!
//! Backs `/proc/<pid>/ns/*` namespace handles (`mnt:[<id>]`, `pid:[<id>]`, `uts:[<id>]`, etc.)
//! on a dedicated unmounted kernel superblock so open namespace FDs report `NSFS_MAGIC` and never
//! pin `/proc` busy on unmount.

use crate::namespace::MountNamespace;
use std::cell::RefCell;
use std::rc::Rc;

/// Linux kernel namespace kind represented on `nsfs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NsKind {
    Mnt,
    Pid,
    Uts,
    Ipc,
    Net,
    User,
    Cgroup,
}

impl NsKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mnt => "mnt",
            Self::Pid => "pid",
            Self::Uts => "uts",
            Self::Ipc => "ipc",
            Self::Net => "net",
            Self::User => "user",
            Self::Cgroup => "cgroup",
        }
    }

    pub fn format_link(self, id: u64) -> String {
        format!("{}:[{id}]", self.as_str())
    }
}

/// Kernel namespace payload carried by a `/proc/<pid>/ns/mnt` file description (`setns(2)`).
#[derive(Clone)]
pub struct MountNsFile {
    pub instance_id: String,
    pub ns: Rc<RefCell<MountNamespace>>,
}

impl MountNsFile {
    pub const fn kind(&self) -> NsKind {
        NsKind::Mnt
    }

    pub fn link_text(&self) -> String {
        self.kind().format_link(self.ns.borrow().id().0)
    }
}
