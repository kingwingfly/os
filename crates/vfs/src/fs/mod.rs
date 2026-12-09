//! Filesystem implementations organized like the Linux kernel `fs/` directory:
//!
//! ## Shared kernel filesystem libraries
//! - [`libfs`] (`fs/libfs.c`): shared `PseudoFs` superblock engine & `PathInoTable`
//! - [`kernfs`] (`fs/kernfs/`): shared virtual dir/attr/symlink FS engine
//!
//! ## Kernel-internal (`kern_mount`) pseudo-filesystems
//! - [`pipefs`] (`fs/pipe.c`): `pipefs` (`PIPEFS_MAGIC`)
//! - [`sockfs`] (`net/socket.c`): `sockfs` (`SOCKFS_MAGIC`)
//! - [`nsfs`] (`fs/nsfs.c`): `nsfs` (`NSFS_MAGIC`)
//! - [`anon_inodes`] (`fs/anon_inodes.c`): `anon_inodefs` (`EventFd`, `TimerFd`, `SignalFd`, `EpollFd`, `PidFd`)
//!
//! ## Mountable virtual / pseudo-filesystems
//! - [`procfs`] (`fs/proc/`): `proc` (`/proc`)
//! - [`sysfs`] (`fs/sysfs/`): `sysfs` (`/sys`, built on `kernfs`)
//! - [`cgroupfs`] (`kernel/cgroup/`): `cgroup2` (`/sys/fs/cgroup`)
//! - [`devfs`] (`drivers/base/devtmpfs.c`, `fs/devpts/`): `devtmpfs` (`/dev`) & `devpts` (`/dev/pts`)
//! - [`memfs`] (`mm/shmem.c`): `tmpfs` & `ramfs`
//! - [`mqueue`] (`ipc/mqueue.c`): `mqueue` (`/dev/mqueue`)
//! - [`securityfs`] (`security/inode.c`): `securityfs` (`/sys/kernel/security`, built on `kernfs`)
//! - [`debugfs`] (`fs/debugfs/`): `debugfs` (`/sys/kernel/debug`, built on `kernfs`)
//!
//! ## Storage, image, overlay, host, and remote filesystems
//! - [`imagefs`], [`overlayfs`], [`cloud`], [`cloud_http`], [`hostfs`], [`helperfs`], [`sharefs`], [`sharefs_ipc`]

pub mod anon_inodes;
pub mod cgroupfs;
pub mod cloud;
pub mod cloud_http;
pub mod debugfs;
pub mod devfs;
pub mod helperfs;
pub mod hostfs;
pub mod imagefs;
pub mod kernfs;
pub mod libfs;
pub mod memfs;
pub mod mqueue;
pub mod nsfs;
pub mod overlayfs;
pub mod pipefs;
pub mod procfs;
pub mod securityfs;
pub mod sharefs;
pub mod sharefs_ipc;
pub mod sockfs;
pub mod sysfs;

use crate::mount::FsType;
use std::rc::Rc;

/// Kernel-internal (`kern_mount`) pseudo-filesystem superblocks owned by a [`crate::Vfs`] instance.
#[derive(Clone)]
pub struct KernMounts {
    pub pipefs: Rc<libfs::PseudoFs>,
    pub sockfs: Rc<libfs::PseudoFs>,
    pub nsfs: Rc<libfs::PseudoFs>,
    pub anon_inodefs: Rc<libfs::PseudoFs>,
}

impl KernMounts {
    pub fn new(clock: Rc<dyn Fn() -> (u64, u32)>) -> Self {
        Self {
            pipefs: Rc::new(libfs::PseudoFs::new(FsType::PipeFs, Rc::clone(&clock))),
            sockfs: Rc::new(libfs::PseudoFs::new(FsType::SockFs, Rc::clone(&clock))),
            nsfs: Rc::new(libfs::PseudoFs::new(FsType::NsFs, Rc::clone(&clock))),
            anon_inodefs: Rc::new(libfs::PseudoFs::new(FsType::AnonInodeFs, clock)),
        }
    }
}

/// Render Linux `/proc/filesystems` directly from [`FsType::ALL`].
// INTEGRATION SEAM (P4-A): `FsType::Overlay` ("overlay", `nodev`) is automatically exposed here
// once `p4-a-abi-image` adds it to `FsType::ALL` in `crates/abi/src/contract.rs`.
pub fn format_proc_filesystems() -> String {
    let mut out = String::new();
    for &ft in FsType::ALL {
        if ft.is_nodev() {
            out.push_str("nodev\t");
        } else {
            out.push('\t');
        }
        out.push_str(ft.as_str());
        out.push('\n');
    }
    out
}
