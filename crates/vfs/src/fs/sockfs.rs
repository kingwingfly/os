//! Kernel-internal `sockfs` (`SOCKFS_MAGIC`, mirroring Linux `net/socket.c`).
//!
//! Every `AF_UNIX` or `AF_INET` socket descriptor receives a real `(st_dev, st_ino)` `S_IFSOCK`
//! inode on `sockfs`, `fstatfs` magic `SOCKFS_MAGIC`, `lseek` -> `ESPIPE`, `/proc/<pid>/fd/<n>`
//! symlink `socket:[<ino>]`, and `open("/proc/<pid>/fd/<sock>")` -> `ENXIO`.

use crate::net::unix_sock::SockId;

/// Socket transport identity attached to a `sockfs`-backed [`crate::File`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketTransport {
    Unix { sock_id: SockId, sock_type: u32 },
    Inet { af: u8, sock_type: u8 },
}

/// Socket descriptor payload attached to a `sockfs`-backed [`crate::File`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketFile {
    pub transport: SocketTransport,
}
