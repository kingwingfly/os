//! Networking and local socket protocol engines (mirroring Linux `net/`):
//! - `unix_sock`: `AF_UNIX` `SOCK_STREAM`/`SOCK_DGRAM`/`SOCK_SEQPACKET`, `SO_PEERCRED`,
//!   `SCM_RIGHTS`, `SockArena`, and cycle-collecting `unix_gc` (`net/unix/af_unix.c`).

pub mod unix_sock;
