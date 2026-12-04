# Storage & Filesystems

All filesystems implement the portable Rust `vfs::Filesystem` trait (`crates/vfs`) with JS-safe 53-bit `st_dev`/`st_ino` (`<= abi::fs::JS_SAFE`) and explicit `FsCapabilities`.

## 1. Local Persistent Root & Independent `/boot` ESP (`os-cowfs` v1)
- **Crates**: `crates/cowtree`, `crates/cowfs`, `crates/client-kernel/src/cowfs_bridge.rs`.
- **Design**: Pure-Rust MIT-licensed single-map Merkle B+tree copy-on-write filesystem (`COWFS_FORMAT_VERSION = 1`) over pluggable `HeadStore` and `PackStore` (`COWP` content-addressed packs).
  - Supports `@` (root), `@home`, and arbitrary bootable subvolumes (initialized via `os-strap`), O(1) snapshots/clones, O(1) `FICLONE` extent reflinks, `cowfsck` SHA-256 verification, GC, `send`/`recv`, and raw LBA block volumes (`ROOT_FEATURE_RAW_BLOCK`, `512..=65536` sector size, up to `16 TiB`).
  - **Independent `/boot` ESP (`os-esp-boot-v1`)**: dedicated local `os-cowfs` EFI System Partition volume storing `/loader/loader.conf`, `/loader/entries/*.conf`, `/loader/oneshot`, and kernel descriptors; read in Stage 0 before mounting `/` and mounted at `/boot` across all local and Cloud sysroots.
  - Bounded to a fixed `32 MiB` wasm32 arena so browser tabs stay predictable under memory pressure.
  - **Multi-tab concurrency**: exclusive writer locks per volume UUID; `ForkOnBusy` opens an isolated O(1) CoW fork that prunes automatically on clean close if unmodified.
  - **Durability & safety**: newer incompatible `format_version` fails closed with `EPROTONOSUPPORT` into Stage 1 Recovery (never wipes data).

## 2. Immutable System Image (`ImageFs` & Release v2)
- **Crates**: `crates/image`, `crates/vfs/src/fs/imagefs.rs`, `xtask/src/package.rs`, `web/kernel/offline-installer.js`.
- **Kinds**: `Initramfs` (Stage 1 `/init` & `/usr`), `RootTemplate` (initial `/etc/*`, `/boot/*`, `/home/user`, `/mnt/*` seeded on first boot), `Base` (read-only `/usr`), `Sysext`, and `Confext`.
- Signed with Ed25519 + per-chunk SHA-256 verification; cached in browser Cache Storage / OPFS for zero-network offline boot. New generations are only promoted healthy once PID 1 writes `/run/os/boot-healthy`.

## 3. Virtual Block & Loop Devices
- **`/dev/vdN`**: Attached `os-cowfs` volumes (`/dev/vd0` rootfs, `/dev/vd1` scratch) and raw LBA block devices (`pread`/`pwrite`/`fsync`/`trim`).
- **`/dev/loop-control` & `/dev/loopN`**: Dynamic loop device allocation (`LOOP_CTL_GET_FREE`, `LOOP_CTL_ADD`, `LOOP_CTL_REMOVE`) backed by regular files.
- **`/dev/mapper/control` & `/dev/mapper/<name>` (Linux LUKS2 + kernel `dm-crypt`)**: Pure-Rust standard Linux LUKS2 (`crates/luks2`, `os-luks2`, `aes-xts-plain64`, Argon2id/PBKDF2) wired into kernel `DmCryptRegistry` (`crates/vfs/src/drivers/dmcrypt.rs`). Stage 1 unlocks keyfile entries from `/etc/crypttab`. For userspace unlock, `cryptsetup` briefly holds the volume key to issue `DM_DEV_CREATE` with the backing fd and immediately zeroizes its setup buffers. While a mapping is active, `DmCryptRegistry` holds the key and encrypts or decrypts sectors on demand against the pinned backing `FileRef`. Removing the mapping releases the reference and zeroizes the resident key. `/sys/block/dm-N` publishes non-secret status (`size`, `ro`, `dm/name`, `dm/uuid`).

## 4. Browser-Backed Local Mounts (`HostFs`)
- **Crates / Files**: `crates/vfs/src/fs/hostfs.rs`, `crates/client-kernel/src/{hostfs,mounts}.rs`, `web/kernel/fs-store.js`.
- **Two backends**:
  - **OPFS (`opfs:<uuid>`)**: Top-level OPFS workspaces (default `os-workspace`, excluding `os-orphans`). Full POSIX modes, hard links, symlinks, POSIX ACLs, `user.*` xattrs, atomic `rename`/`RENAME_NOREPLACE` under `os-fs-ns:<uuid>` Web Lock, open-unlink orphan preservation (`/os-orphans/<uuid>/<ino>`), `SyncAccessHandle.flush()` + strict IndexedDB durability, and profile-wide `flock`/`fcntl` advisory locks with `EDEADLK` deadlock detection.
  - **Browser Directory Handle (`hostfs:<uuid>`)**: `FileSystemDirectoryHandle` mounts without writing any sidecar files into the user's folder. Tracks `(path, HostFingerprint { size, mtime_ns })` in `os-fs-dir:<uuid>` IndexedDB (`STORE_FORMAT_VERSION = 3`); external host changes return `ESTALE` and reset stale metadata/ACLs to private defaults. Hard links and symlinks return `EPERM`; browser `readOnly`/`execute` permissions act as hard ceilings.
- HostFs checks `STORE_FORMAT_VERSION = 3` before using persisted metadata. A populated store or directory-handle registry with an incompatible or missing version fails with `EPROTONOSUPPORT` and preserves its records. A fresh, empty store initializes its version on first use.

## 5. Native Linux Folder Helper (`HelperFs` & `os-local-helper`)
- **Crates**: `crates/vfs/src/fs/helperfs.rs`, `crates/local-helper`.
- Mounts a host Linux directory over loopback `127.0.0.1` (`Boundary::LocalHelper` v1, exact `Origin` check, 256-bit constant-time Bearer token, 60s leases).
- **Zero sidecar files**: stores metadata (`STATE_FORMAT_VERSION = 3`, `flock`-locked) under `$XDG_STATE_HOME/os-local-helper`, refusing overlap with `--root`. HelperFs rejects older and newer state versions with `EPROTONOSUPPORT` and preserves the state file for explicit migration.
- **Linux confinement & real locks**: uses `openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS`), keys host inodes by `(subfs_relpath, subvol, subfs_fsuuid, host_ino, host_gen, host_kind)`, retains live `OwnedFd` for open-unlink survival and real `fsync`/`fdatasync`, and executes real host `flock(2)` and `F_OFD_SETLK`/`F_OFD_GETLK` locks with `EDEADLK` detection.

## 6. Cloud & Shared Mounts (`CloudFs`, `PublicSrvFs`, `ShareFs`)
- **`CloudFs` (`/mnt/cloud`)**: Handle-addressed `POST /api/fs` (JSON) + `POST /api/fs/data` (raw bytes) backed by the OsAuthority Durable Object’s SQLite store (`SCHEMA_VERSION = 11`) and R2. Supports multi-sysroot DO isolation (`sysroot_id` scoping), POSIX modes/ACLs/xattrs, server-side advisory locks, and live `/api/events` inotify notifications (keyed by browser session sid so `/usr/bin/files` refreshes live on remote changes).
- The separate Machine Durable Object stores remote process state at `MACHINE_SCHEMA_VERSION = 5`.
- **`PublicSrvFs` (`/mnt/public`)**: Strict read-only HTTP filesystem backed by `/api/srv/*` (`crates/client-kernel/src/public_srv.rs`). Exposes staged public/authenticated presentation assets (e.g. `/mnt/public/present/<room>/<file>`) with write bits stripped (`mode & 0o555`), `EROFS` on all mutating calls, and zero boot RPCs until touched.
- **`ShareFs` (`/mnt/shared/*`)**: Peer-to-peer exported folder mounts (`exportd` over WebRTC/relay, `Boundary::Export` v1) with explicit `rwx` ceilings and immediate revocation.
- **Mount sharing (`allow_other`)**: User mounts under `/mnt/local`, `/mnt/shared`, and `/opt/private` default to owner-only visibility; root can opt in via `/etc/fuse.conf` (`user_allow_other`) + `-o allow_other`.

## 7. Linux-Unified Virtual & Kernel-Internal Pseudo-Filesystems
`crates/vfs/src/` is organized like the Linux kernel into core VFS (`vfs`, `file`, `fdtable`, `context`, `mount`, `namespace`, `walk`, `locks`), **`fs/`** (all filesystem implementations + `libfs` & `kernfs`), **`drivers/`** (`vblk`, `loopdev`, `dmcrypt`, `tundev`, `guidev`), and **`net/`** (`unix_sock`). All virtual filesystems share the `vfs::Filesystem` + `vfs::File` abstraction with exact Linux `f_type` magic numbers, JS-safe 53-bit `(st_dev, st_ino)`, and automatic `/proc/filesystems` listing:

- **Mountable (visible in `/proc/mounts` and `/proc/<pid>/mountinfo`)**:
  - **`proc` (`fs::procfs`, `/proc`, `PROC_SUPER_MAGIC`)**: `/proc/filesystems`, `/proc/mounts`, `/proc/cmdline`, `/proc/uptime`, `/proc/{version,meminfo,cpuinfo,stat,loadavg}`, `/proc/sys/kernel/*`, and `/proc/<pid>/{status,stat,cmdline,cgroup,mountinfo,ns/mnt,root,cwd,fd,fdinfo}`.
  - **`sysfs` (`fs::sysfs` over `fs::kernfs`, `/sys`, `SYSFS_MAGIC`)**: live device and kernel tree backed by `VblkRegistry`, `LoopRegistry`, `DmCryptRegistry`, and `TunRegistry` (`/sys/block/{vd*,loop*,dm-*}`, `/sys/bus/virtio/devices`, `/sys/class/{block,misc,net,tty}`, `/sys/devices/virtual/*`, `/sys/fs/{cgroup,fuse/connections}`, `/sys/kernel/*`).
  - **`cgroup2` (`fs::cgroupfs`, `/sys/fs/cgroup`, `CGROUP2_SUPER_MAGIC`)**: standard Linux cgroup v2 VFS interface over `LocalProcessTable` (`mkdir`/`rmdir`, `cgroup.*`, `pids.*`, `memory.*`, `io.max`, `cpu.*`, `devices.*`).
  - **`devtmpfs` (`/dev`) & `devpts` (`/dev/pts`) (`fs::devfs`)**: local character/block/loop/mapper/TUN/GUI nodes, `/dev/shm` (`tmpfs`), and UNIX 98 slave PTYs.
  - **`tmpfs` & `ramfs` (`fs::memfs`)**: bounded/unbounded volatile in-memory filesystems (`TMPFS_MAGIC` / `RAMFS_MAGIC`).
  - **`mqueue` (`fs::mqueue`, `/dev/mqueue`, `MQUEUE_MAGIC`)**: flat POSIX priority message queue filesystem (`QSIZE:` status reads, `mq_send`/`mq_receive`).
  - **`securityfs` (`fs::securityfs` over `fs::kernfs`, `/sys/kernel/security`, `SECURITYFS_MAGIC`)**: active OS security posture (`lsm`, `capabilities`, `sandbox`, `cloud_auth`).
  - **`debugfs` (`fs::debugfs` over `fs::kernfs`, `/sys/kernel/debug`, `DEBUGFS_MAGIC`)**: root-only (`0700`) live kernel diagnostics (`kern_mounts`, `vfs_info`).
- **Kernel-internal (`fs::KernMounts` / `kern_mount` over `fs::libfs::PseudoFs`; listed as `nodev` in `/proc/filesystems`, never in `/proc/mounts`, `mount(2)` returns `ENODEV`)**:
  - **`pipefs` (`fs::pipefs`, `PIPEFS_MAGIC`)**: backs `pipe`/`pipe2` FDs (`S_IFIFO`, shared `(st_dev, st_ino)`, `F_SETPIPE_SZ`, `ESPIPE` on seek, `pipe:[<ino>]`).
  - **`sockfs` (`fs::sockfs`, `SOCKFS_MAGIC`)**: backs `AF_UNIX`/`AF_INET` FDs (`S_IFSOCK`, `ESPIPE` on seek, `socket:[<ino>]`, `ENXIO` on `open(/proc/<pid>/fd/<sock>)`).
  - **`nsfs` (`fs::nsfs`, `NSFS_MAGIC`)**: backs `/proc/<pid>/ns/*` namespace handles (`mnt:[<ns_id>]`, `NsKind`, `ESPIPE` on seek) without pinning `/proc` busy.
  - **`anon_inodefs` (`fs::anon_inodes`, `ANON_INODE_FS_MAGIC`)**: backs `EventFd` (`[eventfd]`), `TimerFd` (`[timerfd]`), `SignalFd` (`[signalfd]`), `EpollFd` (`[eventpoll]`), and `PidFd` (`[pidfd]`) with Linux-formatted `/proc/<pid>/fdinfo/<fd>`.
