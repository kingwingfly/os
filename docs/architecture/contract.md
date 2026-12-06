# Architecture Contract (v2)

Authoritative kernel, VFS, mount, IPC, GUI, boot, and boundary invariants for OS. Detailed subsystem docs live alongside this contract in [boot-and-roadmap.md](boot-and-roadmap.md), [storage.md](storage.md), [gui-and-present.md](gui-and-present.md), [cloud-iam.md](cloud-iam.md), and [cluster-and-network.md](cluster-and-network.md).

## Contents

- [1. Definitions and evidence](#1-definitions-and-evidence)
- [2. Decisions](#2-decisions)
  - [2.1 What an instance is](#21-what-an-instance-is-decided-amended-in-l0c)
  - [2.2 Where kernel code lives](#22-where-kernel-code-lives-decided)
  - [2.3 Remote filesystem & cloud protocols](#23-the-remote-filesystem-protocol-decided-amended-in-l0c)
  - [2.4 Trust boundaries](#24-who-is-trusted-for-what-decided-amended-in-l0c)
  - [2.5 Filesystem identity and metadata](#25-filesystem-identity-and-metadata-per-driver-decided-amended-in-l0c)
  - [2.6 Filesystem capability profiles](#26-filesystem-capability-profiles-decided)
  - [2.7 Mounts and namespaces](#27-mounts-and-namespaces-decided-amended-in-l0c)
  - [2.8 Local IPC](#28-local-ipc-decided)
  - [2.9 GUI surfaces](#29-gui-surfaces-decided)
  - [2.10 Versioning](#210-versioning-decided-amended-in-l0c)
  - [2.11 Native host parity](#211-native-in-the-l5-and-l6-gates-decided)
  - [2.12 Data preservation](#212-data-preservation-decided-owner-2026-11-14-amended-in-l0c)
  - [2.13 Dispatch](#213-dispatch-decided)
  - [2.14 Phase 9+ dependencies](#214-when-phase-9-may-start-and-track-dependencies-decided-amended-in-l0c)
  - [2.15 Storage substrate (`os-cowfs` v2) and three-stage offline boot](#215-storage-substrate-os-cowfs-v2-and-three-stage-offline-boot-decided)
  - [2.16 Virtual hardware, Wasm/WASIX container runtime, and cluster boundaries](#216-virtual-hardware-portable-wasmwasix-container-runtime-and-cluster-boundaries-decided)
- [3. Filesystem capability profiles](#3-filesystem-capability-profiles)
- [4. Mounts and namespaces](#4-mounts-and-namespaces)
- [5. New calls: flags and errors](#5-new-calls-flags-and-errors)
- [6. Versioned boundaries](#6-versioned-boundaries)

---

## 1. Definitions and evidence

- **Instance**: One booted OS kernel with its own root filesystem, local `/etc/{passwd,group,shadow,sudoers}`, PID 1 `/usr/bin/init`, process table, mount namespaces, and local cgroup v2 tree.
- **Host**: The environment providing storage, timers, networking, and presentation (`web/` in browsers; `crates/os-native` on native Linux).
- **Evidence**: Behavioral claims are backed by automated unit/integration tests (`npm test`), pure-Rust Chromium CDP browser E2E suites (`cargo xtask e2e --url http://127.0.0.1:8787` against a deployment or `cargo xtask e2e --dist dist` against built assets), and the recorded Linux vs OS conformance suite (`cargo xtask conformance --check --recorded` → [../compat/matrix.md](../compat/matrix.md)).

---

## 2. Decisions

### 2.1 What an instance is (Decided, amended in L0c)

One browser tab (or one native `os-native` process) boots one independent OS instance backed by local `os-cowfs` v2 (`@` + `@home`) and signed read-only Release v3 `ImageFs` at `/usr` (`ML-DSA-87` manifest signatures, SHA-384 digests, dual-signed `os.trust.rotation.v3` root trust). Multiple tabs of the same browser profile share one `os-cowfs` backing store using exclusive writer locks with O(1) `ForkOnBusy` copy-on-write forks (unmodified forks are pruned on clean exit). Fresh boots start offline as local `user` (`uid 1000`, `wheel`) with zero cloud traffic; local `/etc/shadow` accepts only `$argon2id$v=19$` hashes (legacy hashes are rejected).

### 2.2 Where kernel code lives (Decided)

All portable kernel logic lives in Rust (`crates/abi`, `crates/core`, `crates/kernel`, `crates/vfs`, `crates/cowtree`, `crates/cowfs`, `crates/luks2`, `crates/image`, `crates/gui-proto`, `crates/net-policy`, `crates/oci`, `crates/cloud-iam`, `crates/sha256`, `crates/pqc-common`, `crates/pqc-verify`, `crates/pqc-auth`, `crates/pqc-tunnel`). Shared cryptographic foundations target Pure-PQC / CNSA 2.0 (`SHA-384`, `HKDF-SHA-384`, `HMAC-SHA-384`, `AES-256-GCM`, `Argon2id`, `ML-KEM-1024`, `ML-DSA-87`, and `SLH-DSA-SHA2-256s` for cold root rotation): `crates/pqc-common` (`no_std`, `#![forbid(unsafe_code)]`) supplies canonical big-endian `u32` length-prefixed encoding and RFC 5869 `HKDF-SHA-384` helpers, and `crates/sha256` provides `ResumableSha384` (221-byte versioned envelope) alongside wire-mandated OCI SHA-256 helpers. Browser JS (`web/kernel/*`, `web/wasi/*`, `web/gui/*`) and `crates/os-native` are strictly thin host adapters for Workers, IndexedDB/OPFS, `MessagePort`, DOM/canvas presentation, and native Linux I/O. Heavy browser PQC modules build as lazy-loaded standalone WASM artifacts (`dist/pqc_verify_bg.wasm`, `dist/pqc_auth_bg.wasm`, `dist/pqc_tunnel_bg.wasm`); `scripts/conformance/check-browser.mjs` enforces that `aws-lc-sys` is absent on `wasm32-unknown-unknown` and `wasm32-wasip1`, `ml-kem` and normal `pqc-auth` are absent from `os-client-kernel`, and zero `ed25519` crates appear in `Cargo.lock`.

### 2.3 The remote filesystem protocol (Decided, amended in L0c)

- **CloudFS (`CloudFs`, `/mnt/cloud`)**: Handle-addressed JSON control (`POST /api/fs`) + raw binary data (`POST /api/fs/data` with `X-OS-Filesystem` header), backed by Cloudflare Durable Object SQLite (OsAuthority schema 11) + R2. Supports multi-sysroot isolation (`org:<slug>` / `ns:<org>:<ns>` / `sr:<org>:<ns>:<sr>`).
- **Public staged files (`PublicSrvFs`, `/mnt/public`)**: Strict read-only HTTP driver over `/api/srv/*` (all mutating ops fail `EROFS`; strips write bits; zero network RPCs until accessed).
- **Pure WebSocket control channels (`/run/ws.sock` → `/api/ws/channels`)**: Bounded text/binary control frames (`<= 64 KiB`); large files and presentation decks stage through CloudFS (`/srv/present`) and read via `/mnt/public`, never through WebSocket/R2 caches.
- **Peer share (`ShareFs`) & Local Helper (`HelperFs`)**: Handle-addressed, version-negotiated protocols over Pure-PQC `pqc-tunnel` Stream E2EE (`osfs:<uuid>.<96hex>`, `OSFS_VERSION = 2`, mutual in-tunnel Argon2id PSK proof, SAS verification, `PortMessagePolicy::NegotiatedRemote`) on WebRTC/relay, and `127.0.0.1` Bearer-authenticated loopback HTTP respectively.

### 2.4 Who is trusted for what (Decided, amended in L0c)

- **Local `root` (`uid 0`)** is authoritative only inside its local instance. It never obtains remote admin authority without explicit Cloud Sign-In (Pure-PQC `ML-DSA-87` challenge-response via `crates/pqc-auth`, zero raw-password login, `ServiceAuth v2` signed tokens, monotonic scope attenuation, per-process remote credentials). Browser vault secret seeds stay confined inside the dedicated kernel/vault Worker (`web/kernel/vault-host.js`, `web/kernel/vault-worker.js`) and are never exposed as plaintext strings on the main page.
- **Remote devices** (`/dev/{archive,media,snd}`) are detached until explicitly requested in Cloud Sign-In scopes. Live `/dev/snd` WebRTC audio enforces mandatory RFC 9605 SFrame `0x0005` (`AES_256_GCM_SHA512_128`) E2EE over `RTCRtpScriptTransform`. `/dev/present` is permanently retired; unknown `/dev/*` paths fail closed (`EPERM`).
- **Apps & GUI bundles** are untrusted presentation code running in opaque-origin sandboxed iframes (`sandbox="allow-scripts"`) or Worker-owned `OffscreenCanvas`es. Privileged browser capabilities require explicit Portal IPC authorized by `SurfaceId`, capability flags, and trusted user activation.

### 2.5 Filesystem identity and metadata, per driver (Decided, amended in L0c)

Every filesystem exposes a stable `FsId` whose 53-bit `dev()` and `NodeId.ino` fit strictly within `abi::fs::JS_SAFE` (`2^53 - 1`), ensuring lossless `st_dev`/`st_ino`/`d_ino` across Rust, JSON, and JS. Metadata, POSIX modes, `setgid` inheritance, sticky-bit symlink/hardlink protections, POSIX ACLs, and `user.*` xattrs follow `os-core` rules where declared by each driver's capability profile (see [storage.md](storage.md)).

### 2.6 Filesystem capability profiles (Decided)

Every `Filesystem` declares its exact `FsCapabilities` (writer model, durability point, links, symlinks, xattrs, ACLs, locks, rename atomicity, open-unlink survival). Callers inspect capabilities rather than hardcoding filesystem names; unsupported features fail closed with POSIX errnos (`EPERM`, `EOPNOTSUPP`, `EROFS`, `EXDEV`).

### 2.7 Mounts and namespaces (Decided, amended in L0c)

Each process belongs to a `MountNamespace` (`crates/vfs/src/namespace.rs`). System boot populates `system_namespace()`; each login session clones `system_namespace()` and replaces session-private carriers (`/mnt/local`, `/mnt/shared`, `/opt/private`). Local `/etc/fstab` entries mount onto `system_namespace()` before session namespaces clone, and late PID 1 mounts (such as `_netdev` entries after `cloud.mount`) propagate into active session namespaces. User-owned mounts enforce owner-only visibility by default unless `/etc/fuse.conf` enables `user_allow_other` and the mount opts into `allow_other`.

### 2.8 Local IPC (Decided)

- **Pipes & UNIX 98 PTYs**: Shared-memory ring buffers (`SharedArrayBuffer` + `Atomics.wait`) with POSIX `O_NONBLOCK`, `EPIPE`/`SIGPIPE`, and controlling-terminal job control (`TIOCSCTTY`, `SIGWINCH`, `SIGTTIN`, `SIGTTOU`, `SIGHUP`).
- **AF_UNIX sockets**: Local `SOCK_STREAM` and `SOCK_DGRAM` sockets in VFS namespaces with `SO_PEERCRED` (`pid`, `uid`, `gid`) and `SCM_RIGHTS` fd passing (used by `/run/init/control.sock`, `/run/mount/mountd.sock`, `/run/ws.sock`, compositor socket, etc.).

### 2.9 GUI surfaces (Decided)

`Boundary::Gui` v1 (`crates/gui-proto`) separates window management from DOM presentation:
- `/usr/bin/compositor` owns `SurfaceId`s, geometry, z-order, focus, modal grab, and drag/resize leases over AF_UNIX (`abi::gui::SOCKET`) and issues commands via `/dev/gui` ioctls.
- `SurfaceKind::Document`: hash-verified UI bundle in an opaque-origin `<iframe sandbox="allow-scripts">` communicating over dual `MessagePort`s (`<= 4096 B` JSON messages + kernel-pinned range-pull assets). Used by all **7** built-in apps (`terminal`, `files`, `mounts`, `editor`, `preview`, `settings`, `present-app`).
- `SurfaceKind::Pixel`: `OffscreenCanvas` transferred to the owning app Worker for zero-copy WebGPU / Software 2D rendering with automatic fallback on `device.lost`.
- `SurfaceKind::Host`: retired for all normal windows (`EPERM` for ordinary apps); restricted to privileged shell/greeter roles.
- Smooth 60 FPS drag/resize uses compositor-granted bounded **`LocalLease`** geometry computed directly in `HostPresentationAdapter` (`translate3d`), committing final bounds on release.

### 2.10 Versioning (Decided, amended in L0c)

Every wire, storage, and image boundary carries an explicit version (`Hello { boundary, versions }` or persisted `format_version`). Incompatible newer versions fail closed with `EPROTONOSUPPORT` and surface a non-destructive notice without auto-reloading or wiping user state.

### 2.11 "Native" in the L5 and L6 gates (Decided)

`crates/os-native` (`wasmtime`) executes the exact same portable Rust kernel, `os-cowfs`, `os-vfs`, Release v3 images, and WASI binaries on native Linux hosts, passing the same POSIX, boot, recovery, and service invariants as browser instances, with native TLS 1.3 (`rustls 0.23.48` + `aws-lc-rs 1.19.0`, TLS 1.2 compiled out) across `os-native` and `xtask` (`os-strict` and `third-party` profiles).

### 2.12 Data preservation (Decided, owner, 2026-11-14; amended in L0c)

Never silently wipe, reformat, or overwrite user data on version mismatch, corruption, or lock contention. Incompatible `os-cowfs` versions enter Stage 1 Recovery (`EPROTONOSUPPORT`); corrupt volumes offer `cowfsck` diagnostics and snapshot rollback; busy volumes fork copy-on-write (`ForkOnBusy`) or enter recovery (`Exclusive`). HostFs requires `STORE_FORMAT_VERSION = 3` and HelperFs requires `STATE_FORMAT_VERSION = 4` for existing metadata. Both reject incompatible versions with `EPROTONOSUPPORT` and preserve the store for explicit migration. HostFs also rejects a populated directory-handle registry with a missing version.

### 2.13 Dispatch (Decided)

Syscalls execute through a unified `abi::Call` batch envelope (frozen at 74 variants, verified by `scripts/conformance/check-abi.mjs`), routed locally in `client-kernel` / `os-native` for all VFS, process, IPC, mount, and cgroup calls, and forwarded to `/api/*` only for explicitly attached cloud/remote resources.

### 2.14 When Phase 9 may start and track dependencies (Decided, amended in L0c)

Core local-first OS gates (`L0`–`L6d`) are complete. Phase 9 (`os-native`, `StorageVolume`, OCI registry, `ClusterState`, `kubelet`, CSI/NBD/`containerd-shim-os-v1`) and Phase 10 (`netd`, L3 overlay + `os-cni`) are implemented on top of these frozen boundaries; future phases (`pacman`/`pacstrap` multi-kernel boot, Phases 9.2–9.4, native windowing) extend only through versioned contracts.

### 2.15 Storage substrate (`os-cowfs` v2) and three-stage offline boot (Decided)

- **`os-cowfs` v2** (`crates/cowtree`, `crates/cowfs`): MIT-licensed pure-Rust Merkle B+tree CoW filesystem and raw LBA block volume format (`COWFS_FORMAT_VERSION = 2`) over pluggable `HeadStore`/`PackStore` traits (IndexedDB/OPFS in browser, local files in `os-native`, `StorageVolume` DO in cloud), bounded to a fixed `32 MiB` wasm32 arena with O(1) snapshots/forks, SHA-384 `CasDigest([u8; 48])` content addressing (strictly separated from wire-mandated `OciSha256([u8; 32])` at the OCI boundary), client-side zero-knowledge encryption by default (Option 2 `COWE` v2 envelopes + IND-CPA `COWP` v2 packs; immutable `PublicUnencrypted` catalog sysroots opt-in only), `cowfsck`, and `send`/`recv`. See [storage.md](storage.md).
- **Three-stage zero-network boot**: `Stage 0` (Release v3 `ML-DSA-87` + SHA-384 verification via lazy `dist/pqc_verify_bg.wasm` + `OS_IMAGE_TRUST_SHA384` pin + signed `min_release_seq` anti-rollback floor + `BootProfile` + interactive `systemd-boot` menu) → `Stage 1` (`tmpfs` initramfs, `cowfsck`, `/sysroot` mount, `/boot` BLS resolution, `/proc/cmdline`, `/etc/crypttab` Linux LUKS2 AES-256-XTS unlock into kernel `dm-crypt` `/dev/mapper/*`, `switch_root`, local `/etc/fstab` mount) → `Stage 2` (PID 1 `/usr/bin/init`, unit graph, `/run/os/boot-healthy`, optional `cloud-online.target` + `_netdev` fstab). See [boot-and-roadmap.md](boot-and-roadmap.md).

### 2.16 Virtual hardware, portable Wasm/WASIX container runtime, and cluster boundaries (Decided)

- **Virtual hardware**: `/dev/vdN` (`cowfs` or raw LBA block devices), dynamic `/dev/loop-control` + `/dev/loopN`, `/dev/mapper/control` + `/dev/mapper/<name>` (Linux LUKS2 + kernel `dm-crypt`, `/sys/block/dm-N`), `/dev/net/tun` (L3 overlay), `/dev/gui`, `/dev/cloud-ctl`, and explicit remote `/dev/{archive,media,snd}`.
- **Wasm/WASIX runtime & cluster**: Strict `\0asm` execution (zero Linux ELF delegation — `\x7fELF` returns `ENOEXEC`), OCI v1.1 registry (`crates/oci`), `ClusterState` (`crates/cluster-state`), `kubelet` + `os-task-sdk`, CSI v1.9 (`crates/os-csi` + `crates/os-nbd`), `containerd-shim-os-v1`, `netd` (`crates/net-policy`), and `os-cni`. See [cluster-and-network.md](cluster-and-network.md).

---

## 3. Filesystem capability profiles

| Driver | `FsType` | Writer Model | Durability | Links / Symlinks | ACLs / Xattrs | Advisory Locks | Open-Unlink |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `os-cowfs` (`/` & `@home`) | `cowfs` | Single-writer (`ForkOnBusy` / fenced) | `TreeCommit` (`fsync`) | Hard + Sym | Full | Local (`flock` + `fcntl`) | Yes |
| `ImageFs` (`/usr`) | `image` | Read-only immutable | Immutable | Sym | Read-only | No (`EROFS` write) | N/A |
| `MemFs` (`/tmp`, `/run`, `/dev`) | `tmpfs`/`ramfs`/`devtmpfs` | Local volatile | Volatile | Hard + Sym | Full | Local | Yes |
| `ProcFs` / `Kernfs` / `CgroupFs` / `MqueueFs` | `proc`/`sysfs`/`cgroup2`/`mqueue`/`securityfs`/`debugfs` | Local volatile | Volatile | Virtual / `EPERM` | Read-only | `EINVAL` | N/A |
| `PseudoFs` (`kern_mount`) | `pipefs`/`sockfs`/`nsfs`/`anon_inodefs` | Kernel-internal | Volatile | `EPERM` | `EOPNOTSUPP` | `EINVAL` | Reclaimed on last close |
| `HostFs` (OPFS) | `hostfs` | Multi-tab profile lock | `SyncAccessHandle` + IDB strict | Hard + Sym | Full | Profile-wide Web Locks | Yes (orphan dir) |
| `HostFs` (Dir Handle) | `hostfs` | Host shared | `WritableClose` + IDB strict | Refused (`EPERM`) | Virtual | Profile-wide Web Locks | `ESTALE` |
| `HelperFs` (`os-local-helper`) | `helperfs` | Host Linux (`openat2`) | Real `fsync`/`fdatasync` | Hard + Sym | Virtual + host | Real `flock` + `F_OFD_SETLK` | Yes (`OwnedFd`) |
| `CloudFs` (`/mnt/cloud`) | `cloudfs` | Multi-writer DO SQLite + R2 | Server commit | Hard + Sym | Full + Cloud IAM | Server lease | Yes |
| `PublicSrvFs` (`/mnt/public`) | `cloudfs` (RO) | Read-only HTTP (`/api/srv`) | Read-only | Read-only | Read-only | `EOPNOTSUPP` | N/A |
| `ShareFs` (`/mnt/shared/*`) | `sharefs` | Peer-exported (`exportd`) | Peer-declared | Peer-declared | Peer-declared | Peer-declared | Peer-declared |

---

## 4. Mounts and namespaces

- Each mount entry carries `MountFlags` (`rdonly`, `nosuid`, `nodev`, `noexec`, `relatime`), ceiling flags (immutable once tightened), and optional `owner_uid`.
- Unprivileged mounts route through `mountd` (`/run/mount/mountd.sock`) and are confined to user-owned mountpoints under `/mnt/local`, `/mnt/shared`, or `/opt/private`.
- Cross-user visibility on user mounts requires `/etc/fuse.conf` containing `user_allow_other` plus explicit `-o allow_other`.
- `/proc/<pid>/mountinfo` and `/proc/mounts` render live per-namespace mount tables (standard Linux `mountinfo` escaping); `findmnt` reads live `/proc/self/mountinfo` or `/etc/fstab` (`-s`/`-F`).

---

## 5. New calls: flags and errors

### `mount(source, target, fstype, flags, data)`
Supports `MS_RDONLY`, `MS_NOSUID`, `MS_NODEV`, `MS_NOEXEC`, `MS_REMOUNT`, `MS_BIND`, `MS_MOVE`, `MS_REC`, `MS_PRIVATE`, `MS_RELATIME`. Unsupported flags return `EINVAL`; non-root callers receive `EPERM` (delegating to `mountd` for user mounts). `mount -a`, `--fstab`, `-O`, and single-target lookup resolve `/etc/fstab`.

### `umount2(target, flags)`
Supports `0`, `MNT_DETACH`, and `UMOUNT_NOFOLLOW`. Active references without `MNT_DETACH` return `EBUSY`; non-mountpoints return `EINVAL`.

### `chroot(path)`
Requires `uid 0`; target must be a directory (`ENOTDIR`), updates process root anchor without mutating mount namespace.

### `chdir(path)`, `fchdir(fd)`
Validates directory type and execute (`X_OK`) permission; `fchdir` validates open directory descriptor (`EBADF`/`ENOTDIR`).

### `fsync(fd)`, `fdatasync(fd)`, `syncfs(fd)`
Flushes according to the backing filesystem's durability contract (`EBADF` on invalid fd; `EIO` on unconfirmed remote/storage failure).

### `cowfs`, reflink, and volume-device `ioctl`s
- `FICLONE` (`cowfs` O(1) extent reflink), `cowfs` snapshot/subvolume/send/recv/fsck/OCI ioctls on `/dev/vdN` (`VBLK_IOCTL_PAYLOAD_MAX = 10 MiB`, matching `CONTROL_BODY_MAX` to carry up to `512` `DekWrapV2` recipient wraps per update).
- `cryptsetup` uses `os-luks2` for Linux LUKS2 keyslots strictly enforcing 512-bit AES-256-XTS (`key_bits = 512`, `aes-xts-plain64`, SHA-512 AF-split, Argon2id default or PBKDF2-HMAC-SHA512, interoperating with `cryptsetup --hash sha512 --key-size 512`). It briefly holds the volume key for `DM_DEV_CREATE` and zeroizes its buffers immediately after setup. Kernel `DmCryptRegistry` retains the active key for sector I/O on a pinned backing `FileRef` and zeroizes it when the mapping is released.
- Dynamic loop device control (`LOOP_CTL_GET_FREE`, `LOOP_CTL_ADD`, `LOOP_CTL_REMOVE`) on `/dev/loop-control` and backing attach/detach on `/dev/loopN`.

### `unshare(flags)`, `setns(fd, nstype)`
Supports `CLONE_NEWNS` (requires `uid 0`, implies `CLONE_FS`), `CLONE_FS`, and `CLONE_FILES`; unknown flags return `EINVAL`.

### Root switch (`switch_root`)
PID 1 (`early_init`) and Stage 1 only (`EPERM` for non-PID-1, `EINVAL` once `/` is no longer Stage 1 `tmpfs`): retains oldroot fd, `MS_MOVE`s `/proc`, `/dev`, `/run`, etc. onto `/sysroot/...`, pivots `/` to `/sysroot`, `chroot(".")`, reclaims Stage 1 `tmpfs` (with full rollback to Stage 1 Recovery on any pre-pivot failure), and `exec`s `/usr/bin/init` preserving PID 1 and start time.

---

## 6. Versioned boundaries

| Boundary | Current Version | Defined In |
| --- | --- | --- |
| `HostAdapter` (page ↔ client-kernel Worker) | `2` | `web/kernel/protocol.js`, `crates/abi` |
| `ServiceAuth` (Cloud Sign-In & scoped tokens) | `2` | `crates/abi/src/auth_v2.rs` |
| `Boundary::Gui` (compositor ↔ apps / host) | `1` | `crates/gui-proto/src/lib.rs` |
| `Boundary::LocalHelper` (`os-local-helper`) | `1` | `crates/abi/src/local_helper.rs` |
| `Boundary::Export` (`exportd` / `ShareFs`) | `1` ctl / `2` `osfs` (`EXPORT_CONTROL_VERSION = 1`, `OSFS_VERSION = 2`) | `crates/abi/src/export_ctl.rs` |
| `Boundary::Volume` (remote `StorageVolume`) | `2` (`VOLUME_VERSION = 2`, `REMOTE_VOLUME_PROTOCOL = 2`) | `crates/abi/src/contract.rs`, `crates/abi/src/remote_volume.rs` |
| `pqc-tunnel` E2EE transport | `2` (`PROTOCOL_VERSION = 2`) | `crates/pqc-tunnel/src/primitives.rs` |
| `KernelBoot` (BLS + `WasmKernelDescriptor`) | `1` (`os.kernel.v3` `ML-DSA-87` + SHA-384) | `crates/abi/src/boot.rs` |
| `os-cowfs` volume format | `2` (`COWFS_FORMAT_VERSION = 2`, `PACK_VERSION` / `NODE_VERSION` / `ENVELOPE_VERSION` / `KEYRING_VERSION` = `2`) | `crates/abi/src/contract.rs`, `crates/cowtree` |
| `Release` / `Image` / `Trust` bundle schema | `2` wire / `3` manifest (`abi::contract::RELEASE_VERSION = 2`; `os_image::{IMAGE,RELEASE,TRUST,SIGNATURE,ROTATION}_VERSION = 3`) | `crates/abi/src/contract.rs`, `crates/image/src/lib.rs` |
| `HostFs` local metadata store | `3` (`STORE_FORMAT_VERSION = 3`) | `crates/vfs/src/fs/hostfs.rs` |
| `HelperFs` local metadata store | `4` (`STATE_FORMAT_VERSION = 4`) | `crates/local-helper/src/linux/store.rs` |
| `Machine` DO schema | `5` (`MACHINE_SCHEMA_VERSION = 5`) | `crates/worker/src/procs.rs` |
| `CloudFs` (`OsAuthority`) DO schema | `11` (`SCHEMA_VERSION = "11"`) | `crates/worker/src/db.rs` |
| `abi::Call` syscall enum | `74` variants (frozen) | `crates/abi/src/lib.rs` |
