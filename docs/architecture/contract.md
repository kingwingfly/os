# Architecture Contract

Authoritative kernel, VFS, mount, IPC, GUI, boot, control-plane, and boundary invariants. Detailed subsystem specs live in [boot-and-roadmap.md](boot-and-roadmap.md), [storage.md](storage.md), [gui-and-present.md](gui-and-present.md), [cloud-iam.md](cloud-iam.md), and [cluster-and-network.md](cluster-and-network.md).

## 1. Definitions and evidence

- **Instance**: One booted OS kernel with read-only system trees (`/`, `/usr`, `/opt`, `/etc`), writable `/var` and `/home`, local `/etc/{passwd,group,shadow,sudoers}` plus dynamic `/run/systemd/userdb/{passwd,group}` (`systemd-homed`), PID 1 `/usr/bin/init`, local process table, mount namespaces, and local cgroup v2.
- **Host**: The environment providing storage, timers, networking, hardware attestation (native only), and presentation (`web/` in browsers; `crates/os-native` on native Linux).
- **Evidence**: Verified by `npm test`, `cargo xtask test-js`, Chromium CDP E2E (`cargo xtask e2e`), offline conformance (`cargo xtask conformance --check --recorded` → [../compat/matrix.md](../compat/matrix.md)), and `cargo xtask check --require-dist` (`check-abi.mjs`, `check-browser.mjs`, and target-dir isolation tests).

## 2. Decisions

### 2.1 What an instance is
Each browser tab or `os-native` process boots an independent offline instance backed by local `os-cowfs` volumes (DPS roles `esp`, `root`, `usr`, `var`, `home`) and dual-signed read-only `ImageFs` at `/usr` (`ML-DSA-87 + SLH-DSA-SHA2-256s`, SHA-384; single-signature manifests rejected). Multi-tab contention uses exclusive writer locks with O(1) `ForkOnBusy` forks. Fresh local boots seed a clean root-only `/etc/{passwd,group,shadow,sudoers}` (passwordless `root` strictly for trusted local TTY/seat bootstrap; no pre-seeded `user:1000`); human accounts (`60001..=60513`) live in `systemd-homed` (`$argon2id$v=19$`).

### 2.2 Where kernel code lives
All portable kernel, storage, VFS, crypto, IAM, image, package, and Varlink logic lives in Rust (with lightweight shared libraries split across `os-core`, `os-cli`, `os-text`, `os-ansi`, `os-preview-language`, and `os-package`); browser JS (`web/`) and `crates/os-native` are thin host adapters. Cryptographic primitives use Pure-PQC suites (`SHA-384`, `HKDF-SHA-384`, `HMAC-SHA-384`, `AES-256-GCM`, `Argon2id`, `ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-SHA2-256s`; zero `ed25519`). Heavy browser PQC modules stay lazy-loaded (`<TARGET_DIR>/os/dist/pqc_{verify,auth,tunnel}_bg.wasm`), and `crates/os-tpm2` is strictly native-only (`compile_error!` on `wasm32`). See the `check-browser.mjs` isolation gate table in [cluster-and-network.md](cluster-and-network.md#7-scriptsconformancecheck-browsermjs-dependency--size-gates).

### 2.3 Remote filesystem & control protocols
- **`CloudFs`**: Handle-addressed `POST /api/fs` + `POST /api/fs/data` backed by `OsAuthority` DO + R2. `org:default` and `sr:default:default:default` are permanently retired; every `cloudfs` request requires explicit `X-OS-Sysroot` + monotonic `X-OS-Sysroot-Generation >= 1` (`409 stale_claim_generation` on mismatch).
- **`PublicSrvFs` (`/mnt/public`)**: Strict read-only HTTP driver over `/api/srv/*` (`EROFS` on writes; zero boot RPCs).
- **WebSocket channels (`/run/ws.sock` → `/api/ws/channels`)**: Small control frames (`<= 64 KiB`); decks stage in `cloudfs` (`/srv/present`) and read via `/mnt/public` or mounted `cloudfs`.
- **`ShareFs` & `HelperFs`**: Handle protocols over `pqc-tunnel` Stream E2EE (`osfs`) and Bearer-authenticated loopback `127.0.0.1` HTTP (`Boundary::LocalHelper`).
- **Remote Varlink**: Exposed over native `os_strict` TLS 1.3 and browser lazy `pqc-tunnel`, authorized via `POST /api/varlink/authorize` (Cloud IAM RBAC + RFC 9964 `ML-DSA-87` SA JWT) with stateless `GET /api/varlink/openapi`.

### 2.4 Trust boundaries
- **Local `root` (`uid 0`)** is authoritative only inside its instance and never gains cloud admin rights without explicit Cloud Sign-In (`ML-DSA-87` challenge-response, `ServiceAuth`). On the cloud control plane all accounts are equal (zero cross-tenant `uid == 0` bypass). Browser vault secret seeds stay inside dedicated Workers (`vault-host.js` / `vault-worker.js`), never on the main page.
- **Remote devices** (`/dev/{archive,media,snd}`) stay detached until explicitly scoped at Cloud Sign-In; `/dev/snd` requires RFC 9605 SFrame `0x0005` E2EE; `/dev/present` is permanently retired; unknown `/dev/*` paths fail `EPERM`.
- **Apps & bundles** run untrusted in opaque-origin sandboxed iframes or Worker-owned `OffscreenCanvas`es; privileged browser operations require typed Portal IPC with user activation.
- **Hardware attestation**: `os-native` reports real/simulator TPM 2.0 via `crates/os-tpm2`; browsers always run `abi::tpm_ctl::SoftwareVault` (`has_tpm2 == false`, failing `ENODEV` on hardware TPM2 ops).

### 2.5 Filesystem identity and metadata
Every driver exposes a stable `FsId` whose 53-bit `st_dev` and `st_ino` fit within `abi::fs::JS_SAFE` (`2^53 - 1`). POSIX modes, `setgid`, sticky-bit link protections, ACLs, and `user.*` xattrs follow `os-core` rules per driver capability profile.

### 2.6 Filesystem capability profiles
Every `Filesystem` declares its `FsCapabilities` (Section 3). Callers check capabilities rather than driver names; unsupported operations fail closed (`EPERM`, `EOPNOTSUPP`, `EROFS`, `EXDEV`).

### 2.7 Mounts and namespaces
Boot populates `system_namespace()` with Amutable read-only `/`, `/usr`, `/opt`, `/etc` (`OverlayFs` `ceiling_rdonly = true`, or ephemeral `tmpfs` upper strictly when `systemd.volatile=yes` is locked in `LockedBootPolicy`), immutable `/.extra/`, and writable `/var` and `/home`. Login sessions clone `system_namespace()` and replace session-private carriers (`/mnt/local`, `/mnt/shared`, `/opt/private`). Local `/etc/fstab` entries mount before session cloning; `_netdev` mounts propagate into active session namespaces. User mounts default to owner-only visibility unless `/etc/fuse.conf` enables `user_allow_other` and the mount requests `allow_other`.

### 2.8 Local IPC & Varlink
- **Pipes & UNIX 98 PTYs**: Shared-memory ring buffers (`SharedArrayBuffer` + `Atomics.wait`) with `O_NONBLOCK`, `EPIPE`/`SIGPIPE`, and controlling-terminal job control.
- **`AF_UNIX` sockets**: `SOCK_STREAM` and `SOCK_DGRAM` with `SO_PEERCRED` (`pid`, `uid`, `gid`) and `SCM_RIGHTS` fd passing (`/run/init/{control,notify}.sock`, `/run/mount/mountd.sock`, `/run/ws.sock`, `/run/gui/seat0.sock`, and Varlink sockets).
- **Varlink IPC**: `/usr/bin/varlinkd` serves NUL-delimited JSON Varlink (`<= 4 MiB`) over all 8 `/run/systemd/io.systemd.*` sockets, enforcing the fail-closed 45-method `AUTHZ_MATRIX` (`crates/varlink/src/authz.rs`). See [cluster-and-network.md](cluster-and-network.md#2-varlink-ipc--remote-varlink).

### 2.9 GUI surfaces
`Boundary::Gui` (`crates/gui-proto`) separates window authority (`/usr/bin/compositor` over `abi::gui::SOCKET` + `/dev/gui` ioctls `0x4755_0001..=0x4755_000e`) from DOM presentation (`HostPresentationAdapter`, `LocalLease` 60 FPS drag/resize):
- **`SurfaceKind::Document`** (all **8** built-in apps: `terminal`, `files`, `mounts`, `editor`, `preview`, `settings`, `present-app`, `sysmon`): hash-pinned bundle in `<iframe sandbox="allow-scripts">` over dual `MessagePort`s + kernel-pinned range reads.
- **`SurfaceKind::Pixel`**: transferred `OffscreenCanvas` (WebGPU with `Software2d` fallback) and native `wgpu`/`Software2d` surfaces supporting solid clears (`os.gui_paint`) and bounded `pixel-scene-v1` render-command frames (`os.gui_submit`, generation-pinned `os.gui_resize_gen` plus legacy `os.gui_resize`, host-owned WGSL pipelines).
- **`SurfaceKind::Host`**: forbidden (`EPERM`) for ordinary apps; shell/greeter only.

### 2.10 Format validation
Every wire, storage, and image boundary negotiates or validates an explicit format marker (`Hello { boundary, versions }` or persisted `format_version`). Incompatible or unknown formats fail closed with `EPROTONOSUPPORT` without wiping state.

### 2.11 Native host parity
`crates/os-native` (`wasmtime`) runs the same portable kernel, `os-cowfs`, `os-vfs`, `OverlayFs`, `os-varlink`, dual-signed release images, and WASI binaries on native Linux, adding native Linux windowing (`crates/os-native-gui`), native TLS 1.3 (`rustls` + `aws-lc-rs`, TLS 1.2 compiled out), and native-only TPM 2.0 (`crates/os-tpm2`).

### 2.12 Data preservation
Never silently wipe, reformat, or overwrite user data on version mismatch, corruption, or lock contention (`EPROTONOSUPPORT` → Stage 1 Recovery; `cowfsck` / snapshot rollback; `ForkOnBusy` or `Exclusive`). `HostFs` and `HelperFs` fail closed on unrecognized on-disk format markers. Explicit cryptographic factory reset (`BOOT_IOC_FACTORY_RESET`) shreds only `/var` (and optional Cloud `/var`) while preserving out-of-`/var` `security-state` and monotonic `next_attempt_id`.

### 2.13 Dispatch & frozen 74-call ABI
Syscalls execute through `abi::Call`, **frozen at 74 variants** (compile-enforced by `scripts/conformance/check-abi.mjs`). All kernel control planes use typed JSON ioctls on `/dev/*-ctl` devices or local `AF_UNIX` Varlink sockets without adding variants to `abi::Call`.

### 2.14 Storage substrate & three-stage offline boot
`os-cowfs` provides crash-safe Merkle B+tree volumes (SHA-384 CAS, default client-side ZK encryption, `32 MiB` wasm32 arena, `BlockStore::grow_to`, DPS roles) across browser, native, and cloud `StorageVolume` DOs ([storage.md](storage.md)). Boot proceeds offline through Stage 0 (dual-signed release verification, out-of-`/var` `security-state`, 3x auto-fallback, interactive menu) → Stage 1 (UKI, `/.extra/`, write-once `LockedBootPolicy`, interactive `crypttab`, Amutable RO layout, `switch_root`) → Stage 2 (PID 1 `/usr/bin/init`, extensions, encrypted credentials, boot blessing, `systemd-soft-reboot`) ([boot-and-roadmap.md](boot-and-roadmap.md)).

### 2.15 Virtual hardware, control planes, & cluster runtime
Virtual devices (`/dev/vdN`, `/dev/loop-control`/`loopN`, `/dev/mapper/control`, `/dev/net/tun`, `/dev/gui`, `/dev/io-uring`, remote `/dev/{archive,media,snd}`) and `/dev/{cloud,ext,homed,boot,tpm}-ctl` control planes expose typed JSON ioctls (Section 5). Execution enforces strict `\0asm` (`\x7fELF` → `ENOEXEC`) across browser, `os-native`, `kubelet`, and `containerd-shim-os-v1` ([cluster-and-network.md](cluster-and-network.md)).

## 3. Filesystem capability profiles

| Driver | `FsType` | Writer Model | Durability | Links / Symlinks | ACLs / Xattrs | Advisory Locks | Open-Unlink |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `os-cowfs` (`/` / `@var` / `@home` / `/boot`) | `cowfs` | Single-writer (`ForkOnBusy` / fenced) | `TreeCommit` (`fsync`) | Hard + Sym | Full | Local (`flock` + `fcntl`) | Yes |
| `ImageFs` (`/usr`) | `image` | Read-only immutable | Immutable | Sym | Read-only | No (`EROFS` write) | N/A |
| `OverlayFs` (`sysext`/`confext`/`volatile`) | `overlay` | Immutable RO (`ceiling_rdonly`) or volatile upper | Immutable / Volatile | Hard + Sym (copy-up) | Full (`trusted.overlay.*` hidden) | Local | Yes |
| `MemFs` (`/tmp`, `/run`, `/dev`, `/.extra`) | `tmpfs`/`ramfs`/`devtmpfs` | Local volatile | Volatile | Hard + Sym | Full | Local | Yes |
| `ProcFs` / `Kernfs` / `CgroupFs` / `MqueueFs` | `proc`/`sysfs`/`cgroup2`/`mqueue`/`securityfs`/`debugfs` | Local volatile | Volatile | Virtual / `EPERM` | Read-only | `EINVAL` | N/A |
| `PseudoFs` (`kern_mount`) | `pipefs`/`sockfs`/`nsfs`/`anon_inodefs` | Kernel-internal | Volatile | `EPERM` | `EOPNOTSUPP` | `EINVAL` | Reclaimed on last close |
| `HostFs` (OPFS) | `hostfs` | Multi-tab profile lock | `SyncAccessHandle` + IDB strict | Hard + Sym | Full | Profile-wide Web Locks | Yes (orphan dir) |
| `HostFs` (Dir Handle) | `hostfs` | Host shared | `WritableClose` + IDB strict | Refused (`EPERM`) | Virtual | Profile-wide Web Locks | `ESTALE` |
| `HelperFs` (`os-local-helper`) | `helperfs` | Host Linux (`openat2`) | Real `fsync`/`fdatasync` | Hard + Sym | Virtual + host | Real `flock` + `F_OFD_SETLK` | Yes (`OwnedFd`) |
| `CloudFs` (`/mnt/sysroots/*`, `/mnt/cloud`) | `cloudfs` | Multi-writer DO SQLite + R2 | Server commit | Hard + Sym | Full + Cloud IAM | Server lease | Yes |
| `PublicSrvFs` (`/mnt/public`) | `cloudfs` (RO) | Read-only HTTP (`/api/srv`) | Read-only | Read-only | Read-only | `EOPNOTSUPP` | N/A |
| `ShareFs` (`/mnt/shared/*`) | `sharefs` | Peer-exported (`exportd`) | Peer-declared | Peer-declared | Peer-declared | Peer-declared | Peer-declared |

## 4. Mounts and namespaces

- Mount entries carry `MountFlags` (`rdonly`, `nosuid`, `nodev`, `noexec`, `relatime`), irreversible ceiling flags, and optional `owner_uid`.
- Unprivileged mounts route through `mountd` (`/run/mount/mountd.sock`) under `/mnt/local`, `/mnt/shared`, or `/opt/private`; cross-user access requires `/etc/fuse.conf` (`user_allow_other`) + `-o allow_other`.
- `/proc/<pid>/mountinfo` and `/proc/mounts` render live per-namespace mount tables; `findmnt` reads `/proc/self/mountinfo` or `/etc/fstab` (`-s`/`-F`).

## 5. Calls, char-device control planes, flags, and errors

- **`mount(source, target, fstype, flags, data)`**: `MS_RDONLY`, `MS_NOSUID`, `MS_NODEV`, `MS_NOEXEC`, `MS_SYNCHRONOUS`, `MS_REMOUNT`, `MS_DIRSYNC`, `MS_NOSYMFOLLOW`, `MS_NOATIME`, `MS_NODIRATIME`, `MS_BIND`, `MS_MOVE`, `MS_REC`, `MS_PRIVATE`, `MS_RELATIME`, `MS_STRICTATIME`, `MS_LAZYTIME` (unknown → `EINVAL`; non-root → `EPERM`). `mount -a` / `--fstab` / `-O` parse `/etc/fstab`.
- **`umount2(target, flags)`**: `0`, `MNT_FORCE` (root only), `MNT_DETACH`, `UMOUNT_NOFOLLOW` (busy → `EBUSY`; non-mountpoint → `EINVAL`).
- **`chroot` / `chdir` / `fchdir` / `fsync` / `fdatasync` / `syncfs` / `unshare` / `setns`**: `chroot` requires `uid 0`; `unshare` supports `CLONE_NEWNS` (`uid 0`), `CLONE_FS`, `CLONE_FILES`; `setns` accepts `0` or `CLONE_NEWNS`.
- **`switch_root` & `systemd-soft-reboot`**: `switch_root` is Stage 1 PID 1 only (moves `/proc`, `/dev`, `/run`, pivots `/`, reclaims initramfs, execs `/usr/bin/init`). Stage 2 `BOOT_IOC_SOFT_REBOOT_PREPARE` verifies `uki_sha384` + `initrd_sha384` equality against `LockedBootPolicy` (`EXDEV` on mismatch) and stages `/run/nextroot`; `BOOT_IOC_SOFT_REBOOT_EXEC` (`pid == 1 && uid == 0`) swaps `/` while preserving `/proc`, `/dev`, `/run`, `/sys`, `/boot`, `/var`, `/home`, `/tmp` and re-execs `/usr/bin/init`.

### Typed JSON `ioctl` ranges

| Device | Request Range / Constants | Purpose |
| --- | --- | --- |
| `/dev/vdN` | `FICLONE` (`0x4004_9409`), `FICLONERANGE` (`0x4020_940d`), `0x5457_0201..=0x5457_0223`, `0x5457_0701..=0x5457_0702` | CowFS snapshot/fork/info/fsck/mkfs/subvol/send/recv/gc/OCI (`<= 10 MiB`), `repart` list/grow |
| `/dev/mapper/control` | `DM_LIST_DEVICES` (`0xFD02`), `DM_DEV_CREATE` (`0xFD03`), `DM_DEV_REMOVE` (`0xFD04`), `DM_DEV_STATUS` (`0xFD07`) | LUKS2 AES-256-XTS `dm-crypt` mappings (`DmCryptRegistry`) |
| `/dev/loop-control`, `/dev/loopN` | `0x4C00`, `0x4C01`, `0x4C05`, `0x4C80..=0x4C82` | Dynamic loop device attach/detach/status/allocation |
| `/dev/gui` | `0x4755_0001..=0x4755_000e` | Compositor surface & presentation control |
| `/dev/cloud-ctl` | `0x5352_0001..=0x5352_0002` | Authenticated `/api/cloud/*`, DEK requests, sysroot attach |
| `/dev/net/tun` | `0x5457_0301..=0x5457_0303` | L3 overlay TUN info, stats, MTU |
| `/dev/ext-ctl` | `0x5457_0401..=0x5457_0406` | `systemd-sysext` / `systemd-confext` status/list/merge/unmerge/refresh/auto-merge |
| `/dev/homed-ctl` | `0x5457_0501..=0x5457_050b` | `systemd-homed` account lifecycle, activation, export/import, signer enrollment |
| `/dev/boot-ctl` | `0x5457_0601..=0x5457_060a` | Boot tries/blessing, `security-state`, factory reset, Stage 2 soft-reboot, package repo anti-rollback (`BOOT_IOC_ADVANCE_REPO_GENERATION`) |
| `/dev/tpm-ctl` | `0x5457_0801..=0x5457_0808` | Native TPM 2.0 status/PCRs/log/quote/measure/seal/unseal/pcrlock (`SoftwareVault` → `ENODEV`) |
| `/dev/io-uring` | `0x5457_0901..=0x5457_0907` | Async submission/completion rings (`anon_inode:[io_uring]`, fixed files, `eventfd`, binary `os.uring_enter`) |

## 6. Protocol & storage boundaries

| Boundary | Scope | Defined In |
| --- | --- | --- |
| `abi::Call` syscall enum | `74` variants (frozen) | `crates/abi/src/lib.rs` |
| `HostAdapter` / `ServiceAuth` / `LocalHelper` / `Gui` | Host RPC, PQC auth, local helper, compositor | `crates/abi/src/{contract,auth_v2,local_helper,gui}.rs`, `crates/gui-proto` |
| `Export` (`exportd` / `ShareFs`) / `pqc-tunnel` | Peer sharing & Pure-PQC stream/datagram E2EE | `crates/abi/src/export_ctl.rs`, `crates/pqc-tunnel/src/primitives.rs` |
| `Volume` (`StorageVolume` DO) | Fenced remote CoW volume storage | `crates/abi/src/{contract,remote_volume}.rs`, `crates/worker/src/storage_do.rs` |
| `os-cowfs` & `BlockStore` | Merkle B+tree CoW packs, envelopes, block store | `crates/abi/src/contract.rs`, `crates/cowtree`, `crates/cowfs/src/block_store.rs` |
| `Release` / `Image` / `Trust` / `Catalog DDI` / `PackageIndex` | Dual-signed manifests, `DdiKind::App`, repo indexes, trust rotation, delegations | `crates/abi/src/contract.rs`, `crates/image/src/lib.rs`, `crates/package/src/lib.rs` |
| `IoUring` & `Futex` | `/dev/io-uring` ring layout (`0x5457_0901..=0x5457_0907`), `os.uring_enter`, `FutexTable` | `crates/abi/src/io_uring.rs`, `crates/kernel/src/{io_uring,futex,reactor}.rs` |
| `KernelBoot` (UKI + `LockedBootPolicy`) | Signed kernel/UKI descriptors & locked boot cmdline | `crates/abi/src/boot.rs` |
| `BootState` / `SecurityState` | Out-of-`/var` rollback floor & boot attempt tries | `crates/abi/src/boot_ctl.rs`, `web/kernel/boot-profile.js` |
| `HomedRecord` / `OSCR` / `OSTC1` | Signed portable homes & encrypted credentials | `crates/abi/src/homed.rs`, `crates/pqc-auth/src/creds.rs`, `crates/utilities/src/systemd_creds.rs` |
| `Varlink` IPC & OpenAPI | NUL-JSON / OpenAPI `3.1.0` (`8` + `1` IDLs, `45` methods) | `crates/varlink/src/{lib,idl,authz,openapi}.rs` |
| `HostFs` / `HelperFs` local metadata | Browser OPFS/DirHandle & Linux helper state | `crates/vfs/src/fs/hostfs.rs`, `crates/local-helper/src/linux/store.rs` |
| `ClusterState` / `Machine` / `OsAuthority` DO schemas | Cloud control-plane SQLite schemas | `crates/cluster-state/src/schema.rs`, `crates/worker/src/{procs,db}.rs` |
