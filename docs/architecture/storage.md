# Storage & Filesystems

All filesystems implement the portable Rust `vfs::Filesystem` trait (`crates/vfs`) with JS-safe 53-bit `st_dev`/`st_ino` (`<= abi::fs::JS_SAFE`) and explicit `FsCapabilities`.

## 1. `os-cowfs` & Client-Side Zero-Knowledge Encryption

- **Core (`crates/cowtree`, `crates/cowfs`, `crates/client-kernel/src/cowfs_bridge.rs`)**: MIT-licensed pure-Rust single-map Merkle B+tree CoW filesystem over pluggable `HeadStore` + `PackStore` (`COWP` packs `<= 8 MiB`) and sector-aligned **`BlockStore`** (`OSCOWB1\0`, alternating SHA-384 superblocks, non-shrinking online `BlockStore::grow_to`).
  - Uses SHA-384 `CasDigest([u8; 48])` for all OS-internal content addressing (keeping `OciSha256([u8; 32])` strictly at wire-mandated OCI boundaries) and `ResumableSha384` (`crates/sha256`, 221-byte envelope).
  - Supports `@`, `@var`, `@home`, arbitrary subvolumes, O(1) snapshots/clones, `FICLONE` reflinks, `cowfsck` (including `ScopedShared` packs), GC, `send`/`recv`, and raw LBA block volumes (`ROOT_FEATURE_RAW_BLOCK`, `512..=65536` sector size, up to `16 TiB`), bounded to a `32 MiB` wasm32 arena.
  - **DPS roles & `/boot` ESP**: `ROOT_INO` carries `trusted.cowfs.role` (`esp`, `root`, `usr`, `var`, `home`), `trusted.cowfs.layout_version`, `trusted.cowfs.etc_sha384`, and `trusted.repart.*`. The dedicated local ESP (`os-esp-boot-v1`) stores BLS entries, `.extra.d/`, `/homed-keys/*.json`, and UKIs independently of `/`.
  - **Concurrency & safety**: Exclusive writer locks per volume UUID (`ForkOnBusy` creates an O(1) CoW fork pruned if unmodified); incompatible newer `format_version` fails `EPROTONOSUPPORT` into recovery.
- **Zero-Knowledge Encryption (`VolumeEncryptionMode::Encrypted` default)**:
  - **`COWE` envelopes**: authenticated plaintext outer header exposing only strictly ascending typed `outer_edges` (`CasDigest[48] || child_level[1]`) and `outer_blocks`, plus random-nonce AES-256-GCM encrypted `Node`/`RootObject` so servers run GC reachability without seeing names or metadata.
  - **IND-CPA `COWP` packs**: `[pack_salt:32][ordinal:8][ct||tag:16]`, 30-byte trailer header (`key_epoch`, `origin_lineage_id[16]`), 62-byte index entries (`flags = 0x0002`, `raw_len = 0`), and 56-byte `trailer_sha384` footer.
  - **Keyrings & wraps**: Binary encrypted `LineageKeyring` (`COWK`) and signed `ML-KEM-1024 + ML-DSA-87` recipient DEK wraps (`<= 512`/update, `10 MiB` `VBLK_IOCTL_PAYLOAD_MAX` / `CONTROL_BODY_MAX`).
  - **Public opt-in & revocation**: `VolumeEncryptionMode::PublicUnencrypted` is restricted to immutable `official_public` catalog sysroots (locks `EROFS` once `epoch >= 1`; clients verify pinned SHA-384 root digest). Revoked epochs return HTTP `412` (`rekey_required`) with 64-bit `min_write_epoch` fencing; `Op::Fork` mints a fresh `origin_lineage_id`/DEK while keeping `ancestor_lineages`; `packs.owner_volume = ''` marks permanently shared packs; `pending_volume_revocations` drains revocations transactionally. `cowfs re-encrypt` rewrites reachable state onto a fresh lineage; plaintext OCI tar export on `Encrypted` mounts fails `EACCES`.
  - **Cryptographic factory reset**: `BOOT_IOC_FACTORY_RESET` overwrites local `/var` LUKS2 headers/keyslots (`<= 16 MiB`) and reseeds local `/var`, and optionally invokes `POST /api/volumes/factory-reset` (`Operation::FactoryResetVolume`) to purge remote wraps, keyrings, snapshots, pins, and leases while advancing `incarnation`. Out-of-`/var` `security-state` and `next_attempt_id` are never cleared.

## 2. Immutable Images (`ImageFs`) & `OverlayFs`

- **`ImageFs` & Package Bundles (`crates/image`, `crates/package`, `crates/pqc-verify`, `crates/vfs/src/fs/imagefs.rs`)**: `ImageFs` serves `Initramfs`, `RootTemplate`, `Base` (`/usr`), `Sysext` (`/usr`, `/opt`), and `Confext` (`/etc`); `crates/package` (`pacman` / `pacstrap`) verifies and stages dual-signed `DdiKind::App` bundles with read-only `nodev,nosuid` isolation descriptors.
  - Enforces mandatory **dual PQC signatures** (`ML-DSA-87` + `SLH-DSA-SHA2-256s` over identical canonical bytes across release, image, OCI artifact, kernel, catalog DDI, package repository index, delegation, and trust-rotation manifests) and per-chunk SHA-384. `official_public` catalog DDIs additionally require an offline cold-root delegation rooted in pinned `OS_IMAGE_TRUST_SHA384`.
- **`OverlayFs` (`crates/vfs/src/fs/overlayfs.rs`, `/dev/ext-ctl`)**:
  - Stacks ordered RO lowers (`<= 64` lowers, max depth `2`) with optional ephemeral `tmpfs` upperdir/workdir (strictly under `systemd.volatile=yes`). `OverlayFs::new_ro` enforces `ceiling_rdonly = true` (`EROFS` on writes).
  - Handles both `CharDevice("0:0")` / `trusted.overlay.opaque` and OCI `.wh.<name>` / `.wh..wh..opq` whiteouts (hidden from callers), atomic 64 KiB copy-up, open-fd redirection, and `locked_base_paths` (`/etc/os-release`, `/usr/lib/os-release`, `/etc/initrd-release`, `/usr/lib/initrd-release`, `/etc/os-trust`, `/etc/os/homed-keys`).

## 3. UEFI GPT, Virtual Block/Loop Devices, & LUKS2 Tokens

- **Pure-Rust UEFI GPT & Partitioning Tools (`crates/cowfs/src/gpt.rs`, `crates/os-native/src/gpt_disk.rs`)**: Protective MBR, Primary/Backup `"EFI PART"` headers + 128-entry CRC32 arrays, 1 MiB alignment, UAPI DPS Type GUIDs, and attribute bits (`FACTORY_RESET` 59, `READ_ONLY` 60, `NO_AUTO` 63). `SliceBlockBacking` mounts `BlockStore` directly over GPT slices with online `grow_to` via `systemd-repart`. Interactive and scripted storage CLI tools include `lsblk`, `fdisk`, `cfdisk`, `mkfs.fat` (FAT32 ESP, `>= 33 MiB`), `mkfs.cowfs`, and `btrfs` (subvolume/snapshot/filesystem interface over `os-cowfs`).
- **`/dev/vdN` & `/dev/loopN`**: Managed `os-cowfs` / raw LBA block devices (`VBLK_IOCTL_PAYLOAD_MAX = 10 MiB`) and dynamic file-backed loop devices (`/dev/loop-control`).
- **LUKS2 & `dm-crypt` (`/dev/mapper/control`, `crates/luks2`, `crates/vfs/src/drivers/dmcrypt.rs`)**:
  - Strictly enforces 512-bit `aes-xts-plain64`, SHA-512 AF-split/PBKDF2, and Argon2id default (`32 MiB`, 4 iters, 1 thread). Kernel `DmCryptRegistry` retains active keys strictly in memory against pinned `FileRef`s and zeroizes on removal (`/sys/block/dm-N` exposes non-secret status).
  - **Tokens**: `os-pqc-mlkem1024` (`OSCR` wrapped passphrase for `Encrypt=pqc` / `cryptsetup open --host-key`) and native-only `systemd-tpm2` (`systemd-cryptenroll --tpm2-pcrs=11+12+13`, strictly rejecting PCR 14 with `EINVAL`, failing `ENODEV` on browser `SoftwareVault`).

## 4. Portable Encrypted Homes (`systemd-homed`) & `importctl`

- **`systemd-homed` (`crates/abi/src/homed.rs`, `/dev/homed-ctl`, `homectl`)**:
  - Allocates dynamic human UIDs/GIDs in **`60001..=60513`**, projecting secret-free entries read-only into `/run/systemd/userdb/{passwd,group}` (`0644`, password `x`) while leaving static `/etc/{passwd,group,shadow}` immutable.
  - Signs `HomedRecord` with `ML-DSA-87`; trusted signer keys come exclusively from kernel-pinned `Trust.homed_keys`, immutable `/etc/os/homed-keys/*.json`, or Stage 0 pinned `/boot/homed-keys/*.json` (never `/var` or `/home`). Argon2id (`$argon2id$v=19$`) verifiers (`HomedPrivileged`) live solely in encrypted `~/.identity` (`0600 root:root`), bound by `privileged_hash_sha384`.
  - **Backends**: local LUKS2 (`/home/<user>.home` → `/dev/mapper/home-<user>`, `OSCOWB1\0` `BlockStore`, 2-phase crash-safe keyslot rotation, portable `export`/`import`) and Cloud ZK (`cowfs_cloud`, `home:<user>`).
- **`importctl` (`crates/utilities/src/importctl*.rs`)**: Linux-faithful `.tar`/`.tar.gz` importer enforcing archive safety (traversal, NUL, symlink, device, quota checks) without rejecting ELF binaries or libraries (`\0asm` is enforced only at `execve`), plus `build-sysext`/`build-confext` deterministic `CowPack` packing and dual-sign publishing/verification.

## 5. Local, Helper, Cloud, & Shared Mounts

- **`HostFs` (`crates/vfs/src/fs/hostfs.rs`, `web/kernel/fs-store.js`)**:
  - **OPFS (`opfs:<uuid>`)**: Full POSIX modes/links/symlinks/ACLs/xattrs, atomic rename under `os-fs-ns:<uuid>` Web Lock, `/os-orphans/` open-unlink preservation, `SyncAccessHandle` + strict IDB durability, and profile-wide locks with `EDEADLK`.
  - **Browser Directory Handle (`hostfs:<uuid>`)**: Zero sidecar files in the user folder; `os-fs-dir:<uuid>` IDB tracks `HostFingerprint` (`ESTALE` on external mutation); links/symlinks return `EPERM`.
- **`HelperFs` (`crates/local-helper`)**: Loopback `127.0.0.1` (`Boundary::LocalHelper`, exact `Origin`, 256-bit Bearer token, 60 s leases), zero sidecar files (state under `$XDG_STATE_HOME/os-local-helper`), `openat2(2)` confinement, `OwnedFd` open-unlink survival, real host `flock`/`F_OFD_SETLK`.
- **`CloudFs` (`crates/worker/src/cloudfs_claims.rs`)**: Generation-bound secondary `OsAuthority` DOs + R2 over `POST /api/fs` & `/api/fs/data`, with `/api/events` inotify. Legacy `sr:default:default:default` is permanently retired; deleted claims keep monotonic `generation` (`1 → 2 → 3`) and reject stale clients with `409 stale_claim_generation`.
- **`PublicSrvFs` (`/mnt/public`)**: Strict RO HTTP driver over `/api/srv/*` (strips write bits, `EROFS` on writes, zero boot RPCs).
- **`ShareFs` (`/mnt/shared/*`)**: Peer-exported mounts (`exportd`) over WebRTC/relay wrapped in `pqc-tunnel` Stream E2EE (`osfs:<uuid>.<96hex>`, mutual Argon2id PSK proof, SAS modal) with `rwx` ceilings and immediate revocation.

## 6. Linux-Unified Virtual & Pseudo-Filesystems

`crates/vfs/src/` mirrors Linux (`vfs`/`mount`/`namespace`/`walk`, `fs/`, `drivers/`, `net/unix_sock`) with exact Linux `f_type` magics and `/proc/filesystems` registration:
- **Mountable**: `overlay`, `proc` (`/proc/{filesystems,mounts,cmdline,uptime,version,meminfo,cpuinfo,stat,loadavg,sys/kernel/*,<pid>/*}`), `sysfs` (`/sys/{block,bus/virtio,class,devices/virtual,fs,kernel}` over `kernfs`), `cgroup2` (`/sys/fs/cgroup`), `devtmpfs` (`/dev`), `devpts` (`/dev/pts`), `tmpfs`/`ramfs` (including RO `/.extra` & `/run/credentials/<unit>/`), `mqueue` (`/dev/mqueue`), `securityfs` (`/sys/kernel/security`), and root-only `debugfs` (`/sys/kernel/debug`).
- **Kernel-internal (`kern_mount`, never in `/proc/mounts`, `mount(2)` → `ENODEV`)**: `pipefs`, `sockfs`, `nsfs` (`/proc/<pid>/ns/*`), and `anon_inodefs` (`eventfd`, `timerfd`, `signalfd`, `epoll`, `pidfd`, `io_uring`).
