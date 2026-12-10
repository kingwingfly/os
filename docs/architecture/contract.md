# Architecture Contract (v2)

Authoritative kernel, VFS, mount, IPC, GUI, boot, control-plane, and boundary invariants for OS across Phases 1–6 (#132–#137) and Phases 9–10. Detailed subsystem docs live alongside this contract in [boot-and-roadmap.md](boot-and-roadmap.md), [storage.md](storage.md), [gui-and-present.md](gui-and-present.md), [cloud-iam.md](cloud-iam.md), and [cluster-and-network.md](cluster-and-network.md).

## Contents

- [1. Definitions and evidence](#1-definitions-and-evidence)
- [2. Decisions](#2-decisions)
  - [2.1 What an instance is](#21-what-an-instance-is-decided-amended-in-l0c--phases-16)
  - [2.2 Where kernel code lives](#22-where-kernel-code-lives-decided)
  - [2.3 Remote filesystem & cloud protocols](#23-the-remote-filesystem-protocol-decided-amended-in-l0c--phases-26)
  - [2.4 Trust boundaries](#24-who-is-trusted-for-what-decided-amended-in-l0c--phases-16)
  - [2.5 Filesystem identity and metadata](#25-filesystem-identity-and-metadata-per-driver-decided-amended-in-l0c)
  - [2.6 Filesystem capability profiles](#26-filesystem-capability-profiles-decided)
  - [2.7 Mounts and namespaces](#27-mounts-and-namespaces-decided-amended-in-l0c--phase-4)
  - [2.8 Local IPC & Varlink](#28-local-ipc--varlink-decided-amended-in-phase-6)
  - [2.9 GUI surfaces](#29-gui-surfaces-decided)
  - [2.10 Versioning](#210-versioning-decided-amended-in-l0c)
  - [2.11 Native host parity](#211-native-in-the-l5-and-l6-gates-decided-amended-in-phases-46)
  - [2.12 Data preservation](#212-data-preservation-decided-owner-2026-11-14-amended-in-l0c--phase-5)
  - [2.13 Dispatch & frozen 74-call ABI](#213-dispatch--frozen-74-call-abi-decided)
  - [2.14 Completed phases & track dependencies](#214-completed-phases--track-dependencies-decided-amended-in-phases-16)
  - [2.15 Storage substrate (`os-cowfs` v2) and three-stage offline boot](#215-storage-substrate-os-cowfs-v2-and-three-stage-offline-boot-decided)
  - [2.16 Virtual hardware, char-device control planes, Wasm/WASIX container runtime, and cluster boundaries](#216-virtual-hardware-char-device-control-planes-portable-wasmwasix-container-runtime-and-cluster-boundaries-decided)
- [3. Filesystem capability profiles](#3-filesystem-capability-profiles)
- [4. Mounts and namespaces](#4-mounts-and-namespaces)
- [5. Calls, char-device control planes, flags, and errors](#5-calls-char-device-control-planes-flags-and-errors)
- [6. Versioned boundaries](#6-versioned-boundaries)

---

## 1. Definitions and evidence

- **Instance**: One booted OS kernel with its own Amutable read-only system hierarchy (`/`, `/usr`, `/opt`, `/etc`), writable `/var` and `/home`, local `/etc/{passwd,group,shadow,sudoers}` plus dynamic `/run/systemd/userdb/{passwd,group}` (`systemd-homed`), PID 1 `/usr/bin/init`, process table, mount namespaces, and local cgroup v2 tree.
- **Host**: The environment providing storage, timers, networking, hardware attestation (native only), and presentation (`web/` in browsers; `crates/os-native` on native Linux).
- **Evidence**: Behavioral claims are backed by automated Rust workspace tests, Node unit/conformance tests (`npm test`), pure-Rust Chromium CDP browser E2E suites (`cargo xtask e2e --url http://127.0.0.1:8787` against a deployment or `cargo xtask e2e --dist dist` against built assets), and the recorded Linux vs OS conformance suite (`cargo xtask conformance --check --recorded` → [../compat/matrix.md](../compat/matrix.md)).

---

## 2. Decisions

### 2.1 What an instance is (Decided, amended in L0c & Phases 1–6)

One browser tab (or one native `os-native` process) boots one independent OS instance backed by local `os-cowfs` v2 volumes (DPS-tagged `esp`, `root`, `usr`, `var`, `home`) and dual-signed read-only **Release / Catalog DDI v4** `ImageFs` at `/usr` (`ML-DSA-87 + SLH-DSA-SHA2-256s` mandatory dual signatures, SHA-384 digests, offline cold-root delegations `ColdRootDelegationV4`, and dual-signed `os.trust.rotation.v3` root trust rotation; legacy single-signature v3 manifests are rejected). Multiple tabs of the same browser profile share one `os-cowfs` backing store using exclusive writer locks with O(1) `ForkOnBusy` copy-on-write forks (unmodified forks are pruned on clean exit). Fresh local boots start 100% offline with a clean root-only `/etc/{passwd,group,shadow,sudoers}` (no pre-seeded `user:1000`, passwordless `root::0:0:99999:7:::` strictly for trusted local TTY/seat bootstrap) while unprivileged human accounts (`60001..=60513`) are provisioned dynamically via `systemd-homed` (`homectl`) and projected read-only into `/run/systemd/userdb/{passwd,group}`; `/etc/shadow` and encrypted `homed` `~/.identity` verifiers accept only strict `$argon2id$v=19$` hashes.

### 2.2 Where kernel code lives (Decided)

All portable kernel, storage, VFS, IAM, image, and control-plane logic lives in Rust (`crates/abi`, `crates/core`, `crates/kernel`, `crates/vfs`, `crates/cowtree`, `crates/cowfs`, `crates/luks2`, `crates/image`, `crates/gui-proto`, `crates/net-policy`, `crates/oci`, `crates/cloud-iam`, `crates/sha256`, `crates/pqc-common`, `crates/pqc-verify`, `crates/pqc-auth`, `crates/pqc-tunnel`, `crates/varlink`). Native Linux host adapters live in `crates/os-native`, `crates/local-helper`, `crates/os-csi`, `crates/os-nbd`, `crates/os-cni`, `crates/containerd-shim-os`, and the **native-only** pure-Rust TPM 2.0 crate `crates/os-tpm2` (`os-tpm2`, `#![forbid(unsafe_code)]`, hard `compile_error!` on `wasm32`).

Shared cryptographic foundations target Pure-PQC / CNSA 2.0 (`SHA-384`, `HKDF-SHA-384`, `HMAC-SHA-384`, `AES-256-GCM`, `Argon2id`, `ML-KEM-1024`, `ML-DSA-87`, and `SLH-DSA-SHA2-256s`):
- `crates/pqc-common` (`no_std`, `#![forbid(unsafe_code)]`) supplies canonical big-endian `u32` length-prefixed encoding and RFC 5869 `HKDF-SHA-384` helpers; `crates/sha256` provides `ResumableSha384` (221-byte versioned envelope) alongside wire-mandated OCI SHA-256 helpers.
- `crates/image` (`os-image`) enforces mandatory v4 dual `ML-DSA-87 + SLH-DSA-SHA2-256s` signatures (`DualSignatureV4`) across all six v4 domains (`os.release.v4`, `os.image.v4`, `os.oci.artifact.v4`, `os.kernel.v4`, `os.catalog.ddi.v4`, `os.delegation.v4`) and offline `ColdRootDelegationV4` delegations for `official_public` DDIs.
- `crates/varlink` (`os-varlink`, `#![forbid(unsafe_code)]`) provides NUL-delimited Varlink framing, `.varlink` IDL validation, `org.varlink.service` introspection, deterministic OpenAPI 3.1.0 projection, and fail-closed local (`SO_PEERCRED`) + remote (Cloud IAM `ML-DSA-87` SA JWT) authorization on both native Linux and `wasm32-wasip1`.
- Browser JS (`web/kernel/*`, `web/wasi/*`, `web/gui/*`) and `crates/os-native` remain thin host adapters. Heavy browser PQC modules compile with `--profile size` (`scripts/build.mjs`, `Cargo.toml`) as lazy-loaded standalone WASM artifacts (`dist/pqc_verify_bg.wasm`, `dist/pqc_auth_bg.wasm`, `dist/pqc_tunnel_bg.wasm`).
- `scripts/conformance/check-browser.mjs` enforces automated isolation and size gates:
  - `aws-lc-sys` = 0 on `wasm32-unknown-unknown` and `wasm32-wasip1`
  - Native TPM2 crates (`os-tpm2`, `tss-esapi*`, `tpm2*`, `tpm-protocol*`, `tcti*`) = 0 on `wasm32-unknown-unknown` and `wasm32-wasip1` (across `--workspace` and all shipped browser/WASI crates)
  - `ml-kem` = 0, normal `pqc-auth` = 0, and `os-image/signing` (default feature) = 0 in `os-client-kernel`; dual publisher keygen/signing exports (`wasm_generate_publisher_key*`, `wasm_sign_*publisher_dual`) stay exclusively in lazy `dist/pqc_auth_bg.wasm` (`slh-dsa` present in `pqc-auth`, absent from `dist/client_kernel.js`)
  - Zero `ed25519` crates in `Cargo.lock`
  - Every raw `dist/*.wasm` artifact `<= 25 MiB` (`26,214,400` bytes) under `--profile size`

### 2.3 The remote filesystem protocol (Decided, amended in L0c & Phases 2–6)

- **CloudFS (`CloudFs`, `/mnt/cloud` or `/mnt/sysroots/<org>/<ns>/<slug>`)**: Handle-addressed JSON control (`POST /api/fs`) + raw binary data (`POST /api/fs/data`), backed by Cloudflare Durable Object SQLite (`OsAuthority` `SCHEMA_VERSION = "11"`) + R2. The implicit global default sysroot (`sr:default:default:default`) and `org:default` are permanently retired; every `cloudfs` request requires explicit `X-OS-Sysroot` and monotonic positive `X-OS-Sysroot-Generation` (`>= 1`) headers (stale generations fail `409 stale_claim_generation`). Every cloud account receives an isolated personal workspace (`org:personal-<uid>`, `ns:personal-<uid>:default`).
- **Public staged files (`PublicSrvFs`, `/mnt/public`)**: Strict read-only HTTP driver over `/api/srv/*` (all mutating ops fail `EROFS`; strips write bits; zero network RPCs until accessed).
- **Pure WebSocket control channels (`/run/ws.sock` → `/api/ws/channels`)**: Bounded text/binary control frames (`<= 64 KiB`); large files and presentation decks stage through CloudFS (`/srv/present`) and read via `/mnt/public`, never through WebSocket/R2 caches.
- **Peer share (`ShareFs`) & Local Helper (`HelperFs`)**: Handle-addressed, version-negotiated protocols over Pure-PQC `pqc-tunnel` Stream E2EE (`osfs:<uuid>.<96hex>`, `OSFS_VERSION = 2`, mutual in-tunnel Argon2id PSK proof, SAS verification, `PortMessagePolicy::NegotiatedRemote`) on WebRTC/relay, and `127.0.0.1` Bearer-authenticated loopback HTTP respectively.
- **Remote Varlink control plane**: Exposes the 8 `io.systemd.*` Varlink interfaces over Wave F `os_strict` TLS 1.3 natively (`NativeVarlinkTlsServer`) and over lazy `pqc-tunnel` Stream E2EE in browsers (`web/kernel/varlink-bridge.js`), backed by `POST /api/varlink/authorize` (Cloud IAM RBAC + RFC 9964 `ML-DSA-87` SA JWT) and stateless `GET /api/varlink/openapi` (OpenAPI 3.1.0).

### 2.4 Who is trusted for what (Decided, amended in L0c & Phases 1–6)

- **Local `root` (`uid 0`)** is authoritative only inside its local instance. It never obtains remote admin authority without explicit Cloud Sign-In (Pure-PQC `ML-DSA-87` challenge-response via `crates/pqc-auth`, zero raw-password login, `ServiceAuth v2` signed tokens, monotonic scope attenuation, per-process remote credentials). On the Cloud control plane, all accounts are equal: `uid == 0` has zero cross-tenant bypasses and may manage only its own `bootstrap-root` break-glass toggle with active `pqcSudo`. Browser vault secret seeds stay confined inside the dedicated kernel/vault Worker (`web/kernel/vault-host.js`, `web/kernel/vault-worker.js`) and are never exposed as plaintext strings on the main page.
- **Remote devices** (`/dev/{archive,media,snd}`) are detached until explicitly requested in Cloud Sign-In scopes. Live `/dev/snd` WebRTC audio enforces mandatory RFC 9605 SFrame `0x0005` (`AES_256_GCM_SHA512_128`) E2EE over `RTCRtpScriptTransform`. `/dev/present` is permanently retired; unknown `/dev/*` paths fail closed (`EPERM`).
- **Apps & GUI bundles** are untrusted presentation code running in opaque-origin sandboxed iframes (`sandbox="allow-scripts"`) or Worker-owned `OffscreenCanvas`es. Privileged browser capabilities require explicit Portal IPC authorized by `SurfaceId`, capability flags, and trusted user activation.
- **Hardware attestation honesty**: Native `os-native` Linux instances report hardware/simulator TPM 2.0 capabilities through `crates/os-tpm2` (`/dev/tpmrm0`, `swtpm`, or built-in wire simulator). Browser Wasm instances always run `abi::tpm_ctl::SoftwareVault`, reporting `has_tpm2 == false` and failing closed (`ENODEV`) on hardware TPM2 operations — never spoofing hardware attestation.

### 2.5 Filesystem identity and metadata, per driver (Decided, amended in L0c)

Every filesystem exposes a stable `FsId` whose 53-bit `dev()` and `NodeId.ino` fit strictly within `abi::fs::JS_SAFE` (`2^53 - 1`), ensuring lossless `st_dev`/`st_ino`/`d_ino` across Rust, JSON, and JS. Metadata, POSIX modes, `setgid` inheritance, sticky-bit symlink/hardlink protections, POSIX ACLs, and `user.*` xattrs follow `os-core` rules where declared by each driver's capability profile (see [storage.md](storage.md)).

### 2.6 Filesystem capability profiles (Decided)

Every `Filesystem` declares its exact `FsCapabilities` (writer model, durability point, links, symlinks, xattrs, ACLs, locks, rename atomicity, open-unlink survival). Callers inspect capabilities rather than hardcoding filesystem names; unsupported features fail closed with POSIX errnos (`EPERM`, `EOPNOTSUPP`, `EROFS`, `EXDEV`).

### 2.7 Mounts and namespaces (Decided, amended in L0c & Phase 4)

Each process belongs to a `MountNamespace` (`crates/vfs/src/namespace.rs`). System boot populates `system_namespace()` with an Amutable strict read-only system hierarchy (`/`, `/usr`, `/opt`, `/etc` with `OverlayFs` `ceiling_rdonly = true`, or an explicit ephemeral `tmpfs` upper layer strictly when `systemd.volatile=yes` is locked in `LockedBootPolicy`), immutable `/.extra/` staged from same-ESP `<entry>.extra.d/`, and writable `/var` and `/home`. Each login session clones `system_namespace()` and replaces session-private carriers (`/mnt/local`, `/mnt/shared`, `/opt/private`). Local `/etc/fstab` entries mount onto `system_namespace()` before session namespaces clone, and late PID 1 mounts (`_netdev` entries after `cloud.mount`) propagate into active session namespaces. User-owned mounts enforce owner-only visibility by default unless `/etc/fuse.conf` enables `user_allow_other` and the mount opts into `allow_other`.

### 2.8 Local IPC & Varlink (Decided, amended in Phase 6)

- **Pipes & UNIX 98 PTYs**: Shared-memory ring buffers (`SharedArrayBuffer` + `Atomics.wait`) with POSIX `O_NONBLOCK`, `EPIPE`/`SIGPIPE`, and controlling-terminal job control (`TIOCSCTTY`, `SIGWINCH`, `SIGTTIN`, `SIGTTOU`, `SIGHUP`).
- **AF_UNIX sockets**: Local `SOCK_STREAM` and `SOCK_DGRAM` sockets in VFS namespaces with `SO_PEERCRED` (`pid`, `uid`, `gid`) and `SCM_RIGHTS` fd passing (used by `/run/init/control.sock`, `/run/init/notify.sock`, `/run/mount/mountd.sock`, `/run/ws.sock`, `/run/gui/seat0.sock`, and Varlink sockets).
- **Varlink IPC (`/run/systemd/io.systemd.*`)**: `/usr/bin/varlinkd` (supervised by PID 1 via `varlinkd.service` with `NOTIFY_SOCKET` `READY=1`) serves NUL-delimited JSON Varlink frames (`MAX_VARLINK_FRAME_BYTES = 4 MiB`) across all 8 canonical sockets:
  - `/run/systemd/io.systemd.Manager`
  - `/run/systemd/io.systemd.Boot`
  - `/run/systemd/io.systemd.SysUpdate`
  - `/run/systemd/io.systemd.Sysext`
  - `/run/systemd/io.systemd.Confext`
  - `/run/systemd/io.systemd.Home`
  - `/run/systemd/io.systemd.Credentials`
  - `/run/systemd/io.systemd.Repart`
  Every socket exports `org.varlink.service` introspection (`GetInfo`, `GetInterfaceDescription`) and enforces the 45-method fail-closed `AUTHZ_MATRIX` (`crates/varlink/src/authz.rs`) against kernel `SO_PEERCRED` locally and Cloud IAM RBAC remotely. Inspected and invoked via `/usr/bin/varlinkctl`.

### 2.9 GUI surfaces (Decided)

`Boundary::Gui` v1 (`crates/gui-proto`) separates window management from DOM presentation:
- `/usr/bin/compositor` owns `SurfaceId`s, geometry, z-order, focus, modal grab, and drag/resize leases over AF_UNIX (`abi::gui::SOCKET`) and issues commands via `/dev/gui` ioctls (`0x4755_0001..=0x4755_000e`).
- `SurfaceKind::Document`: hash-verified UI bundle in an opaque-origin `<iframe sandbox="allow-scripts">` communicating over dual `MessagePort`s (`<= 4096 B` JSON messages + kernel-pinned range-pull assets). Used by all **7** built-in apps (`terminal`, `files`, `mounts`, `editor`, `preview`, `settings`, `present-app`).
- `SurfaceKind::Pixel`: `OffscreenCanvas` transferred to the owning app Worker for zero-copy WebGPU / Software 2D rendering with automatic fallback on `device.lost`.
- `SurfaceKind::Host`: retired for all normal windows (`EPERM` for ordinary apps); restricted to privileged shell/greeter roles.
- Smooth 60 FPS drag/resize uses compositor-granted bounded **`LocalLease`** geometry computed directly in `HostPresentationAdapter` (`translate3d`), committing final bounds on release.

### 2.10 Versioning (Decided, amended in L0c)

Every wire, storage, and image boundary carries an explicit version (`Hello { boundary, versions }` or persisted `format_version`). Incompatible newer versions fail closed with `EPROTONOSUPPORT` and surface a non-destructive notice without auto-reloading or wiping user state.

### 2.11 "Native" in the L5 and L6 gates (Decided, amended in Phases 4–6)

`crates/os-native` (`wasmtime`) executes the exact same portable Rust kernel, `os-cowfs`, `os-vfs`, `OverlayFs`, `os-varlink`, Release v4 images, and WASI binaries on native Linux hosts, passing the same POSIX, Amutable boot, recovery, `homed`, `repart` (including raw UEFI GPT disk images), and service invariants as browser instances. Native hosts additionally provide:
- Native TLS 1.3 (`rustls 0.23.48` + `aws-lc-rs 1.19.0`, TLS 1.2 compiled out) across `os-native` and `xtask` (`os-strict` and `third-party` profiles), including `NativeVarlinkTlsServer` (`--varlink-tls-listen`).
- Native-only TPM 2.0 measured boot, pre-unlock PCR 11–13 sealing, Stage 2 PCR 14 extension, `pcrlock` PolicyOR upgrades, and `TPM2_Quote` attestation (`crates/os-tpm2`, `--tpm2-device <auto|/dev/tpmrm0|swtpm:...|sim|sim:FILE>`).

### 2.12 Data preservation (Decided, owner, 2026-11-14; amended in L0c & Phase 5)

Never silently wipe, reformat, or overwrite user data on version mismatch, corruption, or lock contention. Incompatible `os-cowfs` versions enter Stage 1 Recovery (`EPROTONOSUPPORT`); corrupt volumes offer `cowfsck` diagnostics and snapshot rollback; busy volumes fork copy-on-write (`ForkOnBusy`) or enter recovery (`Exclusive`). HostFs requires `STORE_FORMAT_VERSION = 3` and HelperFs requires `STATE_FORMAT_VERSION = 4` for existing metadata; both reject incompatible versions with `EPROTONOSUPPORT` and preserve the store for explicit migration. Explicit cryptographic factory reset (`systemd-factory-reset --confirm FACTORY-RESET` / `BOOT_IOC_FACTORY_RESET`) shreds only resettable `/var` (and optional Cloud `/var`) while strictly preserving out-of-`/var` `security-state` (`min_release_seq`, key/delegation revocations) and monotonic `next_attempt_id`.

### 2.13 Dispatch & frozen 74-call ABI (Decided)

Syscalls execute through a unified `abi::Call` batch envelope, **frozen at exactly 74 variants** (compile-enforced by `scripts/conformance/check-abi.mjs` and `crates/conformance/src/abi_audit.rs`), routed locally in `os-client-kernel` / `os-native` for all VFS, process, IPC, mount, and cgroup calls, and forwarded to `/api/*` only for explicitly attached cloud/remote resources. All Phase 1–6 control planes (`cloud-ctl`, `ext-ctl`, `homed-ctl`, `boot-ctl`, `repart`, `tpm-ctl`) are implemented via typed JSON `ioctl`s on dedicated `/dev/*` character/block devices and local `AF_UNIX` Varlink sockets without adding a single variant to `abi::Call`.

### 2.14 Completed phases & track dependencies (Decided, amended in Phases 1–6)

Core local-first OS gates (`L0`–`L6d`), Phases 9–10 (`os-native`, `StorageVolume`, OCI registry, `ClusterState`, `kubelet`, CSI/NBD/`containerd-shim-os-v1`, `netd`, L3 overlay + `os-cni`), and **Amutable / ACP Phases 1–6 (#132–#137)** are complete and shipped:
- **Phase 1 (#132)**: Power actions, Stage 0 Boot Menu polish, Pure-PQC Create Account & Recovery Key 2-group spot-check, `REGISTRATION_MODE`.
- **Phase 2 (#133)**: Equal Cloud accounts (retired `org:default` & cross-tenant `uid == 0` bypass), personal workspaces, consent-based org invites/links/join requests, approved-only ZK DEK requests/rotation, dual-algorithm Publisher Keypairs, generation-bound `cloudfs` claims.
- **Phase 3 (#134)**: Dual-signed Release & Catalog DDI v4 (`os.catalog.ddi.v4`, `ColdRootDelegationV4`), UKI (`os.wasm.uki`) & write-once `LockedBootPolicy`, source-qualified `local:`/`cloud:` BLS IDs, Cloud `/boot` ESP toggle, interactive Stage 1 `crypttab`, Linux-faithful `.tar` `importctl`, Catalog Browser UI.
- **Phase 4 (#135)**: `OverlayFs`, Amutable strict RO `/`, `/usr`, `/opt`, `/etc` (`systemd.volatile=yes`), DPS volume roles, `<entry>.extra.d/` → `/.extra/`, `vpick` `systemd-sysext`/`systemd-confext` (`/dev/ext-ctl`), `systemd-homed`/`homectl` (`/dev/homed-ctl`, `60001..=60513`), clean root-only bootstrap + unprivileged `homed` desktop.
- **Phase 5 (#136)**: Atomic per-install boot-attempt state + `systemd-bless-boot` + 3x auto-fallback (`>= min_release_seq`), out-of-`/var` `security-state`, cryptographic factory reset (`systemd-factory-reset` + `FactoryResetVolume`), Stage 2 PID 1 `systemd-soft-reboot` (including browser GUI restart), PQC-sealed `systemd-creds` (`OSCR` v1), pure-Rust UEFI GPT + `BlockStore::grow_to` + `systemd-repart`, and `updatectl`/`systemd-sysupdate` (`OFFLINE_METADATA_TTL_SECS`).
- **Phase 6 (#137)**: Varlink IPC (`crates/varlink`, `/run/systemd/io.systemd.*`, `varlinkd`, `varlinkctl`, OpenAPI 3.1.0, 45-method `SO_PEERCRED`/Cloud IAM RBAC `AUTHZ_MATRIX`, Remote Varlink over `os_strict` TLS 1.3 natively & lazy `pqc-tunnel` in browser) and native-only TPM 2.0 measured boot & PCR sealing (`crates/os-tpm2`, `/dev/tpm-ctl`, pre-unlock PCR 11–13, Stage 2 PCR 14, `pcrlock`, `OSTC1`, `systemd-cryptenroll`, `Encrypt=tpm2`) with honest browser `SoftwareVault` and strict WASM dep isolation.

### 2.15 Storage substrate (`os-cowfs` v2) and three-stage offline boot (Decided)

- **`os-cowfs` v2** (`crates/cowtree`, `crates/cowfs`): MIT-licensed pure-Rust Merkle B+tree CoW filesystem and raw LBA block volume format (`COWFS_FORMAT_VERSION = 2`) over pluggable `HeadStore`/`PackStore` traits (IndexedDB/OPFS in browser, local files / `BlockStore` (`OSCOWB1\0`) over LUKS2 or UEFI GPT slices in `os-native`, `StorageVolume` DO in cloud), bounded to a fixed `32 MiB` wasm32 arena with O(1) snapshots/forks, SHA-384 `CasDigest([u8; 48])` content addressing (strictly separated from wire-mandated `OciSha256([u8; 32])` at the OCI boundary), client-side zero-knowledge encryption by default (Option 2 `COWE` v2 envelopes + IND-CPA `COWP` v2 packs; immutable `PublicUnencrypted` catalog sysroots opt-in only), DPS volume roles (`trusted.cowfs.role`), `BlockStore::grow_to`, `cowfsck`, and `send`/`recv`. See [storage.md](storage.md).
- **Three-stage zero-network boot**: `Stage 0` (Release v4 dual `ML-DSA-87 + SLH-DSA-SHA2-256s` + SHA-384 verification via lazy `dist/pqc_verify_bg.wasm` + `OS_IMAGE_TRUST_SHA384` pin + out-of-`/var` `security-state` `min_release_seq` floor + per-install `boot-state` 3x auto-fallback + interactive `systemd-boot` menu with Cloud `/boot` ESP toggle and Factory Reset modal) → `Stage 1` (`tmpfs` initramfs, UKI `os.wasm.uki` verification, `<entry>.extra.d/` → RO `/.extra/`, write-once `LockedBootPolicy` + native TPM2 pre-unlock PCR 11–13 measurements **before** interactive `/etc/crypttab` LUKS2 unlock, Amutable RO `/`, `/usr`, `/opt`, `/etc` assembly, `switch_root`) → `Stage 2` (PID 1 `/usr/bin/init`, unit graph including `varlinkd.service` & `boot-complete.target`, automatic `EXT_IOC_STAGE2_AUTO_MERGE` + native TPM2 PCR 14 extension, PQC/TPM2 `LoadCredentialEncrypted`, `/run/os/boot-healthy` + `BOOT_IOC_BLESS`, Stage 2 `systemd-soft-reboot`, optional `cloud-online.target`). See [boot-and-roadmap.md](boot-and-roadmap.md).

### 2.16 Virtual hardware, char-device control planes, portable Wasm/WASIX container runtime, and cluster boundaries (Decided)

- **Virtual hardware**: `/dev/vdN` (`cowfs` or raw LBA block devices), dynamic `/dev/loop-control` + `/dev/loopN`, `/dev/mapper/control` + `/dev/mapper/<name>` (Linux LUKS2 + kernel `dm-crypt`, `/sys/block/dm-N`), `/dev/net/tun` (L3 overlay, `0x5457_0301..=0x5457_0303`), `/dev/gui` (`0x4755_0001..=0x4755_000e`), and explicit remote `/dev/{archive,media,snd}`.
- **Char-device control planes** (typed JSON ioctls keeping `abi::Call` frozen at 74 variants):
  - `/dev/cloud-ctl` (`0x5352_0001..=0x5352_0002`, `crates/abi/src/sysroot.rs`): authenticated `/api/cloud/*`, `/api/volumes/members-keys`, `/api/volumes/<vol>/dek-requests`, and sysroot attachment.
  - `/dev/ext-ctl` (`0x5457_0401..=0x5457_0406`, `crates/abi/src/ext_ctl.rs`): `systemd-sysext` and `systemd-confext` discovery, dual-sig verification, and atomic `OverlayFs` merge/unmerge/refresh.
  - `/dev/homed-ctl` (`0x5457_0501..=0x5457_050b`, `crates/abi/src/homed.rs`): `systemd-homed`/`homectl` signed account lifecycle (`60001..=60513`), LUKS2 / cloud ZK home activation, and `/run/systemd/userdb` projection.
  - `/dev/boot-ctl` (`0x5457_0601..=0x5457_0609`, `crates/abi/src/boot_ctl.rs`): boot-attempt status/blessing/tries, out-of-`/var` `security-state`, cryptographic factory reset, and Stage 2 `systemd-soft-reboot`.
  - `/dev/vdN` `repart` (`0x5457_0701..=0x5457_0702`, `crates/abi/src/contract.rs` / `crates/abi/src/repart.rs`): managed `os-cowfs` volume listing and non-shrinking `BlockStore::grow_to` expansion.
  - `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`, `crates/abi/src/tpm_ctl.rs`): native TPM 2.0 status, PCR read, event log, quote, measure, pre-unlock seal/unseal, and `pcrlock` updates (honest `SoftwareVault` on browser/no-TPM hosts).
- **Wasm/WASIX runtime & cluster**: Strict `\0asm` execution (zero Linux ELF delegation — `\x7fELF` returns `ENOEXEC`), OCI v1.1 registry (`crates/oci`), `ClusterState` (`crates/cluster-state`), `kubelet` + `os-task-sdk`, CSI v1.9 (`crates/os-csi` + `crates/os-nbd`), `containerd-shim-os-v1`, `netd` (`crates/net-policy`), and `os-cni`. See [cluster-and-network.md](cluster-and-network.md).

---

## 3. Filesystem capability profiles

| Driver | `FsType` | Writer Model | Durability | Links / Symlinks | ACLs / Xattrs | Advisory Locks | Open-Unlink |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `os-cowfs` (`/` & `@var` / `@home` / `/boot`) | `cowfs` | Single-writer (`ForkOnBusy` / fenced) | `TreeCommit` (`fsync`) | Hard + Sym | Full | Local (`flock` + `fcntl`) | Yes |
| `ImageFs` (`/usr`) | `image` | Read-only immutable | Immutable | Sym | Read-only | No (`EROFS` write) | N/A |
| `OverlayFs` (`sysext`/`confext` & `systemd.volatile=yes`) | `overlay` | Immutable RO (`ceiling_rdonly`) or ephemeral volatile upper | Immutable / Volatile | Hard + Sym (copy-up) | Full (`trusted.overlay.*` hidden) | Local | Yes |
| `MemFs` (`/tmp`, `/run`, `/dev`, `/.extra`) | `tmpfs`/`ramfs`/`devtmpfs` | Local volatile | Volatile | Hard + Sym | Full | Local | Yes |
| `ProcFs` / `Kernfs` / `CgroupFs` / `MqueueFs` | `proc`/`sysfs`/`cgroup2`/`mqueue`/`securityfs`/`debugfs` | Local volatile | Volatile | Virtual / `EPERM` | Read-only | `EINVAL` | N/A |
| `PseudoFs` (`kern_mount`) | `pipefs`/`sockfs`/`nsfs`/`anon_inodefs` | Kernel-internal | Volatile | `EPERM` | `EOPNOTSUPP` | `EINVAL` | Reclaimed on last close |
| `HostFs` (OPFS) | `hostfs` | Multi-tab profile lock | `SyncAccessHandle` + IDB strict | Hard + Sym | Full | Profile-wide Web Locks | Yes (orphan dir) |
| `HostFs` (Dir Handle) | `hostfs` | Host shared | `WritableClose` + IDB strict | Refused (`EPERM`) | Virtual | Profile-wide Web Locks | `ESTALE` |
| `HelperFs` (`os-local-helper`) | `helperfs` | Host Linux (`openat2`) | Real `fsync`/`fdatasync` | Hard + Sym | Virtual + host | Real `flock` + `F_OFD_SETLK` | Yes (`OwnedFd`) |
| `CloudFs` (`/mnt/cloud`, `/mnt/sysroots/*`) | `cloudfs` | Multi-writer DO SQLite + R2 | Server commit | Hard + Sym | Full + Cloud IAM | Server lease | Yes |
| `PublicSrvFs` (`/mnt/public`) | `cloudfs` (RO) | Read-only HTTP (`/api/srv`) | Read-only | Read-only | Read-only | `EOPNOTSUPP` | N/A |
| `ShareFs` (`/mnt/shared/*`) | `sharefs` | Peer-exported (`exportd`) | Peer-declared | Peer-declared | Peer-declared | Peer-declared | Peer-declared |

---

## 4. Mounts and namespaces

- Each mount entry carries `MountFlags` (`rdonly`, `nosuid`, `nodev`, `noexec`, `relatime`), ceiling flags (immutable once tightened), and optional `owner_uid`.
- Unprivileged mounts route through `mountd` (`/run/mount/mountd.sock`) and are confined to user-owned mountpoints under `/mnt/local`, `/mnt/shared`, or `/opt/private`.
- Cross-user visibility on user mounts requires `/etc/fuse.conf` containing `user_allow_other` plus explicit `-o allow_other`.
- `/proc/<pid>/mountinfo` and `/proc/mounts` render live per-namespace mount tables (standard Linux `mountinfo` escaping); `findmnt` reads live `/proc/self/mountinfo` or `/etc/fstab` (`-s`/`-F`).

---

## 5. Calls, char-device control planes, flags, and errors

### `mount(source, target, fstype, flags, data)`
Supports `MS_RDONLY`, `MS_NOSUID`, `MS_NODEV`, `MS_NOEXEC`, `MS_SYNCHRONOUS`, `MS_REMOUNT`, `MS_DIRSYNC`, `MS_NOSYMFOLLOW`, `MS_NOATIME`, `MS_NODIRATIME`, `MS_BIND`, `MS_MOVE`, `MS_REC`, `MS_PRIVATE`, `MS_RELATIME`, `MS_STRICTATIME`, `MS_LAZYTIME`. Unsupported flags return `EINVAL`; non-root callers receive `EPERM` (delegating to `mountd` for user mounts). `mount -a`, `--fstab`, `-O`, and single-target lookup resolve `/etc/fstab`.

### `umount2(target, flags)`
Supports `0`, `MNT_FORCE` (root only), `MNT_DETACH`, and `UMOUNT_NOFOLLOW`. Active references without `MNT_DETACH` return `EBUSY`; non-mountpoints return `EINVAL`.

### `chroot(path)`
Requires `uid 0`; target must be a directory (`ENOTDIR`), updates process root anchor without mutating mount namespace.

### `chdir(path)`, `fchdir(fd)`
Validates directory type and execute (`X_OK`) permission; `fchdir` validates open directory descriptor (`EBADF`/`ENOTDIR`).

### `fsync(fd)`, `fdatasync(fd)`, `syncfs(fd)`
Flushes according to the backing filesystem's durability contract (`EBADF` on invalid fd; `EIO` on unconfirmed remote/storage failure).

### `cowfs`, reflink, block, and control-plane `ioctl`s
- **Reflink & CowFS volume devices (`/dev/vdN`)**: `FICLONE` (`0x4004_9409`), `FICLONERANGE` (`0x4020_940d`), CowFS snapshot/fork/info/fsck/mkfs/subvol/send/receive/gc/OCI ioctls (`0x5457_0201..=0x5457_0223`, `VBLK_IOCTL_PAYLOAD_MAX = 10 MiB`), and `repart` volume list/grow (`COWFS_IOC_REPART_LIST = 0x5457_0701`, `COWFS_IOC_REPART_GROW = 0x5457_0702`).
- **LUKS2 & `dm-crypt` (`/dev/mapper/control`)**: `DM_LIST_DEVICES` (`0xFD02`), `DM_DEV_CREATE` (`0xFD03`), `DM_DEV_REMOVE` (`0xFD04`), `DM_DEV_STATUS` (`0xFD07`). `cryptsetup` uses `os-luks2` strictly enforcing 512-bit AES-256-XTS (`key_bits = 512`, `aes-xts-plain64`, SHA-512 AF-split, Argon2id default or PBKDF2-HMAC-SHA512), plus `os-pqc-mlkem1024` and `systemd-tpm2` unlock tokens. Kernel `DmCryptRegistry` retains active keys strictly in memory against a pinned `FileRef` and zeroizes them on removal.
- **Dynamic loop devices (`/dev/loop-control`, `/dev/loopN`)**: `LOOP_SET_FD` (`0x4C00`), `LOOP_CLR_FD` (`0x4C01`), `LOOP_GET_STATUS64` (`0x4C05`), `LOOP_CTL_ADD` (`0x4C80`), `LOOP_CTL_REMOVE` (`0x4C81`), `LOOP_CTL_GET_FREE` (`0x4C82`).
- **Cloud control plane (`/dev/cloud-ctl`)**: `CLOUD_CTL_IOCTL` (`0x5352_0001`) and `CLOUD_ATTACH_IOCTL` (`0x5352_0002`).
- **L3 overlay TUN (`/dev/net/tun`)**: `TUN_IOC_INFO` (`0x5457_0301`), `TUN_IOC_STATS` (`0x5457_0302`), `TUN_IOC_SET_MTU` (`0x5457_0303`).
- **Extension overlay control (`/dev/ext-ctl`)**: `EXT_IOC_STATUS` (`0x5457_0401`), `EXT_IOC_LIST` (`0x5457_0402`), `EXT_IOC_MERGE` (`0x5457_0403`), `EXT_IOC_UNMERGE` (`0x5457_0404`), `EXT_IOC_REFRESH` (`0x5457_0405`), `EXT_IOC_STAGE2_AUTO_MERGE` (`0x5457_0406`).
- **Portable home control (`/dev/homed-ctl`)**: `HOMED_IOC_LIST` (`0x5457_0501`), `HOMED_IOC_INSPECT` (`0x5457_0502`), `HOMED_IOC_CREATE` (`0x5457_0503`), `HOMED_IOC_ACTIVATE` (`0x5457_0504`), `HOMED_IOC_DEACTIVATE` (`0x5457_0505`), `HOMED_IOC_PASSWD` (`0x5457_0506`), `HOMED_IOC_UPDATE` (`0x5457_0507`), `HOMED_IOC_REMOVE` (`0x5457_0508`), `HOMED_IOC_EXPORT` (`0x5457_0509`), `HOMED_IOC_IMPORT` (`0x5457_050a`), `HOMED_IOC_ENROLL_SIGNER` (`0x5457_050b`).
- **Boot state, factory reset, & soft-reboot control (`/dev/boot-ctl`)**: `BOOT_IOC_STATUS` (`0x5457_0601`), `BOOT_IOC_BLESS` (`0x5457_0602`), `BOOT_IOC_REGISTER_TRIES` (`0x5457_0603`), `BOOT_IOC_GET_SECURITY_STATE` (`0x5457_0604`), `BOOT_IOC_SYNC_SECURITY_STATE` (`0x5457_0605`), `BOOT_IOC_FACTORY_RESET` (`0x5457_0606`), `BOOT_IOC_SOFT_REBOOT_CHECK` (`0x5457_0607`), `BOOT_IOC_SOFT_REBOOT_PREPARE` (`0x5457_0608`), `BOOT_IOC_SOFT_REBOOT_EXEC` (`0x5457_0609`, strictly `pid == 1 && uid == 0`).
- **TPM2 / attestation control (`/dev/tpm-ctl`)**: `TPM_IOC_STATUS` (`0x5457_0801`), `TPM_IOC_READ_PCRS` (`0x5457_0802`), `TPM_IOC_EVENT_LOG` (`0x5457_0803`), `TPM_IOC_QUOTE` (`0x5457_0804`), `TPM_IOC_MEASURE` (`0x5457_0805`), `TPM_IOC_SEAL` (`0x5457_0806`), `TPM_IOC_UNSEAL` (`0x5457_0807`), `TPM_IOC_PCRLOCK_UPDATE` (`0x5457_0808`). Mutating calls require writable FD + `uid == 0`; `SoftwareVault` fails closed with `ENODEV` on hardware TPM2 ops.

### `unshare(flags)`, `setns(fd, nstype)`
Supports `CLONE_NEWNS` (requires `uid 0`, implies `CLONE_FS`), `CLONE_FS`, and `CLONE_FILES`; unknown flags return `EINVAL`.

### Root switch (`switch_root`) & Stage 2 `systemd-soft-reboot`
- **`switch_root`**: PID 1 (`early_init`) and Stage 1 only (`EPERM` for non-PID-1, `EINVAL` once `/` is no longer Stage 1 `tmpfs`): retains oldroot fd, `MS_MOVE`s `/proc`, `/dev`, `/run`, etc. onto `/sysroot/...`, pivots `/` to `/sysroot`, `chroot(".")`, reclaims Stage 1 `tmpfs` (with full rollback to Stage 1 Recovery on any pre-pivot failure), and `exec`s `/usr/bin/init` preserving PID 1 and start time.
- **Stage 2 `systemd-soft-reboot`**: `BOOT_IOC_SOFT_REBOOT_PREPARE` verifies candidate kernel (`uki_sha384`) and initrd (`initrd_sha384`) digest equality against `LockedBootPolicy` (failing `EXDEV` on mismatch) and stages the verified immutable root + extensions at `/run/nextroot`. After ordered reverse stop of Stage 2 services, PID 1 invokes `BOOT_IOC_SOFT_REBOOT_EXEC` (`pid == 1 && uid == 0`), preserving `/proc`, `/dev`, `/run`, `/sys`, `/boot`, `/var`, `/home`, and `/tmp`, atomically cuts over `/` to `/run/nextroot`, increments `/run/os/soft-reboot-count`, and re-execs `/usr/bin/init`.

---

## 6. Versioned boundaries

| Boundary | Current Version | Defined In |
| --- | --- | --- |
| `HostAdapter` (page ↔ client-kernel Worker) | `2` | `web/kernel/protocol.js`, `crates/abi/src/contract.rs` |
| `ServiceAuth` (Cloud Sign-In & scoped tokens) | `2` | `crates/abi/src/auth_v2.rs` |
| `Boundary::Gui` (compositor ↔ apps / host) | `1` | `crates/gui-proto/src/lib.rs`, `crates/abi/src/gui.rs` |
| `Boundary::LocalHelper` (`os-local-helper`) | `1` | `crates/abi/src/local_helper.rs` |
| `Boundary::Export` (`exportd` / `ShareFs`) | `1` ctl / `2` `osfs` (`EXPORT_CONTROL_VERSION = 1`, `OSFS_VERSION = 2`) | `crates/abi/src/export_ctl.rs` |
| `Boundary::Volume` (remote `StorageVolume`) | `2` (`VOLUME_VERSION = 2`, `REMOTE_VOLUME_PROTOCOL = 2`, DO `STORAGE_SCHEMA_VERSION = 4`) | `crates/abi/src/contract.rs`, `crates/abi/src/remote_volume.rs`, `crates/worker/src/storage_do.rs` |
| `pqc-tunnel` E2EE transport | `2` (`PROTOCOL_VERSION = 2`) | `crates/pqc-tunnel/src/primitives.rs` |
| `KernelBoot` (BLS + `WasmKernelDescriptor` / UKI + `LockedBootPolicy`) | `1` (`os.wasm.uki`, `os.kernel.v4` dual `ML-DSA-87 + SLH-DSA-SHA2-256s`, `LOCKED_BOOT_POLICY_VERSION = 1`) | `crates/abi/src/boot.rs` |
| `BootState` & `SecurityState` (out-of-`/var`) | `1` (`BOOT_STATE_VERSION = 1`, `SECURITY_STATE_VERSION = 1`, IDB `BOOT_PROFILE_DB_VERSION = 2`) | `crates/abi/src/boot_ctl.rs`, `web/kernel/boot-profile.js` |
| `os-cowfs` volume format | `2` (`COWFS_FORMAT_VERSION = 2`, `PACK_VERSION` / `NODE_VERSION` / `ENVELOPE_VERSION` / `KEYRING_VERSION` = `2`; `BlockStore` `OSCOWB1\0` v1) | `crates/abi/src/contract.rs`, `crates/cowtree`, `crates/cowfs/src/block_store.rs` |
| `Release` / `Image` / `Trust` / `Catalog DDI` / `Delegation` schema | `2` wire / `4` manifest (`os_image::{IMAGE,RELEASE,TRUST,SIGNATURE,CATALOG_DDI,DELEGATION}_VERSION = 4`, `ROTATION_VERSION = 3`) | `crates/abi/src/contract.rs`, `crates/image/src/lib.rs` |
| `HomedRecord` (`systemd-homed`) | `1` (`HOMED_RECORD_VERSION = 1`, `os.homed.user-record.v1` `ML-DSA-87`) | `crates/abi/src/homed.rs` |
| `OSCR` / `OSTC1` (`systemd-creds`) | `OSCR` v1 (`CRED_FORMAT_VERSION = 1`) / `OSTC1\0` (TPM2) | `crates/pqc-auth/src/creds.rs`, `crates/utilities/src/systemd_creds.rs` |
| `Varlink` IPC & OpenAPI projection | Varlink NUL-JSON / OpenAPI `3.1.0` (`8` `io.systemd.*` + `org.varlink.service` IDLs, `45`-method `AUTHZ_MATRIX`) | `crates/varlink/src/{lib,idl,authz,openapi}.rs` |
| `HostFs` local metadata store | `3` (`STORE_FORMAT_VERSION = 3`) | `crates/vfs/src/fs/hostfs.rs` |
| `HelperFs` local metadata store | `4` (`STATE_FORMAT_VERSION = 4`) | `crates/local-helper/src/linux/store.rs` |
| `ClusterState` DO schema | `2` (`CLUSTER_SCHEMA_VERSION = 2`) | `crates/cluster-state/src/schema.rs` |
| `Machine` DO schema | `5` (`MACHINE_SCHEMA_VERSION = 5`) | `crates/worker/src/procs.rs` |
| `CloudFs` (`OsAuthority`) DO schema | `11` (`SCHEMA_VERSION = "11"`) | `crates/worker/src/db.rs` |
| `abi::Call` syscall enum | `74` variants (frozen) | `crates/abi/src/lib.rs` |
