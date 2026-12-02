# OS

A local-first POSIX operating system that boots offline in a browser tab (WebAssembly + `os-cowfs` + WASI/WASIX) and runs with the same portable Rust kernel on native Linux hosts (`os-native`), with optional opt-in CloudFS, GCP-style Cloud IAM, and Kubernetes/containerd integration.

## Highlights

- **Local-first, offline-by-default Linux boot** — 3-stage boot (`Stage 0` → `Stage 1` initramfs & `cowfsck` → `switch_root` → `Stage 2` PID 1 `/usr/bin/init`) onto browser-local persistent copy-on-write `os-cowfs` (`@` + `@home`) with O(1) `ForkOnBusy` multi-tab forks, signed Release v2 `ImageFs` `/usr`, standard Linux `/boot` (`systemd-boot` BLS Type #1 + `bootctl` + Stage 0 interactive boot menu), `/etc/fstab` (`mount -a`, `findmnt --fstab`), `/etc/crypttab` (Linux LUKS2 keyslots with Argon2id or PBKDF2 and kernel `aes-xts-plain64` mappings at `/dev/mapper/*`), and live `/proc/cmdline`.
- **Real POSIX userspace & process isolation** — Dedicated client-kernel Worker owning the VFS, mount namespaces, PTYs (`/dev/ptmx` → `/dev/pts/N`), pipes, AF_UNIX sockets, and local cgroup v2 (`pids.max`, `memory.max`, `io.max`, `devices.*`). Each process runs in its own Web Worker (`1 process = 1 Worker`, preemptively scheduled by the host OS with `Atomics.wait`/JSPI blocking, `SIGSTOP`/`SIGCONT`, and `SIGKILL` preemption). Ships **143** applets (`77` coreutils + `66` utilities), `/bin/sh` (`dash`), and `/usr/bin/osh`.
- **Wayland-style sandboxed GUI (`Boundary::Gui` v1)** — Supervised `/usr/bin/compositor` & `/usr/bin/desktop-shell` driving **7** native apps (**Terminal**, **Files**, **Mounts**, **Editor**, **Preview**, **Settings**, **Present**) in opaque-origin sandboxed iframes (`SurfaceKind::Document`) plus zero-copy `OffscreenCanvas` WebGPU/2D surfaces (`SurfaceKind::Pixel`), unified Portal IPC, and a Liquid Glass `/login.html` greeter.
- **Explicit Cloud, IAM, & Live Present** — Fresh boots start locally as `user` (`uid=1000`, `wheel`) with zero cloud traffic. Explicit **Cloud Sign-In** (`ServiceAuth v2`) attaches scoped `/mnt/cloud` (multi-sysroot DOs), remote devices (`/dev/{archive,media,snd}`), pure WebSocket control channels (`/run/ws.sock` → `/api/ws/channels`), and CloudFS-staged presentations (`/srv/present` → read-only `/mnt/public`). Governed by GCP-style Cloud IAM (Organizations → Namespaces → Sysroots, Allow/Deny, CEL conditions, Governed Tags, Policy Troubleshooter, Service Accounts, Workload Identity, Two-Layer OIDC/SSO, Audit Log).
- **Native host, OCI, CSI, & Networking** — `os-native` (`wasmtime`) kernel parity, OCI v1.1 registry, `ClusterState`, `kubelet` + `os-task-sdk`, CSI v1.9 (`os-csi` FUSE3 + `os-nbd`), `containerd-shim-os-v1`, SSRF-safe `netd` outbound gateway, and `/dev/net/tun` L3 overlay + `os-cni`.

## Quick Start

Requires Rust (with `wasm32-unknown-unknown` and `wasm32-wasip1` targets), `wasm-bindgen-cli`, `worker-build`, Node.js, and Cloudflare `wrangler` (plus Podman/Docker if running local Cloudflare Containers).

```bash
npm install
npm run setup      # create local .dev.vars and .local-password
npm run build      # compile WASI/WASM binaries, dash, client-kernel, and web assets into dist/
npm run dev        # run local Worker + assets at http://127.0.0.1:8787
npm run seed       # optional: upload seed/ demo files into CloudFS
```

Assemble a Release v2 bundle with `cargo xtask boot` and sign it with `cargo xtask sign`. Deploy to Cloudflare Workers with `npm run deploy`.

### Archives

The server-side `/dev/archive` worker device (backed by the optional `os-jobrunner` container when attached via Cloud Sign-In) handles streaming archive creation/extraction for cloud files, while local `tar`/`zip` utilities operate directly on the local VFS.

## Documentation Map

| Document | Scope |
| --- | --- |
| [AGENT.md](AGENT.md) | Maintainer & agent invariants, crate boundaries, and verification rules |
| [docs/architecture/contract.md](docs/architecture/contract.md) | Authoritative Architecture Contract v2 (`§1`–`§6`, capability profiles, syscalls, versioned boundaries) |
| [docs/architecture/boot-and-roadmap.md](docs/architecture/boot-and-roadmap.md) | Stage 0–2 boot, Linux `/boot` BLS, `/etc/fstab`, `/etc/crypttab`, process scheduling, multi-kernel WASM contract, & planned `pacman`/`pacstrap` roadmap |
| [docs/architecture/storage.md](docs/architecture/storage.md) | `os-cowfs` v1, Release v2 `ImageFs`, `/dev/vdN` & `/dev/loopN`, `CloudFs` (OsAuthority schema 11), `PublicSrvFs` (`/mnt/public`), `HostFs` (OPFS/dir-handle), `HelperFs` (`os-local-helper`) |
| [docs/architecture/gui-and-present.md](docs/architecture/gui-and-present.md) | `Boundary::Gui` v1 compositor, `Document`/`Pixel` surfaces, Portal IPC, 7 native apps, `/login.html` greeter, pure WS channels (`/run/ws.sock`), & Present (`/srv/present`) |
| [docs/architecture/cloud-iam.md](docs/architecture/cloud-iam.md) | Multi-sysroot hierarchy, GCP-style Cloud IAM (Allow/Deny/CEL/Tags/Troubleshooter), OS Login NSS, Service Accounts, Workload Identity, OIDC/SSO, Audit Log |
| [docs/architecture/cluster-and-network.md](docs/architecture/cluster-and-network.md) | `os-native`, OCI registry, `ClusterState`, `kubelet`, CSI/NBD/`containerd-shim-os-v1`, `netd`, L3 overlay + `os-cni` |
| [docs/compat/README.md](docs/compat/README.md) & [matrix.md](docs/compat/matrix.md) | Linux vs OS conformance harness and recorded compatibility matrix |
| [packages/dash/README.md](packages/dash/README.md) | Reproducible WASIX `/bin/sh` (`dash`) build & signal/job-control notes |

## Workspace Layout

The Rust workspace has 32 crates including `xtask`. The coreutils build uses a separate workspace in `crates/coreutils`. Browser code lives in `web/`.

- **Core & ABI**: `crates/abi` (syscalls, `boot` BLS/fstab/crypttab, `ws_ctl`, `mount_ctl`, `auth_v2`), `crates/sha256`, `crates/gui-proto`, `crates/net-policy`, `crates/oci`, `crates/core` (permissions, ACLs, CLI catalog of 143 applets), `crates/posix` (WASI/OS client library).
- **Kernel & Storage**: `crates/kernel` (`LocalProcessTable`, local cgroup v2, accounts), `crates/vfs` (Linux-structured VFS core + `fs/{libfs,kernfs,procfs,sysfs,cgroupfs,devfs,memfs,mqueue,securityfs,debugfs,pipefs,sockfs,nsfs,anon_inodes,imagefs,hostfs,helperfs,cloud,sharefs}`, `drivers/{vblk,loopdev,dmcrypt,tundev,guidev}`, `net/unix_sock`), `crates/cowtree` & `crates/cowfs` (Merkle B+tree CoW FS & raw LBA block volumes), `crates/luks2` (`os-luks2` keyslot and sector cryptography), `crates/image` (Release v2 manifests), `crates/client-kernel` (browser WASM kernel), `crates/os-native` (native Wasmtime kernel).
- **Userspace & Apps**: `crates/coreutils`, `crates/utilities` (`bootctl`, `cryptsetup`, `mount`, `findmnt`, `genfstab`, `iamctl`, `sysrootctl`, `netctl`, `tunctl`, `service`, `present`, …), `crates/services` (`early_init`, `init`, `compositor`, `desktop_shell`, `terminal`/`osh`, `files`, `mounts`, `editor`, `preview`, `settings`, `present`, `mountd`, `exportd`, `netd`, `kubelet`), `crates/preview`, `crates/userland`, `crates/frontend` (`/login.html` greeter & console UI), `web/` (host adapters, sandboxed app bundles, WASI process runner).
- **Cloud, Cluster, & Host Tools**: `crates/cloud-iam`, `crates/worker` (Cloudflare Worker + Durable Objects + R2 + WS channels), `crates/cluster-state`, `crates/task-sdk`, `crates/os-nbd`, `crates/os-csi`, `crates/containerd-shim-os`, `crates/os-cni`, `crates/local-helper`, `crates/jobs`, `xtask`.

During `cryptsetup open`, userspace briefly holds the unlocked volume key for the `DM_DEV_CREATE` ioctl and zeroizes its key buffers immediately after setup. The kernel’s `DmCryptRegistry` retains the active key and performs sector I/O against a pinned backing `FileRef`.

## Verification

```bash
npm test                                           # Node unit tests + full Rust workspace + os-preview --all-features
npx playwright test --project=chromium             # Playwright browser suites
cargo xtask e2e --url http://127.0.0.1:8787        # Chromium CDP suites against a running deployment
cargo xtask e2e --dist dist                        # Serve a built bundle on loopback and run the same suites
```

- `cargo xtask conformance --check --recorded` checks the recorded `baseline.json`, `expected-differences.toml`, `follow-up-issues.json`, and `matrix.md` offline. It skips live probes and the ABI compile gate.
- `cargo xtask conformance --check` reruns the Linux and OS probes and checks that they reproduce the recorded baseline byte for byte.
- `cargo xtask conformance --report` renders `matrix.md` from the recorded baseline. Refresh the observations first with `cargo xtask conformance --target linux` and `cargo xtask conformance --target os`. The GUI rows `G-01` through `G-10` are a coverage index rendered by `scripts/conformance/report.mjs`.
- `node scripts/conformance/check-abi.mjs` runs the separate compile gate that checks exhaustive handling of `abi::Call` against `crates/conformance/src/abi_audit.rs`.

## Roadmap — Where We're Heading

### Shipped Foundation
- Offline-first 3-stage boot onto `os-cowfs` + Release v2 + Linux `/boot` BLS (`bootctl`), `/etc/fstab`, `/etc/crypttab` (Linux LUKS2), `/proc/cmdline`, Stage 0 boot menu.
- Sandboxed Wayland-style desktop (`compositor`, Portal IPC, 7 native apps, Liquid Glass `/login.html` greeter).
- Pure WebSocket control channels (`/run/ws.sock`) + CloudFS `/srv/present` → `/mnt/public` presentations.
- Multi-sysroot CloudFS + GCP-style Cloud IAM (Allow/Deny/CEL/Tags/Troubleshooter/SA/WI/OIDC/Audit).
- `os-native`, OCI v1.1 registry, `ClusterState`, `kubelet`, CSI v1.9 + `os-nbd` + `containerd-shim-os-v1`, `netd`, and L3 overlay + `os-cni`.

### Planned Next
1. **Package Management (`pacman`) & `pacstrap` Multi-Kernel Boot** — Signed package repositories, Arch-style `pacman` (`-S`, `-R`, `-Syu`, local DB under `/var/lib/pacman`), and `pacstrap` to bootstrap fresh sysroots and drop alternative WASM kernel implementations into `/boot/vmlinuz-*` selectable from `bootctl` and the Stage 0 boot menu.
2. **Encrypted Root & Stage 0 Passphrase Prompt** — Interactive Stage 0/1 passphrase unlock for encrypted Linux LUKS2 root volumes (`rd.luks.name=...`) alongside keyfile-backed `/etc/crypttab`.
3. **Distributed Cluster Evolution (Phases 9.2 / 9.2-Q / 9.3 / 9.4)** — Multi-node placement & rescheduling (`9.2`), QUIC/WebTransport overlay dataplane (`9.2-Q`), service discovery & rolling deployments (`9.3`), and multi-region volume replication (`9.4`).
4. **Native Desktop Windowing** — Native window backend (`winit`/`wgpu` or Wayland client) running the exact same `Boundary::Gui` v1 compositor & apps on `os-native` outside the browser.
