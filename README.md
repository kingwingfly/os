# OS

A local-first POSIX operating system that boots offline in a browser tab (WebAssembly + `os-cowfs` + WASI/WASIX) and runs the same portable Rust kernel on native Linux (`os-native`), with opt-in multi-sysroot Cloud storage, Pure-PQC security, GCP-style Cloud IAM, Varlink IPC, and Kubernetes/containerd integration.

## Highlights

- **Offline-first Amutable boot** — 3-stage boot (`Stage 0` → `Stage 1` initramfs, UKI `LockedBootPolicy`, interactive LUKS2 `/etc/crypttab` → `switch_root` → `Stage 2` PID 1 `/usr/bin/init`) onto `os-cowfs` (`@` + `@var` + `@home` + independent `/boot` ESP) with read-only `/`, `/usr`, `/opt`, `/etc`, Pure-PQC dual-signed images (`ML-DSA-87 + SLH-DSA-SHA2-256s`, SHA-384), `systemd-homed`, `systemd-sysext`/`confext`, `systemd-repart`, `updatectl`, `pacman`/`pacstrap` (`DdiKind::App`), `lsblk`/`fdisk`/`cfdisk`/`mkfs.fat`/`btrfs`, `systemd-soft-reboot`, and cryptographic `systemd-factory-reset`.
- **Real POSIX userspace** — Dedicated kernel Worker owning the VFS, mount namespaces, UNIX 98 PTYs, pipes, `AF_UNIX` sockets, multi-threading (`wasi.thread-spawn` + `FutexTable`), async reactor + `/dev/io-uring`, full hierarchical cgroup v2 (`pids.max`, `memory.max`, `cpu.max`, `cpu.weight`, `cgroup.freeze`, `io.max`), and Varlink IPC (`/run/systemd/io.systemd.*`). Runs `1 process = 1 Web Worker` with **163** multicall applets (`77` coreutils + `86` utilities), `/bin/sh` (`dash`), and `/usr/bin/osh`.
- **Sandboxed Wayland-style desktop (`Boundary::Gui`)** — Supervised `/usr/bin/compositor` and `/usr/bin/desktop-shell` hosting **8** native WASI apps (**Terminal**, **Files**, **Mounts**, **Editor**, **Preview**, **Settings**, **Present**, **System Monitor**) in opaque-origin sandboxed iframes (`Document`) or `OffscreenCanvas` (`Pixel` with `pixel-scene-v1` 3D/2D frames and `Software2d` fallback), unified Portal IPC, and `/login.html` greeter.
- **Opt-in Cloud, IAM, & Native/Cluster parity** — Clean local boots start offline with zero cloud traffic. Explicit **Cloud Sign-In** (`ServiceAuth`) unlocks equal-account personal workspaces, generation-bound multi-sysroot CloudFS/CowFS, GCP-style Cloud IAM, pure WebSocket control channels + Present, and Remote Varlink on `cf@1.1.0` + `cloudflare.config.ts` (`workersDev: false`, `previewUrls: false`, `durable-object` containers `JobRunnerV2`/`ModuleCompilerV2`). Native `os-native` adds native Linux desktop windowing (`os-native-gui` + optional `os-shader-demo`), TPM 2.0 measured boot (`os-tpm2`), native TLS 1.3, OCI v1.1 registry, `ClusterState` + `kubelet`, CSI v1.9 (`os-csi` + `os-nbd`), `containerd-shim-os-v1`, `netd`, and L3 overlay + `os-cni`.

## Quick Start

Requires Rust (`wasm32-unknown-unknown`, `wasm32-wasip1`), `wasm-bindgen-cli`, `worker-build`, Node.js (`>=22.23`), and Cloudflare `cf@1.1.0` (plus Podman/Docker for optional local containers).

```bash
npm install
cargo xtask build            # compile WASI/WASM binaries, dash, client-kernel, and web assets into <TARGET_DIR>/os/dist
cargo xtask dev              # auto-init local secrets & dev keys, build, sign /boot, and start cf dev at http://127.0.0.1:8787
```

All build artifacts, Cloudflare Worker bundles (`<TARGET_DIR>/os/worker`), `cf` workspace/state/logs (`<TARGET_DIR>/os/cf`), local dev secrets/keys (`<TARGET_DIR>/os/dev`), and WASI-SDK/`dash` caches (`<TARGET_DIR>/os/cache/shell`) live strictly under Cargo's configured `<TARGET_DIR>/os/` (`cargo xtask paths --json`) — keeping the repository and `$HOME/.cache` clean.

Use `cargo xtask build --web-only` (or `npm run build:web`) for fast frontend-only rebuilds, `cargo xtask build --worker-only` to rebuild only the Worker, `cargo xtask clean` to remove `<TARGET_DIR>/os/`, `cargo xtask boot` + `cargo xtask sign` to assemble and dual-sign an offline release bundle, and `cargo xtask deploy` (or `npm run deploy`) for guided or `--offline-keys` Cloudflare deployment (`cloudflare.config.ts`). To run the native Linux desktop directly over Wayland/X11 (`--mode desktop` or `--mode rootless`), or the standalone `wgpu` shader demo:

```bash
cargo run -p os-native-gui --bin os-native-gui -- run --bundle /path/to/release-bundle --state /path/to/state --trust /path/to/trust.json --mode desktop
cargo run -p os-native-gui --features winit-demo --bin os-shader-demo -- --headless-frames 2
```

## Documentation

| Document | Scope |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Maintainer & agent invariants, crate boundaries, build & verification commands |
| [docs/architecture/contract.md](docs/architecture/contract.md) | Architecture Contract: core decisions, capability matrix, syscalls/ioctls, boundaries |
| [docs/architecture/boot-and-roadmap.md](docs/architecture/boot-and-roadmap.md) | Stage 0–2 boot, UKI/`LockedBootPolicy`, blessing/soft-reboot/factory-reset, `repart`, `updatectl`, CLI tools, roadmap |
| [docs/architecture/storage.md](docs/architecture/storage.md) | `os-cowfs` & ZK encryption, `ImageFs`/`OverlayFs`, GPT/LUKS2, `systemd-homed`, `importctl`, `HostFs`/`HelperFs`/`CloudFs`/`ShareFs`, VFS |
| [docs/architecture/gui-and-present.md](docs/architecture/gui-and-present.md) | `Boundary::Gui` compositor, surfaces, Portal IPC, 8 native apps, greeter, pure WS channels & Present, native Linux windowing |
| [docs/architecture/cloud-iam.md](docs/architecture/cloud-iam.md) | Equal accounts, multi-sysroot claims, org invites & ZK DEK rotation, Publisher Keys & DDI Catalog, IAM & Remote Varlink RBAC, PQC auth/OIDC |
| [docs/architecture/cluster-and-network.md](docs/architecture/cluster-and-network.md) | `os-native`, Varlink IPC & OpenAPI 3.1.0, native TPM 2.0 vs `SoftwareVault`, OCI/Cluster/CSI/NBD/containerd, `netd`/overlay/SFrame/TLS 1.3, WASM gates |
| [docs/compat/README.md](docs/compat/README.md) & [matrix.md](docs/compat/matrix.md) | Linux vs OS conformance harness and recorded compatibility matrix |
| [packages/dash/README.md](packages/dash/README.md) | Reproducible WASIX `/bin/sh` (`dash`) build & signal/job-control notes |

## Workspace Layout

The Rust workspace has **44** crates (including `package` and `xtask`), plus a separate `crates/coreutils` workspace; browser host code and sandboxed app bundles live in `web/`.

- **Protocol, Crypto, & Core**: `abi`, `core`, `os-cli`, `os-text`, `os-ansi`, `posix`, `sha256`, `pqc-{common,verify,auth,tunnel}`, `image`, `package`, `luks2`, `gui-proto`, `net-policy`, `oci`, `cloud-iam`, `varlink`, `conformance`.
- **Kernel & Storage**: `kernel`, `vfs`, `cowtree`, `cowfs`, `client-kernel`, `os-native`, `os-native-gui` (native-only), `os-tpm2` (native-only).
- **Userspace & UI**: `coreutils`, `utilities`, `services`, `userland`, `preview-language`, `preview`, `frontend`, `web/`.
- **Cloud, Cluster, & Host Tools**: `worker`, `cluster-state`, `task-sdk`, `os-nbd`, `os-csi`, `containerd-shim-os`, `os-cni`, `local-helper`, `jobs`, `xtask`.

## Verification

```bash
npm test                                       # Node unit tests + unified Rust workspace & os-preview tests
cargo xtask test-js [tests/...]                # Node unit/integration tests directly via xtask
cargo xtask check --require-dist               # Frozen 74-variant ABI gate, WASM isolation/size <= 25 MiB, & target-dir isolation
cargo xtask e2e                                # Pure-Rust Chromium CDP E2E suites against running dev server (or pass --dist <DIST>)
cargo xtask conformance --check --recorded     # Offline recorded Linux vs OS conformance check
```

## Planned Next

1. **Dynamic Multi-Kernel Stage 0 Dispatch** — Instantiate alternative dual-signed `os.wasm.uki` / `os.wasm.kernel` WASM binaries selected from BLS entries.
2. **Cluster Evolution** — Multi-node scheduling, QUIC/WebTransport overlay, service discovery, and multi-region replication.
