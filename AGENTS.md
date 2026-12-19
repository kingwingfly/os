# Agent & Maintainer Guide

OS is a **local-first POSIX operating system** running in browser WebAssembly (`crates/client-kernel` + `web/`) and on native Linux (`crates/os-native`), with optional Cloudflare Workers cloud services (`crates/worker`).

Read [docs/architecture/contract.md](docs/architecture/contract.md) before changing kernel, VFS, mount, boot, GUI, Varlink, or auth boundaries.

## Core Invariants

1. **Offline-First Amutable Boot** ([docs/architecture/boot-and-roadmap.md](docs/architecture/boot-and-roadmap.md))
   - Default `/` is local persistent `os-cowfs` with read-only `/`, `/usr`, `/opt`, `/etc` (`OverlayFs` `ceiling_rdonly = true`, ephemeral `/etc` upper strictly when `systemd.volatile=yes` is locked in `LockedBootPolicy`), writable `/var` and `/home`, and an independent `/boot` ESP.
   - Fresh local boots start offline with a clean root-only `/etc/{passwd,group,shadow,sudoers}` (no pre-seeded `user:1000`; passwordless `root` strictly for local TTY/seat bootstrap). Human accounts (`60001..=60513`) live in `systemd-homed` and project read-only to `/run/systemd/userdb/{passwd,group}`.
   - Local `root` (`uid 0`) owns only the local instance; never synthesize remote privileges from local `root` or `sudo`.
   - Never silently wipe or overwrite user data on version mismatch, corruption, or lock contention; fail closed with `EPROTONOSUPPORT` or enter recovery. Explicit cryptographic factory reset (`BOOT_IOC_FACTORY_RESET`) must preserve out-of-`/var` `security-state` (`min_release_seq`, revocations) and monotonic `next_attempt_id`.

2. **Pure-PQC & Explicit Multi-Tenant Cloud** ([docs/architecture/cloud-iam.md](docs/architecture/cloud-iam.md))
   - Release, image, kernel/UKI, and catalog DDI manifests are dual-signed (`ML-DSA-87 + SLH-DSA-SHA2-256s`, SHA-384); reject single-signature manifests and keep `Cargo.lock` free of `ed25519`.
   - Cloud Sign-In (`ServiceAuth`) is opt-in, uses `ML-DSA-87` challenge-response (never raw-password login), and never mutates local `/etc/passwd`.
   - All cloud accounts are equal (`org:default` and `sr:default:default:default` are permanently retired; zero cross-tenant `uid == 0` bypass). Every `cloudfs` request requires explicit `X-OS-Sysroot` + monotonic `X-OS-Sysroot-Generation >= 1`.
   - `/dev/present` is permanently retired; remote devices are explicitly scoped (`/dev/{archive,media,snd}`), and unknown `/dev/*` paths fail closed (`EPERM`).

3. **Wayland-Style GUI & Portals** ([docs/architecture/gui-and-present.md](docs/architecture/gui-and-present.md))
   - All **8** built-in apps (`terminal`, `files`, `mounts`, `editor`, `preview`, `settings`, `present-app`, `sysmon`) run as unprivileged WASI processes talking to `/usr/bin/compositor` over `Boundary::Gui` (`crates/gui-proto`).
   - UI bundles render inside opaque-origin `<iframe sandbox="allow-scripts">` (`Document`) or `OffscreenCanvas` (`Pixel` with `pixel-scene-v1` bounded render-command frames and `Software2d` fallback); `SurfaceKind::Host` is forbidden (`EPERM`) for ordinary apps. Privileged actions go through typed Portal IPC with user-activation checks; vault secret seeds never cross to the main page or untrusted iframes.
   - Native Linux desktop windowing lives strictly in `crates/os-native-gui` (`--mode desktop|rootless`, `tao` + `wry` + `wgpu`/`Software2d`, optional `os-shader-demo` under `--features winit-demo`, native portals, offline `os-preview`) while headless `crates/os-native` stays zero-GUI-deps.

4. **Frozen ABI, Varlink Authz, & Honest TPM2 Boundary** ([docs/architecture/cluster-and-network.md](docs/architecture/cluster-and-network.md))
   - `abi::Call` is frozen at **74** variants (enforced by `scripts/conformance/check-abi.mjs`). Add new kernel control planes via typed JSON ioctls on `/dev/*-ctl` or local `AF_UNIX` Varlink sockets.
   - Local `/run/systemd/io.systemd.*` sockets and Remote Varlink enforce the fail-closed 45-method `AUTHZ_MATRIX` (`crates/varlink/src/authz.rs`) via `SO_PEERCRED` locally and Cloud IAM RBAC + `ML-DSA-87` SA JWT remotely.
   - Hardware TPM 2.0 (`crates/os-tpm2`) is strictly native-only (`compile_error!` on `wasm32`). Browser tabs always run `abi::tpm_ctl::SoftwareVault` (`has_tpm2 == false`, `ENODEV` on hardware ops) and never spoof hardware attestation.

## Crate & Build Boundaries

- Keep pure protocol/policy logic in lightweight Rust crates (`os-abi`, `os-core`, `os-cli`, `os-text`, `os-ansi`, `os-preview-language`, `os-package`, `os-gui-proto`, `os-net-policy`, `os-oci`, `os-cloud-iam`, `os-varlink`, `pqc-*`) rather than duplicating rules in JS.
- Cloudflare Worker configuration lives in `cloudflare.config.ts` (`cf@1.1.0`, `workersDev: false`, `previewUrls: false`, `durable-object`-scheduled `JobRunnerV2`/`ModuleCompilerV2` containers) and `wrangler.config.ts`.
- Respect browser WASM isolation (`scripts/conformance/check-browser.mjs`): zero `aws-lc-sys`, native GUI (`os-native-gui`/`tao`/`wry`/`wgpu`/`softbuffer`), or TPM2 crates on `wasm32*`; zero native GUI crates in headless `os-native`; keep `ml-kem`, `pqc-auth`, `slh-dsa` signing, and `os-image/signing` out of `os-client-kernel` (they stay in lazy `<TARGET_DIR>/os/dist/pqc_*_bg.wasm`); keep every raw `*.wasm <= 25 MiB`.
- Keep all build, Worker, Cloudflare `cf`, local dev secret/key, shell cache, and test-WASM outputs strictly under `<TARGET_DIR>/os/{dist,worker,cf,dev,cache/shell,test-wasm,abi-check}` resolved via Cargo (`xtask/src/paths.rs` & `scripts/paths.mjs`); never write `<repo>/dist`, `<repo>/crates/worker/build`, `<repo>/.wrangler`, `<repo>/.cloudflare`, `<repo>/.cf`, `<repo>/.dev.vars`, or `~/.cache/os/build`.
- Keep `Kind::RootTemplate` path rules synchronized between `crates/image/src/lib.rs` and `web/kernel/offline-installer.js`.
- Never hand-edit `docs/compat/matrix.md` — regenerate it with `cargo xtask conformance --report`.
- Do not weaken `deny_unknown_fields`, monotonic scope attenuation, `SO_PEERCRED`, or `LockedBootPolicy` immutability checks.

## Build & Verification

```bash
cargo xtask build                                # Full build (WASI/WASM, dash, client-kernel, web) -> <TARGET_DIR>/os/dist
cargo xtask build --web-only                     # Fast web-only rebuild (requires intact full-build provenance)
cargo xtask build --worker-only                  # Rebuild Cloudflare Worker -> <TARGET_DIR>/os/worker & isolated cf workspace
cargo xtask dev [--tunnel]                       # Local secrets, dev signing keys, smart build, signed /boot, cf dev + Podman
cargo xtask deploy [--key-dir DIR | --offline-keys] [--dry-run]  # Verified build, dual-PQC sign/pin, & cf deploy
cargo xtask clean [--all]                        # Remove <TARGET_DIR>/os/ (or entire <TARGET_DIR> with --all)
cargo xtask paths --json                         # Print resolved <TARGET_DIR>/os/* paths
cargo xtask check --require-dist                 # ABI compile gate + browser WASM isolation/size + target-dir isolation tests
cargo xtask test-js [tests/...]                  # Run Node unit/integration tests directly
npm test                                         # Node unit/integration tests + single-pass Rust workspace + os-preview tests
cargo xtask e2e --dist <DIST> --filter <name>    # Targeted Chromium CDP E2E suite (or omit --dist to target live dev server)
cargo xtask conformance --check --recorded       # Offline recorded Linux vs OS conformance check
```

(`npm run build`, `build:web`, `dev`, `deploy`, `clean`, `check`, and `test:e2e` are thin aliases to `cargo xtask`.)
Assemble and dual-sign offline release bundles with `cargo xtask boot` and `cargo xtask sign` (or `cargo xtask keygen --bundle-dir <DIR>`).

## Git Hygiene

- Keep commits clean and focused; never commit `.dev.vars`, `.local-password`, `.local-recovery-key*`, `.wrangler/`, `.cloudflare/`, `.cf/`, `dist/`, or scratch files.
