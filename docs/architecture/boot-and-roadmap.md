# Boot, Scheduling, Multi-Kernel WASM, & Roadmap

## 1. Three-Stage Linux-Style Boot

OS boots 100% locally and offline by default without requiring cloud credentials or outbound network calls.

### Stage 0 — Browser Host / Bootloader
- **Dedicated kernel Worker** (`web/kernel/protocol.js`, `web/kernel/client.js`, `web/console-window.js`): each tab owns a dedicated `client-kernel.js` Web Worker running `client_kernel_bg.wasm`.
- **BootProfile & Release v2**: loads `BootProfile` from IndexedDB (`os-boot-profile-v1`: root volume UUID, `ForkOnBusy`/`Exclusive` writer mode, release generation, `default_user`, `recovery`). When an offline Release v2 is installed, `web/kernel/offline-installer.js` verifies Ed25519 signatures and SHA-256 digests for `Initramfs`, `RootTemplate`, `Base`, and `Sysext`/`Confext` images offline.
- **Stage 0 overrides & interactive `systemd-boot` menu**:
  - URL query params (`?boot_entry=<id>&cmdline=<opts>`) or `sessionStorage['os-boot-override']` pass one-shot boot overrides into Stage 1.
  - Standalone `/console.html` exposes an interactive `systemd-boot` Boot Menu (`Boot Menu` button, `?bootmenu=1`, or `timeout menu-force`): `↑`/`↓` select entry, `e` live-edit kernel command line, `d` set default in `/boot/loader/loader.conf`, `Enter` reboot into selected entry, `Esc` close.

### Stage 1 — Initramfs, `os-cowfs`, `/boot` BLS, & `/etc/crypttab`
Implemented in `crates/client-kernel/src/{cloud_session,boot_stage,linux_boot}.rs` and `crates/abi/src/boot.rs`:

1. Mounts Stage 1 `tmpfs` `/`, `/proc` (`ProcFs`), `/sys` (`SysFs` + `/sys/fs/cgroup` `cgroup2`, `/sys/kernel/security` `securityfs`, `/sys/kernel/debug` `debugfs`), `/dev` (`DevTmpFs` + `/dev/pts`, `/dev/shm`, `/dev/mqueue`), and `/run` (`tmpfs`).
2. Checks `os-cowfs` format version (`EPROTONOSUPPORT` → Stage 1 Recovery without wiping user data) and runs `cowfsck` (corruption → Stage 1 Recovery with snapshot rollback).
3. On first boot, seeds `RootTemplate` into `@` and `@home` and CAS-claims the new `volume_uuid`. On busy primary volumes, `ForkOnBusy` opens an O(1) copy-on-write fork (pruned on clean shutdown if unmodified).
4. Mounts `/sysroot` (`cowfs`), `/sysroot/home` (`@home`), `/sysroot/usr` (signed read-only composed `ImageFs`), and `/sysroot/tmp` (`tmpfs` `01777,nosuid,nodev`).
5. **Linux `/boot` BLS Type #1** (non-destructively ensured only on writable primary roots so read-only and unmodified `ForkOnBusy` forks stay untouched):
   - Layout: `/boot/loader/loader.conf`, `/boot/loader/entries/*.conf`, `/boot/loader/oneshot`, `/boot/vmlinuz-os-wasm`, `/boot/initramfs-os.img`, `/etc/fstab`, `/etc/crypttab`, `/etc/cryptsetup-keys.d`.
   - Entry precedence: Stage 0 override → `/boot/loader/oneshot` (atomically consumed) → `loader.conf` `default` (exact or glob) → first sorted entry (`sort-key`, descending natural `version`, `id`).
   - Validates the selected kernel artifact under `/boot` (JSON `WasmKernelDescriptor` v1 or raw `\0asm` WASM binary), writes `/run/os/boot-entry.json` (`0444`), and populates live **`/proc/cmdline`** (`BOOT_IMAGE=<linux> <options>`).
6. **Stage 1 `/etc/crypttab` auto-unlock**: unlocks non-`noauto` keyfile-backed `OSLUKS1` containers (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 AEAD) strictly into volatile RAM `/dev/mapper/<name>` (`DevTmpFs`) and publishes `/run/crypttab/status.json`.

### `switch_root` & Stage 2 — PID 1 `/usr/bin/init`
- `switch_root` (`crates/services/src/bin/early_init.rs` on standalone offline console; `cloud_session.rs` on desktop/shell) moves `/proc`, `/sys` (carrying `/sys/fs/cgroup`), `/dev` (carrying `/dev/pts`), and `/run` onto `/sysroot/...`, pivots `/`, reclaims Stage 1 `tmpfs`, and starts/preserves PID 1 `/usr/bin/init` (`crates/services/src/init.rs`).
- Local non-`noauto`, non-`_netdev` `/etc/fstab` entries mount onto `system_namespace()` before login sessions clone mount namespaces; PID 1 runs an idempotent local pass at startup, mounts `_netdev` entries after `cloud.mount` activates, and propagates late system mounts into active session namespaces.
- PID 1 starts the dependency graph (`local-fs.target` → `mountd` → `exportd` → `user-session@<uid>` → `multi-user.target`) and writes `/run/os/boot-healthy` (marking new Release v2 generations healthy).
- Clean shutdown (`service poweroff` / `service reboot` / tab `pagehide` → `close_clean_root`) flushes and cleanly closes `os-cowfs` (pruning unmodified forks).

### Boot & Storage CLI Tools
- **`/usr/bin/bootctl`**: `status`, `list`, `set-default`, `set-oneshot`, `set-timeout`, `add`, `remove`, `install`, `update` (`--json`, `--esp-path`). Also exposed in **Settings → Local User & System**.
- **`/usr/bin/cryptsetup`**: `luksFormat`, `open`/`luksOpen`, `close`/`luksClose` (reseals modified plaintext back into authenticated `OSLUKS1` ciphertext), `status`, `isLuks`, `unlock-all` (`--key-file`, `--passphrase`, `--readonly`, `--json`).
- **`/usr/bin/mount` & `/usr/bin/findmnt`**: full 6-column Linux `/etc/fstab` support (`mount -a`, `--fstab`, `-O no_netdev|_netdev`, single-target lookup, `noauto`, `nofail`, `UUID=` → `volume:`; `findmnt --fstab`, `-F`, `-M`, `-t`, `-J`).

---

## 2. Process Execution & Scheduling

- **1 Process = 1 Web Worker**: Every WASI/WASIX process spawns its own dedicated Web Worker (`web/wasi/exec.mjs`, `web/wasi/process.js`). True multi-core preemptive CPU scheduling is performed by the browser engine and host OS kernel.
- **Zero-spin blocking**: Syscalls, pipes (`web/wasi/pipe.js`), PTYs, AF_UNIX sockets (`web/wasi/sock-arena.js`), and `poll_oneoff` park the Worker thread via `SharedArrayBuffer` + `Atomics.wait` (or WebAssembly JSPI `WebAssembly.Suspending` where supported).
- **Signals & job control** (`web/wasi/signals.mjs`, `crates/kernel/src/proc_table.rs`):
  - `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` set the shared control word so `pause()` parks the Worker in `Atomics.wait` (0% CPU) until `SIGCONT` notifies it.
  - `SIGKILL` / fatal signals give cooperative code a `1000 ms` grace period to flush/exit, after which the host forcibly calls `worker.terminate()` and cleans up open descriptions and zombies.
- **Local cgroup v2 (`crates/kernel/src/local_cgroups.rs`)**: enforces `pids.max`, `memory.max`, `io.max`, `devices.*`, and `cgroup.kill`. Finite `cpu.max`, non-default `cpu.weight`, and `cgroup.freeze=1` explicitly return `EOPNOTSUPP` (browser Workers do not expose thread CPU quotas or arbitrary freeze).

---

## 3. Multi-Kernel WASM Contract & Planned Roadmap

### Multi-Kernel WASM Boot Contract v1 (`crates/abi/src/boot.rs`)
`/boot/vmlinuz-*` accepts either:
1. A JSON `WasmKernelDescriptor` (`abi_version: 1`, `kind: "os.wasm.kernel"`, `name`, `version`, `architecture: "wasm32"`, `wasm_path`, optional `sha256`, `initramfs`, `capabilities`), or
2. A raw WebAssembly binary (`\0asm` magic) dropped directly into `/boot/vmlinuz-*`.

### Planned Next Milestones
1. **`pacman` & `pacstrap` (Arch-Style Package & Sysroot Bootstrapping)**
   - Signed package repositories, `/etc/pacman.conf`, `/var/lib/pacman/local`, and `/usr/bin/pacman` (`-S`, `-R`, `-Syu`, `-Q`, conflict & file-ownership checks).
   - `/usr/bin/pacstrap` + `/usr/bin/genfstab` to bootstrap fresh sysroots (local `os-cowfs` subvolumes or Cloud sysroots) with alternative userland packages or third-party WASM kernel implementations dropped directly into `/boot/vmlinuz-*` and registered via `bootctl`.
2. **Interactive Stage 0 Encrypted Root Unlock**
   - Stage 0/1 passphrase prompt for `OSLUKS1`-encrypted root volumes (`rd.luks.name=...`) in addition to keyfile-backed `/etc/crypttab` data volumes.
3. **True Multi-Kernel Stage 0 Dispatch**
   - Load and instantiate alternative verified `\0asm` kernel binaries selected via BLS entry directly in the Stage 0 Worker bootstrapper against the stable `HostAdapter v2` boundary.
