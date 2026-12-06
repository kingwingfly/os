# Boot, Scheduling, Multi-Kernel WASM, & Roadmap

## 1. Three-Stage Linux-Style Boot

OS boots 100% locally and offline by default without requiring cloud credentials or outbound network calls.

### Stage 0 — Browser Host / Bootloader
- **Dedicated kernel & vault Workers** (`web/kernel/protocol.js`, `web/kernel/client.js`, `web/kernel/vault-host.js`, `web/kernel/vault-worker.js`, `web/stage0-menu.js`, `web/console-window.js`): each tab owns a dedicated `client-kernel.js` Web Worker running `client_kernel_bg.wasm`. Pre-desktop pages (`/login` greeter and Stage 0 inline Cloud Sign-In) isolate PQC vault secret seeds inside a standalone `vault-worker.js` Worker before the kernel boots.
- **Independent local `/boot` ESP (`os-esp-boot-v1`)**: Stage 0 opens the dedicated local `os-cowfs` v2 ESP volume (`ESP_VOLUME_ID = "os-esp-boot-v1"`) **before** touching any root volume, and Stage 1 mounts it at `/boot` regardless of which `/` sysroot boots so `bootctl` always manages one unified boot menu.
- **BootProfile & Release v3**: loads `BootProfile` from IndexedDB (`os-boot-profile-v1`: root volume UUID, `ForkOnBusy`/`Exclusive` writer mode, release generation, `default_user`, `recovery`). When an offline Release v3 bundle is installed, `web/kernel/offline-installer.js` and `web/release.js` lazily load SHA-384-pinned standalone `dist/pqc_verify_bg.wasm` (`crates/pqc-verify`) to verify FIPS 204 `ML-DSA-87` signatures (`os.release.v3` / `os.image.v3` / `os.kernel.v3`), per-chunk SHA-384 digests, the pinned `OS_IMAGE_TRUST_SHA384` trust bundle, dual-signed `os.trust.rotation.v3` (`ML-DSA-87` + FIPS 205 `SLH-DSA-SHA2-256s`) cold trust root updates, and the signed monotonic `min_release_seq` anti-rollback floor offline.
- **Interactive `systemd-boot` Stage 0 Boot Menu on `/` and `/console.html`**:
  - Opens directly on `/` when `/boot/loader/loader.conf` has `timeout > 0` or `timeout menu-force`, Space/Esc is held during load, **Reboot to Boot Menu** (`reboot --boot-menu`), `?boot_menu=1`, or Stage 1 fails.
  - Lists local `/boot/loader/entries/*.conf` entries offline-first (0 network RPCs), and when open online & signed in merges bootable Cloud sysroots (`labels["os.bootable"] == "true"`) as dynamic **Cloud Boot Presets** (bootable directly or saveable into local `/boot` via `s`).
  - Supports `↑`/`↓` selection, `Enter` boot, `e` live kernel cmdline edit, `d` set default in `/boot`, and inline Cloud Sign-In + Retry + one-click local fallback on Cloud boot failure.

### Stage 1 — Initramfs, Genuine `root=` Dispatch, Strict DDI Bootability, & `/etc/crypttab`
Implemented in `crates/client-kernel/src/{cloud_session,boot_stage,linux_boot}.rs` and `crates/abi/src/boot.rs`:

1. Mounts Stage 1 `tmpfs` `/`, `/proc` (`ProcFs`), `/sys` (`SysFs` + `/sys/fs/cgroup` `cgroup2`, `/sys/kernel/security` `securityfs`, `/sys/kernel/debug` `debugfs`), `/dev` (`DevTmpFs` + `/dev/pts`, `/dev/shm`, `/dev/mqueue`), and `/run` (`tmpfs`).
2. **Reads `/boot` ESP** (`os-esp-boot-v1`): entry precedence is Stage 0 override → `/boot/loader/oneshot` (atomically consumed) → `loader.conf` `default` (exact or glob) → first sorted entry (`sort-key`, descending natural `version`, `id`). Validates the selected `/boot/vmlinuz-*` artifact (JSON `WasmKernelDescriptor` v1 or raw `\0asm` WASM binary).
3. **Genuine `root=` target dispatch (ZERO silent fallback)**:
   - `root=cowfs:UUID=<uuid|auto>` (+ `rootflags=subvol=<sv>`, `ro`/`rw`): checks `COWFS_FORMAT_VERSION` (`2`), runs SHA-384 `cowfsck`, seeds `RootTemplate` on first boot, handles `ForkOnBusy`, and opens the exact requested subvolume (`SubvolMissing` / `VolumeMissing` halts back to Stage 0 Boot Menu).
   - `root=cloudfs:sr:<org>:<ns>:<slug>`, `root=cowfs:sr:<org>:<ns>:<slug>`, `root=oci:sr:<org>:<ns>:<slug>`: mounts the Cloud sysroot directly as `/sysroot` (`CloudAuthRequired` / `CloudOffline` pauses cleanly in Stage 0 Boot Menu with inline Cloud Sign-In; never silently falls back to local). Remote `cowfs:sr` volumes default to client-side zero-knowledge `Encrypted` mode; read-only immutable `PublicUnencrypted` catalog sysroots require a verified catalog SHA-384 root digest pin label (`os.root.sha384` / `os.cowfs.root_sha384` / `os.cowfs.pinned_root`).
   - `root=tmpfs:ephemeral`: mounts a fresh volatile `tmpfs` root.
4. **Strict Linux + immutable `/usr` DDI bootability**: a volume is only bootable if it contains `/usr/bin/init` natively **or** explicitly declares its immutable `/usr` DDI via `/etc/fstab` (`/usr` `image` entry) or existing OS root + `os.usr=<spec>`. Plain data volumes fail cleanly (`NotBootable`) back to Stage 0 without mutating the disk.
5. Mounts `/boot` (`os-esp-boot-v1`), `/sysroot/usr` (when DDI declared), `/sysroot/tmp` (`tmpfs` `01777,nosuid,nodev`), `/sysroot/mnt/public`, writes `/run/os/boot-entry.json` (`0444`), populates live **`/proc/cmdline`**, and unlocks non-`noauto` keyfile-backed `/etc/crypttab` Linux LUKS2 containers via `os-luks2` (512-bit AES-256-XTS, SHA-512 AF/PBKDF2, Argon2id default) into kernel `dm-crypt` (`/dev/mapper/<name>`, `/sys/block/dm-N`) without ever writing secret keys to `/run`.
6. **OS Identity**: local `os-cowfs` roots resolve local `/etc/{passwd,group,shadow}` accounts (strict `$argon2id$v=19$` hashes only); Cloud `/` roots resolve `/etc/{passwd,group,sudoers}` from that Cloud sysroot and sign the desktop session in as the authenticated Cloud IAM / OS Login user.

### `switch_root` & Stage 2 — PID 1 `/usr/bin/init`
- `switch_root` moves `/proc`, `/sys` (carrying `/sys/fs/cgroup`), `/dev` (carrying `/dev/pts`), and `/run` onto `/sysroot/...`, pivots `/`, reclaims Stage 1 `tmpfs`, and starts PID 1 (`init=` from cmdline, default `/usr/bin/init`).
- Local non-`noauto`, non-`_netdev` `/etc/fstab` entries mount onto `system_namespace()` before login sessions clone mount namespaces; PID 1 starts the dependency graph (`local-fs.target` → `mountd` → `exportd` → `user-session@<uid>` → `multi-user.target`) and writes `/run/os/boot-healthy`.
- Clean shutdown (`reboot`, `reboot --boot-menu`, `poweroff`, `service reboot|poweroff`, Topbar **Reboot…** / **Reboot to Boot Menu** / **Power Off**, or `pagehide` → `close_clean_root`) flushes and closes both `/` and `/boot` ESP cleanly.

### Boot & Storage CLI Tools
- **`/usr/bin/bootctl`**: `status`, `list`, `set-default`, `set-oneshot`, `set-timeout`, `add`, `remove`, `install`, `update` (`--json`, `--esp-path`). Also exposed in **Settings → Local User & System**.
- **`/usr/bin/os-strap` & `/usr/bin/genfstab`**: explicit Linux/Arch-style sysroot bootstrapper (`os-strap <dir> --root <spec> [--subvol <sv>] [--usr <spec|none>] [--boot-entry <id>] [--set-default]`) and `fstab(5)` generator from `/proc/self/mountinfo`. Also integrated into `sysrootctl create --bootable`, `sysrootctl bootstrap`, and Settings UI (**Initialize as bootable OS** / **Make Bootable**).
- **`/usr/bin/reboot` & `/usr/bin/poweroff`**: ordered PID 1 shutdown/reboot (`reboot --boot-menu` pauses at Stage 0 Boot Menu).
- **`/usr/bin/cryptsetup`**: standard Linux LUKS2 (512-bit AES-256-XTS, `sha512` AF/PBKDF2, Argon2id default, `cryptsetup --hash sha512 --key-size 512` interop) + kernel `dm-crypt` (`/dev/mapper/control`) — `luksFormat`, `open`/`luksOpen`, `close`/`luksClose`, `luksDump`, `status`, `isLuks`, `unlock-all`.
- **`/usr/bin/mount` & `/usr/bin/findmnt`**: full 6-column Linux `/etc/fstab` support.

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
1. A JSON `WasmKernelDescriptor` (`abi_version: 1`, `kind: "os.wasm.kernel"`, `name`, `version`, `architecture: "wasm32"`, `wasm_path`, mandatory 96-hex `sha384`, optional `initramfs` + mandatory `initramfs_sha384` when `initramfs` is set, `capabilities`), verified with `os.kernel.v3` `ML-DSA-87` signature and Release v3 digest binding (`validate_release_binding`), or
2. A raw WebAssembly binary (`\0asm` magic) dropped directly into `/boot/vmlinuz-*`.

### Planned Next Milestones
1. **`pacman` & `pacstrap` (Arch-Style Package & Sysroot Bootstrapping)**
   - Signed package repositories, `/etc/pacman.conf`, `/var/lib/pacman/local`, and `/usr/bin/pacman` (`-S`, `-R`, `-Syu`, `-Q`, conflict & file-ownership checks).
   - `/usr/bin/pacstrap` to bootstrap fresh sysroots (local `os-cowfs` subvolumes or Cloud sysroots) with alternative userland packages or third-party WASM kernel implementations dropped directly into `/boot/vmlinuz-*` and registered via `bootctl`.
2. **Interactive Stage 0 Encrypted Root Unlock**
   - Stage 0/1 passphrase prompt for Linux LUKS2-encrypted root volumes (`rd.luks.name=...`) in addition to keyfile-backed `/etc/crypttab` data volumes.
3. **True Multi-Kernel Stage 0 Dispatch**
   - Load and instantiate alternative verified `\0asm` kernel binaries selected via BLS entry directly in the Stage 0 Worker bootstrapper against the stable `HostAdapter v2` boundary.
