# Boot, Lifecycle Controls, & Roadmap

OS boots 100% locally and offline by default with architectural parity between browsers (`web/`, `crates/client-kernel`) and native Linux (`crates/os-native`). For TPM 2.0 vs `SoftwareVault` details, see [cluster-and-network.md](cluster-and-network.md#3-native-tpm-20-vs-browser-softwarevault); for storage/encryption wire formats, see [storage.md](storage.md).

## 1. Three-Stage Amutable Boot

### Stage 0 — Bootloader, Release v4, Boot/Security State, & Menu
- **Isolated Workers**: Each tab spawns a dedicated `client-kernel.js` Web Worker (`client_kernel_bg.wasm`). Pre-desktop pages (`/login.html`, Stage 0 inline Cloud Sign-In) confine PQC vault secret seeds inside `vault-worker.js` before the kernel starts.
- **Local & Cloud `/boot` ESPs**: Stage 0 opens the dedicated local `os-cowfs` v2 ESP (`os-esp-boot-v1`) before touching any root volume. Signed-in users can also attach a **Cloud `/boot` ESP** (`cloudEspTenant`, `cloudEspVolumeId`, optional SHA-384 `cloudEspExpectedPublicRoot`). Every BLS entry carries a source-qualified ID (`local:<entry_id>` or `cloud:<tenant>/<volume_id>/<entry_id>`); `default`, `oneshot`, `.extra.d/`, and auto-fallback stay strictly within one `BlsEntrySource`.
- **Out-of-`/var` `SecurityStateRecord` & Per-Install `BootStateStore`**:
  - Persisted in IndexedDB (`os-boot-profile-v1`, `BOOT_PROFILE_DB_VERSION = 2`, `{ durability: "strict" }`) in browsers and `flock`-locked `$STATE/{boot,security}-state.json` on native hosts; mirrored read-only at `/run/os/{security-state,boot-attempt}.json`.
  - `security-state` (`SECURITY_STATE_VERSION = 1`) monotonically enforces `min_release_seq`, `min_delegation_revocation_seq`, `trust_epoch`, `revoked_keys`, `revoked_delegations`, and `committed_trust_sha384` outside resettable `/var`.
  - `boot-state` (`BOOT_STATE_VERSION = 1`, `DEFAULT_BOOT_TRIES = 3`) atomically allocates monotonic `attempt_id`, decrements `tries_left` on unblessed entries, and after 3 unblessed failures (or verification/rollback failure) falls back to the highest-priority blessed `Good` candidate in the same `BlsEntrySource` with `release_seq >= min_release_seq` (halting `BootFallbackExhausted` if none qualify).
- **Release v4 Verification**: `offline-installer.js` and `release.js` lazily load SHA-384-pinned `dist/pqc_verify_bg.wasm` to verify mandatory dual `ML-DSA-87 + SLH-DSA-SHA2-256s` v4 signatures, per-chunk SHA-384 digests, pinned `OS_IMAGE_TRUST_SHA384` trust bundles, and `min_release_seq` offline.
- **Interactive Menu (`web/stage0-menu.js`)**: Opens on `timeout > 0` / `menu-force`, Space/Esc, `reboot --boot-menu`, `?boot_menu=1`, or Stage 1 failure. Provides Light/Dark sync, pausable countdown, Cloud `/boot` ESP toggle, boot-attempt/rollback badges (`Good`, `Bad`, `Tries: N/3`, `Blocked`), inline Cloud Sign-In, and a `FACTORY-RESET`-gated Factory Reset modal.

### Stage 1 — Initramfs, UKI, `LockedBootPolicy`, Interactive `crypttab`, & RO Assembly
Implemented in `crates/client-kernel/src/{cloud_session,boot_stage,linux_boot,ext_bridge,boot_ctl}.rs`, `crates/os-native/src/{boot,ext_ctl,boot_ctl,tpm_ctl}.rs`, and `crates/abi/src/boot.rs`:

1. Mounts Stage 1 `tmpfs` `/`, `/proc`, `/sys` (`cgroup2`, `securityfs`, `debugfs`), `/dev` (`/dev/pts`, `/dev/shm`, `/dev/mqueue`), and `/run`.
2. **Verifies UKI (`os.wasm.uki`) / `WasmKernelDescriptor` (`os.kernel.v4`)**: rejects unsigned raw `\0asm`. For `os.wasm.uki`, `default_cmdline` is authoritative (unsigned BLS `options` and Stage 0 overrides cannot mutate locked keys like `root`, `rootflags`, `ro`/`rw`, `init`, `os.usr`, `os.sysext`, `os.confext`, `systemd.volatile`, `rd.luks.*`), and `validate_uki_binding` pins kernel, initramfs, and `expected_root_sha384`.
3. **Stages `<entry>.extra.d/` → RO `/.extra/` & pins ESP trust**: reads lex-ordered same-ESP sidecars once (`<= 8 MiB`/file, `<= 16 MiB` total, `ELOOP` on symlinks) into `ceiling_rdonly` `/.extra/{sysext,confext,credentials}`, and pins SHA-384 of `/boot/homed-keys/*.json` and `/boot/publisher-pins.json` (including absence).
4. **Locks `LockedBootPolicy` (`/run/os/boot-policy.json`, `0444`) & pre-unlock TPM2 PCRs**: freezes `BootPolicyCell` **before** consuming `oneshot`, prompting for `crypttab`, or unlocking `/var` (later mutations return `EPERM`). Native TPM2 hosts extend pre-unlock **PCRs 11–13** before `/var` unlock ([cluster-and-network.md](cluster-and-network.md#3-native-tpm-20-vs-browser-softwarevault)).
5. **Dispatches `root=` (no silent fallback)**: `cowfs:UUID=<uuid|auto>`, `cloudfs:sr:<org>:<ns>:<slug>`, `cowfs:sr:<org>:<ns>:<slug>` (ZK encrypted by default; `public_unencrypted` requires pinned SHA-384 root), `oci:sr:...`, or `tmpfs:ephemeral`. Requires `/usr/bin/init` or explicit `os.usr=` / `/etc/fstab` (`NotBootable` otherwise).
6. **Unlocks `/etc/crypttab` LUKS2**: supports keyfiles, `os-pqc-mlkem1024`, native `systemd-tpm2` (PCR 11–13), and interactive passphrase prompts (`stage1-crypttab-prompt` modal in browser, TTY natively; zero secrets written to `/run`).
7. **Assembles Amutable RO layout (`amutable-v1`)**: mounts `/`, `/usr`, `/opt`, `/etc` strictly read-only (`OverlayFs` `ceiling_rdonly = true`, locking base identity/trust files), or attaches an ephemeral `tmpfs` `/etc` upper strictly when `systemd.volatile=yes` is locked. Mounts writable `/var` and `/home` (DPS roles), `/boot`, `/.extra`, `/tmp` (`01777`), and `/mnt/public`, and seeds clean root-only `/etc/{passwd,group,shadow,sudoers}` on fresh local roots.

### `switch_root`, Stage 2 PID 1, Blessing, Soft-Reboot, & Factory Reset
- **`switch_root`**: Moves `/proc`, `/sys`, `/dev`, `/run` onto `/sysroot`, pivots `/`, reclaims initramfs, and execs PID 1 (`/usr/bin/init`).
- **Stage 2 startup**: Mounts local `/etc/fstab` entries, runs `EXT_IOC_STAGE2_AUTO_MERGE` (`vpick` dual-verified `sysext`/`confext`; extends native TPM2 **PCR 14**), reads unit enablement overrides from `/var/lib/os/services/.enabled.json`, and boots `local-fs.target` → `mountd` → `exportd` → `varlinkd.service` → `user-session@<uid>` (when `default_uid != 0`) → `multi-user.target` → `boot-complete.target`.
- **Encrypted credentials (`systemd-creds`)**: Unseals `[Service] LoadCredentialEncrypted` (`OSCR` v1 ML-KEM-1024 host key or native TPM2 `OSTC1\0`) into a per-unit read-only `tmpfs` at `/run/credentials/<unit>/` (`0400`).
- **Boot blessing (`systemd-bless-boot`)**: Once `/run/os/boot-healthy` and `boot-complete.target` are active, PID 1 calls `BOOT_IOC_BLESS` (`good`, bound to exact `attempt_id`, `ESTALE` on mismatch).
- **Stage 2 `systemd-soft-reboot`**: `BOOT_IOC_SOFT_REBOOT_PREPARE` verifies candidate `uki_sha384` + `initrd_sha384` equality (`EXDEV` on mismatch) and stages `/run/nextroot`. After reverse unit stop, PID 1 calls `BOOT_IOC_SOFT_REBOOT_EXEC`, swaps `/` preserving runtime/data mounts, increments `/run/os/soft-reboot-count`, and re-execs `/usr/bin/init` (restarting the browser GUI seamlessly without reloading the tab).
- **Cryptographic factory reset (`systemd-factory-reset`)**: `BOOT_IOC_FACTORY_RESET` (`confirm == "FACTORY-RESET"`) shreds local `/var` LUKS2/CowFS (and optional Cloud `/var` via `Operation::FactoryResetVolume`) while preserving out-of-`/var` `security-state` and `next_attempt_id`.

## 2. Declarative Partitioning (`systemd-repart`) & Updates (`updatectl`)

- **`/usr/bin/systemd-repart`**: Reads `/{etc,run,usr/lib}/repart.d/*.conf` (`Type`, `Format=cowfs|raw`, `Encrypt=off|key-file|pqc|tpm2`, sizing, `GrowFileSystem`, `CopyFiles`, `FactoryReset`) to provision/grow logical `os-cowfs` volumes (`COWFS_IOC_REPART_{LIST,GROW}`) or raw `--image FILE` UEFI GPT disks (`BlockStore::grow_to`).
- **`/usr/bin/updatectl` / `/usr/bin/systemd-sysupdate`**: Atomic A/B pull updater (`list`, `check`, `update`, `vacuum`, `status`) over `--source official|org:<slug>|dir:<PATH>` or airgapped `--transfer-dir`. Verifies v4 dual signatures, enforces `min_release_seq` and bounded `OFFLINE_METADATA_TTL_SECS` (`60..=2_592_000` s, default `86_400` s; bypass flags refused with exit `2`), stages A/B `vpick` slots, stamps `+3` tries, refreshes native `pcrlock`, supports `--soft-reboot`/`--reboot`, and preserves the active version + at least one blessed fallback on `vacuum`.

## 3. System & Control-Plane CLI Tools

| Binary | Purpose |
| --- | --- |
| `/usr/bin/bootctl` | `status`, `list`, `set-default`, `set-oneshot`, `set-timeout`, `add`/`add-entry` (`--uki`, `--catalog-id`), `remove`, `install`, `update`. |
| `/usr/bin/systemd-bless-boot` | `status`, `good`, `bad`, `indeterminate` (`--attempt-id`, `--json`) over `/dev/boot-ctl`. |
| `/usr/bin/systemd-factory-reset` | Cryptographic local / local+cloud `/var` reset (`--confirm FACTORY-RESET`, `--scope`, `--cloud-var`, `--reboot`). |
| `/usr/bin/service` / `/usr/bin/systemctl` | PID 1 and `--user` unit manager (`list`, `status`, `start`, `stop`, `restart`, `enable`, `disable`, `soft-reboot`, `reboot`, `poweroff`). |
| `/usr/bin/reboot` & `/usr/bin/poweroff` | Ordered PID 1 shutdown/reboot (`--boot-menu`, `--factory-reset`). |
| `/usr/bin/systemd-sysext` & `/usr/bin/systemd-confext` | `status`, `list`, `merge`, `unmerge`, `refresh` over `/dev/ext-ctl` (zero signature-bypass flags). |
| `/usr/bin/homectl` | `list`, `inspect`, `keygen`, `enroll-signer`, `create`, `activate`, `deactivate`, `passwd`, `update`, `remove`, `export`, `import`. |
| `/usr/bin/systemd-creds` | `setup`, `encrypt`, `decrypt`, `cat`, `list`, `has-tpm2` (`OSCR` v1 & native TPM2 `OSTC1`). |
| `/usr/bin/systemd-repart` | Logical volume and UEFI GPT image partitioning, encryption, and growth. |
| `/usr/bin/updatectl` / `/usr/bin/systemd-sysupdate` | Atomic A/B pull updates (`list`, `check`, `update`, `vacuum`, `status`). |
| `/usr/bin/cryptsetup` & `/usr/bin/systemd-cryptenroll` | LUKS2 AES-256-XTS + `dm-crypt` management (`os-pqc-mlkem1024`, native `systemd-tpm2` PCR 11–13). |
| `/usr/bin/importctl` | Linux-faithful `.tar`/`.tar.gz` & OCI DDI importer, `build-sysext`/`build-confext`, v4 dual-sign publish/verify/claim. |
| `/usr/bin/varlinkd` & `/usr/bin/varlinkctl` | Local `/run/systemd/io.systemd.*` Varlink daemon and CLI (`info`, `list-*`, `introspect`, `openapi`, `call`, `validate-idl`). |
| `/usr/bin/os-strap`, `/usr/bin/genfstab`, `/usr/bin/mount`, `/usr/bin/findmnt` | Sysroot bootstrap, `fstab(5)` generator, and mount inspection. |

## 4. Process Execution & Local Cgroup v2

- **1 Process = 1 Web Worker**: Each WASI/WASIX process runs in its own Web Worker (`web/wasi/{exec.mjs,process.js}`), scheduled preemptively by the browser/host OS.
- **Zero-spin blocking & signals**: Syscalls, pipes, PTYs, `AF_UNIX` sockets, and `poll_oneoff` block via `SharedArrayBuffer` + `Atomics.wait` (or JSPI). `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` park Workers at 0% CPU until `SIGCONT`; `SIGKILL` grants a `1000 ms` grace period before `worker.terminate()`.
- **Local cgroup v2 (`crates/kernel/src/local_cgroups.rs`)**: Enforces `pids.max`, `memory.max`, `io.max`, `devices.*`, and `cgroup.kill`. Finite `cpu.max`, non-default `cpu.weight`, and `cgroup.freeze=1` return `EOPNOTSUPP`.

## 5. Multi-Kernel Contract & Planned Roadmap

- **Multi-Kernel WASM Boot Contract v1 (`crates/abi/src/boot.rs`)**: `/boot/vmlinuz-*` must be a dual-signed JSON `WasmKernelDescriptor` (`abi_version: 1`, `kind: "os.wasm.kernel" | "os.wasm.uki"`, `architecture: "wasm32"`, `wasm_path`, `sha384`, plus `initramfs_sha384`, authoritative `default_cmdline`, and `expected_root_sha384` for UKI) under `os.kernel.v4`.
- **Planned Milestones**:
  1. **`pacman` & `pacstrap`**: Signed package repositories, `/etc/pacman.conf`, `/var/lib/pacman/local`, and sysroot/multi-kernel bootstrapping.
  2. **Dynamic Multi-Kernel Stage 0 Dispatch**: Instantiate alternative dual-signed `os.wasm.uki` / `os.wasm.kernel` binaries directly in the Stage 0 Worker bootstrapper.
  3. **Cluster Phases 9.2–9.4 & Native Windowing**: Multi-node scheduler, QUIC/WebTransport dataplane, cluster DNS/VIP service discovery, multi-region snapshot replication, and native `Boundary::Gui` window backend on `os-native`.
