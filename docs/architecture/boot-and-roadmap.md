# Boot, Measured Boot, Lifecycle Controls, & Roadmap

## 1. Three-Stage Linux-Style Amutable Boot

OS boots 100% locally and offline by default without requiring cloud credentials or outbound network calls, with full architectural parity between browser instances (`web/`, `crates/client-kernel`) and native Linux hosts (`crates/os-native`).

### Stage 0 — Host Bootloader, Release v4, Per-Install Boot State, & Interactive Menu
- **Dedicated kernel & vault Workers** (`web/kernel/protocol.js`, `web/kernel/client.js`, `web/kernel/vault-host.js`, `web/kernel/vault-worker.js`, `web/stage0-menu.js`, `web/console-window.js`): each tab owns a dedicated `client-kernel.js` Web Worker running `client_kernel_bg.wasm`. Pre-desktop pages (`/login.html` greeter and Stage 0 inline Cloud Sign-In) isolate PQC vault secret seeds inside standalone `vault-worker.js` before the kernel boots.
- **Independent local `/boot` ESP (`os-esp-boot-v1`) & Cloud `/boot` ESP toggle**:
  - Stage 0 opens the dedicated local `os-cowfs` v2 ESP volume (`ESP_VOLUME_ID = "os-esp-boot-v1"`) **before** touching any root volume, and Stage 1 mounts it at `/boot` regardless of which `/` sysroot boots.
  - Signed-in users can also opt into inspecting and booting from a **Cloud `/boot` ESP** (`cloudEspTenant` + `cloudEspVolumeId`, with optional `cloudEspExpectedPublicRoot` SHA-384 pin for `PublicUnencrypted` ESPs).
  - **Source-qualified BLS IDs (`crates/abi/src/boot.rs`)**: every entry carries an authoritative `BlsEntrySource` and canonical `qualified_id` — `local:<entry_id>` for local ESP entries and `cloud:<tenant>/<volume_id>/<entry_id>` for Cloud ESP entries. Globs, `oneshot`, `loader.conf` `default`, `.extra.d/` sidecar discovery, and auto-fallback are strictly scoped within one `BlsEntrySource` so identical filenames never cross between Local and Cloud ESPs.
- **BootProfile, Out-of-`/var` `security-state`, & Per-Install `boot-state`**:
  - Browser hosts persist `profile`, `boot_state`, and `security_state` in IndexedDB (`os-boot-profile-v1`, `BOOT_PROFILE_DB_VERSION = 2`, `{ durability: "strict" }`, `web/kernel/boot-profile.js`). Native hosts persist `$STATE/boot-state.json` and `$STATE/security-state.json` (plus `$STATE/trust-anchor.json`) under exclusive `flock(2)` locks (`crates/os-native/src/boot_ctl.rs`).
  - **Out-of-`/var` `SecurityStateRecord`** (`SECURITY_STATE_VERSION = 1`, mirrored RO at `/run/os/security-state.json`, optional ESP mirror `/boot/os-security-state.json`): monotonically tracks `min_release_seq`, `min_delegation_revocation_seq`, `trust_epoch`, `revoked_keys`, `revoked_delegations`, and `committed_trust_sha384` strictly outside resettable `/var`, so cryptographic factory reset can never roll back security floors or re-enable revoked keys/delegations.
  - **Writable atomic per-install `BootStateStore` & 3x auto-fallback** (`BOOT_STATE_VERSION = 1`, `DEFAULT_BOOT_TRIES = 3`, mirrored RO at `/run/os/boot-attempt.json`): before launching Stage 1, Stage 0 atomically allocates a monotonic `attempt_id`, decrements `tries_left` on unblessed entries, and after 3 unblessed failures (or signature/revocation/rollback failure) automatically falls back to the highest-priority blessed `Good` (or legacy untracked) candidate in the **exact same `BlsEntrySource` scope** satisfying `release_seq >= min_release_seq` (halting with `BootFallbackExhausted` if none qualify).
- **Release / Catalog DDI v4 Verification**: `web/kernel/offline-installer.js` and `web/release.js` lazily load SHA-384-pinned standalone `dist/pqc_verify_bg.wasm` (`crates/pqc-verify`) to verify mandatory **dual** FIPS 204 `ML-DSA-87` + FIPS 205 `SLH-DSA-SHA2-256s` v4 signatures (`os.release.v4`, `os.image.v4`, `os.kernel.v4`, `os.catalog.ddi.v4`, `os.delegation.v4`, plus `os.trust.rotation.v3` cold trust root rotations; legacy single-sig v3 manifests are rejected), per-chunk SHA-384 digests, pinned `OS_IMAGE_TRUST_SHA384` trust bundles, and `min_release_seq` anti-rollback floors offline.
- **Interactive `systemd-boot` Stage 0 Boot Menu (`web/stage0-menu.js`, `/` and `/console.html`)**:
  - Opens when `/boot/loader/loader.conf` has `timeout > 0` or `timeout menu-force`, Space/Esc is held during load, **Reboot to Boot Menu** (`reboot --boot-menu`), `?boot_menu=1`, or Stage 1 fails.
  - Supports Light/Dark theme sync (`os-theme`), pausable auto-boot countdown bar, Cloud `/boot` ESP toggle, per-entry boot-attempt status badges (`Good`, `Bad`, `Tries: N/3`, `Blocked (< min_release_seq)`), `↑`/`↓`/`Enter`/`e`/`d`/`s` keyboard navigation, inline Cloud Sign-In, and a gated **Factory Reset** confirmation modal requiring exact `FACTORY-RESET` input.

### Stage 1 — Initramfs, UKI & Write-Once `LockedBootPolicy`, Interactive `crypttab`, & Amutable RO Layout
Implemented in `crates/client-kernel/src/{cloud_session,boot_stage,linux_boot,ext_bridge,boot_ctl}.rs`, `crates/os-native/src/{boot,ext_ctl,boot_ctl,tpm_ctl}.rs`, and `crates/abi/src/boot.rs`:

1. Mounts Stage 1 `tmpfs` `/`, `/proc` (`ProcFs`), `/sys` (`SysFs` + `/sys/fs/cgroup` `cgroup2`, `/sys/kernel/security` `securityfs`, `/sys/kernel/debug` `debugfs`), `/dev` (`DevTmpFs` + `/dev/pts`, `/dev/shm`, `/dev/mqueue`), and `/run` (`tmpfs`).
2. **Reads selected ESP & verifies UKI (`os.wasm.uki`)**: resolves entry strictly within its `BlsEntrySource`. Validates the `/boot/vmlinuz-*` JSON `WasmKernelDescriptor` (`os.wasm.kernel` or Unified Boot Bundle `os.wasm.uki`, dual-signed under `os.kernel.v4`; unsigned raw `\0asm` binaries are unconditionally rejected). For `os.wasm.uki`, `default_cmdline` is mandatory and authoritative: unsigned BLS `options` and Stage 0 `cmdlineOverride` can never override or inject security-critical locked keys (`root`, `rootflags`, `ro`/`rw`, `init`, `os.usr`, `os.sysext`, `os.confext`, `systemd.volatile`, `rd.luks.*`, etc.), and `validate_uki_binding` pins kernel, initramfs, and `expected_root_sha384` (`os.image.root_template.json.sha384` or `os.cowfs.root.sha384`).
3. **Stages `<entry>.extra.d/` → RO `/.extra/` & pins ESP trust**: discovers lex-ordered `<entry_id>.extra.d/*` sidecars strictly from the **same ESP** (per-file cap `8 MiB`, total cap `16 MiB`, rejecting symlinks with `ELOOP`), reads bytes once to eliminate TOCTOU, stages them into strictly read-only `/.extra/` (`ceiling_rdonly = true`, `MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC`, subdirectories `/sysext`, `/confext`, `/credentials`), and captures SHA-384 pins for `/boot/homed-keys/*.json` and `/boot/publisher-pins.json` (pinning absence as well as presence).
4. **Finalizes write-once `LockedBootPolicy` (`/run/os/boot-policy.json`, `0444`) & pre-unlock TPM2 measurements**:
   - Locks `BootPolicyCell` (`LOCKED_BOOT_POLICY_VERSION = 1`: `qualified_id`, `source`, `uki_sha384`, `initrd_sha384`, `extra_sidecars`, `sysext_selectors`, `confext_selectors`, `homed_signer_pins`, `effective_cmdline`, `root_target`, `volatile_mode`, `init_path`, `attempt_id`) **strictly before** consuming `oneshot`, prompting for any `crypttab` passphrase, or unlocking `/var`. Any subsequent mutation or `/proc/cmdline` update fails with `EPERM`.
   - On native Linux hosts with TPM 2.0 (`crates/os-native/src/tpm_ctl.rs`), extends **pre-unlock PCRs 11, 12, and 13** (UKI + release + initramfs → PCR 11; locked `effective_cmdline` + `committed_trust_sha384` → PCR 12; sorted `<entry>.extra.d/` sidecars + Stage 1 early `confext`s → PCR 13) strictly **before** unlocking `/var`, and writes the NDJSON event log to `/run/log/systemd/tpm2-measure.log` (`0444`).
5. **Genuine `root=` target dispatch & strict DDI bootability (ZERO silent fallback)**:
   - Supports `root=cowfs:UUID=<uuid|auto>` (`rootflags=subvol=<sv>`), `root=cloudfs:sr:<org>:<ns>:<slug>`, `root=cowfs:sr:<org>:<ns>:<slug>` (client-side ZK `Encrypted` by default; `ro rootflags=public_unencrypted` requires a pinned catalog SHA-384 root digest), `root=oci:sr:<org>:<ns>:<slug>`, and `root=tmpfs:ephemeral`.
   - Volumes must contain `/usr/bin/init` natively or explicitly declare their immutable `/usr` DDI via `os.usr=<spec>` or `/etc/fstab` (`NotBootable` otherwise).
6. **Interactive Stage 1 `/etc/crypttab` LUKS2 unlock**: unlocks non-`noauto` `/etc/crypttab` Linux LUKS2 containers (512-bit AES-256-XTS, SHA-512 AF/PBKDF2, Argon2id default) into kernel `dm-crypt` (`/dev/mapper/<name>`, `/sys/block/dm-N`) using keyfiles, PQC tokens (`os-pqc-mlkem1024`), native TPM2 tokens (`systemd-tpm2` sealed strictly to pre-unlock PCRs 11–13), or **interactive passphrase prompting** (`browser_crypttab_prompter` / `stage1-crypttab-prompt` modal in browser, TTY prompt natively) without ever writing secrets to `/run`.
7. **Amutable strict RO layout (`amutable-v1`) & `systemd.volatile=yes`**:
   - Mounts `/`, `/usr`, `/opt`, and `/etc` strictly read-only (`OverlayFs` with `ceiling_rdonly = true`, locking base paths `/etc/os-release`, `/usr/lib/os-release`, `/etc/initrd-release`, `/usr/lib/initrd-release`, `/etc/os-trust`, `/etc/os/homed-keys`).
   - When `systemd.volatile=yes` is explicitly locked in `LockedBootPolicy`, attaches an ephemeral `tmpfs` upperdir/workdir overlay over `/etc` (and disallows persistent RW mounts over `/var`, `/etc`, `/home`, `/root`).
   - Mounts DPS-discovered writable `/var` and `/home` (`trusted.cowfs.role`), `/boot`, `/.extra`, `/tmp` (`01777,nosuid,nodev`), and `/mnt/public`, populates live `/proc/cmdline` and `/run/os/boot-entry.json` (`0444`).
   - Fresh local `os-cowfs` roots seed clean root-only `/etc/{passwd,group,shadow,sudoers}` (passwordless local `root` bootstrap only; human accounts live dynamically in `systemd-homed` `60001..=60513`).

### `switch_root`, Stage 2 PID 1 `/usr/bin/init`, Extensions, Credentials, Blessing, & `systemd-soft-reboot`
- **`switch_root`**: moves `/proc`, `/sys`, `/dev`, and `/run` onto `/sysroot/...`, pivots `/`, reclaims Stage 1 `tmpfs`, and starts PID 1 (`init=` from cmdline, default `/usr/bin/init`).
- **Stage 2 service graph & `vpick` extensions**:
  - Mounts local non-`noauto`, non-`_netdev` `/etc/fstab` entries onto `system_namespace()`, triggers automatic Stage 2 `vpick` extension merge (`EXT_IOC_STAGE2_AUTO_MERGE` over `/dev/ext-ctl` scanning `/.extra/{sysext,confext}`, `/run/{extensions,confexts}`, `/etc/extensions`, `/var/lib/{extensions,confexts}` with mandatory dual `ML-DSA-87 + SLH-DSA-SHA2-256s` signature verification and immutable base `os-release` checks), and on native TPM2 hosts measures merged Stage 2 extension digests into **PCR 14** (`STAGE2_EXT_PCR`).
  - System service enablement overrides persist off read-only `/etc` at `/var/lib/os/services/.enabled.json`.
  - Starts the dependency graph (`local-fs.target` → `mountd` → `exportd` → `varlinkd.service` → `user-session@<uid>` when `default_uid != 0` → `multi-user.target` → `boot-complete.target`).
- **Encrypted service credentials (`systemd-creds`, `crates/services/src/creds.rs`, `crates/pqc-auth/src/creds.rs`)**:
  - Supports `[Service]` `LoadCredentialEncrypted=<name>[:<path>]` unsealing **`OSCR` v1** (`ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM`, host key `/var/lib/os/credstore/host.mlkem1024.key` `0600`) and native TPM2 **`OSTC1\0`** (`--with-key=tpm2`, sealed via `/dev/tpm-ctl`) blobs from `/.extra/credentials/` or `/var/lib/credstore.encrypted/`, binding unit name, credential name, and optional `not-after` expiry.
  - Mounts an isolated per-unit `tmpfs` at `/run/credentials/<unit>/`, writes `0400` secrets owned by the target UID/GID, and remounts strictly read-only (`MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC`).
- **Automatic boot blessing (`systemd-bless-boot`)**: once `BootHealthGate` publishes `/run/os/boot-healthy` **and** `boot-complete.target` is active, PID 1 invokes `BOOT_IOC_BLESS` (`good`, bound to exact `attempt_id`, failing `ESTALE` on mismatch). Operators can inspect or manually bless (`good`/`bad`/`indeterminate`) via `/usr/bin/systemd-bless-boot`.
- **Stage 2 PID 1 `systemd-soft-reboot` (`systemctl soft-reboot` / `updatectl update --soft-reboot`)**:
  - `BOOT_IOC_SOFT_REBOOT_CHECK` / `BOOT_IOC_SOFT_REBOOT_PREPARE` verify candidate kernel (`uki_sha384`) and initrd (`initrd_sha384`) digest equality against the active `LockedBootPolicy` (failing `EXDEV` when a full reboot is required) and stage the dual-verified immutable next root + extensions at `/run/nextroot`.
  - PID 1 performs an ordered reverse stop of Stage 2 services (tearing down `/run/credentials/*`), calls `BOOT_IOC_SOFT_REBOOT_EXEC` (`pid == 1 && uid == 0`), preserves `/proc`, `/dev`, `/run`, `/sys`, `/boot`, `/var`, `/home`, and `/tmp`, atomically switches `/` to `/run/nextroot`, increments `/run/os/soft-reboot-count`, and re-execs `/usr/bin/init`. In the browser, `system-soft-reboot` restarts the graphical `desktop-shell` session seamlessly without reloading the tab.
- **Cryptographic factory reset (`systemd-factory-reset` / `reboot --factory-reset` / Stage 0 modal)**:
  - Invokes `BOOT_IOC_FACTORY_RESET` (`confirm == "FACTORY-RESET"`) to cryptographically shred local `/var` LUKS2 headers/keyslots and CowFS state (and optionally Cloud `/var` via `POST /api/volumes/factory-reset` → `Operation::FactoryResetVolume`), while strictly preserving out-of-`/var` `security-state` (`min_release_seq`, revocations) and `next_attempt_id`.

---

## 2. Native-Only TPM 2.0 Measured Boot vs Browser `SoftwareVault`

Defined by shared `AttestationBackend` (`crates/abi/src/tpm_ctl.rs`) and exposed via `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`):

| Capability | Native Linux (`crates/os-tpm2`, `crates/os-native/src/tpm_ctl.rs`) | Browser Wasm (`crates/client-kernel/src/tpm_ctl.rs`) |
| --- | --- | --- |
| Backend | `NativeTpm2Backend` over `/dev/tpmrm0`, `swtpm:<addr>`, or built-in wire `SimTpm2Transport` (`--tpm2-device` / `OS_TPM2_DEVICE`; falls back honestly to `SoftwareVault` if absent) | `abi::tpm_ctl::SoftwareVault` (`backend: "software-vault"`, `has_tpm2: false`) — backed by `web/kernel/vault-host.js` passphrase / split-share IDB |
| PCR Bank | Preferred **`SHA-384`** (`0x000c`); explicit documented fallback to **`SHA-256`** (`0x000b`, `fallback_from_sha384: true`) logged as `tpm2-bank-select` | `active_bank: null` (never emulates or spoofs hardware PCRs) |
| Pre-Unlock PCR Invariant | **PCR 11** (UKI/release/initrd), **PCR 12** (cmdline/trust anchor), **PCR 13** (`.extra.d/` sidecars + early confexts) measured **before** `/var` unlock. Sealing `/var` LUKS2 (`Encrypt=tpm2`, `systemd-cryptenroll`) strictly rejects PCR 14 (`EINVAL`) | `TPM_IOC_{READ_PCRS,QUOTE,MEASURE,SEAL,UNSEAL,PCRLOCK_UPDATE}` fail closed with `ENODEV`; `Encrypt=tpm2` fails `EOPNOTSUPP` |
| Stage 2 PCR | **PCR 14** (`STAGE2_EXT_PCR`) extended on Stage 2 `sysext`/`confext` merges (never usable for pre-unlock `/var` sealing) | N/A |
| `pcrlock` PolicyOR | Persisted in `$STATE/tpm2-pcrlock.json`; automatically refreshed by `updatectl` / `systemd-sysupdate` (`TPM_IOC_PCRLOCK_UPDATE`) before rebooting into a new UKI | `ENODEV` |
| Event Log | Structured NDJSON at `/run/log/systemd/tpm2-measure.log` (`0444`) | Empty event log; `systemd-creds has-tpm2` exits `1` (`no`) |

---

## 3. Declarative Partitioning (`systemd-repart`) & Atomic A/B Updates (`updatectl`)

- **`/usr/bin/systemd-repart`** (`crates/utilities/src/repart.rs`, `crates/abi/src/repart.rs`, `crates/cowfs/src/gpt.rs`):
  - Parses `/etc/repart.d`, `/run/repart.d`, and `/usr/lib/repart.d/*.conf` (`[Partition]`: `Type=esp|root|usr|var|home|swap|linux-generic`, `Format=cowfs|raw`, `Encrypt=off|key-file|pqc|tpm2`, `SizeMinBytes`/`SizeMaxBytes`, `Weight`, `GrowFileSystem`, `CopyFiles`, `FactoryReset`).
  - Operates on both logical `os-cowfs` volumes (`COWFS_IOC_REPART_{LIST,GROW}` + `COWFS_IOC_MKFS`) and raw UEFI GPT disk images (`--image FILE`, `GptDisk` + `SliceBlockBacking` + `BlockStore::grow_to`). `Encrypt=tpm2` probes `/dev/tpm-ctl` at runtime, sealing to `PRE_UNLOCK_PCRS` (`11+12+13`) with `pcrlock` on TPM2 hosts and failing `EOPNOTSUPP` on non-TPM hosts.
- **`/usr/bin/updatectl` / `/usr/bin/systemd-sysupdate`** (`crates/utilities/src/sysupdate.rs`):
  - Quarry-style atomic A/B pull updater (`list`, `check`, `update`, `vacuum`, `status`) supporting `--source official|org:<slug>|dir:<PATH>` and airgapped `--transfer-dir`.
  - Verifies mandatory dual v4 `ML-DSA-87 + SLH-DSA-SHA2-256s` signatures, enforces out-of-`/var` `min_release_seq` anti-rollback, and enforces bounded **`OFFLINE_METADATA_TTL_SECS`** (default `86_400` s; Worker range `60..=2_592_000` s; refuses bypass flags like `--no-verify` or `--ignore-ttl` with exit code `2`) to guard against offline freeze attacks.
  - Stages A/B `vpick` slots, stamps `+3` boot attempts (`BOOT_IOC_REGISTER_TRIES`), refreshes `pcrlock` on native TPM2 hosts, supports `--refresh`, `--soft-reboot`, and `--reboot`, and `vacuum` always retains the active version plus at least one blessed fallback `>= min_release_seq`.

---

## 4. Boot, System, & Control-Plane CLI Tools

| Binary | Purpose |
| --- | --- |
| `/usr/bin/bootctl` | `status`, `list`, `set-default`, `set-oneshot`, `set-timeout`, `add`, `add-entry` (`--uki`, `--catalog-id`), `remove`, `install`, `update` (`--json`, `--esp-path`). |
| `/usr/bin/systemd-bless-boot` | `status`, `good`, `bad`, `indeterminate` (`--attempt-id`, `--json`) over `/dev/boot-ctl`. |
| `/usr/bin/systemd-factory-reset` | Cryptographic local / local+cloud `/var` reset (`--confirm FACTORY-RESET`, `--scope local|all`, `--cloud-var`, `--reboot`). |
| `/usr/bin/service` / `/usr/bin/systemctl` | PID 1 and `--user` unit manager (`list`, `status`, `start`, `stop`, `restart`, `enable`, `disable`, `soft-reboot`, `reboot`, `poweroff`). |
| `/usr/bin/reboot` & `/usr/bin/poweroff` | Ordered PID 1 shutdown/reboot (`reboot --boot-menu`, `reboot --factory-reset`). |
| `/usr/bin/systemd-sysext` & `/usr/bin/systemd-confext` | `status`, `list`, `merge`, `unmerge`, `refresh` (`--image`, `--no-reload`, `--json`) over `/dev/ext-ctl` (zero bypass flags). |
| `/usr/bin/homectl` | `list`, `inspect`, `keygen`, `enroll-signer`, `create`, `activate`, `deactivate`, `passwd`, `update`, `remove`, `export`, `import` over `/dev/homed-ctl`. |
| `/usr/bin/systemd-creds` | `setup`, `encrypt`, `decrypt`, `cat`, `list`, `has-tpm2` (`OSCR` v1 & native TPM2 `OSTC1`). |
| `/usr/bin/systemd-repart` | Declarative logical volume and UEFI GPT image partitioning/encryption/growth (`--image`, `--dry-run`, `--factory-reset`). |
| `/usr/bin/updatectl` / `/usr/bin/systemd-sysupdate` | Atomic A/B pull updates (`list`, `check`, `update`, `vacuum`, `status`). |
| `/usr/bin/cryptsetup` & `/usr/bin/systemd-cryptenroll` | LUKS2 AES-256-XTS + `dm-crypt` management (`os-pqc-mlkem1024`, `systemd-tpm2` pre-unlock PCR 11–13 enrollment/wipe). |
| `/usr/bin/importctl` | Linux-faithful `.tar`/`.tar.gz` & OCI DDI importer, `build-sysext`/`build-confext`, v4 dual-sign publish/verify/claim. |
| `/usr/bin/varlinkd` & `/usr/bin/varlinkctl` | Local `/run/systemd/io.systemd.*` Varlink daemon and CLI (`info`, `list-interfaces`, `list-methods`, `introspect`, `openapi`, `call`, `validate-idl`). |
| `/usr/bin/os-strap`, `/usr/bin/genfstab`, `/usr/bin/mount`, `/usr/bin/findmnt` | Sysroot bootstrapper, `fstab(5)` generator, and mount inspection. |

---

## 5. Process Execution & Scheduling

- **1 Process = 1 Web Worker**: Every WASI/WASIX process spawns its own dedicated Web Worker (`web/wasi/exec.mjs`, `web/wasi/process.js`). True multi-core preemptive CPU scheduling is performed by the browser engine and host OS kernel.
- **Zero-spin blocking**: Syscalls, pipes (`web/wasi/pipe.js`), PTYs, AF_UNIX sockets (`web/wasi/sock-arena.js`), and `poll_oneoff` park the Worker thread via `SharedArrayBuffer` + `Atomics.wait` (or WebAssembly JSPI `WebAssembly.Suspending` where supported).
- **Signals & job control** (`web/wasi/signals.mjs`, `crates/kernel/src/proc_table.rs`):
  - `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU` set the shared control word so `pause()` parks the Worker in `Atomics.wait` (0% CPU) until `SIGCONT` notifies it.
  - `SIGKILL` / fatal signals give cooperative code a `1000 ms` grace period to flush/exit, after which the host forcibly calls `worker.terminate()` and cleans up open descriptions and zombies.
- **Local cgroup v2 (`crates/kernel/src/local_cgroups.rs`)**: enforces `pids.max`, `memory.max`, `io.max`, `devices.*`, and `cgroup.kill`. Finite `cpu.max`, non-default `cpu.weight`, and `cgroup.freeze=1` explicitly return `EOPNOTSUPP` (browser Workers do not expose thread CPU quotas or arbitrary freeze).

---

## 6. Multi-Kernel WASM Contract & Roadmap Status

### Multi-Kernel WASM Boot Contract v1 (`crates/abi/src/boot.rs`)
`/boot/vmlinuz-*` requires a dual-signed JSON `WasmKernelDescriptor` (`abi_version: 1`, `kind: "os.wasm.kernel"` or Unified Boot Bundle `"os.wasm.uki"`, `architecture: "wasm32"`, `wasm_path`, mandatory 96-hex `sha384`, mandatory `initramfs_sha384` for initramfs/UKI, mandatory authoritative `default_cmdline` and `expected_root_sha384` for UKI), verified with dual `ML-DSA-87 + SLH-DSA-SHA2-256s` signatures under `os.kernel.v4` and Release v4 digest binding (`validate_uki_binding`). Unsigned raw `\0asm` binaries are unconditionally rejected.

### Implemented Phases (Phases 1–6, #132–#137)
- **Phase 1 (#132) — Implemented**: Ordered power actions (`poweroff`/`reboot`/`reboot --boot-menu`), Stage 0 Boot Menu polish (themes, countdown), Pure-PQC Create Account & 2-group Recovery Key spot-check, `REGISTRATION_MODE`.
- **Phase 2 (#133) — Implemented**: Equal Cloud accounts (retired `org:default` & cross-tenant `uid == 0` bypass), personal workspaces (`org:personal-<uid>`), consent-based org invites/links/join requests, approved-only ZK DEK requests/rotation, dual-algorithm Publisher Keypairs, generation-bound `cloudfs` claims.
- **Phase 3 (#134) — Implemented**: Dual-signed Release & Catalog DDI v4 (`os.catalog.ddi.v4`, `ColdRootDelegationV4`), UKI (`os.wasm.uki`) & write-once `LockedBootPolicy`, source-qualified `local:`/`cloud:` BLS IDs, Cloud `/boot` ESP toggle, interactive Stage 1 `crypttab`, Linux-faithful `.tar` `importctl`, Catalog Browser UI.
- **Phase 4 (#135) — Implemented**: `OverlayFs`, Amutable strict RO `/`, `/usr`, `/opt`, `/etc` (`systemd.volatile=yes`), DPS volume roles, `<entry>.extra.d/` → `/.extra/`, `vpick` `systemd-sysext`/`systemd-confext`, `systemd-homed`/`homectl` (`60001..=60513`), clean fresh local root-only bootstrap + unprivileged `homed` desktop.
- **Phase 5 (#136) — Implemented**: Writable atomic per-install `boot-state` + `systemd-bless-boot` + 3x auto-fallback `>= min_release_seq`, out-of-`/var` `security-state`, cryptographic factory reset (local + Cloud `/var`), Stage 2 PID 1 `systemd-soft-reboot` (including browser GUI restart), PQC `systemd-creds` (`OSCR` v1), pure-Rust UEFI GPT + `BlockStore::grow_to` + `systemd-repart`, `updatectl`/`systemd-sysupdate` (`OFFLINE_METADATA_TTL_SECS`).
- **Phase 6 (#137) — Implemented**: Varlink IPC (`/run/systemd/io.systemd.*`, `varlinkd`, `varlinkctl`, OpenAPI 3.1.0, 45-method `SO_PEERCRED`/Cloud IAM RBAC `AUTHZ_MATRIX`, Remote Varlink over `os_strict` TLS 1.3 natively & lazy `pqc-tunnel` in browser) and native-only TPM 2.0 measured boot & PCR sealing (`crates/os-tpm2`, `/dev/tpm-ctl`, PCR 11–13 pre-unlock, PCR 14 Stage 2, `pcrlock`, `OSTC1`, `systemd-cryptenroll`, `Encrypt=tpm2`) with honest browser `SoftwareVault` and WASM isolation gates.

### Planned Future Milestones
1. **`pacman` & `pacstrap` (Arch-Style Package & Sysroot Bootstrapping)**: signed package repositories, `/etc/pacman.conf`, `/var/lib/pacman/local`, `/usr/bin/pacman`, and `/usr/bin/pacstrap`.
2. **Dynamic Multi-Kernel Stage 0 Dispatch**: instantiate alternative dual-signed `os.wasm.uki` / `os.wasm.kernel` WASM binaries selected via BLS entry directly in the Stage 0 Worker bootstrapper against `HostAdapter v2`.
3. **Cluster Phases 9.2–9.4**: multi-node placement scheduler, QUIC/WebTransport dataplane, cluster DNS/VIP service discovery, and multi-region async `os-cowfs` snapshot replication.
