//! Stage 1 / Stage 2 Linux-native `/boot` (BLS / `systemd-boot`), `/etc/fstab`,
//! `/etc/crypttab`, and `/proc/cmdline` runtime preparation (`#125`).
//!
//! Shared by both browser-hosted `ClientKernel::boot_cowfs_root` (`cloud_session.rs`) and
//! standalone offline `TwoStageBoot` (`boot_stage.rs`) so `/boot`, `/etc/fstab`, `/etc/crypttab`,
//! `/run/os/boot-entry.json`, `/run/crypttab/status.json`, and `/proc/cmdline` behave identically
//! across browser, native, and test environments.

use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BOOT_DEFAULT_ENTRY_ID, BOOT_DEFAULT_INITRD_PATH,
    BOOT_DEFAULT_KERNEL_PATH, BOOT_DIR, BOOT_ENTRIES_DIR, BOOT_LOADER_CONF, BOOT_LOADER_DIR,
    BOOT_ONESHOT_PATH, BOOT_POLICY_PATH, BlsEntry, BlsEntrySource, CRYPT_KEYS_DIR, CRYPTTAB_PATH,
    CRYPTTAB_STATUS_PATH, CryptMappingStatus, ESP_VOLUME_ID, ExtraSidecarEntry, FSTAB_PATH,
    LOCKED_BOOT_POLICY_VERSION, LoaderConfig, LockedBootPolicy, default_crypttab, default_fstab,
    default_initramfs_descriptor, default_kernel_descriptor, default_loader_conf_text,
    default_local_bls_entry, format_bls_entry, format_loader_conf, format_qualified_bls_id,
    parse_bls_entry,
    parse_bls_entry_with_source, parse_crypttab, parse_fstab, parse_init_from_cmdline,
    parse_kernel_descriptor, parse_loader_conf, parse_local_or_qualified_bls_id,
    parse_root_target_from_cmdline, parse_systemd_volatile, resolve_boot_entry_scoped,
    resolve_fstab_source, sort_bls_entries, valid_bls_entry_id,
};
use abi::fs::{FileType, SetAttr};
use abi::{Errno, Error, S_IFDIR, S_IFREG};
use cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
use cowtree::{HeadStore, PackStore, VolumeId, WriterMode};
use os_luks2::header::{
    LUKS2_BIN_HDR_LEN, LUKS2_MAGIC_PRIMARY, LUKS2_MAGIC_SECONDARY, VALID_HDR_SIZES,
};
use os_luks2::kdf::KdfLimits;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;
use vfs::dmcrypt::DmCryptRegistry;
use vfs::{Cred, FileRef, Filesystem, Handle, OpenOptions, StartAnchor, Vfs, WriteAt};
use zeroize::Zeroizing;

const INIT_PID: u32 = 1;
const MAX_BOOT_FILE_BYTES: usize = 512 * 1024;
/// Maximum byte size of a single `<entry>.extra.d/*` sidecar file (8 MiB, Phase 4 #135).
pub const MAX_EXTRA_SIDECAR_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum cumulative byte size across all `<entry>.extra.d/*` sidecar files (16 MiB).
pub const MAX_EXTRA_SIDECAR_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum byte size of a single `/boot/homed-keys/*.json` signer file (64 KiB).
const MAX_HOMED_SIGNER_FILE_BYTES: usize = 64 * 1024;
const MAX_EXTRA_SIDECARS: usize = 64;
const MAX_CRYPTTAB_TRIES: u32 = 16;
const LOCKED_SYSTEM_PATHS: &[&str] = &[
    "/", "/boot", "/usr", "/opt", "/etc", "/proc", "/dev", "/sys", "/run",
];

/// Verified ESP sidecar entry paired with the exact bytes read ONCE from the ESP (eliminating
/// any TOCTOU window between Stage 1 `LockedBootPolicy` pinning and staging into RO `/.extra/`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredEspSidecar {
    pub entry: ExtraSidecarEntry,
    pub bytes: Vec<u8>,
}

/// Write-once Stage 1 boot policy lock cell (`#134` Phase 3).
///
/// Once locked (immediately after UKI + `<entry>.extra.d/` verification and effective cmdline
/// finalization — strictly BEFORE any `crypttab` prompt or `/var` unlock), any subsequent attempt
/// to lock or mutate the policy fails with `Errno::EPERM`. Cleared ONLY on reboot or rollback.
#[derive(Clone, Debug, Default)]
pub struct BootPolicyCell {
    locked: Option<LockedBootPolicy>,
}

impl BootPolicyCell {
    pub const fn new() -> Self {
        Self { locked: None }
    }

    pub fn get(&self) -> Option<&LockedBootPolicy> {
        self.locked.as_ref()
    }

    pub fn is_locked(&self) -> bool {
        self.locked.is_some()
    }

    pub fn lock(&mut self, policy: LockedBootPolicy) -> Result<&LockedBootPolicy, Error> {
        if self.locked.is_some() {
            return Err(Error::because(Errno::EPERM, "boot policy is already locked"));
        }
        policy
            .validate()
            .map_err(|e| Error::because(Errno::EINVAL, e))?;
        self.locked = Some(policy);
        Ok(self.locked.as_ref().expect("just inserted"))
    }

    /// Guard `/proc/cmdline` updates: fails closed with `Errno::EPERM` once locked.
    pub fn try_set_cmdline(&self, vfs: &Vfs, cmdline: impl Into<String>) -> Result<(), Error> {
        if self.locked.is_some() {
            return Err(Error::because(
                Errno::EPERM,
                "cannot mutate /proc/cmdline after boot policy is locked",
            ));
        }
        vfs.set_cmdline(cmdline);
        Ok(())
    }

    /// Guard active boot entry mutation after Stage 1 policy lock.
    pub fn verify_active_entry_matches(&self, entry: &ActiveBootEntry) -> Result<(), Error> {
        if let Some(ref locked) = self.locked
            && (entry.qualified_id != locked.qualified_id
                || entry.source != locked.source
                || entry.entry_id != locked.entry_id
                || entry.cmdline != locked.effective_cmdline)
        {
            return Err(Error::because(
                Errno::EPERM,
                "active boot entry disagrees with locked boot policy",
            ));
        }
        Ok(())
    }

    /// Clear the lock strictly on reboot or failed Stage 1 attempt rollback.
    pub fn reset_for_reboot(&mut self) {
        self.locked = None;
    }

    /// Replace the locked policy strictly during an authorized Stage 2 PID 1 `systemd-soft-reboot`
    /// cutover (`BOOT_IOC_SOFT_REBOOT_EXEC`), enforcing exact kernel (`uki_sha384`) and initrd
    /// (`initrd_sha384`) digest equality against the active policy (`Errno::EXDEV` on mismatch).
    pub fn replace_for_soft_reboot(
        &mut self,
        new_policy: LockedBootPolicy,
    ) -> Result<&LockedBootPolicy, Error> {
        let Some(ref current) = self.locked else {
            return Err(Error::because(
                Errno::EPERM,
                "cannot soft-reboot without an active locked boot policy",
            ));
        };
        new_policy
            .validate()
            .map_err(|e| Error::because(Errno::EINVAL, e))?;
        current
            .check_soft_reboot_kernel_compat(new_policy.uki_sha384(), new_policy.initrd_sha384())
            .map_err(|msg| Error::because(Errno::EXDEV, msg))?;
        self.locked = Some(new_policy);
        Ok(self.locked.as_ref().expect("just replaced"))
    }
}

/// Returns `true` when `kernel` is a signed Unified Boot Bundle (`os.wasm.uki`) (`#134` H2 / R2-H6).
pub(crate) fn kernel_locks_uki_cmdline(kernel: &abi::boot::WasmKernelDescriptor) -> bool {
    abi::boot::kernel_locks_uki_cmdline(kernel)
}

fn verify_uki_cmdline_authority(
    kernel: &abi::boot::WasmKernelDescriptor,
    effective_cmdline: &str,
) -> Result<(), Error> {
    abi::boot::verify_uki_cmdline_authority(kernel, effective_cmdline)
        .map_err(|msg| Error::because(Errno::EPERM, msg))
}

/// Construct and strictly validate a [`LockedBootPolicy`] from a verified BLS entry, verified
/// kernel/UKI descriptor, lex-ordered same-ESP `<entry>.extra.d/` sidecars, and finalized cmdline.
pub fn build_locked_boot_policy(
    entry: &BlsEntry,
    kernel: &abi::boot::WasmKernelDescriptor,
    extra_sidecars: Vec<ExtraSidecarEntry>,
    effective_cmdline: &str,
) -> Result<LockedBootPolicy, Error> {
    build_locked_boot_policy_with_pins(entry, kernel, extra_sidecars, Vec::new(), effective_cmdline)
}

/// Same as [`build_locked_boot_policy`], additionally embedding Stage 0 ESP
/// `/boot/homed-keys/*.json` SHA-384 pins and parsing `os.sysext=` / `os.confext=` selectors
/// strictly BEFORE `consume_esp_oneshot` and before any `crypttab` prompt (Phase 4 #135).
pub fn build_locked_boot_policy_with_pins(
    entry: &BlsEntry,
    kernel: &abi::boot::WasmKernelDescriptor,
    extra_sidecars: Vec<ExtraSidecarEntry>,
    homed_signer_pins: Vec<ExtraSidecarEntry>,
    effective_cmdline: &str,
) -> Result<LockedBootPolicy, Error> {
    verify_uki_cmdline_authority(kernel, effective_cmdline)?;
    let qualified_id = entry
        .effective_qualified_id()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    let root_target = parse_root_target_from_cmdline(effective_cmdline)
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    let volatile_mode =
        parse_systemd_volatile(effective_cmdline).map_err(|e| Error::because(Errno::EINVAL, e))?;
    let init_path = parse_init_from_cmdline(effective_cmdline);
    let sysext_selectors: Vec<String> = abi::boot::parse_ext_selectors(effective_cmdline, "os.sysext")
        .map_err(|e| Error::because(Errno::EINVAL, e))?
        .into_iter()
        .map(|s| s.to_token())
        .collect();
    let confext_selectors: Vec<String> =
        abi::boot::parse_ext_selectors(effective_cmdline, "os.confext")
            .map_err(|e| Error::because(Errno::EINVAL, e))?
            .into_iter()
            .map(|s| s.to_token())
            .collect();
    let policy = LockedBootPolicy {
        version: LOCKED_BOOT_POLICY_VERSION,
        qualified_id,
        source: entry.source.clone(),
        entry_id: entry.id.clone(),
        uki_sha384: kernel.sha384.clone(),
        initrd_sha384: kernel.initramfs_sha384.clone(),
        default_cmdline: kernel.default_cmdline.clone(),
        expected_root_sha384: kernel.expected_root_sha384.clone(),
        extra_sidecars,
        effective_cmdline: effective_cmdline.to_string(),
        root_target,
        volatile_mode,
        init_path,
        locked_at_stage: "stage1".to_string(),
        attempt_id: None,
        sysext_selectors,
        confext_selectors,
        homed_signer_pins,
    };
    policy
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    Ok(policy)
}

/// Write `/run/os/boot-policy.json` (`0444`) strictly once (rejecting overwrite with `Errno::EPERM`
/// / `Errno::EROFS`) and stamp `/proc/cmdline` to `policy.effective_cmdline`.
pub async fn publish_locked_boot_policy_file(
    vfs: &Vfs,
    policy: &LockedBootPolicy,
) -> Result<(), Error> {
    policy
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    match vfs
        .statat(INIT_PID, StartAnchor::Root, BOOT_POLICY_PATH, false)
        .await
    {
        Ok(_) => {
            return Err(Error::because(
                Errno::EPERM,
                format!("{BOOT_POLICY_PATH} is already locked"),
            ));
        }
        Err(Errno::ENOENT) => {}
        Err(e) => return Err(boot_error(BOOT_POLICY_PATH, e)),
    }
    ensure_dir(vfs, "/run/os", 0o755)
        .await
        .map_err(|e| boot_error("/run/os", e))?;
    let bytes = serde_json::to_vec_pretty(policy).map_err(|_| Errno::EIO)?;
    write_file(vfs, BOOT_POLICY_PATH, &bytes, 0o444)
        .await
        .map_err(|e| boot_error(BOOT_POLICY_PATH, e))?;
    vfs.set_cmdline(policy.effective_cmdline.clone());
    Ok(())
}

/// Rewrite `/run/os/boot-policy.json` (`0444`) and `/proc/cmdline` strictly during a Stage 2
/// PID 1 `systemd-soft-reboot` cutover after [`BootPolicyCell::replace_for_soft_reboot`].
pub async fn rewrite_locked_boot_policy_file_for_soft_reboot(
    vfs: &Vfs,
    policy: &LockedBootPolicy,
) -> Result<(), Error> {
    policy
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    ensure_dir(vfs, "/run/os", 0o755)
        .await
        .map_err(|e| boot_error("/run/os", e))?;
    let bytes = serde_json::to_vec_pretty(policy).map_err(|_| Errno::EIO)?;
    write_file(vfs, BOOT_POLICY_PATH, &bytes, 0o444)
        .await
        .map_err(|e| boot_error(BOOT_POLICY_PATH, e))?;
    vfs.set_cmdline(policy.effective_cmdline.clone());
    Ok(())
}

/// Lock `cell` write-once and publish `/run/os/boot-policy.json` (`0444`) + `/proc/cmdline`.
/// Rolls back `cell` ONLY if writing `/run/os/boot-policy.json` itself fails.
pub async fn lock_and_publish_boot_policy(
    vfs: &Vfs,
    cell: &mut BootPolicyCell,
    policy: LockedBootPolicy,
) -> Result<LockedBootPolicy, Error> {
    cell.lock(policy.clone())?;
    if let Err(err) = publish_locked_boot_policy_file(vfs, &policy).await {
        cell.reset_for_reboot();
        return Err(err);
    }
    Ok(policy)
}

fn join_prefix(prefix: &str, abs_path: &str) -> String {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() || p == "/" {
        abs_path.to_string()
    } else {
        format!("{p}{abs_path}")
    }
}

async fn ensure_dir(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    match vfs.statat(INIT_PID, StartAnchor::Root, path, false).await {
        Ok(st) if st.kind() == S_IFDIR => return Ok(()),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => {}
        Err(e) => return Err(e),
    }
    match vfs.mkdirat(INIT_PID, StartAnchor::Root, path, mode).await {
        Ok(_) => Ok(()),
        Err(Errno::EEXIST) => {
            if vfs
                .statat(INIT_PID, StartAnchor::Root, path, false)
                .await?
                .kind()
                == S_IFDIR
            {
                Ok(())
            } else {
                Err(Errno::ENOTDIR)
            }
        }
        Err(e) => Err(e),
    }
}

async fn read_secret_file_capped(
    vfs: &Vfs,
    path: &str,
    max_bytes: usize,
) -> vfs::Result<Zeroizing<Vec<u8>>> {
    let fd = vfs
        .openat(INIT_PID, StartAnchor::Root, path, abi::O_RDONLY, 0)
        .await?;
    let mut out = Zeroizing::new(Vec::new());
    let mut off = 0u64;
    let mut buf = Zeroizing::new(vec![0u8; 65_536]);
    loop {
        let n = match vfs.pread(INIT_PID, fd, &mut buf, off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(INIT_PID, fd).await;
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            let _ = vfs.close(INIT_PID, fd).await;
            return Err(Errno::EFBIG);
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    let _ = vfs.close(INIT_PID, fd).await;
    Ok(out)
}

async fn read_file_capped(vfs: &Vfs, path: &str, max_bytes: usize) -> vfs::Result<Vec<u8>> {
    let mut secret = read_secret_file_capped(vfs, path, max_bytes).await?;
    Ok(std::mem::take(&mut *secret))
}

async fn write_file(vfs: &Vfs, path: &str, bytes: &[u8], mode: u16) -> vfs::Result<()> {
    let (parent, _) = path.rsplit_once('/').ok_or(Errno::EINVAL)?;
    let tmp = format!("{parent}/.boot-{}.tmp", crate::random_hex(12)?);
    let fd = vfs
        .openat(
            INIT_PID,
            StartAnchor::Root,
            &tmp,
            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY,
            mode,
        )
        .await?;
    let result = async {
        let mut off = 0;
        while off < bytes.len() {
            let n = vfs.pwrite(INIT_PID, fd, &bytes[off..], off as u64).await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            off += n;
        }
        vfs.setattrat(
            INIT_PID,
            StartAnchor::Root,
            &tmp,
            &SetAttr {
                mode: Some(mode),
                ..SetAttr::default()
            },
            false,
        )
        .await
    }
    .await;
    let close = vfs.close(INIT_PID, fd).await;
    let result = match result.and(close) {
        Ok(()) => {
            vfs.renameat(
                INIT_PID,
                StartAnchor::Root,
                &tmp,
                StartAnchor::Root,
                path,
                abi::fs::RenameFlags::empty(),
            )
            .await
        }
        Err(e) => Err(e),
    };
    if result.is_err() {
        let _ = vfs.unlinkat(INIT_PID, StartAnchor::Root, &tmp, false).await;
    }
    result
}

fn boot_error(path: &str, errno: Errno) -> Error {
    Error::because(errno, format!("{path}: {errno:?}"))
}

pub(crate) async fn read_optional_text(vfs: &Vfs, path: &str) -> Result<Option<String>, Error> {
    match read_file_capped(vfs, path, MAX_BOOT_FILE_BYTES).await {
        Ok(raw) => String::from_utf8(raw)
            .map(Some)
            .map_err(|_| boot_error(path, Errno::EINVAL)),
        Err(Errno::ENOENT) => Ok(None),
        Err(e) => Err(boot_error(path, e)),
    }
}

async fn seed_file(vfs: &Vfs, path: &str, data: &[u8], mode: u16) -> Result<(), Error> {
    match vfs.statat(INIT_PID, StartAnchor::Root, path, false).await {
        Ok(st) if st.kind() == S_IFREG => Ok(()),
        Ok(_) => Err(boot_error(path, Errno::EINVAL)),
        Err(Errno::ENOENT) => write_file(vfs, path, data, mode)
            .await
            .map_err(|e| boot_error(path, e)),
        Err(e) => Err(boot_error(path, e)),
    }
}

async fn seed_file_ro_tolerant(
    vfs: &Vfs,
    path: &str,
    data: &[u8],
    mode: u16,
) -> Result<(), Error> {
    match vfs.statat(INIT_PID, StartAnchor::Root, path, false).await {
        Ok(st) if st.kind() == S_IFREG => Ok(()),
        Ok(_) => Err(boot_error(path, Errno::EINVAL)),
        Err(Errno::ENOENT) => match write_file(vfs, path, data, mode).await {
            Ok(()) | Err(Errno::EROFS) => Ok(()),
            Err(e) => Err(boot_error(path, e)),
        },
        Err(e) => Err(boot_error(path, e)),
    }
}

/// Seed `/etc/fstab` and `/etc/crypttab` ONLY when not already seeded at build time (`RootTemplate`
/// / `seed_fresh_cowfs_root`), tolerating read-only `/etc` (`Errno::EROFS`) gracefully.
pub(crate) async fn seed_local_tables(
    vfs: &Vfs,
    prefix: &str,
    uuid: Option<&str>,
) -> Result<(), Error> {
    seed_file_ro_tolerant(
        vfs,
        &join_prefix(prefix, FSTAB_PATH),
        default_fstab(uuid).as_bytes(),
        0o644,
    )
    .await?;
    seed_file_ro_tolerant(
        vfs,
        &join_prefix(prefix, CRYPTTAB_PATH),
        default_crypttab().as_bytes(),
        0o600,
    )
    .await
}

#[cfg(test)]
async fn file_exists(vfs: &Vfs, path: &str) -> bool {
    vfs.statat(INIT_PID, StartAnchor::Root, path, false)
        .await
        .is_ok_and(|st| st.kind() == S_IFREG)
}

async fn list_bls_entries_at(vfs: &Vfs, prefix: &str) -> Vec<BlsEntry> {
    let dir_path = join_prefix(prefix, BOOT_ENTRIES_DIR);
    let Ok(dir_entries) = vfs.readdir(INIT_PID, StartAnchor::Root, &dir_path).await else {
        return Vec::new();
    };

    let mut parsed = Vec::new();
    for de in dir_entries {
        if !valid_bls_entry_id(&de.name) {
            continue;
        }
        let full = format!("{dir_path}/{}", de.name);
        if let Ok(bytes) = read_file_capped(vfs, &full, MAX_BOOT_FILE_BYTES).await
            && let Ok(text) = String::from_utf8(bytes)
            && let Ok(entry) = parse_bls_entry(&de.name, &text)
        {
            parsed.push(entry);
        }
    }
    sort_bls_entries(&mut parsed);
    parsed
}

/// Non-destructively ensure `/boot`, `/etc/fstab`, and `/etc/crypttab` exist on RW primary roots,
/// resolve the active BLS boot entry (consuming `/boot/loader/oneshot` when present), validate
/// the selected kernel descriptor, write `/run/os/boot-entry.json`, populate `/proc/cmdline`, and
/// auto-unlock any non-`noauto` keyfile-backed `/etc/crypttab` volumes into `/dev/mapper/<name>`.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_linux_boot_at_prefix(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
    volume_uuid: Option<&str>,
    generation: Option<&str>,
    allow_seed: bool,
    override_entry: Option<&str>,
    override_cmdline: Option<&str>,
) -> Result<ActiveBootEntry, Error> {
    let version = generation
        .filter(|g| !g.is_empty())
        .map(|g| {
            let short: String = g.chars().take(12).collect();
            format!("2.0.0-os+{short}")
        })
        .unwrap_or_else(|| "2.0.0-os".to_string());

    let concrete_uuid = volume_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");

    // 1. Non-destructively seed `/boot`, `/etc/fstab`, and `/etc/crypttab` on RW primary volumes.
    if allow_seed {
        for (rel, mode) in [
            (BOOT_DIR, 0o755u16),
            (BOOT_LOADER_DIR, 0o755u16),
            (BOOT_ENTRIES_DIR, 0o755u16),
            (CRYPT_KEYS_DIR, 0o700u16),
            ("/mnt", 0o755u16),
            ("/mnt/public", 0o755u16),
            ("/mnt/sysroots", 0o755u16),
        ] {
            ensure_dir(vfs, &join_prefix(prefix, rel), mode)
                .await
                .map_err(|e| boot_error(rel, e))?;
        }
        for (path, data, mode) in [
            (
                BOOT_DEFAULT_KERNEL_PATH,
                serde_json::to_vec(&default_kernel_descriptor(&version)).map_err(|_| Errno::EIO)?,
                0o644,
            ),
            (
                BOOT_DEFAULT_INITRD_PATH,
                serde_json::to_vec(&default_initramfs_descriptor(&version))
                    .map_err(|_| Errno::EIO)?,
                0o644,
            ),
            (
                BOOT_LOADER_CONF,
                default_loader_conf_text().into_bytes(),
                0o644,
            ),
        ] {
            seed_file(vfs, &join_prefix(prefix, path), &data, mode).await?;
        }
        seed_local_tables(vfs, prefix, concrete_uuid).await?;
        let entry = default_local_bls_entry(concrete_uuid, &version);
        seed_file(
            vfs,
            &join_prefix(
                prefix,
                &format!("{BOOT_ENTRIES_DIR}/{BOOT_DEFAULT_ENTRY_ID}"),
            ),
            format_bls_entry(&entry).as_bytes(),
            0o644,
        )
        .await?;
    }

    let loader = read_optional_text(vfs, &join_prefix(prefix, BOOT_LOADER_CONF))
        .await?
        .map(|text| parse_loader_conf(&text))
        .unwrap_or_default();
    let oneshot_path = join_prefix(prefix, BOOT_ONESHOT_PATH);
    let oneshot = read_optional_text(vfs, &oneshot_path).await?;
    let entries = list_bls_entries_at(vfs, prefix).await;
    let (entry, used) = select_entry(
        &entries,
        &loader,
        oneshot.as_deref().map(str::trim),
        override_entry,
        override_cmdline.is_some(),
    )?;
    let kernel_path = join_prefix(prefix, &entry.kernel_path());
    let kernel = validate_kernel(
        &read_file_capped(vfs, &kernel_path, MAX_BOOT_FILE_BYTES)
            .await
            .map_err(|e| boot_error(&kernel_path, e))?,
    )
    .map_err(|e| boot_error(&kernel_path, e))?;
    let cmdline = resolve_boot_cmdline_strict(&entry, Some(&kernel), override_cmdline, false)?;
    abi::boot::parse_root_target_from_cmdline(&cmdline)
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    if used {
        if !allow_seed {
            // Fail closed on read-only oneshot consumption (`BOOT-R3-P1-03`):
            // never report `oneshot_used = true` without actually removing the oneshot file.
            return Err(boot_error(&oneshot_path, Errno::EROFS));
        }
        vfs.unlinkat(INIT_PID, StartAnchor::Root, &oneshot_path, false)
            .await
            .map_err(|e| boot_error(&oneshot_path, e))?;
    }
    publish_active_boot_entry(vfs, dm_reg, prefix, &entry, &cmdline, used, &version, kernel).await
}

#[cfg(test)]
pub(crate) fn effective_cmdline(entry: &BlsEntry, cmdline: Option<&str>) -> String {
    effective_cmdline_with_kernel(entry, None, cmdline).expect("non-UKI cmdline is infallible")
}

/// Evaluate the effective kernel command line using the shared `os-abi` UKI authority evaluator
/// (`#134` H2 / R2-H6). Fails closed (`Errno::EPERM`) on any `os.wasm.uki` missing a non-empty
/// signed `default_cmdline` and strips all locked security keys (including `os.root.sha384`,
/// `rootdigest`, and `pinned_root`).
pub(crate) fn effective_cmdline_with_kernel(
    entry: &BlsEntry,
    kernel: Option<&abi::boot::WasmKernelDescriptor>,
    cmdline: Option<&str>,
) -> Result<String, Error> {
    abi::boot::resolve_effective_cmdline_with_kernel(entry, kernel, cmdline)
        .map_err(|msg| Error::because(Errno::EPERM, msg))
}

/// Strict Stage 1 cmdline resolution (`#134` R2-B1 / R2-H6): in addition to
/// [`effective_cmdline_with_kernel`], fails closed with `Errno::EPERM` whenever a root-bound
/// signed `os.wasm.uki` disagrees with an explicitly selected BLS/override `root=` or Stage 0
/// cloud/catalog boot hints instead of silently falling back to a local root.
pub(crate) fn resolve_boot_cmdline_strict(
    entry: &BlsEntry,
    kernel: Option<&abi::boot::WasmKernelDescriptor>,
    cmdline: Option<&str>,
    has_cloud_root_hints: bool,
) -> Result<String, Error> {
    if let Some(k) = kernel {
        abi::boot::check_uki_requested_root_conflict(entry, k, cmdline, has_cloud_root_hints)
            .map_err(|msg| Error::because(Errno::EPERM, msg))?;
    }
    effective_cmdline_with_kernel(entry, kernel, cmdline)
}

fn select_entry(
    entries: &[BlsEntry],
    loader: &LoaderConfig,
    oneshot: Option<&str>,
    explicit: Option<&str>,
    cmdline_override: bool,
) -> Result<(BlsEntry, bool), Error> {
    select_entry_scoped(
        entries,
        loader,
        oneshot,
        explicit,
        cmdline_override,
        &BlsEntrySource::Local,
    )
}

fn select_entry_scoped(
    entries: &[BlsEntry],
    loader: &LoaderConfig,
    oneshot: Option<&str>,
    explicit: Option<&str>,
    cmdline_override: bool,
    scope: &BlsEntrySource,
) -> Result<(BlsEntry, bool), Error> {
    scope
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    if let Some(raw_id) = explicit {
        let trimmed = raw_id.trim();
        let (target_source, bare_id) = parse_local_or_qualified_bls_id(trimmed)
            .map_err(|e| Error::because(Errno::ENOENT, format!("{BOOT_ENTRIES_DIR}/{trimmed}: {e}")))?;
        if target_source != *scope {
            return Err(boot_error(&format!("{BOOT_ENTRIES_DIR}/{trimmed}"), Errno::ENOENT));
        }
        let expected_qid = format_qualified_bls_id(&target_source, &bare_id)
            .map_err(|e| Error::because(Errno::EINVAL, e))?;
        return entries
            .iter()
            .find(|e| {
                e.source == target_source
                    && e.id == bare_id
                    && e.effective_qualified_id().as_deref() == Ok(expected_qid.as_str())
            })
            .cloned()
            .map(|e| (e, false))
            .ok_or_else(|| boot_error(&format!("{BOOT_ENTRIES_DIR}/{trimmed}"), Errno::ENOENT));
    }
    let effective_oneshot = if scope.is_local() { oneshot } else { None };
    let entry = resolve_boot_entry_scoped(entries, loader, effective_oneshot, scope)
        .ok_or_else(|| boot_error(BOOT_ENTRIES_DIR, Errno::ENOENT))?;
    let qid = entry
        .effective_qualified_id()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    let oneshot_used = scope.is_local()
        && !cmdline_override
        && effective_oneshot
            .is_some_and(|one| one == entry.id.as_str() || one == qid.as_str());
    Ok((entry.clone(), oneshot_used))
}

#[cfg(all(test, target_arch = "wasm32"))]
fn validate_wasm_module(raw: &[u8]) -> vfs::Result<()> {
    if js_sys::WebAssembly::validate(&js_sys::Uint8Array::from(raw).into()).unwrap_or(false) {
        Ok(())
    } else {
        Err(Errno::ENOEXEC)
    }
}

/// Full pure-Rust WebAssembly binary validation (sections, types, instructions, function bodies,
/// and references) via `wasmparser::Validator` matching browser `WebAssembly.validate` (`BOOT-R3-P2-03`).
#[cfg(all(test, not(target_arch = "wasm32")))]
fn validate_wasm_module(raw: &[u8]) -> vfs::Result<()> {
    let mut validator = wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::default());
    validator
        .validate_all(raw)
        .map(|_| ())
        .map_err(|_| Errno::ENOEXEC)
}

fn validate_kernel(raw: &[u8]) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let kernel = parse_kernel_descriptor(raw).map_err(|_| Errno::ENOEXEC)?;
    if !kernel.is_bootable_kernel()
        || kernel.architecture != "wasm32"
        || kernel.wasm_path.trim().is_empty()
    {
        return Err(Errno::ENOEXEC);
    }
    Ok(kernel)
}

fn validate_initramfs(raw: &[u8]) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let initrd = parse_kernel_descriptor(raw).map_err(|_| Errno::ENOEXEC)?;
    if initrd.kind != "os.wasm.initramfs"
        || initrd.architecture != "wasm32"
        || initrd.wasm_path.trim().is_empty()
    {
        return Err(Errno::ENOEXEC);
    }
    Ok(initrd)
}

/// Verify a mandatory dual v4 (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) `os.kernel.v4` signature over
/// raw `WasmKernelDescriptor` (`os.wasm.kernel` or `os.wasm.uki`) bytes against active non-revoked
/// `(release_keys, release_slh_keys)` in `trust` (H1: embedded `official_public` catalog
/// delegations are restricted to `os.catalog.ddi.v4` and never authorize kernel descriptors).
/// Strictly rejects legacy single-signature v3 payloads.
pub fn verify_descriptor_at(
    raw_bytes: &[u8],
    detached_sig: &[u8],
    trust: &image::Trust,
    now: u64,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let _ = now;
    trust
        .verify_dual(image::SIGNING_DOMAIN_KERNEL_V4, raw_bytes, detached_sig)
        .map_err(|_| Errno::EACCES)?;
    validate_kernel(raw_bytes)
}

/// Verify a mandatory dual v4 `os.kernel.v4` signature using the current kernel wall clock.
pub fn verify_descriptor(
    raw_bytes: &[u8],
    detached_sig: &[u8],
    trust: &image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    verify_descriptor_at(raw_bytes, detached_sig, trust, crate::now_secs())
}

/// Verify a mandatory dual v4 `os.kernel.v4` signature over raw `os.wasm.initramfs` descriptor
/// bytes against active non-revoked `(release_keys, release_slh_keys)` in `trust`.
pub fn verify_initramfs_descriptor_at(
    raw_bytes: &[u8],
    detached_sig: &[u8],
    trust: &image::Trust,
    now: u64,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let _ = now;
    trust
        .verify_dual(image::SIGNING_DOMAIN_KERNEL_V4, raw_bytes, detached_sig)
        .map_err(|_| Errno::EACCES)?;
    validate_initramfs(raw_bytes)
}

/// Verify a mandatory dual v4 `os.kernel.v4` signature over raw `os.wasm.initramfs` descriptor
/// bytes using the current kernel wall clock.
pub fn verify_initramfs_descriptor(
    raw_bytes: &[u8],
    detached_sig: &[u8],
    trust: &image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    verify_initramfs_descriptor_at(raw_bytes, detached_sig, trust, crate::now_secs())
}

/// Release v4 artifact digests enforcing H2/C2/UKI binding between verified ESP kernel/UKI and
/// initramfs descriptors, the mounted initramfs image, optional root template digest, and an
/// authenticated dual-signed Release v4 manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseKernelBinding {
    /// Expected 96-lowercase-hex SHA-384 of `client_kernel_bg.wasm` (`release.loader.client_kernel_sha384`).
    pub client_kernel_sha384: String,
    /// Expected 96-lowercase-hex SHA-384 of the full `Kind::Initramfs` image manifest (`release.initramfs`).
    pub initramfs_sha384: String,
    /// Expected 96-lowercase-hex SHA-384 of the exact `releases/<id>/kernel.json` bytes
    /// (`release.kernel_descriptor_sha384`).
    pub kernel_descriptor_sha384: String,
    /// Expected 96-lowercase-hex SHA-384 of the exact `releases/<id>/initramfs.json` bytes
    /// (`release.initramfs_descriptor_sha384`).
    pub initramfs_descriptor_sha384: String,
    /// Optional 96-lowercase-hex SHA-384 of `release.root_template` enforced against UKI
    /// `expected_root_sha384`.
    pub root_template_sha384: Option<String>,
    /// Verified monotonic `release_seq` extracted from the dual-signed `os.release.v4` manifest.
    pub release_seq: Option<u64>,
}

impl ReleaseKernelBinding {
    /// Cryptographically authenticate raw Release v4 manifest bytes against `trust`
    /// (`os.release.v4` mandatory dual `ML-DSA-87` + `SLH-DSA-SHA2-256s` signature + signed
    /// `min_release_seq` floor + duplicate-key strict JSON parsing) BEFORE extracting binding digests.
    pub fn verify_authenticated_release(
        release_bytes: &[u8],
        release_sig: &[u8],
        trust: &image::Trust,
    ) -> vfs::Result<Self> {
        Self::verify_authenticated_release_at(release_bytes, release_sig, trust, crate::now_secs())
    }

    /// Timestamp-parameterized variant (H1: `os.release.v4` verifies strictly against active
    /// non-revoked `(release_keys, release_slh_keys)`, never embedded catalog delegations).
    pub fn verify_authenticated_release_at(
        release_bytes: &[u8],
        release_sig: &[u8],
        trust: &image::Trust,
        now: u64,
    ) -> vfs::Result<Self> {
        let _ = now;
        trust
            .verify_dual(image::SIGNING_DOMAIN_RELEASE_V4, release_bytes, release_sig)
            .map_err(|_| Errno::EACCES)?;
        let val: serde_json::Value = image::parse(release_bytes).map_err(|_| Errno::EINVAL)?;
        let obj = val.as_object().ok_or(Errno::EINVAL)?;
        if obj.get("format").and_then(|v| v.as_str()) != Some("os.release")
            || obj.get("version").and_then(|v| v.as_u64()) != Some(u64::from(image::RELEASE_VERSION))
        {
            return Err(Errno::EINVAL);
        }

        // Enforce `release_seq` & `provenance["release_seq"]` against `trust.min_release_seq`
        // using the exact same rules as `Release::effective_release_seq` + `Trust::check_release_seq`.
        let mut effective_seq: Option<u64> = match obj.get("release_seq") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or(Errno::EINVAL)?),
        };
        if let Some(prov_val) = obj.get("provenance") {
            let prov = prov_val.as_object().ok_or(Errno::EINVAL)?;
            if let Some(raw_seq_val) = prov.get("release_seq") {
                let raw_seq = raw_seq_val.as_str().ok_or(Errno::EINVAL)?;
                if raw_seq.is_empty() || !raw_seq.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Errno::EINVAL);
                }
                let parsed: u64 = raw_seq.parse().map_err(|_| Errno::EINVAL)?;
                if let Some(existing) = effective_seq
                    && existing != parsed
                {
                    return Err(Errno::EINVAL);
                }
                effective_seq = Some(parsed);
            }
        }
        if trust.min_release_seq > 0 {
            let Some(seq) = effective_seq else {
                return Err(Errno::EACCES);
            };
            if seq < trust.min_release_seq {
                return Err(Errno::EACCES);
            }
        }

        let client_kernel_sha384 = obj
            .get("loader")
            .and_then(|v| v.as_object())
            .and_then(|l| l.get("client_kernel_sha384"))
            .and_then(|v| v.as_str())
            .filter(|s| abi::boot::is_lower_hex_sha384(s))
            .ok_or(Errno::EINVAL)?
            .to_string();
        let initramfs_sha384 = obj
            .get("initramfs")
            .and_then(|v| v.as_str())
            .filter(|s| abi::boot::is_lower_hex_sha384(s))
            .ok_or(Errno::EINVAL)?
            .to_string();
        let kernel_descriptor_sha384 = obj
            .get("kernel_descriptor_sha384")
            .and_then(|v| v.as_str())
            .filter(|s| abi::boot::is_lower_hex_sha384(s))
            .ok_or(Errno::EINVAL)?
            .to_string();
        let initramfs_descriptor_sha384 = obj
            .get("initramfs_descriptor_sha384")
            .and_then(|v| v.as_str())
            .filter(|s| abi::boot::is_lower_hex_sha384(s))
            .ok_or(Errno::EINVAL)?
            .to_string();
        let root_template_sha384 = match obj.get("root_template") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .filter(|s| abi::boot::is_lower_hex_sha384(s))
                    .ok_or(Errno::EINVAL)?
                    .to_string(),
            ),
        };
        Ok(Self {
            client_kernel_sha384,
            initramfs_sha384,
            kernel_descriptor_sha384,
            initramfs_descriptor_sha384,
            root_template_sha384,
            release_seq: effective_seq,
        })
    }

    /// Enforce C2/H2/UKI binding on raw kernel descriptor bytes and parsed [`abi::boot::WasmKernelDescriptor`].
    pub fn verify_descriptor(
        &self,
        raw_bytes: &[u8],
        desc: &abi::boot::WasmKernelDescriptor,
    ) -> vfs::Result<()> {
        if image::digest(raw_bytes) != self.kernel_descriptor_sha384 {
            return Err(Errno::EACCES);
        }
        self.verify_fallback_descriptor(desc)
    }

    /// Enforce UKI/runtime artifact binding (`client_kernel_sha384`, `initramfs_sha384`, and
    /// optional `root_template_sha384` / cowtree root pin) for a non-primary dual-signed fallback
    /// entry without pinning the primary release's exact `kernel_descriptor_sha384` (Phase 5 H1).
    pub fn verify_fallback_descriptor(
        &self,
        desc: &abi::boot::WasmKernelDescriptor,
    ) -> vfs::Result<()> {
        desc.validate_uki_binding(
            &self.client_kernel_sha384,
            &self.initramfs_sha384,
            self.root_template_sha384.as_deref(),
        )
        .map_err(|_| Errno::EACCES)?;
        Ok(())
    }

    /// Enforce F1/H2 binding on raw initramfs descriptor bytes and parsed [`abi::boot::WasmKernelDescriptor`].
    pub fn verify_initramfs_descriptor(
        &self,
        raw_bytes: &[u8],
        desc: &abi::boot::WasmKernelDescriptor,
    ) -> vfs::Result<()> {
        if image::digest(raw_bytes) != self.initramfs_descriptor_sha384 {
            return Err(Errno::EACCES);
        }
        self.verify_fallback_initramfs_descriptor(desc)
    }

    /// Enforce initramfs image binding (`initramfs_sha384`) for a non-primary dual-signed fallback
    /// entry without pinning the primary release's exact `initramfs_descriptor_sha384` (Phase 5 H1).
    pub fn verify_fallback_initramfs_descriptor(
        &self,
        desc: &abi::boot::WasmKernelDescriptor,
    ) -> vfs::Result<()> {
        desc.validate_initramfs_binding(&self.initramfs_sha384)
            .map_err(|_| Errno::EACCES)?;
        Ok(())
    }

    /// Enforce H2 binding that the raw `Kind::Initramfs` image manifest bytes being mounted
    /// match `release.initramfs`.
    pub fn verify_initramfs_image_bytes(&self, raw_initramfs_json: &[u8]) -> vfs::Result<()> {
        if image::digest(raw_initramfs_json) != self.initramfs_sha384 {
            return Err(Errno::EACCES);
        }
        Ok(())
    }
}

/// Cryptographically authenticated Release v3 default OS artifacts (`vmlinuz-os-wasm`,
/// `vmlinuz-os-wasm.sig`, `initramfs-os.img`, `initramfs-os.img.sig`) proven against both `trust`
/// (`os.kernel.v3`) and an authenticated [`ReleaseKernelBinding`].
///
/// Only constructible via [`AuthenticatedEspUpgrade::verify`], authorizing atomic upgrade of the
/// 4 default OS files on an existing shared ESP (F3) while preserving all user-created BLS entries
/// and custom files.
#[derive(Clone, Copy, Debug)]
pub struct AuthenticatedEspUpgrade<'a> {
    kernel_raw: &'a [u8],
    kernel_sig: &'a [u8],
    initramfs_desc_raw: &'a [u8],
    initramfs_sig: &'a [u8],
}

impl<'a> AuthenticatedEspUpgrade<'a> {
    pub fn verify(
        trust: &image::Trust,
        binding: &ReleaseKernelBinding,
        kernel_raw: &'a [u8],
        kernel_sig: &'a [u8],
        initramfs_desc_raw: &'a [u8],
        initramfs_sig: &'a [u8],
    ) -> vfs::Result<Self> {
        let kdesc = verify_descriptor(kernel_raw, kernel_sig, trust)?;
        binding.verify_descriptor(kernel_raw, &kdesc)?;
        let idesc = verify_initramfs_descriptor(initramfs_desc_raw, initramfs_sig, trust)?;
        binding.verify_initramfs_descriptor(initramfs_desc_raw, &idesc)?;
        Ok(Self {
            kernel_raw,
            kernel_sig,
            initramfs_desc_raw,
            initramfs_sig,
        })
    }

    pub(crate) fn kernel_raw(&self) -> &'a [u8] {
        self.kernel_raw
    }
}

/// Signed kernel and initramfs artifacts optionally seeded into a freshly created ESP volume
/// (and atomically upgraded on existing shared ESPs when `authenticated_upgrade` is present).
#[derive(Clone, Copy, Debug, Default)]
pub struct EspSeedArtifacts<'a> {
    /// Signed raw `WasmKernelDescriptor` JSON bytes (`releases/<id>/kernel.json`).
    pub kernel_raw: Option<&'a [u8]>,
    /// Detached `os.kernel.v3` signature bytes (`releases/<id>/kernel.sig`).
    pub kernel_sig: Option<&'a [u8]>,
    /// Signed raw `os.wasm.initramfs` descriptor JSON bytes (`releases/<id>/initramfs.json`).
    pub initramfs_desc_raw: Option<&'a [u8]>,
    /// Detached `os.kernel.v3` signature bytes (`releases/<id>/initramfs.sig`).
    pub initramfs_sig: Option<&'a [u8]>,
    /// Full `Kind::Initramfs` image manifest SHA-384 digest (`release.initramfs`).
    pub initramfs_sha384: Option<&'a str>,
    /// Verified F3 upgrade proof authorizing atomic replacement of the 4 default OS files on an
    /// already-initialized ESP (`epoch >= 1`).
    pub authenticated_upgrade: Option<AuthenticatedEspUpgrade<'a>>,
}

/// Policy controlling ESP kernel descriptor verification on Stage 1 boot paths.
#[derive(Clone, Copy, Debug)]
pub struct KernelVerificationPolicy<'a> {
    pub trust: Option<&'a image::Trust>,
    pub binding: Option<&'a ReleaseKernelBinding>,
    /// Explicit dev/test escape hatch ONLY honored when `trust.is_none()` and `binding.is_none()`.
    pub allow_unsigned_kernel: bool,
    /// Optional 96-hex SHA-384 of the exact WASM kernel binary dynamically verified and
    /// instantiated by Stage 0 multi-kernel dispatch (`dispatchedKernelSha384`).
    pub dispatched_kernel_sha384: Option<&'a str>,
}

/// Request payload serialized to camelCase JSON and delivered to Worker-local
/// `self.stage1_prompt_crypttab(reqJson) -> Promise<Uint8Array | null>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrypttabPromptRequest {
    pub qualified_entry_id: String,
    pub mapper_name: String,
    pub device: String,
    pub attempt: u32,
    pub max_tries: u32,
    pub readonly: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = self, js_name = stage1_prompt_crypttab)]
    async fn stage1_prompt_crypttab(
        req_json: &str,
    ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>;
}

#[cfg(target_arch = "wasm32")]
struct JsUint8ArrayZeroizeGuard(js_sys::Uint8Array);

#[cfg(target_arch = "wasm32")]
impl Drop for JsUint8ArrayZeroizeGuard {
    fn drop(&mut self) {
        self.0.fill(0, 0, self.0.length());
    }
}

/// Default Worker-local interactive `crypttab` passphrase prompter.
/// Copies bytes into `Zeroizing<Vec<u8>>` and immediately zeroizes the JS `Uint8Array` via
/// [`JsUint8ArrayZeroizeGuard`] on drop. Returns `None` on cancel, non-wasm32 test builds,
/// or when `self.stage1_prompt_crypttab` is not installed.
pub async fn browser_crypttab_prompter(req: CrypttabPromptRequest) -> Option<Zeroizing<Vec<u8>>> {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        if crate::cloudfs::installed("stage1_prompt_crypttab").is_err() {
            return None;
        }
        let req_json = serde_json::to_string(&req).ok()?;
        let val = stage1_prompt_crypttab(&req_json).await.ok()?;
        if val.is_null() || val.is_undefined() {
            return None;
        }
        let arr = val.dyn_into::<js_sys::Uint8Array>().ok()?;
        let guard = JsUint8ArrayZeroizeGuard(arr);
        let len = guard.0.length() as usize;
        if len > abi::boot::LUKS2_MAX_KEYFILE_BYTES {
            drop(guard);
            return None;
        }
        let mut out = Zeroizing::new(vec![0u8; len]);
        guard.0.copy_to(&mut out);
        drop(guard);
        Some(out)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = req;
        None
    }
}

/// Publish the resolved [`ActiveBootEntry`] to `/run/os/boot-entry.json`, verify any pre-locked
/// [`LockedBootPolicy`] **BEFORE** unlocking `/etc/crypttab` (prompting interactively via
/// `prompter` for non-keyfile entries), and return `(active_boot_entry, unlocked_mapper_names)`.
#[allow(clippy::too_many_arguments)]
pub async fn publish_active_boot_entry_tracked_with_policy_and_prompter<F, Fut>(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
    entry: &BlsEntry,
    cmdline: &str,
    oneshot_used: bool,
    fallback_version: &str,
    kernel: abi::boot::WasmKernelDescriptor,
    locked_policy: Option<&LockedBootPolicy>,
    prompter: F,
) -> Result<(ActiveBootEntry, Vec<String>), Error>
where
    F: FnMut(CrypttabPromptRequest) -> Fut,
    Fut: Future<Output = Option<Zeroizing<Vec<u8>>>>,
{
    let qualified_id = entry
        .effective_qualified_id()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    if let Some(policy) = locked_policy {
        if policy.qualified_id != qualified_id
            || policy.source != entry.source
            || policy.entry_id != entry.id
            || policy.effective_cmdline != cmdline
        {
            return Err(Error::because(
                Errno::EPERM,
                "boot entry or cmdline disagrees with locked Stage 1 boot policy",
            ));
        }
        // Fail closed if `/run/os/boot-policy.json` was not locked BEFORE any crypttab prompt!
        match vfs
            .statat(INIT_PID, StartAnchor::Root, BOOT_POLICY_PATH, false)
            .await
        {
            Ok(st) if st.kind() == S_IFREG => {}
            _ => {
                return Err(Error::because(
                    Errno::EPERM,
                    format!("{BOOT_POLICY_PATH} must be locked before crypttab unlock"),
                ));
            }
        }
    }
    let (warnings, unlocked_mappers) = unlock_crypttab_at_prefix_with_prompter(
        vfs,
        dm_reg,
        prefix,
        &qualified_id,
        prompter,
    )
    .await?;
    let publish_res: Result<ActiveBootEntry, Error> = async {
        if !warnings.is_empty() {
            ensure_dir(vfs, "/run/crypttab", 0o755).await?;
            write_file(
                vfs,
                "/run/crypttab/warnings",
                warnings.join("\n").as_bytes(),
                0o644,
            )
            .await?;
        }
        let active = ActiveBootEntry {
            entry_id: entry.id.clone(),
            source: entry.source.clone(),
            qualified_id,
            title: entry.title.clone(),
            version: entry
                .version
                .clone()
                .unwrap_or_else(|| fallback_version.to_string()),
            linux: entry.kernel_path(),
            initrd: entry.initrd.clone(),
            cmdline: cmdline.to_string(),
            oneshot_used,
            fallback_used: false,
            release_seq: kernel.effective_release_seq(),
            kernel: Some(kernel),
        };
        ensure_dir(vfs, "/run/os", 0o755).await?;
        let bytes = serde_json::to_vec_pretty(&active).map_err(|_| Errno::EIO)?;
        write_file(vfs, ACTIVE_BOOT_ENTRY_PATH, &bytes, 0o444).await?;
        if locked_policy.is_none() {
            vfs.set_cmdline(cmdline.to_string());
        }
        Ok(active)
    }
    .await;
    match publish_res {
        Ok(active) => Ok((active, unlocked_mappers)),
        Err(err) => {
            unwind_dm_mappers(dm_reg, &unlocked_mappers).await;
            Err(err)
        }
    }
}

/// Publish the resolved [`ActiveBootEntry`] to `/run/os/boot-entry.json`, verifying the pre-locked
/// [`LockedBootPolicy`] before unlocking `/etc/crypttab` using [`browser_crypttab_prompter`].
#[allow(clippy::too_many_arguments)]
pub async fn publish_active_boot_entry_tracked_with_policy(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
    entry: &BlsEntry,
    cmdline: &str,
    oneshot_used: bool,
    fallback_version: &str,
    kernel: abi::boot::WasmKernelDescriptor,
    locked_policy: &LockedBootPolicy,
) -> Result<(ActiveBootEntry, Vec<String>), Error> {
    publish_active_boot_entry_tracked_with_policy_and_prompter(
        vfs,
        dm_reg,
        prefix,
        entry,
        cmdline,
        oneshot_used,
        fallback_version,
        kernel,
        Some(locked_policy),
        browser_crypttab_prompter,
    )
    .await
}

/// Publish the resolved [`ActiveBootEntry`] to `/run/os/boot-entry.json`, update `/proc/cmdline`,
/// and unlock any non-`noauto` `/etc/crypttab` entries on `prefix`, returning both the active
/// boot entry and the ordered list of mapper names created during this attempt.
#[allow(clippy::too_many_arguments)]
pub async fn publish_active_boot_entry_tracked(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
    entry: &BlsEntry,
    cmdline: &str,
    oneshot_used: bool,
    fallback_version: &str,
    kernel: abi::boot::WasmKernelDescriptor,
) -> Result<(ActiveBootEntry, Vec<String>), Error> {
    publish_active_boot_entry_tracked_with_policy_and_prompter(
        vfs,
        dm_reg,
        prefix,
        entry,
        cmdline,
        oneshot_used,
        fallback_version,
        kernel,
        None,
        browser_crypttab_prompter,
    )
    .await
}

/// Publish the resolved [`ActiveBootEntry`] to `/run/os/boot-entry.json`, update `/proc/cmdline`,
/// and auto-unlock any non-`noauto` keyfile-backed `/etc/crypttab` entries on `prefix`.
#[allow(clippy::too_many_arguments)]
pub async fn publish_active_boot_entry(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
    entry: &BlsEntry,
    cmdline: &str,
    oneshot_used: bool,
    fallback_version: &str,
    kernel: abi::boot::WasmKernelDescriptor,
) -> Result<ActiveBootEntry, Error> {
    publish_active_boot_entry_tracked(
        vfs,
        dm_reg,
        prefix,
        entry,
        cmdline,
        oneshot_used,
        fallback_version,
        kernel,
    )
    .await
    .map(|(active, _)| active)
}

// ============================================================================
// Independent Local EFI System Partition (`/boot` -> `os-esp-boot-v1`, #128)
// ============================================================================

/// Opened independent `/boot` ESP filesystem handle.
pub struct OpenedEsp<H: HeadStore + 'static, P: PackStore + 'static> {
    pub fs: Rc<CowFs<H, P>>,
    pub read_only: bool,
    pub newly_created: bool,
}

/// Snapshot of Stage 0 boot entries read directly from the independent ESP before mounting `/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspBootState {
    #[serde(default)]
    pub source: BlsEntrySource,
    pub esp_volume: String,
    pub esp_read_only: bool,
    pub loader: LoaderConfig,
    pub entries: Vec<BlsEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oneshot: Option<String>,
    pub oneshot_used: bool,
    pub selected: BlsEntry,
}

async fn esp_ensure_dir<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    rel_parts: &[&str],
) -> vfs::Result<Handle> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let mut dir = esp.root();
    for seg in rel_parts {
        match esp.lookup(&cred, &dir, seg).await {
            Ok(e) => dir = e.handle,
            Err(Errno::ENOENT) => {
                let e = esp.mkdir(&cred, &dir, seg, 0o755).await?;
                dir = e.handle;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(dir)
}

async fn esp_read_file_fs_capped<F: Filesystem + ?Sized>(
    esp: &F,
    rel_parts: &[&str],
    max_bytes: usize,
) -> vfs::Result<Vec<u8>> {
    if rel_parts.is_empty()
        || rel_parts
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains(['/', '\\', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    let cred = Cred::root();
    let mut cur = esp.root();
    for (idx, seg) in rel_parts.iter().enumerate() {
        let e = esp.lookup(&cred, &cur, seg).await?;
        let is_last = idx + 1 == rel_parts.len();
        let kind = e.metadata.file_type;
        if kind == FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        if is_last {
            if kind != FileType::File {
                return Err(Errno::EINVAL);
            }
            if e.metadata.size > max_bytes as u64 {
                return Err(Errno::EFBIG);
            }
        } else if kind != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        cur = e.handle;
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    let open = esp.open(&cred, &cur, &ro).await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = match esp.read_at(&open, &mut buf, off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = esp.release(&open).await;
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            let _ = esp.release(&open).await;
            return Err(Errno::EFBIG);
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    let _ = esp.release(&open).await;
    Ok(out)
}

async fn esp_read_file_fs<F: Filesystem + ?Sized>(
    esp: &F,
    rel_parts: &[&str],
) -> vfs::Result<Vec<u8>> {
    esp_read_file_fs_capped(esp, rel_parts, MAX_BOOT_FILE_BYTES).await
}

async fn esp_read_file<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    rel_parts: &[&str],
) -> vfs::Result<Vec<u8>> {
    esp_read_file_fs(esp, rel_parts).await
}

fn classify_sidecar_kind(name: &str) -> &'static str {
    if name.ends_with(".confext.raw") {
        "confext"
    } else if name.ends_with(".sysext.raw") || name.ends_with(".raw") {
        "sysext"
    } else if name.ends_with(".manifest.json") {
        "manifest"
    } else if name.ends_with(".sig.json") || name.ends_with(".sig") {
        "signature"
    } else if name.ends_with(".delegation.json") {
        "delegation"
    } else if name.ends_with(".addon.wasm") || name.ends_with(".addon") {
        "addon"
    } else if name.ends_with(".conf") || name.ends_with(".cmdline") {
        "cmdline"
    } else if name.ends_with(".cred") || name.ends_with(".creds") {
        "credential"
    } else {
        "extra"
    }
}

/// Discover lex-ordered `<entry_id>.extra.d/*` sidecar files strictly from the **same ESP**
/// filesystem `esp` as the selected BLS entry, returning BOTH the [`ExtraSidecarEntry`] metadata
/// and the exact bytes read ONCE (zero TOCTOU re-read from ESP!). Enforces `8 MiB` per file and
/// `16 MiB` total caps, rejecting symlinks (`ELOOP`), dotfiles, `..`/traversal, control chars,
/// and non-regular files.
pub async fn discover_esp_entry_sidecars_with_bytes_fs<F: Filesystem + ?Sized>(
    esp: &F,
    entry_id: &str,
) -> vfs::Result<Vec<DiscoveredEspSidecar>> {
    if !valid_bls_entry_id(entry_id) {
        return Err(Errno::EINVAL);
    }
    let dir_name = format!("{entry_id}.extra.d");
    let cred = Cred::root();
    let loader = match esp.lookup(&cred, &esp.root(), "loader").await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let entries_dir = match esp.lookup(&cred, &loader, "entries").await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let extra_dir = match esp.lookup(&cred, &entries_dir, &dir_name).await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for de in esp.read_dir(&cred, &extra_dir).await? {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if de.name.is_empty()
            || de.name.starts_with('.')
            || de.name.len() > 128
            || de.name.contains("..")
            || de.name.contains(['/', '\\', '\0'])
            || de.name.chars().any(char::is_control)
        {
            return Err(Errno::EINVAL);
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > MAX_EXTRA_SIDECARS {
        return Err(Errno::EFBIG);
    }
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let raw = esp_read_file_fs_capped(
            esp,
            &["loader", "entries", &dir_name, &name],
            MAX_EXTRA_SIDECAR_FILE_BYTES,
        )
        .await?;
        total_bytes = total_bytes.checked_add(raw.len()).ok_or(Errno::EFBIG)?;
        if total_bytes > MAX_EXTRA_SIDECAR_TOTAL_BYTES {
            return Err(Errno::EFBIG);
        }
        let sidecar = ExtraSidecarEntry {
            kind: classify_sidecar_kind(&name).to_string(),
            sha384: image::digest(&raw),
            path: format!("{BOOT_ENTRIES_DIR}/{dir_name}/{name}"),
            name,
        };
        sidecar.validate().map_err(|_| Errno::EINVAL)?;
        out.push(DiscoveredEspSidecar {
            entry: sidecar,
            bytes: raw,
        });
    }
    Ok(out)
}

/// Discover lex-ordered `<entry_id>.extra.d/*` sidecar entries strictly from the **same ESP**.
pub async fn discover_esp_entry_sidecars_fs<F: Filesystem + ?Sized>(
    esp: &F,
    entry_id: &str,
) -> vfs::Result<Vec<ExtraSidecarEntry>> {
    Ok(discover_esp_entry_sidecars_with_bytes_fs(esp, entry_id)
        .await?
        .into_iter()
        .map(|s| s.entry)
        .collect())
}

pub async fn discover_esp_entry_sidecars<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry_id: &str,
) -> vfs::Result<Vec<ExtraSidecarEntry>> {
    discover_esp_entry_sidecars_fs(esp, entry_id).await
}

/// Discover and validate Stage 0 ESP `/boot/homed-keys/*.json` `ML-DSA-87` signer public keys
/// with SHA-384 pins (strictly before `consume_esp_oneshot` and before any `crypttab` prompt).
pub async fn discover_esp_homed_signer_pins_with_bytes_fs<F: Filesystem + ?Sized>(
    esp: &F,
) -> vfs::Result<Vec<(ExtraSidecarEntry, Vec<u8>)>> {
    let cred = Cred::root();
    let keys_dir = match esp.lookup(&cred, &esp.root(), "homed-keys").await {
        Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for de in esp.read_dir(&cred, &keys_dir).await? {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if de.name.is_empty()
            || de.name.starts_with('.')
            || de.name.len() > 128
            || de.name.contains("..")
            || de.name.contains(['/', '\\', '\0'])
            || de.name.chars().any(char::is_control)
            || !de.name.ends_with(".json")
        {
            return Err(Errno::EINVAL);
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > abi::boot::MAX_HOMED_SIGNER_PINS {
        return Err(Errno::EFBIG);
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let raw = esp_read_file_fs_capped(esp, &["homed-keys", &name], MAX_HOMED_SIGNER_FILE_BYTES)
            .await?;
        let key: abi::homed::HomedSignerKey =
            image::parse(&raw).map_err(|_| Errno::EINVAL)?;
        key.validate().map_err(|_| Errno::EINVAL)?;
        let pin = ExtraSidecarEntry {
            kind: "homed-key".to_string(),
            sha384: image::digest(&raw),
            path: format!("/boot/homed-keys/{name}"),
            name,
        };
        pin.validate().map_err(|_| Errno::EINVAL)?;
        out.push((pin, raw));
    }
    Ok(out)
}

/// Read optional root-only Stage 0 ESP `/boot/publisher-pins.json` directly from the opened ESP,
/// enforcing regular root-owned file (`uid == 0`, no group/world write `(mode & 0o022) == 0`,
/// no symlinks) and returning `(pins, EspPinBootState::Present(sha384))` when present or
/// `(Vec::new(), EspPinBootState::Absent)` on `ENOENT` (`R2-H3`).
pub async fn read_esp_publisher_pins_with_digest_fs<F: Filesystem + ?Sized>(
    esp: &F,
) -> vfs::Result<(Vec<image::PublisherPin>, crate::ext_bridge::EspPinBootState)> {
    use sha2::{Digest as _, Sha384};
    let cred = Cred::root();
    let entry = match esp.lookup(&cred, &esp.root(), "publisher-pins.json").await {
        Ok(e) => e,
        Err(Errno::ENOENT) => {
            return Ok((Vec::new(), crate::ext_bridge::EspPinBootState::Absent));
        }
        Err(e) => return Err(e),
    };
    if entry.metadata.file_type == abi::fs::FileType::Symlink {
        return Err(Errno::ELOOP);
    }
    if entry.metadata.file_type != abi::fs::FileType::File {
        return Err(Errno::EINVAL);
    }
    if entry.metadata.uid != 0 || (entry.metadata.mode & 0o022) != 0 {
        return Err(Errno::EACCES);
    }
    if entry.metadata.size > crate::ext_bridge::MAX_EXT_META_BYTES as u64 {
        return Err(Errno::EFBIG);
    }
    let raw = esp_read_file_fs_capped(
        esp,
        &["publisher-pins.json"],
        crate::ext_bridge::MAX_EXT_META_BYTES,
    )
    .await?;
    let sha384: [u8; 48] = Sha384::digest(&raw).into();
    let pins = image::PublisherPin::parse_list(&raw).map_err(|_| Errno::EINVAL)?;
    Ok((pins, crate::ext_bridge::EspPinBootState::Present(sha384)))
}

/// Read optional root-only Stage 0 ESP `/boot/publisher-pins.json` directly from the opened ESP.
pub async fn read_esp_publisher_pins_fs<F: Filesystem + ?Sized>(
    esp: &F,
) -> vfs::Result<Vec<image::PublisherPin>> {
    read_esp_publisher_pins_with_digest_fs(esp)
        .await
        .map(|(pins, _)| pins)
}

/// Verify buffered ESP sidecars strictly 1-to-1 against `policy.extra_sidecars` (exact ordered
/// names, kinds, canonical same-ESP paths, and SHA-384 digests — rejecting extra, missing,
/// cross-ESP, or tampered bytes) and stage them into a fresh `MemFs` with `/sysext`, `/confext`,
/// and `/cred` directories ready to be mounted strictly read-only at `/.extra` and
/// `/sysroot/.extra`.
pub async fn verify_and_stage_extra_sidecars(
    policy: &LockedBootPolicy,
    sidecars: &[DiscoveredEspSidecar],
    clock: Box<dyn Fn() -> (u64, u32)>,
) -> Result<Rc<vfs::memfs::MemFs>, Error> {
    if sidecars.len() != policy.extra_sidecars.len() {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "ESP .extra.d sidecar count mismatch (policy={}, staged={})",
                policy.extra_sidecars.len(),
                sidecars.len()
            ),
        ));
    }
    let expected_prefix = format!("{BOOT_ENTRIES_DIR}/{}.extra.d/", policy.entry_id);
    let mut total = 0usize;
    for (expected, actual) in policy.extra_sidecars.iter().zip(sidecars.iter()) {
        if actual.entry.name != expected.name
            || actual.entry.kind != expected.kind
            || actual.entry.path != expected.path
            || !expected.path.starts_with(&expected_prefix)
            || expected.path != format!("{expected_prefix}{}", expected.name)
        {
            return Err(Error::because(
                Errno::EACCES,
                format!(
                    "ESP sidecar '{}' disagrees with locked boot policy",
                    actual.entry.name
                ),
            ));
        }
        if actual.bytes.len() > MAX_EXTRA_SIDECAR_FILE_BYTES {
            return Err(Error::from(Errno::EFBIG));
        }
        total = total
            .checked_add(actual.bytes.len())
            .ok_or_else(|| Error::from(Errno::EFBIG))?;
        if total > MAX_EXTRA_SIDECAR_TOTAL_BYTES {
            return Err(Error::from(Errno::EFBIG));
        }
        let digest = image::digest(&actual.bytes);
        if digest != expected.sha384 || actual.entry.sha384 != expected.sha384 {
            return Err(Error::because(
                Errno::EACCES,
                format!(
                    "ESP sidecar '{}' SHA-384 mismatch against locked boot policy",
                    expected.name
                ),
            ));
        }
    }

    let mem = Rc::new(vfs::memfs::MemFs::new(
        abi::fs::FsId("tmpfs:extra".to_string()),
        1,
        0,
        0,
        0o755,
        clock,
    ));
    let mut cred = Cred::root();
    cred.umask = 0;
    let root = mem.root();
    let sysext_dir = mem
        .mkdir(&cred, &root, "sysext", 0o755)
        .await
        .map_err(Error::from)?
        .handle;
    let confext_dir = mem
        .mkdir(&cred, &root, "confext", 0o755)
        .await
        .map_err(Error::from)?
        .handle;
    let mut cred_dir: Option<Handle> = None;

    // Collect stems of `.confext.raw` and `.sysext.raw`/`.raw` so bare companion JSON files
    // (`<stem>.manifest.json`, `<stem>.sig.json`, `<stem>.delegation.json`) route cleanly.
    let mut confext_stems: BTreeSet<String> = BTreeSet::new();
    let mut sysext_stems: BTreeSet<String> = BTreeSet::new();
    for sc in sidecars {
        if let Some(stem) = sc.entry.name.strip_suffix(".confext.raw") {
            confext_stems.insert(stem.to_string());
        } else if let Some(stem) = sc.entry.name.strip_suffix(".sysext.raw") {
            sysext_stems.insert(stem.to_string());
        } else if let Some(stem) = sc.entry.name.strip_suffix(".raw") {
            sysext_stems.insert(stem.to_string());
        }
    }

    let mut placed: BTreeSet<(String, String)> = BTreeSet::new();
    for sc in sidecars {
        let name = sc.entry.name.as_str();
        let (target_dir_label, target_handle, staged_name, mode): (&str, Handle, String, u16) =
            if let Some(stem) = name.strip_suffix(".confext.raw") {
                ("confext", confext_dir.clone(), format!("{stem}.raw"), 0o444)
            } else if let Some(stem) = name.strip_suffix(".sysext.raw") {
                ("sysext", sysext_dir.clone(), format!("{stem}.raw"), 0o444)
            } else if let Some(stem) = name.strip_suffix(".raw") {
                ("sysext", sysext_dir.clone(), format!("{stem}.raw"), 0o444)
            } else if let Some((kind_sub, stem, suffix)) = split_ext_companion(name) {
                match kind_sub {
                    Some("confext") => (
                        "confext",
                        confext_dir.clone(),
                        format!("{stem}.{suffix}"),
                        0o444,
                    ),
                    Some("sysext") => (
                        "sysext",
                        sysext_dir.clone(),
                        format!("{stem}.{suffix}"),
                        0o444,
                    ),
                    _ => {
                        let in_conf = confext_stems.contains(stem);
                        let in_sys = sysext_stems.contains(stem);
                        if in_conf && in_sys {
                            return Err(Error::because(
                                Errno::EINVAL,
                                format!(
                                    "ambiguous companion '{name}': matches both confext and sysext stem '{stem}'"
                                ),
                            ));
                        } else if in_conf {
                            (
                                "confext",
                                confext_dir.clone(),
                                format!("{stem}.{suffix}"),
                                0o444,
                            )
                        } else if in_sys {
                            (
                                "sysext",
                                sysext_dir.clone(),
                                format!("{stem}.{suffix}"),
                                0o444,
                            )
                        } else {
                            ("root", root.clone(), name.to_string(), 0o444)
                        }
                    }
                }
            } else if name.ends_with(".cred") || name.ends_with(".creds") {
                let ch = match cred_dir {
                    Some(ref h) => h.clone(),
                    None => {
                        let h = mem
                            .mkdir(&cred, &root, "credentials", 0o700)
                            .await
                            .map_err(Error::from)?
                            .handle;
                        cred_dir = Some(h.clone());
                        h
                    }
                };
                ("credentials", ch, name.to_string(), 0o400)
            } else {
                ("root", root.clone(), name.to_string(), 0o444)
            };

        if !placed.insert((target_dir_label.to_string(), staged_name.clone())) {
            return Err(Error::because(
                Errno::EEXIST,
                format!("duplicate staged /.extra/{target_dir_label}/{staged_name}"),
            ));
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).create_new(true);
        let (_, open) = mem
            .create(&cred, &target_handle, &staged_name, mode, &opts)
            .await
            .map_err(Error::from)?;
        let mut off = 0u64;
        while (off as usize) < sc.bytes.len() {
            let w = mem
                .write_at(&open, &sc.bytes[off as usize..], WriteAt::Offset(off))
                .await
                .map_err(Error::from)?;
            if w.len == 0 {
                let _ = mem.release(&open).await;
                return Err(Error::from(Errno::EIO));
            }
            off += w.len as u64;
        }
        let _ = mem.release(&open).await;
    }

    Ok(mem)
}

fn split_ext_companion(name: &str) -> Option<(Option<&'static str>, &str, &'static str)> {
    for suffix in ["manifest.json", "sig.json", "delegation.json"] {
        let dot_suf = format!(".{suffix}");
        if let Some(prefix) = name.strip_suffix(dot_suf.as_str()) {
            if let Some(stem) = prefix.strip_suffix(".confext") {
                return Some((Some("confext"), stem, suffix));
            }
            if let Some(stem) = prefix.strip_suffix(".sysext") {
                return Some((Some("sysext"), stem, suffix));
            }
            return Some((None, prefix, suffix));
        }
    }
    None
}

/// Mount a verified staged `/.extra` `MemFs` strictly read-only (`ceiling_rdonly = true`,
/// `MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC`) at `target` (e.g. `"/.extra"` or
/// `"/sysroot/.extra"`).
pub async fn mount_extra_ro_tmpfs(
    vfs: &Vfs,
    extra_fs: Rc<vfs::memfs::MemFs>,
    target: &str,
) -> vfs::Result<vfs::MountId> {
    let sys_ns = vfs.system_namespace();
    let mut cred = Cred::root();
    cred.umask = 0;
    let backing = Rc::new(
        vfs::MountBacking::new(extra_fs as Rc<dyn Filesystem>, vfs::FsType::TmpFs)
            .with_ceilings(true, false),
    );
    let flags = vfs::MountFlags {
        rdonly: true,
        nodev: true,
        nosuid: true,
        noexec: true,
        ..vfs::MountFlags::default()
    };
    let locked = abi::mount_flags::MS_RDONLY
        | abi::mount_flags::MS_NODEV
        | abi::mount_flags::MS_NOSUID
        | abi::mount_flags::MS_NOEXEC;
    vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        backing,
        None,
        "tmpfs:extra",
        target,
        flags,
        locked,
        None,
    )
    .await
}

/// Mount a writable `tmpfs` carrier (`0755 root:root`, `MS_NOSUID | MS_NODEV`) at `target`
/// (e.g. `"/mnt"` or `"/sysroot/mnt"`), pre-creating `local`, `shared`, `public`, and `sysroots`
/// submount directories inside that `tmpfs` so submounts and `sysrootctl attach` succeed on
/// strictly read-only `/` (`#1338` #2).
pub async fn mount_writable_mnt_tmpfs(
    vfs: &Vfs,
    target: &str,
    fs_label: &str,
    clock: Box<dyn Fn() -> (u64, u32)>,
) -> vfs::Result<vfs::MountId> {
    let sys_ns = vfs.system_namespace();
    let mut cred = Cred::root();
    cred.umask = 0;
    let mnt_fs = Rc::new(vfs::memfs::MemFs::new(
        abi::fs::FsId(format!("tmpfs:{fs_label}")),
        90,
        0,
        0,
        0o755,
        clock,
    ));
    let root_h = mnt_fs.root();
    for sub in ["local", "shared", "public", "sysroots"] {
        let _ = mnt_fs.mkdir(&cred, &root_h, sub, 0o755).await?;
    }
    let backing = Rc::new(vfs::MountBacking::new(
        mnt_fs as Rc<dyn Filesystem>,
        vfs::FsType::TmpFs,
    ));
    let flags = vfs::MountFlags {
        nosuid: true,
        nodev: true,
        ..vfs::MountFlags::default()
    };
    let locked = abi::mount_flags::MS_NOSUID | abi::mount_flags::MS_NODEV;
    vfs.mount_on_namespace(
        &sys_ns,
        &cred,
        backing,
        None,
        "tmpfs",
        target,
        flags,
        locked,
        None,
    )
    .await
}

/// Collect DPS role names (`"var"`, `"home"`, `"usr"`) explicitly configured in `<prefix>/etc/fstab`
/// (non-swap, non-`noauto`) or `<prefix>/etc/crypttab` (non-`noauto` mapping names) so explicit
/// admin configuration ALWAYS overrides DPS auto-discovery.
pub async fn collect_fstab_and_crypttab_overridden_roles(
    vfs: &Vfs,
    prefix: &str,
) -> BTreeSet<String> {
    let mut roles = BTreeSet::new();
    let fstab_path = join_prefix(prefix, FSTAB_PATH);
    if let Ok(Some(text)) = read_optional_text(vfs, &fstab_path).await {
        for entry in parse_fstab(&text) {
            if entry.is_swap_or_ignore() || entry.parsed_options().noauto {
                continue;
            }
            if let Ok(norm) = normalize_fstab_target(&entry.file) {
                match norm.as_str() {
                    "/var" => {
                        roles.insert("var".to_string());
                    }
                    "/home" => {
                        roles.insert("home".to_string());
                    }
                    "/usr" => {
                        roles.insert("usr".to_string());
                    }
                    _ => {}
                }
            }
        }
    }
    let crypttab_path = join_prefix(prefix, CRYPTTAB_PATH);
    if let Ok(Some(text)) = read_optional_text(vfs, &crypttab_path).await {
        for entry in parse_crypttab(&text) {
            if entry.parsed_options().noauto {
                continue;
            }
            if matches!(entry.name.as_str(), "var" | "home" | "usr") {
                roles.insert(entry.name);
            }
        }
    }
    roles
}

async fn esp_write_file<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    parent_parts: &[&str],
    name: &str,
    bytes: &[u8],
) -> vfs::Result<()> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let dir = esp_ensure_dir(esp, parent_parts).await?;
    let tmp = format!(".boot-{}.tmp", crate::random_hex(12)?);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).create_new(true);
    let (_, open) = esp.create(&cred, &dir, &tmp, 0o644, &opts).await?;
    let result = async {
        let mut off = 0;
        while off < bytes.len() {
            let written = esp
                .write_at(&open, &bytes[off..], WriteAt::Offset(off as u64))
                .await?;
            if written.len == 0 {
                return Err(Errno::EIO);
            }
            off += written.len;
        }
        Ok(())
    }
    .await;
    let release = esp.release(&open).await;
    let result = match result.and(release) {
        Ok(()) => {
            esp.rename(&cred, &dir, &tmp, &dir, name, abi::fs::RenameFlags::empty())
                .await
        }
        Err(e) => Err(e),
    };
    if result.is_err() {
        let _ = esp.unlink(&cred, &dir, &tmp).await;
    }
    result
}

async fn esp_unlink_file<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    parent_parts: &[&str],
    name: &str,
) -> vfs::Result<()> {
    let cred = Cred::root();
    let mut dir = esp.root();
    for seg in parent_parts {
        let e = esp.lookup(&cred, &dir, seg).await?;
        dir = e.handle;
    }
    esp.unlink(&cred, &dir, name).await
}

/// Open (or create & seed) the dedicated local `/boot` ESP volume (`os-esp-boot-v1`).
/// Falls back cleanly to read-only if another tab holds the exclusive ESP writer lock (`EBUSY`).
pub async fn open_or_create_esp<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: Rc<H>,
    pack_store: Rc<P>,
    default_local_uuid: Option<&str>,
    version: &str,
    cfg: CowFsConfig,
) -> vfs::Result<OpenedEsp<H, P>> {
    open_or_create_esp_with_kernel(head_store, pack_store, default_local_uuid, version, cfg, None)
        .await
}

/// Open (or create & seed) the dedicated local `/boot` ESP volume (`os-esp-boot-v1`), optionally
/// seeding a signed `(vmlinuz-os-wasm, vmlinuz-os-wasm.sig)` kernel descriptor pair on first seed.
pub async fn open_or_create_esp_with_kernel<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: Rc<H>,
    pack_store: Rc<P>,
    default_local_uuid: Option<&str>,
    version: &str,
    cfg: CowFsConfig,
    signed_kernel: Option<(&[u8], &[u8])>,
) -> vfs::Result<OpenedEsp<H, P>> {
    open_or_create_esp_with_seed(
        head_store,
        pack_store,
        default_local_uuid,
        version,
        cfg,
        EspSeedArtifacts {
            kernel_raw: signed_kernel.map(|(k, _)| k),
            kernel_sig: signed_kernel.map(|(_, s)| s),
            ..EspSeedArtifacts::default()
        },
    )
    .await
}

/// Open (or create & seed) the dedicated local `/boot` ESP volume (`os-esp-boot-v1`), optionally
/// seeding a signed `(vmlinuz-os-wasm, vmlinuz-os-wasm.sig)` pair and an `initramfs-os.img`
/// descriptor bound to `release.initramfs` (never `EMPTY_SHA384` when a digest is available).
pub async fn open_or_create_esp_with_seed<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: Rc<H>,
    pack_store: Rc<P>,
    default_local_uuid: Option<&str>,
    version: &str,
    cfg: CowFsConfig,
    seed_artifacts: EspSeedArtifacts<'_>,
) -> vfs::Result<OpenedEsp<H, P>> {
    let vol_id = VolumeId(ESP_VOLUME_ID.to_string());
    let open = |mode| {
        CowFs::open(
            head_store.clone(),
            pack_store.clone(),
            vol_id.clone(),
            mode,
            cfg.clone(),
        )
    };
    let rw = CowFsOpenMode::ReadWrite(WriterMode::Exclusive);
    let mut newly_created = false;
    let result = match open(rw.clone()).await {
        Err(Errno::ENOENT) => {
            newly_created = match CowFs::format_volume_with_label(
                &*head_store,
                &*pack_store,
                vol_id.clone(),
                0,
                0,
                0o755,
                (cfg.clock)(),
                Some("OS_ESP"),
            )
            .await
            {
                Ok(_) => true,
                Err(Errno::EEXIST) => false,
                Err(e) => return Err(e),
            };
            open(rw).await
        }
        other => other,
    };
    let fs = Rc::new(match result {
        Err(Errno::EBUSY) => {
            let ro_fs = open(CowFsOpenMode::ReadOnly).await?;
            // Never expose a formatted-but-unseeded epoch-0 ESP to a concurrent reader while
            // the exclusive writer has not yet atomically published the initial boot entries.
            let head = ro_fs.current_head();
            if head.epoch == 0 && !head.modified {
                let _ = ro_fs.abort_close().await;
                return Err(Errno::EBUSY);
            }
            newly_created = false;
            ro_fs
        }
        other => other?,
    });
    // Any newly formatted ESP starts at `epoch == 0 && !modified`. If an earlier creator raced or
    // failed before `commit_tx_group()`, the next exclusive writer safely resumes seeding and
    // publishes all initial files in a single atomic CowTree commit (`epoch: 0 -> 1`).
    // For already-initialized ESPs (`epoch >= 1`), user BLS entries and custom files are never
    // overwritten; when booting an authenticated Release v3 (`authenticated_upgrade` present) on
    // a writable ESP, only the 4 default OS descriptor/signature files are atomically updated if
    // missing or changed (F3).
    let needs_seed = {
        let head = fs.current_head();
        head.epoch == 0 && !head.modified
    };
    if needs_seed {
        if fs.is_read_only() {
            let _ = fs.abort_close().await;
            return Err(Errno::EBUSY);
        }
        let signed_kernel = seed_artifacts
            .authenticated_upgrade
            .map(|u| (u.kernel_raw, u.kernel_sig))
            .or_else(|| seed_artifacts.kernel_raw.zip(seed_artifacts.kernel_sig));
        let signed_initramfs = seed_artifacts
            .authenticated_upgrade
            .map(|u| (u.initramfs_desc_raw, u.initramfs_sig))
            .or_else(|| {
                seed_artifacts
                    .initramfs_desc_raw
                    .zip(seed_artifacts.initramfs_sig)
            });
        let initramfs_sha = seed_artifacts
            .initramfs_sha384
            .filter(|s| abi::boot::is_lower_hex_sha384(s))
            .map(str::to_owned)
            .or_else(|| {
                signed_kernel
                    .and_then(|(raw, _)| parse_kernel_descriptor(raw).ok())
                    .and_then(|d| d.initramfs_sha384)
            });
        let seed = async {
            let _defer = fs.defer_auto_commit();
            if let Some((kernel_raw, kernel_sig)) = signed_kernel {
                esp_write_file(&fs, &[], "vmlinuz-os-wasm", kernel_raw).await?;
                esp_write_file(&fs, &[], "vmlinuz-os-wasm.sig", kernel_sig).await?;
            } else {
                let kdesc = match initramfs_sha.as_deref() {
                    Some(init_sha) => abi::boot::default_kernel_descriptor_with_digests(
                        version,
                        abi::boot::EMPTY_SHA384,
                        init_sha,
                    ),
                    None => default_kernel_descriptor(version),
                };
                esp_write_file(
                    &fs,
                    &[],
                    "vmlinuz-os-wasm",
                    &serde_json::to_vec(&kdesc).map_err(|_| Errno::EIO)?,
                )
                .await?;
            }
            if let Some((initrd_raw, initrd_sig)) = signed_initramfs {
                esp_write_file(&fs, &[], "initramfs-os.img", initrd_raw).await?;
                esp_write_file(&fs, &[], "initramfs-os.img.sig", initrd_sig).await?;
            } else {
                let initrd_desc = match initramfs_sha.as_deref() {
                    Some(init_sha) => {
                        abi::boot::default_initramfs_descriptor_with_digest(version, init_sha)
                    }
                    None => default_initramfs_descriptor(version),
                };
                esp_write_file(
                    &fs,
                    &[],
                    "initramfs-os.img",
                    &serde_json::to_vec(&initrd_desc).map_err(|_| Errno::EIO)?,
                )
                .await?;
            }
            let uuid =
                default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");
            let seeded_bls = seeded_default_bls_entry(
                uuid,
                version,
                signed_kernel.map(|(raw, _)| raw),
            );
            esp_write_file(
                &fs,
                &["loader", "entries"],
                BOOT_DEFAULT_ENTRY_ID,
                format_bls_entry(&seeded_bls).as_bytes(),
            )
            .await?;
            esp_write_file(
                &fs,
                &["loader"],
                "loader.conf",
                default_loader_conf_text().as_bytes(),
            )
            .await?;
            fs.commit_tx_group().await?;
            Ok(())
        }
        .await;
        if let Err(e) = seed {
            let _ = fs.abort_close().await;
            return Err(e);
        }
        newly_created = true;
    } else if let Some(upg) = seed_artifacts.authenticated_upgrade
        && !fs.is_read_only()
    {
        let defaults: [(&str, &[u8]); 4] = [
            ("vmlinuz-os-wasm", upg.kernel_raw),
            ("vmlinuz-os-wasm.sig", upg.kernel_sig),
            ("initramfs-os.img", upg.initramfs_desc_raw),
            ("initramfs-os.img.sig", upg.initramfs_sig),
        ];
        let mut needs_upgrade = false;
        let mut prev_kernel_raw: Option<Vec<u8>> = None;
        for (name, expected) in defaults {
            match esp_read_file(&fs, &[name]).await {
                Ok(existing) => {
                    if name == "vmlinuz-os-wasm" {
                        prev_kernel_raw = Some(existing.clone());
                    }
                    if existing.as_slice() != expected {
                        needs_upgrade = true;
                    }
                }
                Err(Errno::ENOENT) => {
                    needs_upgrade = true;
                }
                Err(e) => {
                    let _ = fs.abort_close().await;
                    return Err(e);
                }
            }
        }
        let refreshed_bls = match esp_read_file(&fs, &["loader", "entries", BOOT_DEFAULT_ENTRY_ID])
            .await
        {
            Ok(existing_raw) => stock_default_bls_refresh_for_upgrade(
                &existing_raw,
                prev_kernel_raw.as_deref(),
                default_local_uuid,
                version,
                upg.kernel_raw,
            ),
            Err(Errno::ENOENT) => None,
            Err(e) => {
                let _ = fs.abort_close().await;
                return Err(e);
            }
        };
        if needs_upgrade || refreshed_bls.is_some() {
            let upgrade: vfs::Result<()> = async {
                let _defer = fs.defer_auto_commit();
                if needs_upgrade {
                    for (name, bytes) in defaults {
                        esp_write_file(&fs, &[], name, bytes).await?;
                    }
                }
                if let Some(ref bls_bytes) = refreshed_bls {
                    esp_write_file(
                        &fs,
                        &["loader", "entries"],
                        BOOT_DEFAULT_ENTRY_ID,
                        bls_bytes,
                    )
                    .await?;
                }
                fs.commit_tx_group().await?;
                Ok(())
            }
            .await;
            if let Err(e) = upgrade {
                let _ = fs.abort_close().await;
                return Err(e);
            }
        }
    }
    Ok(OpenedEsp {
        read_only: fs.is_read_only(),
        fs,
        newly_created,
    })
}

/// Build the stock default local BLS entry (`os-local.conf`), deriving options from the signed
/// `os.wasm.uki` descriptor's `default_cmdline` when present (e.g. `--recovery` UKI with `ro` and
/// `systemd.volatile=yes`) so a fresh recovery ESP never conflicts with its own stock entry
/// (`#134` R3-H10).
pub(crate) fn seeded_default_bls_entry(
    uuid: Option<&str>,
    version: &str,
    signed_kernel_raw: Option<&[u8]>,
) -> BlsEntry {
    let mut entry = default_local_bls_entry(uuid, version);
    if let Some(raw) = signed_kernel_raw
        && let Ok(desc) = parse_kernel_descriptor(raw)
        && desc.is_uki()
        && let Some(def) = desc
            .default_cmdline
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        entry.options = vec![def.to_string()];
        if def.split_whitespace().any(|t| t == "os.recovery=1") {
            entry.title = "OS Recovery (CowFS)".into();
        }
    }
    entry
}

const STOCK_RECOVERY_DEFAULT_CMDLINE: &str =
    "root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1";

fn bls_matches_stock_ignoring_version(existing: &BlsEntry, stock: &BlsEntry) -> bool {
    existing.title == stock.title
        && existing.machine_id == stock.machine_id
        && existing.sort_key == stock.sort_key
        && existing.linux == stock.linux
        && existing.initrd == stock.initrd
        && existing.options == stock.options
        && existing.architecture == stock.architecture
}

fn stock_recovery_bls_entry(version: &str) -> BlsEntry {
    let mut entry = default_local_bls_entry(None, version);
    entry.title = "OS Recovery (CowFS)".into();
    entry.options = vec![STOCK_RECOVERY_DEFAULT_CMDLINE.into()];
    entry
}

/// If `existing_raw` is an unmodified generated stock default BLS entry (matching title, kernel,
/// initrd, options, sort_key, machine_id, and architecture — never overwriting user-customized
/// entries, `R4-M13`), return the refreshed BLS entry text for the authenticated incoming kernel
/// descriptor (supporting both standard `rw` -> recovery/UKI upgrades and recovery/UKI -> standard
/// generic kernel refreshes, `R3-H10` / `R4-M14`).
pub(crate) fn stock_default_bls_refresh_for_upgrade(
    existing_raw: &[u8],
    prev_kernel_raw: Option<&[u8]>,
    default_local_uuid: Option<&str>,
    version: &str,
    kernel_raw: &[u8],
) -> Option<Vec<u8>> {
    let existing_text = std::str::from_utf8(existing_raw).ok()?;
    let existing_entry = abi::boot::parse_bls_entry(BOOT_DEFAULT_ENTRY_ID, existing_text).ok()?;
    let desc = parse_kernel_descriptor(kernel_raw).ok()?;
    if !desc.is_bootable_kernel() {
        return None;
    }
    let clean_uuid =
        default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");
    let stock_auto = default_local_bls_entry(None, version);
    let mut legacy_stock_rw_auto = stock_auto.clone();
    legacy_stock_rw_auto.options = vec![format!(
        "root=cowfs:UUID=auto rw os.usr={} init={}",
        abi::boot::OS_USR_IMAGE_CURRENT,
        crate::boot_stage::DEFAULT_STAGE2_INIT
    )];
    let stock_uuid = clean_uuid.map(|u| default_local_bls_entry(Some(u), version));
    let legacy_stock_rw_uuid = clean_uuid.map(|u| {
        let mut e = default_local_bls_entry(Some(u), version);
        e.options = vec![format!(
            "root=cowfs:UUID={u} rw os.usr={} init={}",
            abi::boot::OS_USR_IMAGE_CURRENT,
            crate::boot_stage::DEFAULT_STAGE2_INIT
        )];
        e
    });
    let stock_recovery = stock_recovery_bls_entry(version);
    let prev_auto = prev_kernel_raw.map(|raw| seeded_default_bls_entry(None, version, Some(raw)));
    let prev_uuid = prev_kernel_raw
        .zip(clean_uuid)
        .map(|(raw, u)| seeded_default_bls_entry(Some(u), version, Some(raw)));

    let matched_std_auto = bls_matches_stock_ignoring_version(&existing_entry, &stock_auto)
        || bls_matches_stock_ignoring_version(&existing_entry, &legacy_stock_rw_auto);
    let matched_std_uuid = stock_uuid
        .as_ref()
        .is_some_and(|s| bls_matches_stock_ignoring_version(&existing_entry, s))
        || legacy_stock_rw_uuid
            .as_ref()
            .is_some_and(|s| bls_matches_stock_ignoring_version(&existing_entry, s));
    let matched_prev_or_recovery = bls_matches_stock_ignoring_version(&existing_entry, &stock_recovery)
        || prev_auto
            .as_ref()
            .is_some_and(|s| bls_matches_stock_ignoring_version(&existing_entry, s))
        || prev_uuid
            .as_ref()
            .is_some_and(|s| bls_matches_stock_ignoring_version(&existing_entry, s));
    if !matched_std_auto && !matched_std_uuid && !matched_prev_or_recovery {
        return None;
    }
    let target_uuid = if matched_std_auto && !desc.is_uki() {
        None
    } else {
        clean_uuid
    };
    let refreshed = seeded_default_bls_entry(target_uuid, version, Some(kernel_raw));
    if bls_matches_stock_ignoring_version(&existing_entry, &refreshed) {
        return None;
    }
    Some(format_bls_entry(&refreshed).into_bytes())
}

/// If `existing_raw` is an unmodified stock `default_local_bls_entry` (`rw`) and `kernel_raw` is a
/// signed UKI whose `default_cmdline` differs (e.g. upgrading to `--recovery` `ro`), return the
/// refreshed BLS entry text; user-customized entries are never overwritten (`#134` R3-H10).
#[cfg(test)]
pub(crate) fn stock_default_bls_refresh_for_uki(
    existing_raw: &[u8],
    default_local_uuid: Option<&str>,
    version: &str,
    kernel_raw: &[u8],
) -> Option<Vec<u8>> {
    stock_default_bls_refresh_for_upgrade(existing_raw, None, default_local_uuid, version, kernel_raw)
}

/// Inspect any local or read-only Cloud `/boot` ESP filesystem, tagging every discovered BLS
/// entry with its authoritative [`BlsEntrySource`] and canonical `qualified_id`.
pub async fn read_esp_boot_state_for_source<F: Filesystem + ?Sized>(
    esp: &F,
    source: BlsEntrySource,
    esp_volume: &str,
    esp_read_only: bool,
    explicit: Option<&str>,
    cmdline_override: bool,
) -> Result<EspBootState, Error> {
    source
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    let loader = match esp_read_file_fs(esp, &["loader", "loader.conf"]).await {
        Ok(raw) => parse_loader_conf(
            std::str::from_utf8(&raw).map_err(|_| boot_error(BOOT_LOADER_CONF, Errno::EINVAL))?,
        ),
        Err(Errno::ENOENT) if source.is_cloud() => LoaderConfig::default(),
        Err(e) => return Err(boot_error(BOOT_LOADER_CONF, e)),
    };
    let oneshot = if source.is_local() {
        match esp_read_file_fs(esp, &["loader", "oneshot"]).await {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|_| boot_error(BOOT_ONESHOT_PATH, Errno::EINVAL))?
                    .trim();
                (!text.is_empty()).then(|| text.to_owned())
            }
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(boot_error(BOOT_ONESHOT_PATH, e)),
        }
    } else {
        None
    };
    let cred = Cred::root();
    let dir_entries = async {
        let loader = esp.lookup(&cred, &esp.root(), "loader").await?;
        let entries = esp.lookup(&cred, &loader.handle, "entries").await?;
        esp.read_dir(&cred, &entries.handle).await
    }
    .await
    .map_err(|e| boot_error(BOOT_ENTRIES_DIR, e))?;
    let mut entries = Vec::new();
    for de in dir_entries
        .into_iter()
        .filter(|de| valid_bls_entry_id(&de.name))
    {
        let path = format!("{BOOT_ENTRIES_DIR}/{}", de.name);
        let raw = esp_read_file_fs(esp, &["loader", "entries", &de.name])
            .await
            .map_err(|e| boot_error(&path, e))?;
        let text = std::str::from_utf8(&raw).map_err(|_| boot_error(&path, Errno::EINVAL))?;
        entries.push(
            parse_bls_entry_with_source(source.clone(), &de.name, text)
                .map_err(|e| Error::because(Errno::EINVAL, format!("{path}: {e}")))?,
        );
    }
    sort_bls_entries(&mut entries);
    let (selected, oneshot_used) = select_entry_scoped(
        &entries,
        &loader,
        oneshot.as_deref(),
        explicit,
        cmdline_override,
        &source,
    )?;
    Ok(EspBootState {
        source,
        esp_volume: esp_volume.to_string(),
        esp_read_only,
        loader,
        entries,
        oneshot,
        oneshot_used,
        selected,
    })
}

/// Inspect the local ESP without changing the loader configuration or consuming a selection.
pub async fn read_esp_boot_state<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    explicit: Option<&str>,
    cmdline_override: bool,
) -> Result<EspBootState, Error> {
    read_esp_boot_state_for_source(
        esp,
        BlsEntrySource::Local,
        ESP_VOLUME_ID,
        esp.is_read_only(),
        explicit,
        cmdline_override,
    )
    .await
}

pub(crate) async fn consume_esp_oneshot<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    state: &EspBootState,
) -> vfs::Result<()> {
    if !state.oneshot_used {
        return Ok(());
    }
    if esp.is_read_only() {
        // Never report a one-shot boot entry as consumed without an exclusive durable delete.
        return Err(Errno::EROFS);
    }
    esp_unlink_file(esp, &["loader"], "oneshot").await?;
    if let Err(e) = esp.commit_tx_group().await {
        // The caller owns this Stage 1 ESP handle. Do not retry a failed
        // consumption implicitly when boot cleanup releases it.
        let _ = esp.abort_close().await;
        return Err(e);
    }
    Ok(())
}

async fn read_esp_loader<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
) -> vfs::Result<LoaderConfig> {
    let raw = esp_read_file(esp, &["loader", "loader.conf"]).await?;
    Ok(parse_loader_conf(
        std::str::from_utf8(&raw).map_err(|_| Errno::EINVAL)?,
    ))
}

/// Update `default <entry_id>` inside the independent local ESP's `/loader/loader.conf` durably.
/// Strips a `local:` prefix to canonical bare `<entry_id>` and strictly rejects `cloud:` IDs.
pub async fn write_esp_default<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry_id: &str,
) -> vfs::Result<()> {
    let trimmed = entry_id.trim();
    let bare = if let Some(rest) = trimmed.strip_prefix("local:") {
        rest
    } else if trimmed.contains(':') {
        return Err(Errno::EINVAL);
    } else {
        trimmed
    };
    if bare.is_empty()
        || bare.len() > 128
        || bare.starts_with('.')
        || bare.contains([':', '/', '\\', '\0'])
        || !bare.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'*' | b'?')
        })
    {
        return Err(Errno::EINVAL);
    }
    let mut cfg = read_esp_loader(esp).await?;
    cfg.default = Some(bare.to_string());
    esp_write_file(
        esp,
        &["loader"],
        "loader.conf",
        format_loader_conf(&cfg).as_bytes(),
    )
    .await?;
    esp.commit_tx_group().await?;
    Ok(())
}

/// Save a local BLS entry into `/loader/entries/<id>` on the independent local ESP (optionally
/// setting default). Strictly rejects `BlsEntrySource::Cloud` entries.
pub async fn save_esp_entry<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry: &BlsEntry,
    set_default: bool,
) -> vfs::Result<()> {
    if entry.source.is_cloud() || !valid_bls_entry_id(&entry.id) {
        return Err(Errno::EINVAL);
    }
    entry.effective_qualified_id().map_err(|_| Errno::EINVAL)?;
    esp_write_file(
        esp,
        &["loader", "entries"],
        &entry.id,
        format_bls_entry(entry).as_bytes(),
    )
    .await?;
    if set_default {
        write_esp_default(esp, &entry.id).await?;
    } else {
        esp.commit_tx_group().await?;
    }
    Ok(())
}

/// Read a kernel/UKI descriptor directly from any local or Cloud ESP filesystem.
pub async fn read_esp_kernel_descriptor_fs<F: Filesystem + ?Sized>(
    esp: &F,
    linux_path: &str,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let rel = linux_path
        .strip_prefix("/boot/")
        .or_else(|| linux_path.strip_prefix('/'))
        .unwrap_or(linux_path);
    let parts: Vec<_> = rel.split('/').collect();
    if parts.is_empty() || parts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(Errno::EINVAL);
    }
    validate_kernel(&esp_read_file_fs(esp, &parts).await?)
}

/// Read a kernel descriptor directly from the independent ESP (path relative to `/boot`, e.g. `/boot/vmlinuz-os-wasm` or `/vmlinuz-os-wasm`).
pub async fn read_esp_kernel_descriptor<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    linux_path: &str,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_esp_kernel_descriptor_fs(esp, linux_path).await
}

/// Read and cryptographically verify (`os.kernel.v4` mandatory dual `ML-DSA-87` + `SLH-DSA-SHA2-256s`)
/// a kernel/UKI descriptor and its adjacent `<linux_path>.sig` from the independent ESP.
pub async fn read_verified_esp_kernel_descriptor<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    linux_path: &str,
    trust: &image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_verified_esp_kernel_descriptor_with_binding_fs(esp, linux_path, trust, None).await
}

/// Generic `Filesystem` variant of [`read_verified_esp_kernel_descriptor_with_binding`] used by
/// both local OPFS ESP and strictly read-only Cloud `/boot` ESP verification.
pub async fn read_verified_esp_kernel_descriptor_with_binding_fs<F: Filesystem + ?Sized>(
    esp: &F,
    linux_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_verified_esp_kernel_descriptor_with_binding_mode_fs(esp, linux_path, trust, binding, true)
        .await
}

/// Raw ESP kernel bundle returned by Stage 0 inspection (`read_esp_kernel_bundle_fs`) so browser
/// Stage 0 can cryptographically verify dual-PQC signatures, `security-state` floors, and exact
/// SHA-384 payload digests BEFORE calling `WebAssembly.compile` or instantiating the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EspKernelBundle {
    pub linux_path: String,
    pub descriptor_bytes: Vec<u8>,
    pub sig_bytes: Option<Vec<u8>>,
    pub wasm_location_kind: Option<String>,
    pub wasm_path: Option<String>,
    pub wasm_bytes: Option<Vec<u8>>,
    pub wasm_error: Option<String>,
    pub js_glue_path: Option<String>,
    pub js_glue_bytes: Option<Vec<u8>>,
    pub js_glue_error: Option<String>,
}

/// Non-authoritative Stage 0 display metadata for a BLS entry's kernel descriptor (`stage0_inspect`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage0KernelMeta {
    pub linux: String,
    pub kind: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub wasm_path: Option<String>,
    pub wasm_location_kind: Option<String>,
    pub sha384: Option<String>,
    pub release_seq: Option<u64>,
    pub abi_version: Option<u32>,
    pub is_uki: bool,
    pub has_sig: bool,
    pub valid: bool,
    pub error: Option<String>,
}

fn esp_rel_parts_from_path(path: &str) -> vfs::Result<Vec<&str>> {
    let rel = path
        .strip_prefix("/boot/")
        .or_else(|| path.strip_prefix('/'))
        .unwrap_or(path);
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.is_empty()
        || parts
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains(['\\', '\0']))
    {
        return Err(Errno::EINVAL);
    }
    Ok(parts)
}

/// Read raw kernel descriptor bytes, optional detached `.sig`, and (when `wasm_path` /
/// `js_glue_path` reside on the ESP) their bounded raw bytes WITHOUT executing or trusting them.
pub async fn read_esp_kernel_bundle_fs<F: Filesystem + ?Sized>(
    esp: &F,
    linux_path: &str,
) -> vfs::Result<EspKernelBundle> {
    let parts = esp_rel_parts_from_path(linux_path)?;
    let descriptor_bytes = esp_read_file_fs(esp, &parts).await?;
    let mut sig_parts: Vec<String> = parts.iter().map(|s| (*s).to_string()).collect();
    if let Some(last) = sig_parts.last_mut() {
        last.push_str(".sig");
    }
    let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
    let sig_bytes = match esp_read_file_fs(esp, &sig_refs).await {
        Ok(bytes) => Some(bytes),
        Err(Errno::ENOENT) => None,
        Err(e) => return Err(e),
    };

    let mut wasm_location_kind = None;
    let mut wasm_path = None;
    let mut wasm_bytes = None;
    let mut wasm_error = None;
    let mut js_glue_path = None;
    let mut js_glue_bytes = None;
    let mut js_glue_error = None;

    if let Ok(desc) = parse_kernel_descriptor(&descriptor_bytes) {
        wasm_path = Some(desc.wasm_path.clone());
        match abi::boot::resolve_kernel_wasm_location(&desc.wasm_path) {
            Ok(abi::boot::KernelWasmLocation::BundledRelease) => {
                wasm_location_kind = Some("bundled".to_string());
            }
            Ok(abi::boot::KernelWasmLocation::StagedRelease { .. }) => {
                wasm_location_kind = Some("staged".to_string());
            }
            Ok(abi::boot::KernelWasmLocation::EspPath { rel_parts, .. }) => {
                wasm_location_kind = Some("esp".to_string());
                let refs: Vec<&str> = rel_parts.iter().map(String::as_str).collect();
                match esp_read_file_fs_capped(esp, &refs, abi::boot::MAX_KERNEL_WASM_BYTES).await {
                    Ok(bytes) => wasm_bytes = Some(bytes),
                    Err(e) => wasm_error = Some(format!("{e:?}")),
                }
            }
            Err(msg) => {
                wasm_location_kind = Some("invalid".to_string());
                wasm_error = Some(msg);
            }
        }
        if let Some(ref glue_path) = desc.js_glue_path {
            js_glue_path = Some(glue_path.clone());
            match abi::boot::resolve_kernel_wasm_location(glue_path) {
                Ok(abi::boot::KernelWasmLocation::EspPath { rel_parts, .. }) => {
                    let refs: Vec<&str> = rel_parts.iter().map(String::as_str).collect();
                    match esp_read_file_fs_capped(esp, &refs, abi::boot::MAX_KERNEL_JS_GLUE_BYTES)
                        .await
                    {
                        Ok(bytes) => js_glue_bytes = Some(bytes),
                        Err(e) => js_glue_error = Some(format!("{e:?}")),
                    }
                }
                Ok(_) => {}
                Err(msg) => js_glue_error = Some(msg),
            }
        }
    }

    Ok(EspKernelBundle {
        linux_path: abi::boot::resolve_boot_artifact_path(linux_path),
        descriptor_bytes,
        sig_bytes,
        wasm_location_kind,
        wasm_path,
        wasm_bytes,
        wasm_error,
        js_glue_path,
        js_glue_bytes,
        js_glue_error,
    })
}

/// Inspect a BLS entry's kernel descriptor metadata from `esp` for Stage 0 UI display.
pub async fn inspect_esp_entry_kernel_meta_fs<F: Filesystem + ?Sized>(
    esp: &F,
    entry: &BlsEntry,
) -> Stage0KernelMeta {
    let linux = entry.kernel_path();
    let parts = match esp_rel_parts_from_path(&linux) {
        Ok(p) => p,
        Err(e) => {
            return Stage0KernelMeta {
                linux,
                kind: None,
                name: None,
                version: None,
                wasm_path: None,
                wasm_location_kind: None,
                sha384: None,
                release_seq: None,
                abi_version: None,
                is_uki: false,
                has_sig: false,
                valid: false,
                error: Some(format!("{e:?}")),
            };
        }
    };
    let raw = match esp_read_file_fs(esp, &parts).await {
        Ok(b) => b,
        Err(e) => {
            return Stage0KernelMeta {
                linux,
                kind: None,
                name: None,
                version: None,
                wasm_path: None,
                wasm_location_kind: None,
                sha384: None,
                release_seq: None,
                abi_version: None,
                is_uki: false,
                has_sig: false,
                valid: false,
                error: Some(format!("{e:?}")),
            };
        }
    };
    let mut sig_parts: Vec<String> = parts.iter().map(|s| (*s).to_string()).collect();
    if let Some(last) = sig_parts.last_mut() {
        last.push_str(".sig");
    }
    let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
    let has_sig = esp_read_file_fs(esp, &sig_refs).await.is_ok();
    match parse_kernel_descriptor(&raw) {
        Ok(desc) => {
            let loc_kind = match abi::boot::resolve_kernel_wasm_location(&desc.wasm_path) {
                Ok(abi::boot::KernelWasmLocation::BundledRelease) => Some("bundled".to_string()),
                Ok(abi::boot::KernelWasmLocation::EspPath { .. }) => Some("esp".to_string()),
                Ok(abi::boot::KernelWasmLocation::StagedRelease { .. }) => {
                    Some("staged".to_string())
                }
                Err(_) => Some("invalid".to_string()),
            };
            let valid = desc.is_bootable_kernel() && desc.architecture == "wasm32";
            Stage0KernelMeta {
                linux,
                kind: Some(desc.kind.clone()),
                name: Some(desc.name.clone()),
                version: Some(desc.version.clone()),
                wasm_path: Some(desc.wasm_path.clone()),
                wasm_location_kind: loc_kind,
                sha384: Some(desc.sha384.clone()),
                release_seq: desc.effective_release_seq(),
                abi_version: Some(desc.abi_version),
                is_uki: desc.is_uki(),
                has_sig,
                valid,
                error: if valid {
                    None
                } else {
                    Some("unsupported kernel kind or architecture".to_string())
                },
            }
        }
        Err(msg) => Stage0KernelMeta {
            linux,
            kind: None,
            name: None,
            version: None,
            wasm_path: None,
            wasm_location_kind: None,
            sha384: None,
            release_seq: None,
            abi_version: None,
            is_uki: false,
            has_sig,
            valid: false,
            error: Some(msg),
        },
    }
}

/// Like [`read_verified_esp_kernel_descriptor_with_binding_fs`], scoping exact
/// `kernel_descriptor_sha384` pinning strictly to `is_primary == true` while verifying dual PQC
/// signatures + `wasm_path` payload integrity (`EspPath` / `BundledRelease` / `StagedRelease`)
/// and `initramfs_sha384` binding on all entries (Phase 5 H1 + Track 4A Dynamic Multi-Kernel).
pub async fn read_verified_esp_kernel_descriptor_with_binding_mode_fs<F: Filesystem + ?Sized>(
    esp: &F,
    linux_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
    is_primary: bool,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_verified_esp_kernel_descriptor_with_policy_mode_fs(
        esp,
        linux_path,
        trust,
        binding,
        None,
        is_primary,
    )
    .await
}

async fn read_verified_esp_kernel_descriptor_with_policy_mode_fs<F: Filesystem + ?Sized>(
    esp: &F,
    linux_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
    dispatched_kernel_sha384: Option<&str>,
    is_primary: bool,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let parts = esp_rel_parts_from_path(linux_path)?;
    let raw = esp_read_file_fs(esp, &parts).await?;
    let mut sig_parts: Vec<String> = parts.iter().map(|s| (*s).to_string()).collect();
    if let Some(last) = sig_parts.last_mut() {
        last.push_str(".sig");
    }
    let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
    let sig = esp_read_file_fs(esp, &sig_refs).await.map_err(|e| {
        if e == Errno::ENOENT {
            Errno::EACCES
        } else {
            e
        }
    })?;
    let desc = verify_descriptor(&raw, &sig, trust)?;
    let wasm_loc =
        abi::boot::resolve_kernel_wasm_location(&desc.wasm_path).map_err(|_| Errno::EINVAL)?;
    match wasm_loc {
        abi::boot::KernelWasmLocation::BundledRelease => {
            if let Some(b) = binding {
                let canonical_linux = abi::boot::resolve_boot_artifact_path(linux_path);
                let pin_primary_desc = is_primary
                    && (dispatched_kernel_sha384.is_none()
                        || canonical_linux == BOOT_DEFAULT_KERNEL_PATH);
                if pin_primary_desc {
                    b.verify_descriptor(&raw, &desc)?;
                } else {
                    b.verify_fallback_descriptor(&desc)?;
                }
            }
        }
        abi::boot::KernelWasmLocation::EspPath { rel_parts, .. } => {
            let part_refs: Vec<&str> = rel_parts.iter().map(String::as_str).collect();
            let wasm_bytes =
                esp_read_file_fs_capped(esp, &part_refs, abi::boot::MAX_KERNEL_WASM_BYTES).await?;
            abi::boot::validate_wasm_binary_header(&wasm_bytes).map_err(|_| Errno::ENOEXEC)?;
            #[cfg(all(test, not(target_arch = "wasm32")))]
            validate_wasm_module(&wasm_bytes)?;
            let actual_wasm_sha = image::digest(&wasm_bytes);
            if let (Some(glue_path), Some(expected_glue_sha)) =
                (desc.js_glue_path.as_deref(), desc.js_glue_sha384.as_deref())
            {
                let glue_loc = abi::boot::resolve_kernel_wasm_location(glue_path)
                    .map_err(|_| Errno::EINVAL)?;
                if let abi::boot::KernelWasmLocation::EspPath {
                    rel_parts: gparts, ..
                } = glue_loc
                {
                    let grefs: Vec<&str> = gparts.iter().map(String::as_str).collect();
                    let glue_bytes = esp_read_file_fs_capped(
                        esp,
                        &grefs,
                        abi::boot::MAX_KERNEL_JS_GLUE_BYTES,
                    )
                    .await?;
                    if image::digest(&glue_bytes) != expected_glue_sha {
                        return Err(Errno::EACCES);
                    }
                }
            }
            desc.validate_multi_kernel_payload(
                &actual_wasm_sha,
                binding.map(|b| b.initramfs_sha384.as_str()),
                binding.and_then(|b| b.root_template_sha384.as_deref()),
            )
            .map_err(|_| Errno::EACCES)?;
        }
        abi::boot::KernelWasmLocation::StagedRelease { .. } => {
            let expected_wasm_sha = dispatched_kernel_sha384
                .or_else(|| binding.map(|b| b.client_kernel_sha384.as_str()))
                .unwrap_or(&desc.sha384);
            desc.validate_multi_kernel_payload(
                expected_wasm_sha,
                binding.map(|b| b.initramfs_sha384.as_str()),
                binding.and_then(|b| b.root_template_sha384.as_deref()),
            )
            .map_err(|_| Errno::EACCES)?;
        }
    }
    Ok(desc)
}

/// Read and cryptographically verify (`os.kernel.v4` mandatory dual signature) a kernel/UKI
/// descriptor and its adjacent `<linux_path>.sig` from the independent ESP, enforcing C2/UKI
/// release artifact binding when `binding` is provided.
pub async fn read_verified_esp_kernel_descriptor_with_binding<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    esp: &CowFs<H, P>,
    linux_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_verified_esp_kernel_descriptor_with_binding_fs(esp, linux_path, trust, binding).await
}

/// Read an `os.wasm.initramfs` descriptor from the independent ESP.
pub async fn read_esp_initramfs_descriptor<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    initrd_path: &str,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let rel = initrd_path
        .strip_prefix("/boot/")
        .or_else(|| initrd_path.strip_prefix('/'))
        .unwrap_or(initrd_path);
    let parts: Vec<_> = rel.split('/').collect();
    if parts.is_empty() || parts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(Errno::EINVAL);
    }
    let raw = esp_read_file_fs(esp, &parts).await?;
    validate_initramfs(&raw)
}

/// Generic `Filesystem` variant of [`read_verified_esp_initramfs_descriptor_with_binding`].
pub async fn read_verified_esp_initramfs_descriptor_with_binding_fs<F: Filesystem + ?Sized>(
    esp: &F,
    initrd_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_verified_esp_initramfs_descriptor_with_binding_mode_fs(
        esp,
        initrd_path,
        trust,
        binding,
        true,
    )
    .await
}

/// Like [`read_verified_esp_initramfs_descriptor_with_binding_fs`], scoping exact
/// `initramfs_descriptor_sha384` pinning strictly to `is_primary == true` while still verifying
/// dual PQC signatures + `initramfs_sha384` binding on all fallback entries (Phase 5 H1).
pub async fn read_verified_esp_initramfs_descriptor_with_binding_mode_fs<F: Filesystem + ?Sized>(
    esp: &F,
    initrd_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
    is_primary: bool,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let rel = initrd_path
        .strip_prefix("/boot/")
        .or_else(|| initrd_path.strip_prefix('/'))
        .unwrap_or(initrd_path);
    let parts: Vec<_> = rel.split('/').collect();
    if parts.is_empty() || parts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(Errno::EINVAL);
    }
    let raw = esp_read_file_fs(esp, &parts).await?;
    let mut sig_parts: Vec<String> = parts.iter().map(|s| (*s).to_string()).collect();
    if let Some(last) = sig_parts.last_mut() {
        last.push_str(".sig");
    }
    let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
    let sig = esp_read_file_fs(esp, &sig_refs).await.map_err(|e| {
        if e == Errno::ENOENT {
            Errno::EACCES
        } else {
            e
        }
    })?;
    let desc = verify_initramfs_descriptor(&raw, &sig, trust)?;
    if let Some(b) = binding {
        if is_primary {
            b.verify_initramfs_descriptor(&raw, &desc)?;
        } else {
            b.verify_fallback_initramfs_descriptor(&desc)?;
        }
    }
    Ok(desc)
}

/// Read and cryptographically verify (`os.kernel.v4` mandatory dual signature) an `os.wasm.initramfs`
/// descriptor and its adjacent `<initrd_path>.sig` from the independent ESP.
pub async fn read_verified_esp_initramfs_descriptor_with_binding<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    esp: &CowFs<H, P>,
    initrd_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_verified_esp_initramfs_descriptor_with_binding_fs(esp, initrd_path, trust, binding).await
}

/// Fail-closed Stage 1 ESP kernel/UKI & initramfs verification over any local or Cloud `Filesystem`.
pub async fn verify_esp_boot_kernel_fs<F: Filesystem + ?Sized>(
    esp: &F,
    entry: &BlsEntry,
    policy: &KernelVerificationPolicy<'_>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    verify_esp_boot_kernel_fs_with_primary(esp, entry, policy, true).await
}

/// Like [`verify_esp_boot_kernel_fs`], scoping primary-release descriptor-digest pinning strictly
/// to `is_primary == true` so distinct per-release dual-signed fallback UKIs can verify cleanly
/// against active trust + `client_kernel_sha384`/`initramfs_sha384` (Phase 5 H1).
pub async fn verify_esp_boot_kernel_fs_with_primary<F: Filesystem + ?Sized>(
    esp: &F,
    entry: &BlsEntry,
    policy: &KernelVerificationPolicy<'_>,
    is_primary: bool,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let linux_path = entry.kernel_path();
    if let Some(trust) = policy.trust {
        let desc = read_verified_esp_kernel_descriptor_with_policy_mode_fs(
            esp,
            &linux_path,
            trust,
            policy.binding,
            policy.dispatched_kernel_sha384,
            is_primary,
        )
        .await?;
        let wasm_loc =
            abi::boot::resolve_kernel_wasm_location(&desc.wasm_path).map_err(|_| Errno::EINVAL)?;
        let mut initrd_paths: Vec<String> = entry
            .initrd
            .iter()
            .map(|p| abi::boot::resolve_boot_artifact_path(p))
            .collect();
        if initrd_paths.is_empty()
            && let Some(k_initrd) = desc.initramfs.as_deref()
        {
            initrd_paths.push(abi::boot::resolve_boot_artifact_path(k_initrd));
        }
        if (policy.binding.is_some() || desc.initramfs_sha384.is_some()) && initrd_paths.is_empty() {
            return Err(Errno::EACCES);
        }
        for initrd_path in &initrd_paths {
            let pin_primary_initrd_desc = is_primary
                && matches!(wasm_loc, abi::boot::KernelWasmLocation::BundledRelease)
                && (policy.dispatched_kernel_sha384.is_none()
                    || abi::boot::resolve_boot_artifact_path(initrd_path)
                        == BOOT_DEFAULT_INITRD_PATH);
            let initrd_desc = read_verified_esp_initramfs_descriptor_with_binding_mode_fs(
                esp,
                initrd_path,
                trust,
                policy.binding,
                pin_primary_initrd_desc,
            )
            .await?;
            if let Some(expected_initrd) = desc.initramfs_sha384.as_deref() {
                initrd_desc
                    .validate_initramfs_binding(expected_initrd)
                    .map_err(|_| Errno::EACCES)?;
            }
        }
        Ok(desc)
    } else if policy.allow_unsigned_kernel && policy.binding.is_none() {
        let desc = read_esp_kernel_descriptor_fs(esp, &linux_path).await?;
        if let Ok(abi::boot::KernelWasmLocation::EspPath { rel_parts, .. }) =
            abi::boot::resolve_kernel_wasm_location(&desc.wasm_path)
            && desc.sha384 != abi::boot::EMPTY_SHA384
        {
            let part_refs: Vec<&str> = rel_parts.iter().map(String::as_str).collect();
            let wasm_bytes =
                esp_read_file_fs_capped(esp, &part_refs, abi::boot::MAX_KERNEL_WASM_BYTES).await?;
            abi::boot::validate_wasm_binary_header(&wasm_bytes).map_err(|_| Errno::ENOEXEC)?;
            if image::digest(&wasm_bytes) != desc.sha384 {
                return Err(Errno::EACCES);
            }
        }
        Ok(desc)
    } else {
        Err(Errno::EACCES)
    }
}

/// Fail-closed Stage 1 ESP kernel & initramfs verification shared by `boot_cowfs_root`,
/// `boot_stage1_standalone`, and `TwoStageBoot`.
pub async fn verify_esp_boot_kernel<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry: &BlsEntry,
    policy: &KernelVerificationPolicy<'_>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    verify_esp_boot_kernel_fs(esp, entry, policy).await
}

// The ABI parsers serve inspection callers and skip malformed lines. At boot each
// configured row needs an explicit outcome, including rows the parser cannot decode.
fn parse_boot_table<T>(
    text: &str,
    path: &str,
    parse: fn(&str) -> Vec<T>,
    warnings: &mut Vec<String>,
) -> Result<Vec<T>, Error> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(entry) = parse(line).pop() {
            entries.push(entry);
        } else {
            let options = line.split_whitespace().nth(3).unwrap_or("").split(',');
            if options.clone().any(|opt| opt == "noauto") {
                continue;
            }
            let error = Error::because(Errno::EINVAL, format!("{path} line {}: {line}", index + 1));
            if options.into_iter().any(|opt| opt == "nofail") {
                warnings.push(error.to_string());
            } else {
                return Err(error);
            }
        }
    }
    Ok(entries)
}

/// Sparse range-backed `Read + Seek` view populated asynchronously from a VFS [`FileRef`],
/// allowing `os_luks2::{inspect_from_reader, open_from_reader}` to stream ONLY the LUKS2 headers
/// and keyslot areas without ever buffering the container's encrypted data segment.
struct SparseLuksReader {
    regions: Vec<(u64, Vec<u8>)>,
    pos: u64,
    total_len: u64,
}

impl SparseLuksReader {
    fn new(total_len: u64) -> Self {
        Self {
            regions: Vec::new(),
            pos: 0,
            total_len,
        }
    }

    fn insert(&mut self, start: u64, bytes: Vec<u8>) {
        self.regions.push((start, bytes));
    }

    fn has_coverage(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        self.regions.iter().any(|(r_start, data)| {
            let r_end = r_start.saturating_add(data.len() as u64);
            *r_start <= start && end <= r_end
        })
    }
}

impl Read for SparseLuksReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_len {
            return Ok(0);
        }
        for (start, data) in &self.regions {
            let end = start.saturating_add(data.len() as u64);
            if self.pos >= *start && self.pos < end {
                let off = (self.pos - *start) as usize;
                let avail = data.len() - off;
                let take = avail.min(buf.len());
                buf[..take].copy_from_slice(&data[off..off + take]);
                self.pos = self.pos.saturating_add(take as u64);
                return Ok(take);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "requested LUKS2 region was not buffered",
        ))
    }
}

impl Seek for SparseLuksReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::End(delta) => {
                let base = i128::from(self.total_len);
                let target = base + i128::from(delta);
                if target < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "seek before start of file",
                    ));
                }
                u64::try_from(target).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "seek offset overflow")
                })?
            }
            SeekFrom::Current(delta) => {
                let base = i128::from(self.pos);
                let target = base + i128::from(delta);
                if target < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "seek before start of file",
                    ));
                }
                u64::try_from(target).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "seek offset overflow")
                })?
            }
        };
        self.pos = next;
        Ok(next)
    }
}

const MAX_STREAMED_KEYSLOT_BYTES: usize = 16 * 1024 * 1024;
const MAX_BOOT_UNLOCK_MEMORY_BYTES: usize = 96 * 1024 * 1024;
const MAX_CUMULATIVE_BOOT_KDF_KIB: u64 = 256 * 1024;

async fn read_file_range_exact(file: &FileRef, offset: u64, len: usize) -> vfs::Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut got = 0usize;
    while got < len {
        let n = file.read_at(&mut out[got..], offset + got as u64).await?;
        if n == 0 {
            return Err(Errno::EIO);
        }
        got += n;
    }
    Ok(out)
}

async fn read_file_range_exact_zeroizing(
    file: &FileRef,
    offset: u64,
    len: usize,
) -> vfs::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0u8; len]);
    let mut got = 0usize;
    while got < len {
        let n = file.read_at(&mut out[got..], offset + got as u64).await?;
        if n == 0 {
            return Err(Errno::EIO);
        }
        got += n;
    }
    Ok(out)
}

fn streamed_keyslot_read_len(key_size: usize, af_stripes: u32, area_size: u64) -> vfs::Result<(usize, usize)> {
    let af_len = os_luks2::af::af_split_len(key_size, af_stripes).map_err(|_| Errno::EINVAL)?;
    let sector = os_luks2::cipher::KEYSLOT_SECTOR_SIZE as u64;
    let read_len = (af_len as u64)
        .checked_add(sector - 1)
        .map(|v| (v / sector) * sector)
        .ok_or(Errno::EINVAL)?;
    if read_len > area_size {
        return Err(Errno::EINVAL);
    }
    let read_len_usize = usize::try_from(read_len).map_err(|_| Errno::EFBIG)?;
    if read_len_usize > MAX_STREAMED_KEYSLOT_BYTES {
        return Err(Errno::EFBIG);
    }
    Ok((af_len, read_len_usize))
}

pub(crate) async fn stream_open_luks2(
    file: &FileRef,
    file_size: u64,
    passphrase: &[u8],
) -> vfs::Result<os_luks2::UnlockedVolume> {
    if file_size < LUKS2_BIN_HDR_LEN as u64 {
        return Err(Errno::EINVAL);
    }
    let mut reader = SparseLuksReader::new(file_size);
    let primary_4k = read_file_range_exact(file, 0, LUKS2_BIN_HDR_LEN).await?;

    let mut primary_hdr_size: Option<u64> = None;
    if primary_4k[..6] == LUKS2_MAGIC_PRIMARY {
        let sz = u64::from_be_bytes(primary_4k[8..16].try_into().map_err(|_| Errno::EINVAL)?);
        if VALID_HDR_SIZES.contains(&sz) && sz.checked_mul(2).is_some_and(|both| both <= file_size) {
            primary_hdr_size = Some(sz);
            let both = read_file_range_exact(file, 0, (sz * 2) as usize).await?;
            reader.insert(0, both);
        }
    }

    let map_luks_err = |e: os_luks2::Luks2Error| match e {
        os_luks2::Luks2Error::Unsupported(_) => Errno::EOPNOTSUPP,
        os_luks2::Luks2Error::KdfLimitExceeded(_) => Errno::EFBIG,
        os_luks2::Luks2Error::WrongPassphrase => Errno::EACCES,
        _ => Errno::EINVAL,
    };

    let mut info = match primary_hdr_size {
        Some(_) => match os_luks2::inspect_from_reader(&mut reader) {
            Ok(info) => info,
            Err(_) => {
                for &sec_off in &VALID_HDR_SIZES {
                    if sec_off.saturating_add(LUKS2_BIN_HDR_LEN as u64) > file_size {
                        break;
                    }
                    if reader.has_coverage(sec_off, sec_off) {
                        continue;
                    }
                    let sec_4k = read_file_range_exact(file, sec_off, LUKS2_BIN_HDR_LEN).await?;
                    if sec_4k[..6] == LUKS2_MAGIC_SECONDARY {
                        let sec_sz = u64::from_be_bytes(
                            sec_4k[8..16].try_into().map_err(|_| Errno::EINVAL)?,
                        );
                        if sec_sz == sec_off
                            && sec_off
                                .checked_add(sec_sz)
                                .is_some_and(|end| end <= file_size)
                        {
                            let sec_full =
                                read_file_range_exact(file, sec_off, sec_sz as usize).await?;
                            reader.insert(sec_off, sec_full);
                            break;
                        }
                    }
                }
                os_luks2::inspect_from_reader(&mut reader).map_err(map_luks_err)?
            }
        },
        None => {
            reader.insert(0, primary_4k);
            // Probe standard LUKS2 secondary header offsets for corrupt-primary recovery.
            for &sec_off in &VALID_HDR_SIZES {
                if sec_off.saturating_add(LUKS2_BIN_HDR_LEN as u64) > file_size {
                    break;
                }
                let sec_4k = read_file_range_exact(file, sec_off, LUKS2_BIN_HDR_LEN).await?;
                if sec_4k[..6] == LUKS2_MAGIC_SECONDARY {
                    let sec_sz =
                        u64::from_be_bytes(sec_4k[8..16].try_into().map_err(|_| Errno::EINVAL)?);
                    if sec_sz == sec_off
                        && sec_off
                            .checked_add(sec_sz)
                            .is_some_and(|end| end <= file_size)
                    {
                        let sec_full =
                            read_file_range_exact(file, sec_off, sec_sz as usize).await?;
                        reader.insert(sec_off, sec_full);
                        break;
                    }
                }
            }
            os_luks2::inspect_from_reader(&mut reader).map_err(map_luks_err)?
        }
    };

    // Enforce LUKS2 feature/header support BEFORE running any KDF (`BOOT-R3-P2-01`):
    // rejects `dm-integrity`, multi-segment containers, mandatory requirements, and unsupported
    // segment ciphers/sector sizes immediately with `Errno::EOPNOTSUPP`.
    let loaded = os_luks2::header::load_headers(&mut reader).map_err(map_luks_err)?;
    os_luks2::header::validate_header_support(&loaded.active.binary, &loaded.active.metadata)
        .map_err(map_luks_err)?;
    drop(loaded);

    let header_bytes: usize = reader.regions.iter().map(|(_, b)| b.len()).sum();
    drop(reader);

    // Order candidate `luks2` keyslots by LUKS2 priority (`Prefer` -> `Normal`/default, skipping
    // `Ignore`) and stream ONLY one candidate's padded AF payload at a time (`BOOT-R2-P2-02`).
    if info.metadata.segments.len() != 1 {
        return Err(Errno::EOPNOTSUPP);
    }
    let primary_segment_id = info
        .metadata
        .segments
        .keys()
        .next()
        .cloned()
        .ok_or(Errno::EINVAL)?;
    let mut candidate_ids: Vec<(u8, u64, String)> = Vec::new();
    for (id, ks) in &info.metadata.keyslots {
        if ks.slot_type != "luks2" {
            continue;
        }
        let prio_rank = match ks.priority {
            Some(os_luks2::header::KeyslotPriority::Prefer) => 0u8,
            Some(os_luks2::header::KeyslotPriority::Normal) | None => 1u8,
            Some(os_luks2::header::KeyslotPriority::Ignore) => continue,
        };
        let numeric_id = id.parse::<u64>().unwrap_or(u64::MAX);
        candidate_ids.push((prio_rank, numeric_id, id.clone()));
    }
    candidate_ids.sort();

    let limits = KdfLimits::default();
    let mut cumulative_kdf_kib = 0u64;
    let mut saw_unsupported = false;
    let mut tried_supported = false;

    for (_, _, slot_id) in candidate_ids {
        let Some(ks) = info.metadata.keyslots.get(&slot_id) else {
            continue;
        };
        let Some(digest) = info.metadata.digests.values().find(|d| {
            d.keyslots.iter().any(|k| k == &slot_id)
                && d.segments.iter().any(|s| s == &primary_segment_id)
        }) else {
            continue;
        };
        if digest.digest_type != "pbkdf2" || digest.hash != "sha512" {
            saw_unsupported = true;
            continue;
        }
        // Skip individually unsupported keyslots instead of aborting so later supported slots
        // (e.g. slot 1 after an unsupported slot 0) still unlock cleanly (`BOOT-R3-P2-01`).
        match os_luks2::header::validate_keyslot_support(&slot_id, ks) {
            Ok(()) => {}
            Err(os_luks2::Luks2Error::Unsupported(_)) => {
                saw_unsupported = true;
                continue;
            }
            Err(e) => return Err(map_luks_err(e)),
        }
        let Some(kdf) = ks.kdf.as_ref() else {
            return Err(Errno::EINVAL);
        };
        let Some(af) = ks.af.as_ref() else {
            return Err(Errno::EINVAL);
        };
        let Some(area_enc) = ks.area.encryption.as_deref() else {
            return Err(Errno::EINVAL);
        };
        let Some(area_key_size) = ks.area.key_size else {
            return Err(Errno::EINVAL);
        };

        let kdf_salt = kdf.decode_salt().map_err(|_| Errno::EINVAL)?;
        if kdf_salt.len() < 8 || kdf_salt.len() > 1024 {
            return Err(Errno::EINVAL);
        }
        let digest_salt = digest.decode_salt().map_err(|_| Errno::EINVAL)?;
        if digest_salt.is_empty() || digest_salt.len() > 1024 {
            return Err(Errno::EINVAL);
        }
        let expected_digest = digest.decode_digest().map_err(|_| Errno::EINVAL)?;
        if !(20..=64).contains(&expected_digest.len()) {
            return Err(Errno::EINVAL);
        }
        let af_hash = match os_luks2::af::AfHash::parse(&af.hash) {
            Ok(h) => h,
            Err(os_luks2::Luks2Error::Unsupported(_)) => {
                saw_unsupported = true;
                continue;
            }
            Err(e) => return Err(map_luks_err(e)),
        };

        let kdf_params = kdf.params();
        match limits.validate(&kdf_params) {
            Ok(()) => {}
            Err(os_luks2::Luks2Error::Unsupported(_)) => {
                saw_unsupported = true;
                continue;
            }
            Err(_) => continue,
        }
        if limits
            .validate_pbkdf2_iterations(digest.iterations, "digest PBKDF2")
            .is_err()
        {
            continue;
        }
        let (af_len, read_len) = streamed_keyslot_read_len(ks.key_size, af.stripes, ks.area.size)?;
        let slot_kdf_kib = match &kdf_params {
            os_luks2::kdf::KdfParams::Argon2id { memory_kib, .. }
            | os_luks2::kdf::KdfParams::Argon2i { memory_kib, .. } => u64::from(*memory_kib),
            os_luks2::kdf::KdfParams::Pbkdf2 { .. } => 0,
        };
        let slot_kdf_bytes = usize::try_from(slot_kdf_kib.saturating_mul(1024))
            .map_err(|_| Errno::EFBIG)?;
        if header_bytes
            .saturating_add(read_len)
            .saturating_add(slot_kdf_bytes)
            > MAX_BOOT_UNLOCK_MEMORY_BYTES
        {
            return Err(Errno::EFBIG);
        }
        cumulative_kdf_kib = cumulative_kdf_kib.saturating_add(slot_kdf_kib);
        if cumulative_kdf_kib > MAX_CUMULATIVE_BOOT_KDF_KIB {
            return Err(Errno::EFBIG);
        }

        tried_supported = true;
        let area_key =
            os_luks2::kdf::derive_key(passphrase, &kdf_salt, &kdf_params, area_key_size, &limits)
                .map_err(|_| Errno::EACCES)?;

        let mut area_buf = read_file_range_exact_zeroizing(file, ks.area.offset, read_len).await?;
        let area_cipher =
            os_luks2::cipher::XtsCipher::new(area_enc, &area_key).map_err(|_| Errno::EINVAL)?;
        area_cipher
            .decrypt_area(
                0,
                0,
                os_luks2::cipher::KEYSLOT_SECTOR_SIZE,
                &mut area_buf,
            )
            .map_err(|_| Errno::EIO)?;
        drop(area_cipher);
        drop(area_key);

        let mut candidate_key =
            os_luks2::af::af_merge(&area_buf[..af_len], ks.key_size, af.stripes, af_hash)
                .map_err(|_| Errno::EINVAL)?;
        // Drop and zeroize this slot's encrypted AF buffer before proceeding!
        drop(area_buf);

        let matched = os_luks2::kdf::verify_pbkdf2_digest(
            &candidate_key,
            &digest_salt,
            &digest.hash,
            digest.iterations,
            &expected_digest,
            &limits,
        )
        .map_err(|_| Errno::EACCES)?;
        if matched {
            let volume_key = os_luks2::VolumeKey::from_bytes(std::mem::take(&mut *candidate_key))
                .map_err(|_| Errno::EINVAL)?;
            let _ = os_luks2::cipher::XtsCipher::new(&info.cipher, volume_key.as_bytes())
                .map_err(|_| Errno::EINVAL)?;
            // Update activation metadata from the ACTUAL unlocked keyslot (`BOOT-R3-P2-01`).
            info.key_bits = (ks.key_size as u32).saturating_mul(8);
            info.kdf = kdf_params.type_name().to_string();
            return Ok(os_luks2::UnlockedVolume {
                info,
                volume_key,
                keyslot_id: slot_id,
            });
        }
    }

    if !tried_supported && saw_unsupported {
        return Err(Errno::EOPNOTSUPP);
    }
    Err(Errno::EACCES)
}

pub(crate) async fn unwind_dm_mappers(dm_reg: &DmCryptRegistry, names: &[String]) {
    let root_cred = Cred::root();
    for name in names.iter().rev() {
        let _ = dm_reg.remove_mapping(&root_cred, name).await;
    }
}

// The status file describes the live registry. Each unlock pass separately tracks only
// the devices it created so rollback cannot remove a mapping owned by an earlier pass.
async fn publish_mapping_status(vfs: &Vfs, dm_reg: &DmCryptRegistry) -> Result<(), Error> {
    let active: BTreeMap<_, _> = dm_reg
        .list_devices()
        .into_iter()
        .map(|status| (status.name.clone(), status))
        .collect();
    if !active.is_empty() {
        ensure_dir(vfs, "/run/crypttab", 0o755).await?;
        write_file(
            vfs,
            CRYPTTAB_STATUS_PATH,
            &serde_json::to_vec_pretty(&active).map_err(|_| Errno::EIO)?,
            0o444,
        )
        .await?;
    }
    Ok(())
}

type DmRootStore = cowfs::BlockStore<cowfs::DmCryptBlockBacking>;

/// Keep the decrypted device pinned for the entire lifetime of the verified writer,
/// including sibling subvolume mounts and any retry after a failed clean shutdown.
pub(crate) struct DmBootRoot {
    pub(crate) name: String,
    pub(crate) fs: Rc<CowFs<DmRootStore, DmRootStore>>,
    _dirty: Option<crate::cowfs_bridge::DirtyFlushGuard>,
    _guard: vfs::dmcrypt::DmMountGuard,
}

pub(crate) async fn open_stage1_dm_root(
    dm_reg: &DmCryptRegistry,
    policy: &LockedBootPolicy,
    requested_uuid: Option<&str>,
    pin: Option<cowtree::CasDigest>,
    clock: cowfs::CowFsClock,
) -> Result<(DmBootRoot, Option<cowfs::FsckReport>), Error> {
    use crate::cowfs_bridge::{
        AmutableRootLayoutError, bind_dirty_flush_timer, open_for_boot_stores_detailed_pinned,
        verify_amutable_root_layout,
    };
    let abi::boot::RootTarget::CowfsLocal {
        volume_uuid,
        subvol,
        ..
    } = &policy.root_target
    else {
        return Err(Errno::EINVAL.into());
    };
    let expected = volume_uuid.as_deref().or(requested_uuid);
    let mut selected = None;
    // Match the inner CowFS UUID, never the LUKS UUID, partition number or mapper order.
    // Do not provision an empty volume or fall back to a same-named JS store on failure.
    for (_, name) in abi::boot::parse_rd_luks_from_cmdline(&policy.effective_cmdline) {
        let (device, guard) = dm_reg.acquire_mount(&name, false)?;
        // Probe both superblock slots so a torn first slot can be recovered by BlockStore.
        if device.data_size() < cowfs::block_store::BLOCK_STORE_MIN_BYTES {
            continue;
        }
        let mut header = [0; 8192];
        if device.read_at(0, &mut header).await? != header.len() {
            return Err(Errno::EIO.into());
        }
        if cowfs::probe_header_bytes(&name, &header, None)
            .fstype
            .as_deref()
            != Some("cowfs")
        {
            continue;
        }
        let store =
            Rc::new(cowfs::open_block_store(Rc::new(cowfs::DmCryptBlockBacking(device))).await?);
        if expected.is_some_and(|id| store.volume_id().0 != id) {
            continue;
        }
        if selected.is_some() {
            return Err(Error::because(
                Errno::EINVAL,
                "ambiguous encrypted root volume",
            ));
        }
        if !policy.volatile_mode && dm_reg.status(&name)?.read_only {
            return Err(Errno::EROFS.into());
        }
        selected = Some((name, guard, store));
    }
    let (name, guard, store) = selected.ok_or_else(|| {
        Error::because(
            Errno::ENODEV,
            "no unlocked mapper matches the requested CowFS root",
        )
    })?;
    let cfg = CowFsConfig::local_browser(clock)
        .with_arena(cowtree::ArenaConfig::fixed_32mib())
        .with_subvol(subvol);
    let (cfg, binder) = bind_dirty_flush_timer::<DmRootStore, DmRootStore>(cfg);
    let opened =
        open_for_boot_stores_detailed_pinned::<_, _, crate::release_v2::VerifiedAssetBlobStore>(
            Rc::clone(&store),
            Rc::clone(&store),
            Some(store.volume_id().0),
            WriterMode::Exclusive,
            policy.volatile_mode,
            false,
            None,
            None,
            cfg,
            pin,
            || Err(Errno::EPERM),
        )
        .await
        .map_err(|e| Error::because(e.errno(), format!("verify /dev/mapper/{name} root")))?;
    if let Err(err) = verify_amutable_root_layout(&opened.fs).await {
        opened.fs.close_clean().await?;
        return Err(match err {
            AmutableRootLayoutError::LegacyLayout(_) => Error::because(
                Errno::EPROTONOSUPPORT,
                "invalid encrypted root layout or /etc digest",
            ),
            AmutableRootLayoutError::IoError { errno, detail } => Error::because(errno, detail),
        });
    }
    let dirty = (!policy.volatile_mode).then(|| binder.attach(&opened.fs));
    Ok((
        DmBootRoot {
            name,
            fs: opened.fs,
            _dirty: dirty,
            _guard: guard,
        },
        opened.fsck_report,
    ))
}

/// Unlock all non-`noauto` `/etc/crypttab` LUKS2 devices under `prefix`, invoking `prompter` for
/// interactive (`key_file: None`, i.e. `none` / `-`) entries up to `opts.tries.clamp(1, 16)`
/// attempts on `Errno::EACCES`. Immediately zeroizes and drops each passphrase/keyfile buffer
/// right after `stream_open_luks2`. Honors `nofail` on cancellation or retry exhaustion.
pub async fn unlock_crypttab_at_prefix_with_prompter<F, Fut>(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
    qualified_entry_id: &str,
    mut prompter: F,
) -> Result<(Vec<String>, Vec<String>), Error>
where
    F: FnMut(CrypttabPromptRequest) -> Fut,
    Fut: Future<Output = Option<Zeroizing<Vec<u8>>>>,
{
    let text = read_optional_text(vfs, &join_prefix(prefix, CRYPTTAB_PATH))
        .await?
        .unwrap_or_default();
    let mut unlocked_names: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    let entries = parse_boot_table(&text, CRYPTTAB_PATH, parse_crypttab, &mut warnings)?;
    for entry in entries {
        let opts = entry.parsed_options();
        if opts.noauto {
            continue;
        }
        // If Stage 1 `rd.luks.name=` already unlocked this mapper (e.g. `cryptroot`), preserve
        // its active status and skip re-prompting / failing with `EEXIST`.
        if let Ok(existing) = dm_reg.status(&entry.name) {
            let matches = if let Some(uuid) = entry.device.strip_prefix("UUID=") {
                existing.uuid.eq_ignore_ascii_case(uuid)
            } else if let Some(label) = entry.device.strip_prefix("LABEL=") {
                existing.label == label
            } else {
                existing.backing_path == entry.device
            };
            if !matches || (opts.readonly && !existing.read_only) {
                let err = boot_error(&entry.name, Errno::EINVAL);
                if opts.nofail {
                    warnings.push(err.to_string());
                    continue;
                }
                unwind_dm_mappers(dm_reg, &unlocked_names).await;
                return Err(err);
            }
            continue;
        }
        let open_flags = if opts.readonly {
            abi::O_RDONLY
        } else {
            abi::O_RDWR
        };
        // `/dev/*` backing devices live in Stage 1 `devtmpfs` at `/dev/...` pre-pivot
        // (never under `/sysroot/dev/...`, `BOOT-R3-P1-02`).
        let backing_path = if entry.device.starts_with("/dev/") {
            entry.device.clone()
        } else {
            join_prefix(prefix, &entry.device)
        };
        let result: vfs::Result<CryptMappingStatus> = async {
            let backing_fd = vfs
                .openat(
                    INIT_PID,
                    StartAnchor::Root,
                    &backing_path,
                    open_flags,
                    0,
                )
                .await?;
            let backing_file = {
                let fds = vfs.process_fds(INIT_PID)?;
                fds.borrow().get(backing_fd)?
            };
            let _ = vfs.close(INIT_PID, backing_fd).await;
            let file_size = match backing_file.metadata().await {
                Ok(m) => m.size,
                Err(e) => {
                    let _ = backing_file.close().await;
                    return Err(e);
                }
            };

            let unlocked = if let Some(ref key) = entry.key_file {
                let key_bytes = match read_secret_file_capped(
                    vfs,
                    &join_prefix(prefix, key),
                    abi::boot::LUKS2_MAX_KEYFILE_BYTES,
                )
                .await
                {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = backing_file.close().await;
                        return Err(e);
                    }
                };
                let open_res = stream_open_luks2(&backing_file, file_size, &key_bytes).await;
                drop(key_bytes);
                match open_res {
                    Ok(u) => u,
                    Err(e) => {
                        let _ = backing_file.close().await;
                        return Err(e);
                    }
                }
            } else {
                let max_tries = opts.tries.clamp(1, MAX_CRYPTTAB_TRIES);
                let mut last_error: Option<String> = None;
                let mut unlocked_opt = None;
                for attempt in 1..=max_tries {
                    let req = CrypttabPromptRequest {
                        qualified_entry_id: qualified_entry_id.to_string(),
                        mapper_name: entry.name.clone(),
                        device: entry.device.clone(),
                        attempt,
                        max_tries,
                        readonly: opts.readonly,
                        error: last_error.take(),
                    };
                    let Some(passphrase) = prompter(req).await else {
                        let _ = backing_file.close().await;
                        return Err(Errno::EACCES);
                    };
                    let open_res = stream_open_luks2(&backing_file, file_size, &passphrase).await;
                    drop(passphrase);
                    match open_res {
                        Ok(u) => {
                            unlocked_opt = Some(u);
                            break;
                        }
                        Err(Errno::EACCES) if attempt < max_tries => {
                            last_error = Some(format!(
                                "Incorrect passphrase (attempt {attempt}/{max_tries})."
                            ));
                        }
                        Err(e) => {
                            let _ = backing_file.close().await;
                            return Err(e);
                        }
                    }
                }
                match unlocked_opt {
                    Some(u) => u,
                    None => {
                        let _ = backing_file.close().await;
                        return Err(Errno::EACCES);
                    }
                }
            };

            let status = match dm_reg
                .create_mapping_from_unlocked(
                    &Cred::root(),
                    backing_file.clone(),
                    entry.name.clone(),
                    entry.device.clone(),
                    unlocked,
                    opts.readonly,
                )
                .await
            {
                Ok(st) => st,
                Err(e) => {
                    let _ = backing_file.close().await;
                    return Err(e);
                }
            };
            Ok(status)
        }
        .await;
        match result {
            Ok(_) => unlocked_names.push(entry.name),
            Err(e) if opts.nofail => warnings.push(boot_error(&entry.name, e).to_string()),
            Err(e) => {
                unwind_dm_mappers(dm_reg, &unlocked_names).await;
                return Err(boot_error(&entry.name, e));
            }
        }
    }
    if let Err(e) = publish_mapping_status(vfs, dm_reg).await {
        unwind_dm_mappers(dm_reg, &unlocked_names).await;
        return Err(e);
    }
    Ok((warnings, unlocked_names))
}

/// Unlock Stage 1 `rd.luks.name=<UUID|PARTUUID>=<mapper>` devices from the verified kernel command
/// line strictly AFTER [`LockedBootPolicy`] has been published to `/run/os/boot-policy.json`.
///
/// Resolves each requested identifier across attached virtual block devices & GPT partitions
/// (`/dev/vdN`, `/dev/vdNpM`) by matching LUKS2 header UUID, GPT `PARTUUID`, or volume UUID,
/// unlocks via optional ESP `/boot/cryptsetup-keys.d/<mapper>.key` or `prompter`, registers
/// `/dev/mapper/<mapper>`, and publishes `/run/crypttab/status.json` (`0444`). Unwinds any
/// partially created mappings on failure.
pub async fn unlock_stage1_rd_luks_with_prompter<F, Fut>(
    vfs: &Vfs,
    vblk: &vfs::vblk::VblkRegistry,
    dm_reg: &DmCryptRegistry,
    esp_fs: Option<&dyn Filesystem>,
    locked_policy: &LockedBootPolicy,
    mut prompter: F,
) -> Result<Vec<String>, Error>
where
    F: FnMut(CrypttabPromptRequest) -> Fut,
    Fut: Future<Output = Option<Zeroizing<Vec<u8>>>>,
{
    let rd_luks_entries = abi::boot::parse_rd_luks_from_cmdline(&locked_policy.effective_cmdline);
    if rd_luks_entries.is_empty() {
        return Ok(Vec::new());
    }
    // Fail closed if `/run/os/boot-policy.json` was not locked BEFORE any LUKS unlock/prompt!
    match vfs
        .statat(INIT_PID, StartAnchor::Root, BOOT_POLICY_PATH, false)
        .await
    {
        Ok(st) if st.kind() == S_IFREG => {}
        _ => {
            return Err(Error::because(
                Errno::EPERM,
                format!("{BOOT_POLICY_PATH} must be locked before rd.luks unlock"),
            ));
        }
    }

    let read_only = locked_policy.volatile_mode;
    let open_flags = if read_only {
        abi::O_RDONLY
    } else {
        abi::O_RDWR
    };
    let mut unlocked_names: Vec<String> = Vec::new();
    let root_cred = Cred::root();

    for (raw_dev, mapper_name) in rd_luks_entries {
        let wanted = raw_dev
            .strip_prefix("UUID=")
            .or_else(|| raw_dev.strip_prefix("PARTUUID="))
            .unwrap_or(&raw_dev)
            .to_ascii_lowercase();

        let matched_dev_path: Option<String> = if raw_dev.starts_with("/dev/") {
            Some(raw_dev.clone())
        } else {
            let mut found = None;
            for (name, dev) in vblk.list_devices() {
                if let Ok(probe) = dev.blk_probe(&name).await {
                    let is_match = probe
                        .luks_uuid
                        .as_deref()
                        .is_some_and(|u| u.eq_ignore_ascii_case(&wanted))
                        || probe
                            .partuuid
                            .as_deref()
                            .is_some_and(|u| u.eq_ignore_ascii_case(&wanted))
                        || probe
                            .uuid
                            .as_deref()
                            .is_some_and(|u| u.eq_ignore_ascii_case(&wanted));
                    if is_match {
                        found = Some(format!("/dev/{name}"));
                        break;
                    }
                }
            }
            found
        };

        let Some(dev_path) = matched_dev_path else {
            unwind_dm_mappers(dm_reg, &unlocked_names).await;
            return Err(Error::because(
                Errno::ENOENT,
                format!("rd.luks.name={raw_dev}={mapper_name}: no matching LUKS2 block device"),
            ));
        };

        if let Ok(existing) = dm_reg.status(&mapper_name) {
            if existing.backing_path != dev_path || (read_only && !existing.read_only) {
                unwind_dm_mappers(dm_reg, &unlocked_names).await;
                return Err(boot_error(&mapper_name, Errno::EINVAL));
            }
            continue;
        }

        let unlock_res: vfs::Result<CryptMappingStatus> = async {
            let backing_fd = vfs
                .openat(INIT_PID, StartAnchor::Root, &dev_path, open_flags, 0)
                .await?;
            let backing_file = {
                let fds = vfs.process_fds(INIT_PID)?;
                fds.borrow().get(backing_fd)?
            };
            let _ = vfs.close(INIT_PID, backing_fd).await;
            let file_size = match backing_file.metadata().await {
                Ok(m) => m.size,
                Err(e) => {
                    let _ = backing_file.close().await;
                    return Err(e);
                }
            };

            // Optional ESP keyfile `/boot/cryptsetup-keys.d/<mapper>.key` takes precedence before
            // interactive prompting, bounded to `LUKS2_MAX_KEYFILE_BYTES`.
            let esp_key = if let Some(esp) = esp_fs {
                let rel = format!("cryptsetup-keys.d/{mapper_name}.key");
                let mut cur = esp.root();
                let mut resolved_handle = None;
                let parts: Vec<&str> = rel.split('/').collect();
                for (idx, seg) in parts.iter().enumerate() {
                    match esp.lookup(&root_cred, &cur, seg).await {
                        Ok(ent) => {
                            if idx + 1 == parts.len() {
                                if ent.metadata.file_type == FileType::File
                                    && ent.metadata.size <= abi::boot::LUKS2_MAX_KEYFILE_BYTES as u64
                                {
                                    resolved_handle = Some((ent.handle, ent.metadata.size as usize));
                                }
                            } else if ent.metadata.file_type == FileType::Dir {
                                cur = ent.handle;
                            } else {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if let Some((h, sz)) = resolved_handle {
                    let mut opts = OpenOptions::new();
                    opts.read(true);
                    if let Ok(open) = esp.open(&root_cred, &h, &opts).await {
                        let mut buf = Zeroizing::new(vec![0u8; sz]);
                        let mut off = 0usize;
                        let mut ok = true;
                        while off < sz {
                            match esp.read_at(&open, &mut buf[off..], off as u64).await {
                                Ok(0) => break,
                                Ok(n) => off += n,
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        let _ = esp.release(&open).await;
                        buf.truncate(off);
                        if ok && !buf.is_empty() {
                            Some(buf)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let unlocked = if let Some(key_bytes) = esp_key {
                let open_res = stream_open_luks2(&backing_file, file_size, &key_bytes).await;
                drop(key_bytes);
                match open_res {
                    Ok(u) => u,
                    Err(e) => {
                        let _ = backing_file.close().await;
                        return Err(e);
                    }
                }
            } else {
                let max_tries = 3u32;
                let mut last_error: Option<String> = None;
                let mut unlocked_opt = None;
                for attempt in 1..=max_tries {
                    let req = CrypttabPromptRequest {
                        qualified_entry_id: locked_policy.qualified_id.clone(),
                        mapper_name: mapper_name.clone(),
                        device: dev_path.clone(),
                        attempt,
                        max_tries,
                        readonly: read_only,
                        error: last_error.take(),
                    };
                    let Some(passphrase) = prompter(req).await else {
                        let _ = backing_file.close().await;
                        return Err(Errno::EACCES);
                    };
                    let open_res = stream_open_luks2(&backing_file, file_size, &passphrase).await;
                    drop(passphrase);
                    match open_res {
                        Ok(u) => {
                            unlocked_opt = Some(u);
                            break;
                        }
                        Err(Errno::EACCES) if attempt < max_tries => {
                            last_error = Some(format!(
                                "Incorrect passphrase (attempt {attempt}/{max_tries})."
                            ));
                        }
                        Err(e) => {
                            let _ = backing_file.close().await;
                            return Err(e);
                        }
                    }
                }
                match unlocked_opt {
                    Some(u) => u,
                    None => {
                        let _ = backing_file.close().await;
                        return Err(Errno::EACCES);
                    }
                }
            };

            match dm_reg
                .create_mapping_from_unlocked(
                    &root_cred,
                    backing_file.clone(),
                    mapper_name.clone(),
                    dev_path.clone(),
                    unlocked,
                    read_only,
                )
                .await
            {
                Ok(st) => Ok(st),
                Err(e) => {
                    let _ = backing_file.close().await;
                    Err(e)
                }
            }
        }
        .await;

        match unlock_res {
            Ok(_) => unlocked_names.push(mapper_name),
            Err(e) => {
                unwind_dm_mappers(dm_reg, &unlocked_names).await;
                return Err(boot_error(&mapper_name, e));
            }
        }
    }

    if let Err(e) = publish_mapping_status(vfs, dm_reg).await {
        unwind_dm_mappers(dm_reg, &unlocked_names).await;
        return Err(e);
    }
    Ok(unlocked_names)
}

#[cfg(test)]
async fn unlock_crypttab_at_prefix(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
) -> Result<(Vec<String>, Vec<String>), Error> {
    unlock_crypttab_at_prefix_with_prompter(
        vfs,
        dm_reg,
        prefix,
        "local:os-local.conf",
        browser_crypttab_prompter,
    )
    .await
}

fn normalize_fstab_target(raw: &str) -> vfs::Result<String> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
    {
        return Err(Errno::EINVAL);
    }
    // H8 (#134): Collapse duplicate and trailing `/` segments identically to VFS path walking
    // (`crates/vfs/src/walk.rs`) so targets like `//usr`, `/usr//`, or `///boot` cannot bypass
    // `LOCKED_SYSTEM_PATHS`.
    let mut segs = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." || seg == "." {
            return Err(Errno::EPERM);
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segs.join("/")))
    }
}

fn is_opt_private_carrier(norm_target: &str) -> bool {
    norm_target == "/opt/private" || norm_target.starts_with("/opt/private/")
}

fn is_locked_system_path(norm_target: &str) -> bool {
    if is_opt_private_carrier(norm_target) {
        return false;
    }
    LOCKED_SYSTEM_PATHS.iter().any(|&p| {
        norm_target == p || (p != "/" && norm_target.starts_with(&format!("{p}/")))
    })
}

fn is_canonical_default_system_fstab_entry(
    norm_target: &str,
    entry: &abi::boot::FstabEntry,
    opts: &abi::boot::FstabOptions,
) -> bool {
    let is_bind = (opts.mount_flags & abi::mount_flags::MS_BIND) != 0;
    let is_remount = (opts.mount_flags & abi::mount_flags::MS_REMOUNT) != 0;
    if is_bind || is_remount {
        return false;
    }
    match norm_target {
        "/" => matches!(entry.vfstype.as_str(), "cowfs" | "cloudfs" | "tmpfs"),
        "/boot" => {
            (entry.vfstype == "cowfs" && entry.spec == format!("UUID={ESP_VOLUME_ID}"))
                || (matches!(entry.vfstype.as_str(), "vfat" | "cowfs")
                    && (entry.spec.starts_with("UUID=") || entry.spec.starts_with("PARTUUID=")))
        }
        "/usr" => {
            entry.vfstype == "image" && (opts.mount_flags & abi::mount_flags::MS_RDONLY) != 0
        }
        _ => false,
    }
}

fn policy_disables_usr_ddi(policy: Option<&LockedBootPolicy>) -> bool {
    policy.is_some_and(|p| {
        abi::boot::cmdline_param(&p.effective_cmdline, "os.usr")
            .is_some_and(|v| v.trim() == "none")
    })
}

fn policy_root_is_read_only(policy: &LockedBootPolicy) -> bool {
    match &policy.root_target {
        abi::boot::RootTarget::CowfsLocal { read_only, .. }
        | abi::boot::RootTarget::CloudFs { read_only, .. }
        | abi::boot::RootTarget::Oci { read_only, .. }
        | abi::boot::RootTarget::RemoteCowfs { read_only, .. } => *read_only,
        abi::boot::RootTarget::Ephemeral => false,
    }
}

/// Strictly validate a single non-swap, non-`noauto` `/etc/fstab` entry against the immutable
/// Stage 1 [`LockedBootPolicy`] and active `crypttab` mapper set (`#134` Phase 3).
pub fn validate_fstab_entry_against_policy(
    entry: &abi::boot::FstabEntry,
    opts: &abi::boot::FstabOptions,
    policy: Option<&LockedBootPolicy>,
    active_crypt_mappers: &BTreeSet<String>,
    already_mounted: &BTreeSet<String>,
) -> vfs::Result<String> {
    let norm_target = normalize_fstab_target(&entry.file)?;
    let src = resolve_fstab_source(&entry.spec, &entry.vfstype);

    // Reject network/remote filesystems lacking `_netdev`.
    let is_remote_fs = entry.spec.starts_with("remote:")
        || src.starts_with("remote:")
        || matches!(entry.vfstype.as_str(), "sharefs" | "cloudfs");
    if is_remote_fs && !opts.netdev {
        return Err(Errno::EPERM);
    }

    // Reject `/dev/mapper/<name>` sources that were not unlocked from active `crypttab`.
    for candidate in [entry.spec.as_str(), src.as_str()] {
        if let Some(mapper) = candidate.strip_prefix("/dev/mapper/")
            && (mapper.is_empty()
                || mapper.contains(['/', '\\', '\0'])
                || mapper == "."
                || mapper == ".."
                || !active_crypt_mappers.contains(mapper))
        {
            return Err(Errno::EPERM);
        }
    }

    // Phase 4 (#135): Strictly reject ANY persistent or non-volatile `/etc` overlay upperdir!
    // Ephemeral `tmpfs` upperdirs on `/etc` are ONLY permitted when `locked_policy.volatile_mode`
    // is explicitly `true` (`systemd.volatile=yes`).
    if entry.vfstype == "overlay" && (norm_target == "/etc" || norm_target.starts_with("/etc/")) {
        let ov_opts = vfs::overlayfs::parse_overlay_mount_options(&opts.fs_data)
            .map_err(|_| Errno::EPERM)?;
        if let Some(ref upper) = ov_opts.upperdir {
            let is_volatile = policy.is_some_and(|p| p.volatile_mode);
            let upper_is_ephemeral_tmpfs =
                upper.starts_with("/run/") || upper.starts_with("/tmp/");
            let work_is_ephemeral_tmpfs = ov_opts
                .workdir
                .as_deref()
                .is_some_and(|w| w.starts_with("/run/") || w.starts_with("/tmp/"));
            if !is_volatile || !upper_is_ephemeral_tmpfs || !work_is_ephemeral_tmpfs {
                return Err(Errno::EPERM);
            }
        }
    }

    let is_remount = (opts.mount_flags & abi::mount_flags::MS_REMOUNT) != 0;
    if is_locked_system_path(&norm_target) {
        if is_remount {
            return Err(Errno::EPERM);
        }
        let usr_skipped_by_policy = norm_target == "/usr" && policy_disables_usr_ddi(policy);
        let allowed_existing = (already_mounted.contains(&norm_target) || usr_skipped_by_policy)
            && is_canonical_default_system_fstab_entry(&norm_target, entry, opts);
        if !allowed_existing {
            return Err(Errno::EPERM);
        }
    }

    // Prevent weakening `nodev`/`nosuid` on `/tmp` or remounting read-only targets `rw`.
    if norm_target == "/tmp" {
        let required_tmp_flags = abi::mount_flags::MS_NODEV | abi::mount_flags::MS_NOSUID;
        if is_remount || (opts.mount_flags & required_tmp_flags) != required_tmp_flags {
            return Err(Errno::EPERM);
        }
    }
    if is_remount
        && policy.is_some_and(policy_root_is_read_only)
        && (opts.mount_flags & abi::mount_flags::MS_RDONLY) == 0
    {
        return Err(Errno::EPERM);
    }

    // Under `systemd.volatile=yes`, disallow persistent read-write mounts over `/var`, `/etc`,
    // `/home`, or `/root` (`H4`).
    // R2-H9 (#134): For `MS_BIND` mounts, `entry.vfstype` is ignored by the mount layer, so NEVER
    // allow a spoofed `vfstype == "tmpfs"` on a bind mount under volatile state paths; only an
    // explicit read-only bind (enforced post-bind with `MS_BIND | MS_REMOUNT | MS_RDONLY`) with
    // `vfstype` of `"none"` or `"auto"` may target volatile state directories.
    let is_bind = (opts.mount_flags & abi::mount_flags::MS_BIND) != 0;
    if policy.is_some_and(|p| p.volatile_mode)
        && (norm_target == "/var"
            || norm_target.starts_with("/var/")
            || norm_target == "/etc"
            || norm_target.starts_with("/etc/")
            || norm_target == "/home"
            || norm_target.starts_with("/home/")
            || norm_target == "/root"
            || norm_target.starts_with("/root/"))
    {
        if is_bind {
            if !matches!(entry.vfstype.as_str(), "none" | "auto")
                || (opts.mount_flags & abi::mount_flags::MS_RDONLY) == 0
            {
                return Err(Errno::EPERM);
            }
        } else if entry.vfstype != "tmpfs" && (opts.mount_flags & abi::mount_flags::MS_RDONLY) == 0
        {
            return Err(Errno::EPERM);
        }
    }

    Ok(norm_target)
}

/// Reject any existing symlink component along `norm_target` rooted at `prefix` (`lstat` /
/// `follow_symlinks = false`) BEFORE comparing against locked system paths or invoking `mount`
/// (`#134` R2-H8). Stops at the first missing (`ENOENT`) segment when directories have not been
/// created yet.
pub async fn reject_symlink_ancestors_at_prefix(
    vfs: &Vfs,
    prefix: &str,
    norm_target: &str,
) -> vfs::Result<()> {
    let clean_prefix = prefix.trim_end_matches('/');
    let mut cur = if clean_prefix.is_empty() {
        String::new()
    } else {
        clean_prefix.to_string()
    };
    for seg in norm_target.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(INIT_PID, StartAnchor::Root, &cur, false).await {
            Ok(st) => {
                if st.kind() == abi::S_IFLNK {
                    return Err(Errno::EPERM);
                }
            }
            Err(Errno::ENOENT) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Validate a Stage 1 / desktop boot-option `bind_mounts` entry target against the immutable
/// [`LockedBootPolicy`] without modifying mounts, returning the normalized guest target path
/// (`#134` R2-H8 / R3-H14).
pub async fn validate_boot_bind_mount(
    vfs: &Vfs,
    prefix: &str,
    target: &str,
    read_only: bool,
    policy: &LockedBootPolicy,
) -> Result<String, Error> {
    let raw_target = if target.starts_with('/') {
        target.to_string()
    } else {
        return Err(boot_error(target, Errno::EPERM));
    };
    let norm_target = normalize_fstab_target(&raw_target).map_err(|e| boot_error(target, e))?;
    reject_symlink_ancestors_at_prefix(vfs, prefix, &norm_target)
        .await
        .map_err(|e| boot_error(target, e))?;
    if is_locked_system_path(&norm_target) {
        return Err(boot_error(target, Errno::EPERM));
    }
    if policy.volatile_mode
        && (norm_target == "/var"
            || norm_target.starts_with("/var/")
            || norm_target == "/etc"
            || norm_target.starts_with("/etc/"))
        && !read_only
    {
        return Err(boot_error(target, Errno::EPERM));
    }
    Ok(norm_target)
}

/// Validate and apply a Stage 1 / desktop boot-option `bind_mounts` entry against the immutable
/// [`LockedBootPolicy`] (`#134` R2-H8 / R2-H9 / R4-H20): rejects locked system paths (`/`, `/boot`,
/// `/usr`, `/etc`, `/proc`, `/dev`, `/sys`, `/run`), rejects any symlink component along the target
/// path, rejects writable binds under volatile `/var` or `/etc`, and applies `MS_BIND | MS_RDONLY`
/// atomically in the initial `Vfs::mount` call without a redundant pathname follow-up remount.
pub async fn validate_and_apply_boot_bind_mount(
    vfs: &Vfs,
    prefix: &str,
    source: &str,
    target: &str,
    read_only: bool,
    policy: &LockedBootPolicy,
) -> Result<(), Error> {
    let _ = validate_and_apply_boot_bind_mount_tracked(
        vfs, prefix, source, target, read_only, policy,
    )
    .await?;
    Ok(())
}

async fn mount_returning_ids_seam(
    vfs: &Vfs,
    pid: u32,
    source: &str,
    target: &str,
    fstype: Option<&str>,
    flags: u64,
    data: Option<&str>,
) -> vfs::Result<Vec<vfs::MountId>> {
    vfs.mount_returning_ids(pid, source, target, fstype, flags, data)
        .await
}

/// Same as [`validate_and_apply_boot_bind_mount`], additionally returning the resolved destination
/// path and every allocated [`vfs::MountId`] (`[root_id, cloned_children...]`) so rollback
/// strictly verifies full owned-subtree identity (`#134` R4-H20 / R5-H13 / R6-H10).
pub async fn validate_and_apply_boot_bind_mount_tracked(
    vfs: &Vfs,
    prefix: &str,
    source: &str,
    target: &str,
    read_only: bool,
    policy: &LockedBootPolicy,
) -> Result<(String, Vec<vfs::MountId>), Error> {
    let norm_target = validate_boot_bind_mount(vfs, prefix, target, read_only, policy).await?;
    let dst = if prefix.trim_end_matches('/').is_empty() {
        norm_target
    } else {
        join_prefix(prefix, &norm_target)
    };
    let flags = abi::mount_flags::MS_BIND
        | if read_only {
            abi::mount_flags::MS_RDONLY
        } else {
            0
        };
    let mount_ids = mount_returning_ids_seam(vfs, INIT_PID, source, &dst, None, flags, None)
        .await
        .map_err(|e| boot_error(target, e))?;
    Ok((dst, mount_ids))
}

/// Mount policy-validated non-`noauto`, non-`_netdev` entries from `/etc/fstab` onto
/// `system_namespace()` right after `switch_root` pivots `/`.
pub async fn mount_local_fstab_entries_with_policy(
    vfs: &Vfs,
    allow_mkdir: bool,
    policy: Option<&LockedBootPolicy>,
    active_crypt_mappers: &BTreeSet<String>,
) -> Result<Vec<String>, Error> {
    mount_local_fstab_entries_with_policy_tracked(
        vfs,
        allow_mkdir,
        policy,
        active_crypt_mappers,
        None,
    )
    .await
}

/// Same as [`mount_local_fstab_entries_with_policy`], additionally recording each newly created
/// `(target, MountId)` and any `MS_REC | MS_BIND` cloned descendant IDs into `created_mounts` so
/// pre-pivot rollback unwinds only mounts created by this boot attempt (`#134` R5-H13 / R6-H10 /
/// R6-M15). Pre-existing `MS_REMOUNT`/`MS_MOVE` targets are never enrolled.
pub async fn mount_local_fstab_entries_with_policy_tracked(
    vfs: &Vfs,
    allow_mkdir: bool,
    policy: Option<&LockedBootPolicy>,
    active_crypt_mappers: &BTreeSet<String>,
    created_mounts: Option<&std::cell::RefCell<crate::boot_stage::TrackedBootMounts>>,
) -> Result<Vec<String>, Error> {
    let fstab_text = read_optional_text(vfs, FSTAB_PATH)
        .await?
        .unwrap_or_default();
    let mut warnings = Vec::new();
    if fstab_text.trim().is_empty() {
        return Ok(warnings);
    }
    let mut mounted: BTreeSet<String> = BTreeSet::new();
    {
        let mi_text = read_optional_text(vfs, "/proc/1/mountinfo")
            .await?
            .ok_or_else(|| boot_error("/proc/1/mountinfo", Errno::ENOENT))?;
        for line in mi_text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 {
                let t = abi::mount_ctl::unescape_mountinfo(cols[4]);
                if let Ok(norm) = normalize_fstab_target(&t) {
                    mounted.insert(norm);
                }
            }
        }
    }

    for entry in parse_boot_table(&fstab_text, FSTAB_PATH, parse_fstab, &mut warnings)? {
        if entry.is_swap_or_ignore() {
            continue;
        }
        let opts = entry.parsed_options();
        if opts.noauto {
            continue;
        }
        // R2-H8 (#134): Reject any symlink ancestor on disk BEFORE comparing against locked
        // system paths or creating directories/mounting (and strictly before `nofail` tolerance).
        let pre_norm = normalize_fstab_target(&entry.file).map_err(|e| boot_error(&entry.file, e))?;
        reject_symlink_ancestors_at_prefix(vfs, "", &pre_norm)
            .await
            .map_err(|e| boot_error(&entry.file, e))?;
        // Policy validation runs strictly BEFORE `nofail` tolerance or `_netdev` skip so
        // `remote:`/`sharefs` lacking `_netdev` and system-path shadowing fail closed (`EPERM`).
        let norm_target = validate_fstab_entry_against_policy(
            &entry,
            &opts,
            policy,
            active_crypt_mappers,
            &mounted,
        )
        .map_err(|e| boot_error(&entry.file, e))?;
        if opts.netdev {
            continue;
        }
        if mounted.contains(&norm_target)
            || (norm_target == "/usr"
                && policy_disables_usr_ddi(policy)
                && is_canonical_default_system_fstab_entry(&norm_target, &entry, &opts))
        {
            continue;
        }
        let src = resolve_fstab_source(&entry.spec, &entry.vfstype);
        let is_bind = (opts.mount_flags & abi::mount_flags::MS_BIND) != 0;
        let fstype = if is_bind || entry.vfstype == "none" || entry.vfstype == "auto" {
            None
        } else {
            Some(entry.vfstype.as_str())
        };
        let data = (!opts.fs_data.is_empty()).then_some(opts.fs_data.as_str());
        let creates_new_mount = (opts.mount_flags
            & (abi::mount_flags::MS_REMOUNT | abi::mount_flags::MS_MOVE))
            == 0;
        let result = async {
            if allow_mkdir {
                ensure_dir(vfs, &norm_target, 0o755).await?;
            }
            reject_symlink_ancestors_at_prefix(vfs, "", &norm_target).await?;
            // R4-H20 / R5-H13 / R6-H10 (#134): `Vfs::mount_returning_ids` applies `MS_RDONLY`
            // and requested bind flags atomically on initial `MS_BIND` (and recursive `MS_REC`
            // clones), returning every allocated `MountId` for full-subtree rollback tracking.
            let mount_ids = mount_returning_ids_seam(
                vfs,
                INIT_PID,
                &src,
                &norm_target,
                fstype,
                opts.mount_flags,
                data,
            )
            .await?;
            Ok(mount_ids)
        }
        .await;
        match result {
            Ok(mount_ids) => {
                // R6-M15 (#134): Only enroll newly created mounts, never pre-existing `MS_REMOUNT`
                // / `MS_MOVE` mount IDs.
                if creates_new_mount && let Some(cell) = created_mounts {
                    cell.borrow_mut().record(norm_target.clone(), mount_ids);
                }
                mounted.insert(norm_target);
            }
            Err(e) if opts.nofail => warnings.push(boot_error(&entry.file, e).to_string()),
            Err(e) => return Err(boot_error(&entry.file, e)),
        }
    }
    Ok(warnings)
}

/// Preflight-validate every non-swap, non-`noauto` entry in `<sysroot_prefix>/etc/fstab`
/// against the kernel-held immutable [`LockedBootPolicy`] and active `crypttab` mappers before
/// handing off to the packaged Stage 1 initramfs -> Stage 2 PID 1 (`#134` H8).
pub async fn validate_sysroot_fstab_against_policy(
    vfs: &Vfs,
    sysroot_prefix: &str,
    policy: &LockedBootPolicy,
    active_crypt_mappers: &BTreeSet<String>,
) -> Result<(), Error> {
    let fstab_path = join_prefix(sysroot_prefix, FSTAB_PATH);
    let fstab_text = read_optional_text(vfs, &fstab_path)
        .await?
        .unwrap_or_default();
    if fstab_text.trim().is_empty() {
        return Ok(());
    }
    let prefix = sysroot_prefix.trim_end_matches('/');
    let mut mounted: BTreeSet<String> = ["/proc", "/sys", "/dev", "/run"]
        .into_iter()
        .map(String::from)
        .collect();
    let mi_text = read_optional_text(vfs, "/proc/1/mountinfo")
        .await?
        .ok_or_else(|| boot_error("/proc/1/mountinfo", Errno::ENOENT))?;
    for line in mi_text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 {
            let t = abi::mount_ctl::unescape_mountinfo(cols[4]);
            if let Ok(norm) = normalize_fstab_target(&t) {
                if norm == prefix {
                    mounted.insert("/".to_string());
                } else if let Some(rest) = norm.strip_prefix(prefix)
                    && rest.starts_with('/')
                {
                    mounted.insert(rest.to_string());
                }
            }
        }
    }
    let mut warnings = Vec::new();
    for entry in parse_boot_table(&fstab_text, &fstab_path, parse_fstab, &mut warnings)? {
        if entry.is_swap_or_ignore() {
            continue;
        }
        let opts = entry.parsed_options();
        if opts.noauto {
            continue;
        }
        let pre_norm = normalize_fstab_target(&entry.file).map_err(|e| boot_error(&entry.file, e))?;
        reject_symlink_ancestors_at_prefix(vfs, sysroot_prefix, &pre_norm)
            .await
            .map_err(|e| boot_error(&entry.file, e))?;
        validate_fstab_entry_against_policy(
            &entry,
            &opts,
            Some(policy),
            active_crypt_mappers,
            &mounted,
        )
        .map_err(|e| boot_error(&entry.file, e))?;
    }
    Ok(())
}

/// Mount non-`noauto`, non-`_netdev` entries from `/etc/fstab` onto `system_namespace()` right
/// after `switch_root` pivots `/`, automatically loading `/run/os/boot-policy.json` and active
/// `crypttab` mappers from `/run/crypttab/status.json` when present.
pub async fn mount_local_fstab_entries(vfs: &Vfs, allow_mkdir: bool) -> Result<Vec<String>, Error> {
    let policy = match read_optional_text(vfs, BOOT_POLICY_PATH).await? {
        Some(text) => {
            let p: LockedBootPolicy = serde_json::from_str(&text)
                .map_err(|_| boot_error(BOOT_POLICY_PATH, Errno::EINVAL))?;
            p.validate()
                .map_err(|e| Error::because(Errno::EINVAL, e))?;
            Some(p)
        }
        None => None,
    };
    let active_mappers: BTreeSet<String> = match read_optional_text(vfs, CRYPTTAB_STATUS_PATH).await?
    {
        Some(text) => serde_json::from_str::<BTreeMap<String, CryptMappingStatus>>(&text)
            .map_err(|_| boot_error(CRYPTTAB_STATUS_PATH, Errno::EINVAL))?
            .into_keys()
            .collect(),
        None => BTreeSet::new(),
    };
    mount_local_fstab_entries_with_policy(vfs, allow_mkdir, policy.as_ref(), &active_mappers).await
}

/// Complete live boot configuration snapshot returned by `ClientKernel::boot_menu_inspect`
/// for `/console.html` Stage 0 boot menu and Settings Boot inspection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BootMenuSnapshot {
    pub loader: LoaderConfig,
    pub oneshot: Option<String>,
    pub entries: Vec<BlsEntry>,
    pub active: Option<ActiveBootEntry>,
    pub cmdline: String,
    pub fstab: Vec<abi::boot::FstabEntry>,
    pub crypttab: Vec<abi::boot::CrypttabEntry>,
    pub crypt_active: Vec<CryptMappingStatus>,
}

pub async fn inspect_boot_menu(vfs: &Vfs, dm_reg: &DmCryptRegistry) -> BootMenuSnapshot {
    let loader = match read_file_capped(vfs, BOOT_LOADER_CONF, MAX_BOOT_FILE_BYTES).await {
        Ok(raw) => String::from_utf8(raw)
            .map(|s| parse_loader_conf(&s))
            .unwrap_or_default(),
        Err(_) => LoaderConfig::default(),
    };
    let oneshot = read_file_capped(vfs, BOOT_ONESHOT_PATH, 4096)
        .await
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .filter(|s| !s.is_empty());
    let entries = list_bls_entries_at(vfs, "").await;
    let active = read_file_capped(vfs, ACTIVE_BOOT_ENTRY_PATH, MAX_BOOT_FILE_BYTES)
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<ActiveBootEntry>(&b).ok());
    let cmdline = read_file_capped(vfs, "/proc/cmdline", MAX_BOOT_FILE_BYTES)
        .await
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default();
    let fstab = read_file_capped(vfs, FSTAB_PATH, MAX_BOOT_FILE_BYTES)
        .await
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| parse_fstab(&s))
        .unwrap_or_default();
    let crypttab = read_file_capped(vfs, CRYPTTAB_PATH, MAX_BOOT_FILE_BYTES)
        .await
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| parse_crypttab(&s))
        .unwrap_or_default();
    let crypt_active = dm_reg.list_devices();
    BootMenuSnapshot {
        loader,
        oneshot,
        entries,
        active,
        cmdline,
        fstab,
        crypttab,
        crypt_active,
    }
}

#[cfg(test)]
pub(crate) fn test_slh_sk(idx: u8) -> [u8; image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] {
    const KEYS: [&str; 3] = [
        "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970ba60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
        "25446382a1c0dffe1d3c5b7a99b8d7f61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a597897b6d5f4133251708faecdec0b2a496887a680567a236718f52717916e6484e863f2d30b7949c8a63421b1d0e93070887ccd",
        "34537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a597897b6d5f4133251708faecdec0b2a496887a6c5e4032241607f9ebddcfb1a39587796b5cc35cbb5f423575c1b4848a685d04f2782e0dafb7a455b3f56a9ca956e299c63",
    ];
    image::unhex::<128>(KEYS[(idx as usize) % KEYS.len()]).expect("valid test SLH-DSA key")
}

#[cfg(test)]
pub(crate) fn test_dual_trust(
    mldsa_seed: &[u8; image::ML_DSA_87_SEED_LEN],
    slh_idx: u8,
    min_release_seq: u64,
) -> (image::Trust, [u8; image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN]) {
    let slh_sk = test_slh_sk(slh_idx);
    let pk = image::mldsa87_public_key_from_seed(mldsa_seed);
    let slh_pk = image::slh_dsa_public_key_from_secret(&slh_sk).expect("slh pk");
    let mut trust = image::Trust {
        epoch: 1,
        min_release_seq,
        ..image::Trust::default()
    };
    trust.add_release_key(&pk).expect("add release mldsa");
    trust.add_release_slh_key(&slh_pk).expect("add release slh");
    (trust, slh_sk)
}

#[cfg(test)]
pub(crate) fn test_sign_dual_bytes(
    domain: &str,
    bytes: &[u8],
    mldsa_seed: &[u8; image::ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Vec<u8> {
    serde_json::to_vec(&image::sign_dual_v4(domain, bytes, mldsa_seed, slh_sk).expect("dual sign"))
        .expect("serialize dual sig")
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::contract::mount_flags;
    use os_luks2::kdf::KdfParams;
    use os_luks2::{FormatOptions, format_to_writer};
    use std::future::Future;
    use std::io::Cursor;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
    use vfs::dmcrypt::{DmCryptDeviceBackend, DmNodeManager};
    use vfs::memfs::MemFs;
    use vfs::procfs::{EmptyProcProvider, ProcFs};
    use vfs::{
        Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags,
        Timespec,
    };

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        let mut fut = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    async fn boot_test_vfs() -> (Vfs, Arc<DmCryptRegistry>) {
        let ts = Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        };
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let root_fs = Rc::new(MemFs::new(
            FsId("memfs:test-root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
        let root_backing = Rc::new(MountBacking::new(
            root_fs as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        let vfs = Vfs::boot("test-linux-boot", root_backing, "memfs", factory)
            .await
            .expect("boot test vfs");

        for dir in ["/etc", "/dev", "/run", "/proc", "/mnt"] {
            ensure_dir(&vfs, dir, 0o755).await.expect("mkdir base dir");
        }

        #[allow(clippy::arc_with_non_send_sync)]
        let dm_reg = Arc::new(DmCryptRegistry::new());
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs".into()),
            1,
            Box::new(|| (1_700_000_000, 0)),
            DmCryptDeviceBackend::new(Arc::clone(&dm_reg), DefaultDeviceBackend),
        ));
        dev_fs.register_dm_devices().expect("register dm devices");
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);

        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            Rc::new(MountBacking::new(
                dev_fs as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .expect("mount /dev");

        let proc_fs = Rc::new(ProcFs::new(FsId("proc".into()), ts, EmptyProcProvider));
        proc_fs.bind_bridge(vfs.proc_bridge());
        let proc_backing = Rc::new(
            MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)
                .with_ceilings(true, true),
        );
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            proc_backing,
            None,
            "proc",
            "/proc",
            MountFlags {
                rdonly: true,
                nosuid: true,
                nodev: true,
                noexec: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC,
            None,
        )
        .await
        .expect("mount /proc");
        (vfs, dm_reg)
    }

    fn make_luks2_with_payload(key: &[u8], uuid: &str, label: &str, payload: &[u8]) -> Vec<u8> {
        let total = 2 * 1024 * 1024;
        let mut cur = Cursor::new(vec![0u8; total]);
        let opts = FormatOptions {
            label: label.into(),
            uuid: Some(uuid.into()),
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1000,
            },
            digest_iterations: 1000,
            device_size: Some(total as u64),
            ..Default::default()
        };
        let unlocked = format_to_writer(&mut cur, key, &opts).expect("format luks2");
        let mut img = cur.into_inner();
        let data_off = unlocked.info.data_offset as usize;
        let mut sector0 = [0u8; 512];
        sector0[..payload.len()].copy_from_slice(payload);
        unlocked
            .cipher()
            .unwrap()
            .encrypt_sector(0, unlocked.info.iv_tweak, &mut sector0)
            .unwrap();
        img[data_off..data_off + 512].copy_from_slice(&sector0);
        img
    }

    async fn read_prefix(vfs: &Vfs, path: &str, len: usize) -> Vec<u8> {
        let fd = vfs
            .openat(INIT_PID, StartAnchor::Root, path, abi::O_RDONLY, 0)
            .await
            .unwrap();
        let mut buf = vec![0u8; len];
        let n = vfs.pread(INIT_PID, fd, &mut buf, 0).await.unwrap();
        vfs.close(INIT_PID, fd).await.unwrap();
        buf.truncate(n);
        buf
    }

    async fn read_text(vfs: &Vfs, path: &str) -> String {
        let bytes = read_file_capped(vfs, path, MAX_BOOT_FILE_BYTES)
            .await
            .unwrap_or_else(|e| panic!("read {path} failed: {e:?}"));
        String::from_utf8(bytes).expect("utf8")
    }

    #[test]
    fn prepare_linux_boot_preserves_existing_boot_configuration() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;

            // First boot with `UUID=auto` seeds all files & directories with exact modes.
            let first = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("auto"),
                Some("deadbeef12345678"),
                true,
                None,
                None,
            )
            .await
            .unwrap();
            assert_eq!(first.entry_id, BOOT_DEFAULT_ENTRY_ID);
            assert!(!first.oneshot_used);

            assert!(first.cmdline.contains("root=cowfs:UUID=auto"));
            assert_eq!(read_text(&vfs, "/proc/cmdline").await.trim(), first.cmdline);

            assert_eq!(
                vfs.statat(INIT_PID, StartAnchor::Root, FSTAB_PATH, false)
                    .await
                    .unwrap()
                    .mode
                    & 0o777,
                0o644
            );
            assert_eq!(
                vfs.statat(INIT_PID, StartAnchor::Root, CRYPTTAB_PATH, false)
                    .await
                    .unwrap()
                    .mode
                    & 0o777,
                0o600
            );
            assert_eq!(
                vfs.statat(INIT_PID, StartAnchor::Root, CRYPT_KEYS_DIR, false)
                    .await
                    .unwrap()
                    .mode
                    & 0o777,
                0o700
            );
            assert_eq!(
                vfs.statat(INIT_PID, StartAnchor::Root, ACTIVE_BOOT_ENTRY_PATH, false)
                    .await
                    .unwrap()
                    .mode
                    & 0o777,
                0o444
            );

            // Customize loader.conf and crypttab to prove re-seeding is non-destructive.
            let custom_loader = "default os-local.conf\ntimeout 7\n# custom-keep\n";
            write_file(&vfs, BOOT_LOADER_CONF, custom_loader.as_bytes(), 0o644)
                .await
                .unwrap();
            let custom_crypttab = "# custom crypttab comment\n";
            write_file(&vfs, CRYPTTAB_PATH, custom_crypttab.as_bytes(), 0o600)
                .await
                .unwrap();

            // A new profile UUID preserves the existing auto selection and file contents.
            let second = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-1234-5678"),
                Some("deadbeef12345678"),
                true,
                None,
                None,
            )
            .await
            .unwrap();
            assert!(second.cmdline.contains("root=cowfs:UUID=auto"));
            let entry_path = format!("{BOOT_ENTRIES_DIR}/{BOOT_DEFAULT_ENTRY_ID}");
            assert!(
                read_text(&vfs, &entry_path)
                    .await
                    .contains("root=cowfs:UUID=auto")
            );
            assert!(read_text(&vfs, FSTAB_PATH).await.contains("UUID=auto"));
            assert_eq!(read_text(&vfs, BOOT_LOADER_CONF).await, custom_loader);
            assert_eq!(read_text(&vfs, CRYPTTAB_PATH).await, custom_crypttab);

            // Later profile changes also preserve the boot configuration.
            let third = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-9999"),
                Some("deadbeef12345678"),
                true,
                None,
                None,
            )
            .await
            .unwrap();
            assert!(third.cmdline.contains("root=cowfs:UUID=auto"));
            assert!(!read_text(&vfs, FSTAB_PATH).await.contains("vol-9999"));
        });
    }

    #[test]
    fn prepare_linux_boot_oneshot_consumed_vs_preserved_and_overrides() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;
            let _ = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-1"),
                None,
                true,
                None,
                None,
            )
            .await
            .unwrap();

            let alt_entry = "title Alternate Kernel\nversion 2.1.0\nlinux /boot/vmlinuz-os-wasm\noptions root=cowfs:UUID=vol-1 rw alt=1\n";
            write_file(
                &vfs,
                &format!("{BOOT_ENTRIES_DIR}/os-alt.conf"),
                alt_entry.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            write_file(&vfs, BOOT_ONESHOT_PATH, b"os-alt.conf\n", 0o644)
                .await
                .unwrap();

            // `allow_seed = false` (RO) fails closed (`EROFS`) rather than reporting `oneshot_used = true`
            // without removing `/boot/loader/oneshot` (`BOOT-R3-P1-03`).
            let ro_err = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-1"),
                None,
                false,
                None,
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(ro_err.errno, Errno::EROFS);
            assert!(file_exists(&vfs, BOOT_ONESHOT_PATH).await);

            // `allow_seed = true` selects oneshot and consumes (unlinks) `/boot/loader/oneshot`.
            let rw_boot = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-1"),
                None,
                true,
                None,
                None,
            )
            .await
            .unwrap();
            assert_eq!(rw_boot.entry_id, "os-alt.conf");
            assert!(rw_boot.oneshot_used);
            assert!(!file_exists(&vfs, BOOT_ONESHOT_PATH).await);

            // Next boot returns to default entry.
            let next_boot = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-1"),
                None,
                true,
                None,
                None,
            )
            .await
            .unwrap();
            assert_eq!(next_boot.entry_id, BOOT_DEFAULT_ENTRY_ID);
            assert!(!next_boot.oneshot_used);

            // Explicit `override_entry` and `override_cmdline` take precedence over oneshot/default.
            write_file(&vfs, BOOT_ONESHOT_PATH, b"os-alt.conf\n", 0o644)
                .await
                .unwrap();
            let overridden = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-1"),
                None,
                false,
                Some(BOOT_DEFAULT_ENTRY_ID),
                Some("root=cowfs:UUID=override rw quiet"),
            )
            .await
            .unwrap();
            assert_eq!(overridden.entry_id, BOOT_DEFAULT_ENTRY_ID);
            assert!(!overridden.oneshot_used);
            assert_eq!(
                overridden.cmdline,
                "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=override rw quiet"
            );
            assert_eq!(
                read_text(&vfs, "/proc/cmdline").await.trim(),
                overridden.cmdline
            );
        });
    }

    #[test]
    fn prepare_linux_boot_preserves_cloud_entry_without_silent_fallback_and_esp_roundtrips() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;
            let _ = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-fb"),
                None,
                true,
                None,
                None,
            )
            .await
            .unwrap();

            for (entry_name, root_opt) in [
                ("os-cloud.conf", "root=cloudfs:sr:default:default:default"),
                ("os-sr.conf", "root=cowfs:sr:acme:prod:box"),
            ] {
                let text = format!(
                    "title Cloud Entry\nlinux /boot/vmlinuz-os-wasm\noptions {root_opt} rw os.usr=current init=/usr/bin/init\n"
                );
                write_file(
                    &vfs,
                    &format!("{BOOT_ENTRIES_DIR}/{entry_name}"),
                    text.as_bytes(),
                    0o644,
                )
                .await
                .unwrap();
                write_file(
                    &vfs,
                    BOOT_LOADER_CONF,
                    format!("default {entry_name}\ntimeout 0\n").as_bytes(),
                    0o644,
                )
                .await
                .unwrap();

                // Even when a local UUID exists, Stage 1 NEVER silently falls back away from a Cloud entry (#128).
                let active = prepare_linux_boot_at_prefix(
                    &vfs,
                    &dm_reg,
                    "",
                    Some("vol-fb"),
                    None,
                    false,
                    None,
                    None,
                )
                .await
                .unwrap();
                assert_eq!(active.entry_id, entry_name);
            }

            // The independent ESP retains user-selected entries across opens.
            let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let opened = open_or_create_esp(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-local-1"),
                "2.0.0-os",
                CowFsConfig::local_browser(clock.clone()),
            )
            .await
            .unwrap();
            assert!(opened.newly_created);
            assert!(!opened.read_only);

            let state = read_esp_boot_state(&opened.fs, None, false).await.unwrap();
            assert_eq!(state.selected.id, BOOT_DEFAULT_ENTRY_ID);
            assert!(
                state
                    .selected
                    .cmdline()
                    .contains("root=cowfs:UUID=vol-local-1")
            );
            assert!(state.selected.cmdline().contains("os.usr=current"));

            let cloud_entry = abi::boot::cloud_sysroot_bls_entry(
                "acme",
                "prod",
                "app",
                "cloudfs",
                false,
                "2.0.0-os",
            );
            save_esp_entry(&opened.fs, &cloud_entry, true)
                .await
                .unwrap();
            let state2 = read_esp_boot_state(&opened.fs, None, false).await.unwrap();
            assert_eq!(state2.selected.id, "os-cloud-acme-prod-app.conf");
            assert_eq!(
                state2.loader.default.as_deref(),
                Some("os-cloud-acme-prod-app.conf")
            );
            read_esp_kernel_descriptor(&opened.fs, "/boot/vmlinuz-os-wasm")
                .await
                .unwrap();
            assert_eq!(
                read_esp_kernel_descriptor(&opened.fs, "/boot/missing")
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                read_esp_boot_state(&opened.fs, Some("missing.conf"), false)
                    .await
                    .unwrap_err()
                    .errno,
                Errno::ENOENT
            );
            esp_write_file(
                &opened.fs,
                &["loader"],
                "oneshot",
                cloud_entry.id.as_bytes(),
            )
            .await
            .unwrap();
            for (id, cmd) in [
                (Some(BOOT_DEFAULT_ENTRY_ID), false),
                (None, true),
                (Some(cloud_entry.id.as_str()), false),
            ] {
                let selection = read_esp_boot_state(&opened.fs, id, cmd).await.unwrap();
                assert!(!selection.oneshot_used);
                consume_esp_oneshot(&opened.fs, &selection).await.unwrap();
                assert!(
                    esp_read_file(&opened.fs, &["loader", "oneshot"])
                        .await
                        .is_ok()
                );
            }
            let selection = read_esp_boot_state(&opened.fs, None, false).await.unwrap();
            assert!(selection.oneshot_used);
            consume_esp_oneshot(&opened.fs, &selection).await.unwrap();
            assert_eq!(
                esp_read_file(&opened.fs, &["loader", "oneshot"])
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            // A pre-existing ESP with missing loader data must never be re-seeded.
            esp_unlink_file(&opened.fs, &["loader"], "loader.conf")
                .await
                .unwrap();
            esp_write_file(&opened.fs, &[], "vmlinuz-os-wasm", b"corrupt")
                .await
                .unwrap();
            opened.fs.commit_tx_group().await.unwrap();
            opened.fs.close_clean().await.unwrap();
            let reopened =
                open_or_create_esp(head, pack, None, "2", CowFsConfig::local_browser(clock))
                    .await
                    .unwrap();
            assert!(!reopened.newly_created);
            assert_eq!(
                read_esp_boot_state(&reopened.fs, None, false)
                    .await
                    .unwrap_err()
                    .errno,
                Errno::ENOENT
            );
            assert_eq!(
                read_esp_kernel_descriptor(&reopened.fs, "/boot/vmlinuz-os-wasm")
                    .await
                    .unwrap_err(),
                Errno::ENOEXEC
            );
        });
    }

    #[test]
    fn failed_pivot_restores_stage1_anchors_and_original_mounts() {
        block_on(async {
            let (vfs, _dm_reg) = boot_test_vfs().await;
            for path in ["/usr", "/tmp", "/sysroot"] {
                ensure_dir(&vfs, path, 0o755).await.unwrap();
                vfs.mount(INIT_PID, "tmpfs", path, Some("tmpfs"), 0, None)
                    .await
                    .unwrap();
            }
            ensure_dir(&vfs, "/sysroot/proc", 0o555).await.unwrap();
            ensure_dir(&vfs, "/sysroot/etc", 0o755).await.unwrap();
            write_file(
                &vfs,
                "/sysroot/etc/fstab",
                b"invalid /missing invalid defaults 0 0",
                0o644,
            )
            .await
            .unwrap();
            let mut before = Vec::new();
            for path in ["/", "/proc", "/usr", "/tmp"] {
                before.push((
                    path,
                    vfs.statat(INIT_PID, StartAnchor::Root, path, false)
                        .await
                        .unwrap()
                        .dev,
                ));
            }
            let (id, attachment) = crate::boot_stage::original_mount_attachment(&vfs, "/proc")
                .await
                .unwrap()
                .unwrap();
            let tracked_mounts =
                std::cell::RefCell::new(crate::boot_stage::TrackedBootMounts::default());
            let result = crate::boot_stage::pivot_stage1_mounts(
                &vfs,
                "/sysroot",
                None,
                vec![("/proc", id, attachment)],
                Some(&tracked_mounts),
                async {
                    mount_local_fstab_entries_with_policy_tracked(
                        &vfs,
                        false,
                        None,
                        &BTreeSet::new(),
                        Some(&tracked_mounts),
                    )
                    .await
                    .map(drop)
                },
            )
            .await;
            assert!(result.unwrap_err().to_string().contains("/missing"));
            for (path, dev) in before {
                assert_eq!(
                    vfs.statat(INIT_PID, StartAnchor::Root, path, false)
                        .await
                        .unwrap()
                        .dev,
                    dev
                );
            }
            assert_eq!(
                crate::boot_stage::original_mount_attachment(&vfs, "/proc")
                    .await
                    .unwrap()
                    .unwrap()
                    .0,
                id
            );
        });
    }

    #[test]
    fn esp_seed_and_replacement_failures_preserve_the_committed_tree() {
        block_on(async {
            let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
            let config = || CowFsConfig::local_browser(Rc::new(|| Timespec { sec: 1, nsec: 0 }));
            head.fail_next_commit(Errno::ENOSPC);
            let result =
                open_or_create_esp(head.clone(), pack.clone(), None, "test", config()).await;
            assert_eq!(result.err(), Some(Errno::ENOSPC));

            // Interrupted initial seed leaves epoch 0 unmodified; the next exclusive opener MUST
            // safely resume initial seeding (never stranding a persistent empty ESP!) without
            // leaking the writer lease (`BOOT-R2-P1-09`).
            let opened = open_or_create_esp(head.clone(), pack.clone(), None, "test", config())
                .await
                .unwrap();
            assert!(!opened.read_only && opened.newly_created);
            assert!(
                esp_read_file(&opened.fs, &["loader", "loader.conf"])
                    .await
                    .is_ok()
            );
            assert!(
                esp_read_file(&opened.fs, &["loader", "entries", BOOT_DEFAULT_ENTRY_ID])
                    .await
                    .is_ok()
            );

            // Once initialized (`epoch >= 1`), deliberate edits are preserved across failures.
            esp_write_file(
                &opened.fs,
                &["loader"],
                "loader.conf",
                b"default original.conf",
            )
            .await
            .unwrap();
            opened.fs.commit_tx_group().await.unwrap();
            // Attempt to replace a directory. The failed rename must leave its children intact.
            assert!(
                esp_write_file(&opened.fs, &[], "loader", b"replacement")
                    .await
                    .is_err()
            );
            let names = opened
                .fs
                .read_dir(&Cred::root(), &opened.fs.root())
                .await
                .unwrap();
            assert!(!names.iter().any(|entry| entry.name.ends_with(".tmp")));
            head.fail_next_commit(Errno::ENOSPC);
            assert_eq!(
                write_esp_default(&opened.fs, "changed.conf").await,
                Err(Errno::ENOSPC)
            );
            let reader = open_or_create_esp(head.clone(), pack.clone(), None, "test", config())
                .await
                .unwrap();
            assert!(reader.read_only);
            assert_eq!(
                esp_read_file(&reader.fs, &["loader", "loader.conf"])
                    .await
                    .unwrap(),
                b"default original.conf"
            );
            reader.fs.close_clean().await.unwrap();
            opened.fs.abort_close().await.unwrap();

            // Read-only ESP MUST refuse to report one-shot consumption (`BOOT-R2-P1-09`).
            let writer = open_or_create_esp(head.clone(), pack.clone(), None, "test", config())
                .await
                .unwrap();
            esp_write_file(
                &writer.fs,
                &["loader"],
                "oneshot",
                BOOT_DEFAULT_ENTRY_ID.as_bytes(),
            )
            .await
            .unwrap();
            writer.fs.commit_tx_group().await.unwrap();
            let ro_reader = open_or_create_esp(head.clone(), pack.clone(), None, "test", config())
                .await
                .unwrap();
            assert!(ro_reader.read_only);
            let ro_state = read_esp_boot_state(&ro_reader.fs, None, false)
                .await
                .unwrap();
            assert!(ro_state.oneshot_used);
            assert_eq!(
                consume_esp_oneshot(&ro_reader.fs, &ro_state).await,
                Err(Errno::EROFS)
            );
            // One-shot file remains intact for the exclusive writer to consume once.
            assert!(
                esp_read_file(&ro_reader.fs, &["loader", "oneshot"])
                    .await
                    .is_ok()
            );
            ro_reader.fs.close_clean().await.unwrap();
            let rw_state = read_esp_boot_state(&writer.fs, None, false).await.unwrap();
            assert!(rw_state.oneshot_used);
            consume_esp_oneshot(&writer.fs, &rw_state).await.unwrap();
            assert_eq!(
                esp_read_file(&writer.fs, &["loader", "oneshot"]).await,
                Err(Errno::ENOENT)
            );
            writer.fs.close_clean().await.unwrap();

            // Concurrent read-only open while an unseeded epoch-0 ESP is held by an exclusive
            // writer MUST fail with EBUSY instead of returning an empty ESP.
            let fresh_head = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let fresh_pack = Rc::new(cowtree::memory::MemoryPackStore::new());
            CowFs::format_volume_with_label(
                &*fresh_head,
                &*fresh_pack,
                VolumeId(ESP_VOLUME_ID.to_string()),
                0,
                0,
                0o755,
                Timespec { sec: 1, nsec: 0 },
                Some("OS_ESP"),
            )
            .await
            .unwrap();
            let holder = CowFs::open(
                fresh_head.clone(),
                fresh_pack.clone(),
                VolumeId(ESP_VOLUME_ID.to_string()),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                config(),
            )
            .await
            .unwrap();
            let race_res =
                open_or_create_esp(fresh_head.clone(), fresh_pack.clone(), None, "test", config())
                    .await;
            assert_eq!(race_res.err(), Some(Errno::EBUSY));
            holder.abort_close().await.unwrap();
            // Once holder releases without committing, the next opener safely completes seeding.
            let resumed =
                open_or_create_esp(fresh_head, fresh_pack, None, "test", config())
                    .await
                    .unwrap();
            assert!(!resumed.read_only && resumed.newly_created);
            assert!(read_esp_boot_state(&resumed.fs, None, false).await.is_ok());
            resumed.fs.close_clean().await.unwrap();
        });
    }

    #[test]
    fn invalid_or_missing_root_in_an_override_cannot_select_the_profile() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;
            for cmdline in [
                "",
                "rw quiet",
                "root=",
                "root=unsupported",
                "root=cowfs:UUID=",
            ] {
                let result = prepare_linux_boot_at_prefix(
                    &vfs,
                    &dm_reg,
                    "",
                    Some("existing"),
                    None,
                    true,
                    None,
                    Some(cmdline),
                )
                .await;
                assert_eq!(result.unwrap_err().errno, Errno::EINVAL);
            }
        });
    }

    #[test]
    fn prepare_linux_boot_parses_json_and_rejects_unsigned_raw_wasm_kernels() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;

            // Default JSON kernel descriptor carries mandatory 96-hex SHA-384 digests.
            let json_boot = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-k"),
                Some("gen1"),
                true,
                None,
                None,
            )
            .await
            .unwrap();
            let k_json = json_boot.kernel.expect("JSON kernel descriptor");
            assert_eq!(k_json.abi_version, abi::boot::KERNEL_ABI_VERSION);
            assert!(!k_json.name.is_empty());
            assert_eq!(k_json.sha384.len(), 96);
            assert_eq!(k_json.initramfs_sha384.as_deref().unwrap().len(), 96);

            // Unsigned raw `\0asm` WebAssembly binaries are rejected (no production fallback).
            let raw_wasm = b"\0asm\x01\x00\x00\x00";
            write_file(&vfs, "/boot/vmlinuz-raw.wasm", raw_wasm, 0o644)
                .await
                .unwrap();
            let raw_entry = "title Raw Wasm\nlinux /boot/vmlinuz-raw.wasm\noptions root=cowfs:UUID=vol-k rw\n";
            write_file(
                &vfs,
                &format!("{BOOT_ENTRIES_DIR}/os-raw.conf"),
                raw_entry.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            let raw_boot = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-k"),
                None,
                false,
                Some("os-raw.conf"),
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(raw_boot.errno, Errno::ENOEXEC);

            // Corrupt kernels abort the selected entry.
            write_file(&vfs, "/boot/vmlinuz-bad", b"not-json-not-wasm", 0o644)
                .await
                .unwrap();
            let bad_entry = "title Bad\nlinux /boot/vmlinuz-bad\noptions root=cowfs:UUID=vol-k rw\n";
            write_file(
                &vfs,
                &format!("{BOOT_ENTRIES_DIR}/os-bad.conf"),
                bad_entry.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            let bad_boot = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-k"),
                None,
                false,
                Some("os-bad.conf"),
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(bad_boot.errno, Errno::ENOEXEC);
        });
    }

    #[test]
    fn verify_descriptor_enforces_pqc_kernel_v3_signature_and_esp_sig_check() {
        block_on(async {
            let release_seed = [0x42u8; 32];
            let (trust, slh_sk) = test_dual_trust(&release_seed, 0, 0);

            let desc = default_kernel_descriptor("4.0.0-os");
            let raw = serde_json::to_vec(&desc).unwrap();
            let sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &raw,
                &release_seed,
                &slh_sk,
            );

            // Valid os.kernel.v4 dual signature succeeds.
            let verified = verify_descriptor(&raw, &sig, &trust).unwrap();
            assert_eq!(verified, desc);

            // Legacy single-signature payload is strictly rejected (zero downgrade!).
            let single_sig = serde_json::to_vec(
                &image::sign_mldsa87(image::SIGNING_DOMAIN_KERNEL_V4, &raw, &release_seed).unwrap(),
            )
            .unwrap();
            assert_eq!(
                verify_descriptor(&raw, &single_sig, &trust).unwrap_err(),
                Errno::EACCES
            );

            // Wrong domain signature (os.release.v4) is rejected with EACCES.
            let wrong_domain_sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_RELEASE_V4,
                &raw,
                &release_seed,
                &slh_sk,
            );
            assert_eq!(
                verify_descriptor(&raw, &wrong_domain_sig, &trust).unwrap_err(),
                Errno::EACCES
            );

            // Tampered descriptor bytes are rejected with EACCES.
            let mut tampered = raw.clone();
            tampered.push(b' ');
            assert_eq!(
                verify_descriptor(&tampered, &sig, &trust).unwrap_err(),
                Errno::EACCES
            );

            // ESP with signed kernel descriptor + .sig passes; missing .sig fails closed EACCES.
            let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let opened = open_or_create_esp_with_kernel(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-signed"),
                "3.0.0-os",
                CowFsConfig::local_browser(clock),
                Some((&raw, &sig)),
            )
            .await
            .unwrap();
            let got = read_verified_esp_kernel_descriptor(&opened.fs, "/boot/vmlinuz-os-wasm", &trust)
                .await
                .unwrap();
            assert_eq!(got, desc);

            esp_unlink_file(&opened.fs, &[], "vmlinuz-os-wasm.sig")
                .await
                .unwrap();
            assert_eq!(
                read_verified_esp_kernel_descriptor(&opened.fs, "/boot/vmlinuz-os-wasm", &trust)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );
        });
    }

    #[test]
    fn verify_esp_boot_kernel_enforces_c2_release_binding_and_fail_closed_policy() {
        block_on(async {
            let release_seed = [0x55u8; 32];
            let (mut trust, slh_sk) = test_dual_trust(&release_seed, 1, 1);
            let k_sha = image::digest(b"client-kernel-wasm-v4");
            let init_img_raw = b"{\"kind\":\"initramfs\",\"rev\":\"v4\"}";
            let init_sha = image::digest(init_img_raw);
            let other_sha = image::digest(b"other-artifact");
            let desc = abi::boot::default_kernel_descriptor_with_digests("4.0.0", &k_sha, &init_sha);
            let raw = serde_json::to_vec(&desc).unwrap();
            let raw_sha = image::digest(&raw);
            let sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &raw,
                &release_seed,
                &slh_sk,
            );
            let init_desc = abi::boot::default_initramfs_descriptor_with_digest("4.0.0", &init_sha);
            let init_desc_raw = serde_json::to_vec(&init_desc).unwrap();
            let init_desc_sha = image::digest(&init_desc_raw);
            let init_desc_sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &init_desc_raw,
                &release_seed,
                &slh_sk,
            );

            let release_json = serde_json::json!({
                "format": "os.release",
                "version": image::RELEASE_VERSION,
                "release_seq": 2,
                "initramfs": init_sha,
                "kernel_descriptor_sha384": raw_sha,
                "initramfs_descriptor_sha384": init_desc_sha,
                "loader": {
                    "client_kernel_sha384": k_sha,
                },
            });
            let release_bytes = serde_json::to_vec(&release_json).unwrap();
            let release_sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_RELEASE_V4,
                &release_bytes,
                &release_seed,
                &slh_sk,
            );
            let binding =
                ReleaseKernelBinding::verify_authenticated_release(&release_bytes, &release_sig, &trust)
                    .unwrap();
            binding.verify_initramfs_image_bytes(init_img_raw).unwrap();
            assert_eq!(
                binding.verify_initramfs_image_bytes(b"tampered-initramfs"),
                Err(Errno::EACCES)
            );

            // Unauthenticated / tampered release signature MUST fail closed (EACCES).
            let mut bad_rel_sig = release_sig.clone();
            bad_rel_sig[10] ^= 0x01;
            assert_eq!(
                ReleaseKernelBinding::verify_authenticated_release(
                    &release_bytes,
                    &bad_rel_sig,
                    &trust,
                )
                .unwrap_err(),
                Errno::EACCES
            );

            // Signed release below min_release_seq floor MUST fail closed (EACCES).
            trust.min_release_seq = 3;
            assert_eq!(
                ReleaseKernelBinding::verify_authenticated_release(
                    &release_bytes,
                    &release_sig,
                    &trust,
                )
                .unwrap_err(),
                Errno::EACCES
            );
            trust.min_release_seq = 1;

            // Missing initramfs_descriptor_sha384 (even if validly signed) is rejected with EINVAL.
            let missing_id = serde_json::json!({
                "format": "os.release",
                "version": image::RELEASE_VERSION,
                "release_seq": 2,
                "initramfs": init_sha,
                "kernel_descriptor_sha384": raw_sha,
                "loader": { "client_kernel_sha384": k_sha },
            });
            let missing_id_bytes = serde_json::to_vec(&missing_id).unwrap();
            let missing_id_sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_RELEASE_V4,
                &missing_id_bytes,
                &release_seed,
                &slh_sk,
            );
            assert_eq!(
                ReleaseKernelBinding::verify_authenticated_release(
                    &missing_id_bytes,
                    &missing_id_sig,
                    &trust,
                )
                .unwrap_err(),
                Errno::EINVAL
            );

            let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let upg = AuthenticatedEspUpgrade::verify(
                &trust,
                &binding,
                &raw,
                &sig,
                &init_desc_raw,
                &init_desc_sig,
            )
            .unwrap();
            let opened = open_or_create_esp_with_seed(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-c2"),
                "3.0.0-os",
                CowFsConfig::local_browser(clock),
                EspSeedArtifacts {
                    kernel_raw: Some(&raw),
                    kernel_sig: Some(&sig),
                    initramfs_desc_raw: Some(&init_desc_raw),
                    initramfs_sig: Some(&init_desc_sig),
                    initramfs_sha384: Some(&binding.initramfs_sha384),
                    authenticated_upgrade: Some(upg),
                },
            )
            .await
            .unwrap();

            // ESP initramfs descriptor is seeded with release.initramfs digest (NOT EMPTY_SHA384) + .sig.
            let seeded_initrd =
                read_esp_initramfs_descriptor(&opened.fs, BOOT_DEFAULT_INITRD_PATH)
                    .await
                    .unwrap();
            assert_eq!(seeded_initrd.sha384, init_sha);
            assert_ne!(seeded_initrd.sha384, abi::boot::EMPTY_SHA384);
            assert!(esp_read_file(&opened.fs, &["initramfs-os.img.sig"]).await.is_ok());

            let state = read_esp_boot_state(&opened.fs, None, false).await.unwrap();

            // 1. Valid trust + matching C2/F1 binding succeeds.
            let got = verify_esp_boot_kernel(
                &opened.fs,
                &state.selected,
                &KernelVerificationPolicy {
                    trust: Some(&trust),
                    binding: Some(&binding),
                    allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(got, desc);

            // 1b. Second BLS `initrd` entry that is unsigned or mismatched MUST fail closed (not just `.first()`!).
            let mut multi_initrd = state.selected.clone();
            multi_initrd.initrd.push("/initramfs-extra.img".into());
            esp_write_file(&opened.fs, &[], "initramfs-extra.img", &init_desc_raw)
                .await
                .unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &multi_initrd,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&binding),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            // Adding a valid signature for the exact bound descriptor lets multi-initrd verify cleanly.
            esp_write_file(&opened.fs, &[], "initramfs-extra.img.sig", &init_desc_sig)
                .await
                .unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &multi_initrd,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&binding),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap(),
                desc
            );
            // A validly signed second initrd with a DIFFERENT digest MUST fail closed!
            let evil_initrd =
                abi::boot::default_initramfs_descriptor_with_digest("3.0.0", &other_sha);
            let evil_raw = serde_json::to_vec(&evil_initrd).unwrap();
            let evil_sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &evil_raw,
                &release_seed,
                &slh_sk,
            );
            esp_write_file(&opened.fs, &[], "initramfs-extra.img", &evil_raw)
                .await
                .unwrap();
            esp_write_file(&opened.fs, &[], "initramfs-extra.img.sig", &evil_sig)
                .await
                .unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &multi_initrd,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&binding),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // 2. Transplanted descriptor with different raw bytes / wrong kernel_descriptor_sha384 fails.
            let mut wrong_kd = binding.clone();
            wrong_kd.kernel_descriptor_sha384 = other_sha.clone();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&wrong_kd),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // 3. Wrong client_kernel_sha384 fails.
            let mut wrong_k = binding.clone();
            wrong_k.client_kernel_sha384 = other_sha.clone();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&wrong_k),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // 4. Wrong initramfs_sha384 fails.
            let mut wrong_init = binding.clone();
            wrong_init.initramfs_sha384 = other_sha.clone();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&wrong_init),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // 5. No trust -> fails closed EACCES unless allow_unsigned_kernel && binding.is_none().
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: None,
                        binding: None,
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: None,
                        binding: Some(&binding),
                        allow_unsigned_kernel: true,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: None,
                        binding: None,
                        allow_unsigned_kernel: true,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap(),
                desc
            );

            // 6. Tampered initramfs-os.img digest OR missing initramfs-os.img.sig fails closed.
            esp_unlink_file(&opened.fs, &[], "initramfs-os.img.sig")
                .await
                .unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&binding),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            esp_write_file(&opened.fs, &[], "initramfs-os.img.sig", &init_desc_sig)
                .await
                .unwrap();
            let bad_initrd =
                abi::boot::default_initramfs_descriptor_with_digest("3.0.0", &other_sha);
            esp_write_file(
                &opened.fs,
                &[],
                "initramfs-os.img",
                &serde_json::to_vec(&bad_initrd).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&binding),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );

            // 7. Missing .sig with trust present fails closed EVEN IF allow_unsigned_kernel=true.
            esp_unlink_file(&opened.fs, &[], "vmlinuz-os-wasm.sig")
                .await
                .unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &opened.fs,
                    &state.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: None,
                        allow_unsigned_kernel: true,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
        });
    }

    #[test]
    fn esp_upgrade_atomically_updates_default_os_files_and_preserves_custom_entries() {
        block_on(async {
            let release_seed = [0x66u8; 32];
            let (trust, slh_sk) = test_dual_trust(&release_seed, 2, 1);
            let mk_release = |ver: &str, seq: u64, k_tag: &[u8], i_tag: &[u8]| {
                let k_sha = image::digest(k_tag);
                let i_sha = image::digest(i_tag);
                let k_desc = abi::boot::default_kernel_descriptor_with_digests(ver, &k_sha, &i_sha);
                let k_raw = serde_json::to_vec(&k_desc).unwrap();
                let k_sig = test_sign_dual_bytes(
                    image::SIGNING_DOMAIN_KERNEL_V4,
                    &k_raw,
                    &release_seed,
                    &slh_sk,
                );
                let i_desc = abi::boot::default_initramfs_descriptor_with_digest(ver, &i_sha);
                let i_raw = serde_json::to_vec(&i_desc).unwrap();
                let i_sig = test_sign_dual_bytes(
                    image::SIGNING_DOMAIN_KERNEL_V4,
                    &i_raw,
                    &release_seed,
                    &slh_sk,
                );
                let rel_bytes = serde_json::to_vec(&serde_json::json!({
                    "format": "os.release",
                    "version": image::RELEASE_VERSION,
                    "release_seq": seq,
                    "initramfs": i_sha,
                    "kernel_descriptor_sha384": image::digest(&k_raw),
                    "initramfs_descriptor_sha384": image::digest(&i_raw),
                    "loader": { "client_kernel_sha384": k_sha },
                }))
                .unwrap();
                let rel_sig = test_sign_dual_bytes(
                    image::SIGNING_DOMAIN_RELEASE_V4,
                    &rel_bytes,
                    &release_seed,
                    &slh_sk,
                );
                let binding =
                    ReleaseKernelBinding::verify_authenticated_release(&rel_bytes, &rel_sig, &trust)
                        .unwrap();
                (k_desc, k_raw, k_sig, i_raw, i_sig, binding)
            };

            let (k_desc_a, k_raw_a, k_sig_a, i_raw_a, i_sig_a, bind_a) =
                mk_release("3.0.0-a", 1, b"kernel-a", b"initramfs-a");
            let (k_desc_b, k_raw_b, k_sig_b, i_raw_b, i_sig_b, bind_b) =
                mk_release("3.0.0-b", 2, b"kernel-b", b"initramfs-b");
            assert_ne!(k_raw_a, k_raw_b);
            assert_ne!(i_raw_a, i_raw_b);

            let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
            // Advance clock by 10 seconds on every call (> 5s dirty commit deadline) so any
            // unguarded multi-file write/rename would auto-commit mid-upgrade and fail atomicity!
            let clock_sec = std::cell::Cell::new(1_700_000_100u64);
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(move || {
                let next = clock_sec.get().saturating_add(10);
                clock_sec.set(next);
                Timespec { sec: next, nsec: 0 }
            });

            // 1. Seed fresh ESP with Release A and add user custom BLS entry + custom files.
            let upg_a = AuthenticatedEspUpgrade::verify(
                &trust, &bind_a, &k_raw_a, &k_sig_a, &i_raw_a, &i_sig_a,
            )
            .unwrap();
            let esp_a = open_or_create_esp_with_seed(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-upgrade-01"),
                "3.0.0-a",
                CowFsConfig::local_browser(Rc::clone(&clock)),
                EspSeedArtifacts {
                    kernel_raw: Some(&k_raw_a),
                    kernel_sig: Some(&k_sig_a),
                    initramfs_desc_raw: Some(&i_raw_a),
                    initramfs_sig: Some(&i_sig_a),
                    initramfs_sha384: Some(&bind_a.initramfs_sha384),
                    authenticated_upgrade: Some(upg_a),
                },
            )
            .await
            .unwrap();
            assert!(esp_a.newly_created);
            let state_a = read_esp_boot_state(&esp_a.fs, None, false).await.unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &esp_a.fs,
                    &state_a.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&bind_a),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap(),
                k_desc_a
            );
            let custom_entry = BlsEntry {
                id: "os-user-custom.conf".into(),
                source: BlsEntrySource::Local,
                qualified_id: "local:os-user-custom.conf".into(),
                title: "User Custom Entry".into(),
                version: Some("9.9.9".into()),
                machine_id: None,
                sort_key: Some("zzz".into()),
                linux: "/vmlinuz-user-custom".into(),
                initrd: vec!["/initramfs-user-custom.img".into()],
                options: vec!["root=cowfs:UUID=vol-upgrade-01 rw custom=1".into()],
                architecture: Some("wasm32".into()),
            };
            save_esp_entry(&esp_a.fs, &custom_entry, false).await.unwrap();
            esp_write_file(&esp_a.fs, &[], "vmlinuz-user-custom", b"user-kernel-data")
                .await
                .unwrap();
            esp_write_file(&esp_a.fs, &[], "initramfs-user-custom.img", b"user-initrd-data")
                .await
                .unwrap();
            esp_a.fs.commit_tx_group().await.unwrap();

            // 2. While `esp_a` holds the exclusive lock, Release B opens ESP read-only:
            //    MUST NOT write to RO ESP, and verification MUST fail closed on mismatched Release A files!
            let upg_b = AuthenticatedEspUpgrade::verify(
                &trust, &bind_b, &k_raw_b, &k_sig_b, &i_raw_b, &i_sig_b,
            )
            .unwrap();
            let esp_b_ro = open_or_create_esp_with_seed(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-upgrade-01"),
                "3.0.0-b",
                CowFsConfig::local_browser(Rc::clone(&clock)),
                EspSeedArtifacts {
                    kernel_raw: Some(&k_raw_b),
                    kernel_sig: Some(&k_sig_b),
                    initramfs_desc_raw: Some(&i_raw_b),
                    initramfs_sig: Some(&i_sig_b),
                    initramfs_sha384: Some(&bind_b.initramfs_sha384),
                    authenticated_upgrade: Some(upg_b),
                },
            )
            .await
            .unwrap();
            assert!(esp_b_ro.read_only);
            let state_ro = read_esp_boot_state(&esp_b_ro.fs, None, false).await.unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &esp_b_ro.fs,
                    &state_ro.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&bind_b),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            esp_b_ro.fs.close_clean().await.unwrap();
            esp_a.fs.close_clean().await.unwrap();
            let epoch_before_upgrade = head
                .read_head(&VolumeId(ESP_VOLUME_ID.to_string()))
                .await
                .unwrap()
                .epoch;

            // 3. Release exclusive lock -> boot Release B against Release A's existing ESP:
            //    Atomically updates all 4 default OS files in ONE CowTree transaction while
            //    preserving ALL user files!
            let esp_b = open_or_create_esp_with_seed(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-upgrade-01"),
                "3.0.0-b",
                CowFsConfig::local_browser(Rc::clone(&clock)),
                EspSeedArtifacts {
                    kernel_raw: Some(&k_raw_b),
                    kernel_sig: Some(&k_sig_b),
                    initramfs_desc_raw: Some(&i_raw_b),
                    initramfs_sig: Some(&i_sig_b),
                    initramfs_sha384: Some(&bind_b.initramfs_sha384),
                    authenticated_upgrade: Some(upg_b),
                },
            )
            .await
            .unwrap();
            assert!(!esp_b.newly_created);
            assert!(!esp_b.read_only);
            // All 4 default files updated in a single atomic transaction (+1 epoch).
            assert_eq!(esp_b.fs.current_head().epoch, epoch_before_upgrade + 1);
            let state_b = read_esp_boot_state(&esp_b.fs, None, false).await.unwrap();
            assert_eq!(
                verify_esp_boot_kernel(
                    &esp_b.fs,
                    &state_b.selected,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&bind_b),
                        allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                    },
                )
                .await
                .unwrap(),
                k_desc_b
            );
            assert_eq!(esp_read_file(&esp_b.fs, &["vmlinuz-os-wasm"]).await.unwrap(), k_raw_b);
            assert_eq!(esp_read_file(&esp_b.fs, &["vmlinuz-os-wasm.sig"]).await.unwrap(), k_sig_b);
            assert_eq!(esp_read_file(&esp_b.fs, &["initramfs-os.img"]).await.unwrap(), i_raw_b);
            assert_eq!(esp_read_file(&esp_b.fs, &["initramfs-os.img.sig"]).await.unwrap(), i_sig_b);
            // User custom BLS entry & custom files preserved untouched!
            assert!(state_b.entries.iter().any(|e| e.id == "os-user-custom.conf"));
            assert_eq!(
                esp_read_file(&esp_b.fs, &["vmlinuz-user-custom"]).await.unwrap(),
                b"user-kernel-data"
            );
            assert_eq!(
                esp_read_file(&esp_b.fs, &["initramfs-user-custom.img"]).await.unwrap(),
                b"user-initrd-data"
            );
            esp_b.fs.close_clean().await.unwrap();
            let epoch_before_reopen = head
                .read_head(&VolumeId(ESP_VOLUME_ID.to_string()))
                .await
                .unwrap()
                .epoch;

            // 4. Re-opening with identical Release B artifacts is a no-op (epoch unchanged).
            let esp_b2 = open_or_create_esp_with_seed(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-upgrade-01"),
                "3.0.0-b",
                CowFsConfig::local_browser(clock),
                EspSeedArtifacts {
                    kernel_raw: Some(&k_raw_b),
                    kernel_sig: Some(&k_sig_b),
                    initramfs_desc_raw: Some(&i_raw_b),
                    initramfs_sig: Some(&i_sig_b),
                    initramfs_sha384: Some(&bind_b.initramfs_sha384),
                    authenticated_upgrade: Some(upg_b),
                },
            )
            .await
            .unwrap();
            assert_eq!(esp_b2.fs.current_head().epoch, epoch_before_reopen);
            esp_b2.fs.close_clean().await.unwrap();
        });
    }

    #[test]
    fn unlock_crypttab_at_prefix_mounts_rw_ro_status_and_skips_non_unlockable() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;
            ensure_dir(&vfs, CRYPT_KEYS_DIR, 0o700).await.unwrap();
            ensure_dir(&vfs, "/var", 0o755).await.unwrap();
            ensure_dir(&vfs, "/var/crypt", 0o700).await.unwrap();

            let rw_key = b"rw-secret-keyfile";
            let ro_key = b"ro-secret-keyfile";
            write_file(&vfs, "/etc/cryptsetup-keys.d/rw.key", rw_key, 0o400)
                .await
                .unwrap();
            write_file(&vfs, "/etc/cryptsetup-keys.d/ro.key", ro_key, 0o400)
                .await
                .unwrap();

            let rw_img = make_luks2_with_payload(
                rw_key,
                "11111111-2222-3333-4444-555555555555",
                "rwvol",
                b"plaintext-rw-data",
            );
            let ro_img = make_luks2_with_payload(
                ro_key,
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "rovol",
                b"plaintext-ro-data",
            );

            write_file(&vfs, "/var/crypt/rw.img", &rw_img, 0o600)
                .await
                .unwrap();
            write_file(&vfs, "/var/crypt/ro.img", &ro_img, 0o600)
                .await
                .unwrap();

            let crypttab = "\
# test crypttab
rwdata /var/crypt/rw.img /etc/cryptsetup-keys.d/rw.key luks
rodata /var/crypt/ro.img /etc/cryptsetup-keys.d/ro.key luks,readonly
skip_noauto /var/crypt/rw.img /etc/cryptsetup-keys.d/rw.key luks,noauto
skip_none /var/crypt/rw.img none luks,nofail
skip_wrong /var/crypt/rw.img /etc/cryptsetup-keys.d/ro.key luks,nofail
skip_missing /var/crypt/does-not-exist.img /etc/cryptsetup-keys.d/rw.key luks,nofail
";
            write_file(&vfs, CRYPTTAB_PATH, crypttab.as_bytes(), 0o600)
                .await
                .unwrap();

            let (warnings, unlocked_names) =
                unlock_crypttab_at_prefix(&vfs, &dm_reg, "").await.unwrap();
            assert_eq!(warnings.len(), 3);
            assert_eq!(unlocked_names, vec!["rwdata".to_string(), "rodata".to_string()]);
            write_file(
                &vfs,
                CRYPTTAB_PATH,
                b"required /missing /etc/key luks",
                0o600,
            )
            .await
            .unwrap();
            let failure = unlock_crypttab_at_prefix(&vfs, &dm_reg, "")
                .await
                .unwrap_err();
            assert_eq!(failure.errno, Errno::ENOENT);
            assert!(failure.to_string().contains("required"));

            // `rwdata` unlocked as real dm-crypt device with mode 0600 and exact decrypted payload.
            let rw_st = vfs
                .statat(INIT_PID, StartAnchor::Root, "/dev/mapper/rwdata", false)
                .await
                .expect("rwdata mapper");
            assert_eq!(rw_st.mode & 0o777, 0o600);
            assert_eq!(rw_st.size, 1024 * 1024);
            assert_eq!(
                read_prefix(&vfs, "/dev/mapper/rwdata", b"plaintext-rw-data".len()).await,
                b"plaintext-rw-data"
            );

            // `rodata` unlocked with mode 0400 and exact decrypted payload.
            let ro_st = vfs
                .statat(INIT_PID, StartAnchor::Root, "/dev/mapper/rodata", false)
                .await
                .expect("rodata mapper");
            assert_eq!(ro_st.mode & 0o777, 0o400);
            assert_eq!(ro_st.size, 1024 * 1024);
            assert_eq!(
                read_prefix(&vfs, "/dev/mapper/rodata", b"plaintext-ro-data".len()).await,
                b"plaintext-ro-data"
            );

            // Skipped entries MUST NOT exist.
            for skipped in ["skip_noauto", "skip_none", "skip_wrong", "skip_missing"] {
                let err = vfs
                    .statat(
                        INIT_PID,
                        StartAnchor::Root,
                        &format!("/dev/mapper/{skipped}"),
                        false,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(err, Errno::ENOENT, "{skipped} should not be unlocked");
            }

            // Kernel DmCryptRegistry holds active non-secret LUKS2 mappings, and no secret keyfile exists in /run!
            let active_list = dm_reg.list_devices();
            assert_eq!(active_list.len(), 2);
            let rw_info = dm_reg.status("rwdata").unwrap();
            assert_eq!(rw_info.type_name, "LUKS2");
            assert_eq!(rw_info.cipher, "aes-xts-plain64");
            assert_eq!(rw_info.key_bits, 512);
            assert!(!rw_info.read_only);
            assert_eq!(rw_info.label, "rwvol");
            let ro_info = dm_reg.status("rodata").unwrap();
            assert!(ro_info.read_only);
            assert_eq!(ro_info.label, "rovol");

            // `/run/crypttab/status.json` contains only non-secret status metadata.
            let status_bytes = read_file_capped(&vfs, CRYPTTAB_STATUS_PATH, MAX_BOOT_FILE_BYTES)
                .await
                .expect("crypttab status.json");
            let status: BTreeMap<String, CryptMappingStatus> =
                serde_json::from_slice(&status_bytes).expect("parse status json");
            assert_eq!(status.len(), 2);
            assert!(!status["rwdata"].read_only);
            assert_eq!(status["rwdata"].label, "rwvol");
            assert!(status["rodata"].read_only);
            assert_eq!(status["rodata"].label, "rovol");
        });
    }

    #[test]
    fn mount_local_fstab_entries_skips_mounted_octal_escapes_and_respects_allow_mkdir() {
        block_on(async {
            let (vfs, _dm_reg) = boot_test_vfs().await;

            // Pre-mount a tmpfs at a path with a space (encoded as `\040` in mountinfo and fstab).
            ensure_dir(&vfs, "/mnt/already mounted", 0o755)
                .await
                .unwrap();
            vfs.mount(INIT_PID, "tmpfs", "/mnt/already mounted", Some("tmpfs"), 0, None)
                .await
                .expect("pre-mount spaced dir");
            write_file(&vfs, "/mnt/already mounted/keep.txt", b"stay", 0o644)
                .await
                .unwrap();

            // Prepare a bind source and existing destination.
            ensure_dir(&vfs, "/src_bind", 0o755).await.unwrap();
            write_file(&vfs, "/src_bind/hello.txt", b"bound-ok", 0o644)
                .await
                .unwrap();
            ensure_dir(&vfs, "/mnt/bind_dst", 0o755).await.unwrap();

            let fstab = "\
tmpfs /mnt/already\\040mounted tmpfs defaults 0 0
tmpfs /mnt/skip_noauto tmpfs noauto 0 0
tmpfs /mnt/skip_netdev tmpfs _netdev 0 0
/dev/swap0 none swap sw 0 0
/src_bind /mnt/bind_dst none bind 0 0
tmpfs /mnt/lazy_new tmpfs rw,nosuid 0 0
";
            write_file(&vfs, FSTAB_PATH, fstab.as_bytes(), 0o644)
                .await
                .unwrap();

            // With `allow_mkdir = false`: binds existing target, skips already-mounted & non-auto,
            // and does NOT create missing `/mnt/lazy_new` (keeping clean forks untouched).
            let failure = mount_local_fstab_entries(&vfs, false).await.unwrap_err();
            assert!(failure.to_string().contains("/mnt/lazy_new"));
            assert_eq!(failure.errno, Errno::ENOENT);
            write_file(
                &vfs,
                FSTAB_PATH,
                fstab.replace("rw,nosuid", "rw,nosuid,nofail").as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            assert_eq!(
                mount_local_fstab_entries(&vfs, false).await.unwrap().len(),
                1
            );
            assert_eq!(
                read_text(&vfs, "/mnt/already mounted/keep.txt").await,
                "stay"
            );
            assert_eq!(read_text(&vfs, "/mnt/bind_dst/hello.txt").await, "bound-ok");
            assert_eq!(
                vfs.statat(INIT_PID, StartAnchor::Root, "/mnt/lazy_new", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // With `allow_mkdir = true`: creates and mounts `/mnt/lazy_new`, still skips others.
            assert!(
                mount_local_fstab_entries(&vfs, true)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let lazy_st = vfs
                .statat(INIT_PID, StartAnchor::Root, "/mnt/lazy_new", false)
                .await
                .expect("/mnt/lazy_new created and mounted");
            assert_eq!(lazy_st.kind(), S_IFDIR);
            let mi = read_text(&vfs, "/proc/1/mountinfo").await;
            assert!(mi.contains(" /mnt/lazy_new "), "mountinfo: {mi}");
            assert!(mi.contains(" /mnt/already\\040mounted "), "mountinfo: {mi}");
            assert_eq!(
                read_text(&vfs, "/mnt/already mounted/keep.txt").await,
                "stay"
            );
            for skipped in ["/mnt/skip_noauto", "/mnt/skip_netdev"] {
                assert_eq!(
                    vfs.statat(INIT_PID, StartAnchor::Root, skipped, false)
                        .await
                        .unwrap_err(),
                    Errno::ENOENT
                );
            }
        });
    }

    #[test]
    fn inspect_boot_menu_returns_complete_live_snapshot() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;
            ensure_dir(&vfs, CRYPT_KEYS_DIR, 0o700).await.unwrap();
            ensure_dir(&vfs, "/var", 0o755).await.unwrap();
            ensure_dir(&vfs, "/var/crypt", 0o700).await.unwrap();

            let key = b"snap-key";
            write_file(&vfs, "/etc/cryptsetup-keys.d/s.key", key, 0o400)
                .await
                .unwrap();
            let img = make_luks2_with_payload(
                key,
                "99999999-8888-7777-6666-555555555555",
                "snap",
                b"snap-plain",
            );
            write_file(&vfs, "/var/crypt/s.img", &img, 0o600)
                .await
                .unwrap();
            write_file(
                &vfs,
                CRYPTTAB_PATH,
                b"snapvol /var/crypt/s.img /etc/cryptsetup-keys.d/s.key luks\n",
                0o600,
            )
            .await
            .unwrap();

            let active = prepare_linux_boot_at_prefix(
                &vfs,
                &dm_reg,
                "",
                Some("vol-snap"),
                Some("abc123"),
                true,
                None,
                None,
            )
            .await
            .unwrap();
            write_file(&vfs, BOOT_ONESHOT_PATH, b"os-local.conf\n", 0o644)
                .await
                .unwrap();

            let snap = inspect_boot_menu(&vfs, &dm_reg).await;
            assert_eq!(snap.oneshot.as_deref(), Some("os-local.conf"));
            assert_eq!(snap.entries.len(), 1);
            assert_eq!(snap.entries[0].id, BOOT_DEFAULT_ENTRY_ID);
            assert_eq!(
                snap.active.as_ref().map(|a| a.entry_id.as_str()),
                Some(active.entry_id.as_str())
            );
            assert_eq!(snap.cmdline, active.cmdline);
            assert!(!snap.fstab.is_empty());
            assert_eq!(snap.crypttab.len(), 1);
            assert_eq!(snap.crypttab[0].name, "snapvol");
            assert_eq!(snap.crypt_active.len(), 1);
            assert_eq!(snap.crypt_active[0].name, "snapvol");
            assert_eq!(snap.crypt_active[0].type_name, "LUKS2");
            assert_eq!(snap.loader.default.as_deref(), Some(BOOT_DEFAULT_ENTRY_ID));
        });
    }

    #[test]
    fn streamed_keyslot_read_len_bounds_to_af_payload_not_full_area_size() {
        // 64-byte master key * 4000 AF stripes = 256_000 bytes (aligned to 512B),
        // even when keyslot area_size is 128 MiB!
        let (af_len, read_len) =
            streamed_keyslot_read_len(64, 4000, 128 * 1024 * 1024).unwrap();
        assert_eq!(af_len, 256_000);
        assert_eq!(read_len, 256_000);
        // Area smaller than AF payload is rejected cleanly.
        assert_eq!(
            streamed_keyslot_read_len(64, 4000, 4096).unwrap_err(),
            Errno::EINVAL
        );
        // Excessive AF stripe count (> MAX_AF_STRIPES) is rejected cleanly.
        assert_eq!(
            streamed_keyslot_read_len(64, 500_000, 128 * 1024 * 1024).unwrap_err(),
            Errno::EINVAL
        );
        // Non-512B-aligned AF payload rounds up to the next 512-byte sector boundary.
        let (af_len2, read_len2) =
            streamed_keyslot_read_len(32, 4001, 128 * 1024 * 1024).unwrap();
        assert_eq!(af_len2, 32 * 4001);
        assert_eq!(read_len2 % 512, 0);
        assert!(read_len2 >= af_len2 && read_len2 - af_len2 < 512);
    }

    #[test]
    fn crypttab_subsequent_failure_unwinds_partially_unlocked_mappers_for_stage0_retry() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;
            ensure_dir(&vfs, CRYPT_KEYS_DIR, 0o700).await.unwrap();
            ensure_dir(&vfs, "/var", 0o755).await.unwrap();
            ensure_dir(&vfs, "/var/crypt", 0o700).await.unwrap();

            let key1 = b"first-entry-key";
            write_file(&vfs, "/etc/cryptsetup-keys.d/first.key", key1, 0o400)
                .await
                .unwrap();
            let img1 = make_luks2_with_payload(
                key1,
                "12121212-3434-5656-7878-909090909090",
                "first",
                b"first-payload",
            );
            write_file(&vfs, "/var/crypt/first.img", &img1, 0o600)
                .await
                .unwrap();

            // First entry succeeds, second required entry fails -> first MUST be unwound!
            let failing_crypttab = "\
firstvol /var/crypt/first.img /etc/cryptsetup-keys.d/first.key luks
secondvol /var/crypt/missing.img /etc/cryptsetup-keys.d/first.key luks
";
            write_file(&vfs, CRYPTTAB_PATH, failing_crypttab.as_bytes(), 0o600)
                .await
                .unwrap();
            let err = unlock_crypttab_at_prefix(&vfs, &dm_reg, "")
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ENOENT);
            assert!(dm_reg.list_devices().is_empty());
            assert_eq!(
                vfs.statat(INIT_PID, StartAnchor::Root, "/dev/mapper/firstvol", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // Retrying from Stage 0 with a fixed crypttab MUST NOT hit EEXIST on `firstvol`!
            write_file(
                &vfs,
                CRYPTTAB_PATH,
                b"firstvol /var/crypt/first.img /etc/cryptsetup-keys.d/first.key luks\n",
                0o600,
            )
            .await
            .unwrap();
            let (warnings, unlocked) = unlock_crypttab_at_prefix(&vfs, &dm_reg, "")
                .await
                .expect("retry after unwind must succeed without EEXIST");
            assert!(warnings.is_empty());
            assert_eq!(unlocked, vec!["firstvol".to_string()]);
            assert_eq!(dm_reg.list_devices().len(), 1);
            assert_eq!(
                read_prefix(&vfs, "/dev/mapper/firstvol", b"first-payload".len()).await,
                b"first-payload"
            );
        });
    }

    #[test]
    fn native_wasm_validator_rejects_malformed_code_bodies_and_accepts_valid_modules() {
        // Minimal valid WASM module: header + type () -> () + func 0 + code body `end` (0x0b).
        let valid_wasm: Vec<u8> = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version 1
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: 1 func () -> ()
            0x03, 0x02, 0x01, 0x00, // function section: func 0 -> type 0
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code section: 0 locals, `end`
        ];
        assert!(validate_wasm_module(&valid_wasm).is_ok());

        // Malformed code section: type mismatch (pushes i32 onto stack for () -> () function!).
        // The old manual parser skipped section 10 (`_ => {}`) and falsely accepted this!
        let bad_stack_wasm: Vec<u8> = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00,
            0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // i32.const 42; end
        ];
        assert_eq!(validate_wasm_module(&bad_stack_wasm), Err(Errno::ENOEXEC));

        // Malformed code section: invalid opcode 0xff inside function body.
        let bad_opcode_wasm: Vec<u8> = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00,
            0x0a, 0x05, 0x01, 0x03, 0x00, 0xff, 0x0b,
        ];
        assert_eq!(validate_wasm_module(&bad_opcode_wasm), Err(Errno::ENOEXEC));
    }

    #[test]
    fn stream_open_luks2_rejects_unsupported_headers_and_skips_unsupported_keyslot_updating_meta() {
        use std::io::Cursor;

        fn rewrite_both_headers(img: &mut [u8], mutate: impl FnOnce(&mut os_luks2::header::Luks2Metadata)) {
            let mut cur = Cursor::new(&img[..]);
            let loaded = os_luks2::header::load_headers(&mut cur).unwrap();
            let mut meta = loaded.active.metadata;
            mutate(&mut meta);
            let json = serde_json::to_string(&meta).unwrap();
            let mut primary = loaded.active.binary.clone();
            primary.is_secondary = false;
            primary.hdr_offset = 0;
            let mut secondary = primary.clone();
            secondary.is_secondary = true;
            secondary.hdr_offset = primary.hdr_size;
            secondary.salt[0] ^= 0xff;
            let p_bytes = primary.serialize_with_json(json.as_bytes()).unwrap();
            let s_bytes = secondary.serialize_with_json(json.as_bytes()).unwrap();
            let hsz = primary.hdr_size as usize;
            img[..hsz].copy_from_slice(&p_bytes);
            img[hsz..hsz * 2].copy_from_slice(&s_bytes);
        }

        block_on(async {
            let (vfs, _dm_reg) = boot_test_vfs().await;

            // 1. Container with `dm-integrity` segment must fail immediately with EOPNOTSUPP.
            let mut integrity_img = make_luks2_with_payload(
                b"slot-pass",
                "aaaaaaaa-1111-4222-8333-444444444444",
                "integrity",
                b"payload",
            );
            rewrite_both_headers(&mut integrity_img, |meta| {
                meta.segments.get_mut("0").unwrap().integrity = Some(serde_json::json!({
                    "type": "hmac(sha256)",
                    "journal_encryption": "none",
                    "journal_integrity": "none",
                }));
            });
            write_file(&vfs, "/integrity.img", &integrity_img, 0o600)
                .await
                .unwrap();
            let fd = vfs
                .openat(INIT_PID, StartAnchor::Root, "/integrity.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let f = vfs.process_fds(INIT_PID).unwrap().borrow().get(fd).unwrap();
            let _ = vfs.close(INIT_PID, fd).await;
            assert_eq!(
                stream_open_luks2(&f, integrity_img.len() as u64, b"slot-pass")
                    .await
                    .unwrap_err(),
                Errno::EOPNOTSUPP
            );

            // 2. Slot 0 uses unsupported area encryption + 256-bit key_size while Slot 1 is a valid
            //    512-bit pbkdf2 slot -> stream_open_luks2 skips slot 0, unlocks slot 1, and updates
            //    `info.key_bits = 512` and `info.kdf = "pbkdf2"`.
            let mut multi_slot_img = make_luks2_with_payload(
                b"slot1-pass",
                "bbbbbbbb-1111-4222-8333-555555555555",
                "multislot",
                b"payload",
            );
            rewrite_both_headers(&mut multi_slot_img, |meta| {
                let real_slot = meta.keyslots.remove("0").unwrap();
                let mut bad_slot0 = real_slot.clone();
                bad_slot0.key_size = 32; // differs from slot 1 (64 bytes = 512 bits)
                bad_slot0.area.encryption = Some("serpent-xts-plain64".into());
                // Place bad_slot0 non-overlapping after real_slot inside the keyslots area.
                let next_off = real_slot.area.offset + real_slot.area.size;
                bad_slot0.area.offset = next_off;
                meta.keyslots.insert("0".into(), bad_slot0);
                meta.keyslots.insert("1".into(), real_slot);
                for d in meta.digests.values_mut() {
                    d.keyslots = vec!["0".into(), "1".into()];
                }
            });
            write_file(&vfs, "/multislot.img", &multi_slot_img, 0o600)
                .await
                .unwrap();
            let fd = vfs
                .openat(INIT_PID, StartAnchor::Root, "/multislot.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let f = vfs.process_fds(INIT_PID).unwrap().borrow().get(fd).unwrap();
            let _ = vfs.close(INIT_PID, fd).await;
            let unlocked = stream_open_luks2(&f, multi_slot_img.len() as u64, b"slot1-pass")
                .await
                .expect("slot 1 must unlock cleanly after skipping unsupported slot 0");
            assert_eq!(unlocked.keyslot_id, "1");
            assert_eq!(unlocked.info.key_bits, 512);
            assert_eq!(unlocked.info.kdf, "pbkdf2");
        });
    }

    #[test]
    fn crypttab_at_sysroot_prefix_opens_dev_backing_in_live_stage1_dev() {
        use vfs::loopdev::{LoopDeviceBackend, LoopNodeManager, LoopRegistry};
        block_on(async {
            let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
            let root_fs = Rc::new(MemFs::new(
                FsId("memfs:stage1".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
            let vfs = Vfs::boot(
                "test-crypttab-dev",
                Rc::new(MountBacking::new(
                    root_fs as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                "memfs",
                factory,
            )
            .await
            .unwrap();
            for dir in ["/dev", "/run", "/sysroot", "/sysroot/etc", "/sysroot/etc/cryptsetup-keys.d"] {
                ensure_dir(&vfs, dir, 0o755).await.unwrap();
            }

            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let loop_reg = LoopRegistry::new();
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs".into()),
                2,
                Box::new(|| (1_700_000_000, 0)),
                DmCryptDeviceBackend::new(
                    Arc::clone(&dm_reg),
                    LoopDeviceBackend::new(loop_reg.clone(), DefaultDeviceBackend),
                ),
            ));
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            dev_fs
                .mknod(&root_cred, &dev_fs.root(), "loop-control", 0o660, "loop:control")
                .await
                .unwrap();
            loop_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn LoopNodeManager>);
            dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(
                    dev_fs as Rc<dyn Filesystem>,
                    FsType::DevTmpFs,
                )),
                None,
                "devtmpfs",
                "/dev",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            let key = b"stage1-dev-backing-key";
            write_file(
                &vfs,
                "/sysroot/etc/cryptsetup-keys.d/devvault.key",
                key,
                0o400,
            )
            .await
            .unwrap();
            let img = make_luks2_with_payload(
                key,
                "cccccccc-1111-4222-8333-666666666666",
                "devvault",
                b"stage1-dev-payload",
            );
            write_file(&vfs, "/backing.img", &img, 0o600).await.unwrap();
            let fd = vfs
                .openat(INIT_PID, StartAnchor::Root, "/backing.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            let idx = loop_reg.get_free(&Cred::root()).unwrap() as usize;
            loop_reg.set_fd(&vfs, INIT_PID, idx, fd).await.unwrap();
            let _ = vfs.close(INIT_PID, fd).await;

            // Reference live `/dev/loop0` inside `/sysroot/etc/crypttab` (while `/sysroot/dev` does not even exist!).
            write_file(
                &vfs,
                "/sysroot/etc/crypttab",
                b"devvault /dev/loop0 /etc/cryptsetup-keys.d/devvault.key luks\n",
                0o600,
            )
            .await
            .unwrap();

            let (warnings, unlocked) = unlock_crypttab_at_prefix(&vfs, &dm_reg, "/sysroot")
                .await
                .expect("crypttab /dev/loop0 must open in live Stage 1 /dev");
            assert!(warnings.is_empty());
            assert_eq!(unlocked, vec!["devvault".to_string()]);
            assert_eq!(
                read_prefix(&vfs, "/dev/mapper/devvault", b"stage1-dev-payload".len()).await,
                b"stage1-dev-payload"
            );
        });
    }

    #[test]
    fn phase3_source_qualified_bls_isolation_and_sidecar_validation() {
        block_on(async {
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_780_000_000,
                nsec: 0,
            });
            let head_local = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack_local = Rc::new(cowtree::memory::MemoryPackStore::new());
            let local_esp = open_or_create_esp(
                head_local,
                pack_local,
                Some("local-vol"),
                "4.0.0-os",
                CowFsConfig::local_browser(clock.clone()),
            )
            .await
            .unwrap();

            let head_cloud = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack_cloud = Rc::new(cowtree::memory::MemoryPackStore::new());
            let cloud_esp = open_or_create_esp(
                head_cloud,
                pack_cloud,
                Some("cloud-vol"),
                "4.0.0-os",
                CowFsConfig::local_browser(clock),
            )
            .await
            .unwrap();

            // Write distinct lex-ordered sidecars for IDENTICAL filename `os-local.conf` on local vs cloud ESP.
            esp_write_file(
                &local_esp.fs,
                &["loader", "entries", "os-local.conf.extra.d"],
                "20-second.cmdline",
                b"quiet",
            )
            .await
            .unwrap();
            esp_write_file(
                &local_esp.fs,
                &["loader", "entries", "os-local.conf.extra.d"],
                "10-first.addon",
                b"local-addon-bytes",
            )
            .await
            .unwrap();
            esp_write_file(
                &cloud_esp.fs,
                &["loader", "entries", "os-local.conf.extra.d"],
                "10-first.addon",
                b"cloud-addon-bytes",
            )
            .await
            .unwrap();

            let cloud_src = BlsEntrySource::Cloud {
                tenant: "acme".into(),
                volume_id: "boot-1".into(),
            };
            let local_state = read_esp_boot_state(&local_esp.fs, Some("os-local.conf"), false)
                .await
                .unwrap();
            assert_eq!(local_state.selected.source, BlsEntrySource::Local);
            assert_eq!(local_state.selected.qualified_id, "local:os-local.conf");

            // Legacy bare `os-local.conf` MUST NOT match a Cloud ESP entry!
            let bare_on_cloud = read_esp_boot_state_for_source(
                &*cloud_esp.fs,
                cloud_src.clone(),
                "boot-1",
                true,
                Some("os-local.conf"),
                false,
            )
            .await
            .unwrap_err();
            assert_eq!(bare_on_cloud.errno, Errno::ENOENT);

            // Cross-tenant/volume cloud selector MUST NOT match!
            let wrong_cloud = read_esp_boot_state_for_source(
                &*cloud_esp.fs,
                cloud_src.clone(),
                "boot-1",
                true,
                Some("cloud:other/boot-2/os-local.conf"),
                false,
            )
            .await
            .unwrap_err();
            assert_eq!(wrong_cloud.errno, Errno::ENOENT);

            // Exact qualified Cloud ID selects strictly from Cloud ESP.
            let cloud_state = read_esp_boot_state_for_source(
                &*cloud_esp.fs,
                cloud_src.clone(),
                "boot-1",
                true,
                Some("cloud:acme/boot-1/os-local.conf"),
                false,
            )
            .await
            .unwrap();
            assert_eq!(cloud_state.selected.source, cloud_src);
            assert_eq!(
                cloud_state.selected.qualified_id,
                "cloud:acme/boot-1/os-local.conf"
            );
            assert_ne!(
                local_state.selected.qualified_id,
                cloud_state.selected.qualified_id
            );

            // Globs in combined entry lists NEVER cross between Local and Cloud!
            let combined = vec![cloud_state.selected.clone(), local_state.selected.clone()];
            let loader = LoaderConfig {
                default: Some("os-*.conf".into()),
                ..LoaderConfig::default()
            };
            let (picked_local, _) =
                select_entry_scoped(&combined, &loader, None, None, false, &BlsEntrySource::Local)
                    .unwrap();
            assert_eq!(picked_local.qualified_id, "local:os-local.conf");
            let (picked_cloud, _) =
                select_entry_scoped(&combined, &loader, None, None, false, &cloud_src).unwrap();
            assert_eq!(picked_cloud.qualified_id, "cloud:acme/boot-1/os-local.conf");

            // Local ESP mutations reject `cloud:` defaults and Cloud-sourced entries.
            assert_eq!(
                write_esp_default(&local_esp.fs, "cloud:acme/boot-1/os-local.conf")
                    .await
                    .unwrap_err(),
                Errno::EINVAL
            );
            write_esp_default(&local_esp.fs, "local:os-local.conf")
                .await
                .unwrap();
            assert_eq!(
                save_esp_entry(&local_esp.fs, &cloud_state.selected, false)
                    .await
                    .unwrap_err(),
                Errno::EINVAL
            );

            // Sidecars are strictly lexicographically ordered and isolated per ESP.
            let local_sc = discover_esp_entry_sidecars(&local_esp.fs, "os-local.conf")
                .await
                .unwrap();
            assert_eq!(local_sc.len(), 2);
            assert_eq!(local_sc[0].name, "10-first.addon");
            assert_eq!(local_sc[0].kind, "addon");
            assert_eq!(local_sc[0].sha384, image::digest(b"local-addon-bytes"));
            assert_eq!(local_sc[1].name, "20-second.cmdline");
            assert_eq!(local_sc[1].kind, "cmdline");

            let cloud_sc = discover_esp_entry_sidecars(&cloud_esp.fs, "os-local.conf")
                .await
                .unwrap();
            assert_eq!(cloud_sc.len(), 1);
            assert_eq!(cloud_sc[0].sha384, image::digest(b"cloud-addon-bytes"));

            // Symlink inside `.extra.d/` MUST be rejected (`ELOOP`).
            let cred = Cred::root();
            let extra_dir = esp_ensure_dir(
                &local_esp.fs,
                &["loader", "entries", "os-local.conf.extra.d"],
            )
            .await
            .unwrap();
            local_esp
                .fs
                .symlink(&cred, &extra_dir, "30-evil.conf", "/etc/shadow")
                .await
                .unwrap();
            assert_eq!(
                discover_esp_entry_sidecars(&local_esp.fs, "os-local.conf")
                    .await
                    .unwrap_err(),
                Errno::ELOOP
            );
            local_esp
                .fs
                .unlink(&cred, &extra_dir, "30-evil.conf")
                .await
                .unwrap();

            // Oversized sidecar (> 8 MiB Phase 4 cap) MUST be rejected (`EFBIG`).
            let huge = vec![0xABu8; MAX_EXTRA_SIDECAR_FILE_BYTES + 1];
            esp_write_file(
                &local_esp.fs,
                &["loader", "entries", "os-local.conf.extra.d"],
                "99-huge.raw",
                &huge,
            )
            .await
            .unwrap();
            assert_eq!(
                discover_esp_entry_sidecars(&local_esp.fs, "os-local.conf")
                    .await
                    .unwrap_err(),
                Errno::EFBIG
            );
        });
    }

    #[test]
    fn phase3_locked_boot_policy_write_once_pre_crypttab_and_interactive_prompt() {
        block_on(async {
            let (vfs, dm_reg) = boot_test_vfs().await;
            ensure_dir(&vfs, "/sysroot", 0o755).await.unwrap();
            ensure_dir(&vfs, "/sysroot/etc", 0o755).await.unwrap();
            ensure_dir(&vfs, "/sysroot/var", 0o755).await.unwrap();
            let luks_img = make_luks2_with_payload(
                b"correct-horse-battery",
                "11111111-2222-3333-4444-555555555555",
                "interactive-var",
                b"unlocked-payload!",
            );
            write_file(&vfs, "/sysroot/var/vault.luks", &luks_img, 0o600)
                .await
                .unwrap();
            write_file(
                &vfs,
                "/sysroot/etc/crypttab",
                b"varcrypt /var/vault.luks none luks,tries=3\n",
                0o600,
            )
            .await
            .unwrap();

            let entry = default_local_bls_entry(Some("vol-1"), "4.0.0-os");
            let kernel = default_kernel_descriptor("4.0.0-os");
            let cmdline = effective_cmdline(&entry, None);
            let policy = build_locked_boot_policy(&entry, &kernel, Vec::new(), &cmdline).unwrap();

            // Calling publish_active_boot_entry_tracked_with_policy BEFORE locking `/run/os/boot-policy.json` fails closed!
            let err_before_lock = publish_active_boot_entry_tracked_with_policy_and_prompter(
                &vfs,
                &dm_reg,
                "/sysroot",
                &entry,
                &cmdline,
                false,
                "4.0.0-os",
                kernel.clone(),
                Some(&policy),
                |_req| async { Some(Zeroizing::new(b"correct-horse-battery".to_vec())) },
            )
            .await
            .unwrap_err();
            assert_eq!(err_before_lock.errno, Errno::EPERM);

            // Lock write-once cell & write `/run/os/boot-policy.json` (`0444`).
            let mut cell = BootPolicyCell::new();
            lock_and_publish_boot_policy(&vfs, &mut cell, policy.clone())
                .await
                .unwrap();
            let st = vfs
                .statat(INIT_PID, StartAnchor::Root, BOOT_POLICY_PATH, false)
                .await
                .unwrap();
            assert_eq!(st.mode & 0o777, 0o444);

            // Any post-lock mutation of policy, `/proc/cmdline`, or file MUST fail with EPERM!
            assert_eq!(cell.lock(policy.clone()).unwrap_err().errno, Errno::EPERM);
            assert_eq!(
                cell.try_set_cmdline(&vfs, "root=tmpfs:evil").unwrap_err().errno,
                Errno::EPERM
            );
            assert_eq!(
                publish_locked_boot_policy_file(&vfs, &policy)
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );

            // Interactive crypttab unlock: verify policy is ALREADY locked on disk inside prompter,
            // attempt 1 returns wrong passphrase (triggers retry with error message), attempt 2 succeeds!
            let seen_reqs = Rc::new(std::cell::RefCell::new(Vec::<CrypttabPromptRequest>::new()));
            let saw_locked_policy = Rc::new(std::cell::Cell::new(false));
            let vfs_probe = vfs.clone();
            let seen_clone = Rc::clone(&seen_reqs);
            let saw_clone = Rc::clone(&saw_locked_policy);
            let (active, mappers) = publish_active_boot_entry_tracked_with_policy_and_prompter(
                &vfs,
                &dm_reg,
                "/sysroot",
                &entry,
                &cmdline,
                false,
                "4.0.0-os",
                kernel.clone(),
                Some(&policy),
                move |req| {
                    let vfs_p = vfs_probe.clone();
                    let seen = Rc::clone(&seen_clone);
                    let saw = Rc::clone(&saw_clone);
                    async move {
                        let raw = read_file_capped(&vfs_p, BOOT_POLICY_PATH, MAX_BOOT_FILE_BYTES)
                            .await
                            .expect("boot-policy.json MUST exist before crypttab prompt");
                        let on_disk: LockedBootPolicy = serde_json::from_slice(&raw).unwrap();
                        assert_eq!(on_disk.qualified_id, req.qualified_entry_id);
                        saw.set(true);
                        let attempt = req.attempt;
                        seen.borrow_mut().push(req);
                        if attempt == 1 {
                            Some(Zeroizing::new(b"wrong-passphrase".to_vec()))
                        } else {
                            Some(Zeroizing::new(b"correct-horse-battery".to_vec()))
                        }
                    }
                },
            )
            .await
            .unwrap();
            assert!(saw_locked_policy.get());
            assert_eq!(active.qualified_id, "local:os-local.conf");
            assert_eq!(active.source, BlsEntrySource::Local);
            assert_eq!(mappers, vec!["varcrypt".to_string()]);
            {
                let reqs = seen_reqs.borrow();
                assert_eq!(reqs.len(), 2);
                assert_eq!(reqs[0].qualified_entry_id, "local:os-local.conf");
                assert_eq!(reqs[0].attempt, 1);
                assert_eq!(reqs[0].max_tries, 3);
                assert!(reqs[0].error.is_none());
                assert_eq!(reqs[1].attempt, 2);
                assert!(reqs[1].error.is_some());
            }
            assert_eq!(
                read_prefix(&vfs, "/dev/mapper/varcrypt", b"unlocked-payload!".len()).await,
                b"unlocked-payload!"
            );
            unwind_dm_mappers(&dm_reg, &mappers).await;

            // Wrong passphrase exhausting tries=2 returns EACCES without creating mapper.
            write_file(
                &vfs,
                "/sysroot/etc/crypttab",
                b"varcrypt /var/vault.luks none luks,tries=2\n",
                0o600,
            )
            .await
            .unwrap();
            let err_exhaust = unlock_crypttab_at_prefix_with_prompter(
                &vfs,
                &dm_reg,
                "/sysroot",
                "local:os-local.conf",
                |_req| async { Some(Zeroizing::new(b"still-wrong".to_vec())) },
            )
            .await
            .unwrap_err();
            assert_eq!(err_exhaust.errno, Errno::EACCES);

            // Cancelled prompt (`None`) with `nofail` succeeds with warning and zero unlocked mappers.
            write_file(
                &vfs,
                "/sysroot/etc/crypttab",
                b"varcrypt /var/vault.luks - luks,nofail,tries=2\n",
                0o600,
            )
            .await
            .unwrap();
            let (warns, unlocked_nf) = unlock_crypttab_at_prefix_with_prompter(
                &vfs,
                &dm_reg,
                "/sysroot",
                "local:os-local.conf",
                |_req| async { None },
            )
            .await
            .unwrap();
            assert_eq!(warns.len(), 1);
            assert!(unlocked_nf.is_empty());

            // Reset ONLY on reboot allows re-locking cleanly.
            cell.reset_for_reboot();
            assert!(!cell.is_locked());
            cell.lock(policy).unwrap();
            assert!(cell.is_locked());
        });
    }

    #[test]
    fn phase3_policy_bound_fstab_validation_rejects_unsafe_entries() {
        let entry = default_local_bls_entry(Some("vol-1"), "4.0.0-os");
        let kernel = default_kernel_descriptor("4.0.0-os");
        let cmdline = format!("{} systemd.volatile=yes", effective_cmdline(&entry, None));
        let policy = build_locked_boot_policy(&entry, &kernel, Vec::new(), &cmdline).unwrap();
        assert!(policy.volatile_mode);

        let mounted: BTreeSet<String> = ["/", "/boot", "/usr", "/tmp", "/proc", "/dev", "/run"]
            .into_iter()
            .map(String::from)
            .collect();
        let active_mappers: BTreeSet<String> = ["vault0".to_string()].into_iter().collect();

        let check = |line: &str| {
            let e = parse_fstab(line).pop().expect("valid fstab row");
            let o = e.parsed_options();
            validate_fstab_entry_against_policy(&e, &o, Some(&policy), &active_mappers, &mounted)
        };

        // Canonical default_fstab rows pass!
        for line in default_fstab(Some("vol-1")).lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            assert!(check(t).is_ok(), "default fstab line rejected: {t}");
        }
        // Valid custom mount & active crypttab mapper pass!
        assert!(check("tmpfs /mnt/scratch tmpfs rw,nodev,nosuid 0 0").is_ok());
        assert!(check("/dev/mapper/vault0 /mnt/vault cowfs rw,nodev,nosuid 0 0").is_ok());
        assert!(check("tmpfs /var tmpfs rw,nodev,nosuid 0 0").is_ok());
        assert!(check("tmpfs /home tmpfs rw,nodev,nosuid 0 0").is_ok());
        assert!(check("tmpfs /root tmpfs rw,nodev,nosuid 0 0").is_ok());
        assert!(check("remote:volume:v1 /mnt/rem cowfs rw,_netdev 0 0").is_ok());

        // Reject shadowing/remounting locked system paths & traversal!
        for bad in [
            "tmpfs /etc tmpfs rw,nofail 0 0",
            "tmpfs /etc/shadow tmpfs rw 0 0",
            "tmpfs /usr tmpfs rw 0 0",
            "tmpfs //usr tmpfs rw 0 0",
            "tmpfs /usr// tmpfs rw 0 0",
            "tmpfs ///usr//bin tmpfs rw 0 0",
            "tmpfs //etc//shadow tmpfs rw 0 0",
            "tmpfs ///boot/loader tmpfs rw 0 0",
            "tmpfs /tmp// tmpfs rw 0 0",
            "UUID=vol-1 /// cowfs rw,remount 0 0",
            "tmpfs /boot tmpfs rw 0 0",
            "tmpfs /proc tmpfs rw 0 0",
            "tmpfs /dev tmpfs rw 0 0",
            "tmpfs /sys tmpfs rw 0 0",
            "tmpfs /run tmpfs rw 0 0",
            "UUID=vol-1 / cowfs rw,remount 0 0",
            "/mnt/evil /usr/bin none bind 0 0",
            "tmpfs /mnt/../etc tmpfs rw 0 0",
            "tmpfs /tmp tmpfs rw 0 0", // weakened nodev/nosuid
            "/dev/mapper/unlisted /mnt/bad cowfs rw 0 0", // not in active crypttab
            "remote:volume:v1 /mnt/rem cowfs rw 0 0", // missing _netdev
            "cloud-public /mnt/pub sharefs ro 0 0", // missing _netdev
            "/dev/mapper/vault0 /var cowfs rw 0 0", // RW non-tmpfs /var under systemd.volatile=yes
            "/dev/mapper/vault0 /home cowfs rw 0 0", // H4: RW persistent /home under systemd.volatile=yes
            "/dev/mapper/vault0 /home/alice cowfs rw 0 0", // H4: RW persistent /home subdir under volatile
            "/dev/mapper/vault0 /root cowfs rw 0 0", // H4: RW persistent /root under systemd.volatile=yes
            "/mnt/evil /home none bind 0 0", // H4: RW bind mount onto volatile /home
        ] {
            assert_eq!(
                check(bad).unwrap_err(),
                Errno::EPERM,
                "expected EPERM for unsafe fstab row: {bad}"
            );
        }
    }

    #[test]
    fn phase3_cold_root_delegation_and_uki_binding() {
        let root_seed = [0x11u8; 32];
        let root_slh_sk = test_slh_sk(0);
        let root_pk = image::mldsa87_public_key_from_seed(&root_seed);
        let root_slh_pk = image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap();

        let del_seed = [0x22u8; 32];
        let del_slh_sk = test_slh_sk(1);
        let del_pk = image::mldsa87_public_key_from_seed(&del_seed);
        let del_slh_pk = image::slh_dsa_public_key_from_secret(&del_slh_sk).unwrap();
        let del_dsa_kid = image::key_id_hex(image::ALG_ML_DSA_87, &del_pk);
        let del_slh_kid = image::key_id_hex(image::ALG_SLH_DSA_SHA2_256S, &del_slh_pk);

        let delegation = image::ColdRootDelegationV4 {
            version: image::DELEGATION_VERSION,
            delegation_id: "del-official-2026".into(),
            scope: "official_public".into(),
            publisher: "root".into(),
            publisher_key_id: "pub-root-1".into(),
            key_epoch: 1,
            ml_dsa_87_pk_b64: image::b64url_encode(&del_pk),
            dsa_kid_hex: del_dsa_kid.clone(),
            slh_dsa_sha2_256s_pk_b64: image::b64url_encode(&del_slh_pk),
            slh_kid_hex: del_slh_kid,
            not_before: 1_700_000_000,
            expires_at: 1_800_000_000,
            revocation_seq: 5,
        };
        let signed_del =
            image::sign_cold_root_delegation_v4(delegation, &root_seed, &root_slh_sk).unwrap();

        let rel_seed = [0x33u8; 32];
        let rel_slh_sk = test_slh_sk(2);
        let rel_pk = image::mldsa87_public_key_from_seed(&rel_seed);
        let rel_slh_pk = image::slh_dsa_public_key_from_secret(&rel_slh_sk).unwrap();

        let mut trust = image::Trust {
            min_delegation_revocation_seq: 5,
            ..image::Trust::default()
        };
        trust.add_root_mldsa_key(&root_pk).unwrap();
        trust.add_root_slh_key(&root_slh_pk).unwrap();
        trust.add_release_key(&rel_pk).unwrap();
        trust.add_release_slh_key(&rel_slh_pk).unwrap();
        trust.delegations.push(signed_del.clone());

        let k_sha = image::digest(b"uki-kernel");
        let i_sha = image::digest(b"uki-initrd");
        let r_sha = image::digest(b"uki-root-template");
        let uki = abi::boot::default_uki_descriptor(
            "4.0.0-os",
            &k_sha,
            &i_sha,
            Some("root=cowfs:UUID=auto ro init=/usr/bin/init"),
            Some(&r_sha),
        );
        let uki_raw = serde_json::to_vec(&uki).unwrap();

        // H1: `official_public` catalog delegation MUST be rejected on `os.kernel.v4`!
        let delegated_uki_sig = test_sign_dual_bytes(
            image::SIGNING_DOMAIN_KERNEL_V4,
            &uki_raw,
            &del_seed,
            &del_slh_sk,
        );
        assert_eq!(
            verify_descriptor_at(&uki_raw, &delegated_uki_sig, &trust, 1_750_000_000).unwrap_err(),
            Errno::EACCES
        );

        // Active dual `(release_keys, release_slh_keys)` signs UKI descriptors validly.
        let uki_sig = test_sign_dual_bytes(
            image::SIGNING_DOMAIN_KERNEL_V4,
            &uki_raw,
            &rel_seed,
            &rel_slh_sk,
        );
        let got = verify_descriptor_at(&uki_raw, &uki_sig, &trust, 1_750_000_000).unwrap();
        assert!(got.is_uki());
        assert_eq!(got.expected_root_sha384.as_deref(), Some(r_sha.as_str()));

        // UKI default_cmdline fallback works when BLS entry options are empty.
        let mut bare_entry = default_local_bls_entry(None, "4.0.0-os");
        bare_entry.options.clear();
        assert!(
            effective_cmdline_with_kernel(&bare_entry, Some(&got), None)
                .unwrap()
                .contains("root=cowfs:UUID=auto ro")
        );

        // Delegation validity, expiry, floor, and revocation checks still hold strictly.
        assert!(trust.verify_delegation(&signed_del, 1_750_000_000).is_ok());
        assert!(trust.verify_delegation(&signed_del, 1_800_000_000).is_err());
        let mut high_floor = trust.clone();
        high_floor.min_delegation_revocation_seq = 6;
        assert!(high_floor.verify_delegation(&signed_del, 1_750_000_000).is_err());
        let mut rev_del = trust.clone();
        rev_del.revoked_delegations.insert("del-official-2026".into());
        assert!(rev_del.verify_delegation(&signed_del, 1_750_000_000).is_err());
        let mut rev_key = trust.clone();
        rev_key.revoked.insert(del_dsa_kid);
        assert!(rev_key.verify_delegation(&signed_del, 1_750_000_000).is_err());

        // ReleaseKernelBinding enforces UKI expected_root_sha384 against release.root_template.
        let binding_ok = ReleaseKernelBinding {
            client_kernel_sha384: k_sha.clone(),
            initramfs_sha384: i_sha.clone(),
            kernel_descriptor_sha384: image::digest(&uki_raw),
            initramfs_descriptor_sha384: image::digest(b"id"),
            root_template_sha384: Some(r_sha),
            release_seq: None,
        };
        assert!(binding_ok.verify_descriptor(&uki_raw, &got).is_ok());
        let binding_bad = ReleaseKernelBinding {
            root_template_sha384: Some(image::digest(b"wrong-root")),
            ..binding_ok
        };
        assert_eq!(
            binding_bad.verify_descriptor(&uki_raw, &got).unwrap_err(),
            Errno::EACCES
        );
    }

    #[test]
    fn h2_uki_default_cmdline_cannot_be_overridden_by_bls_or_caller_override() {
        let k_sha = image::digest(b"uki-h2-kernel");
        let i_sha = image::digest(b"uki-h2-initrd");
        let r_sha = image::digest(b"uki-h2-root");
        let uki = abi::boot::default_uki_descriptor(
            "4.0.0-os",
            &k_sha,
            &i_sha,
            Some("root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1 pinned_opt=safe"),
            Some(&r_sha),
        );
        let mut entry = default_local_bls_entry(None, "4.0.0-os");
        entry.options = vec![
            "root=tmpfs:ephemeral rw init=/bin/sh os.usr=none systemd.volatile=no os.recovery=0 systemd.debug-shell=1 rd.break=pre-mount pinned_opt=evil quiet alt_entry=1".into(),
        ];

        // Unsigned BLS options cannot replace any security-critical or UKI-bound key.
        let eff_bls = effective_cmdline_with_kernel(&entry, Some(&uki), None).unwrap();
        assert_eq!(
            eff_bls,
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1 pinned_opt=safe quiet alt_entry=1"
        );
        let policy_bls = build_locked_boot_policy(&entry, &uki, Vec::new(), &eff_bls).unwrap();
        assert_eq!(policy_bls.init_path, "/usr/bin/init");
        assert!(policy_bls.volatile_mode);
        assert!(matches!(
            policy_bls.root_target,
            abi::boot::RootTarget::CowfsLocal { read_only: true, .. }
        ));

        // Caller cmdlineOverride cannot replace signed UKI security-critical parameters either.
        let eff_override = effective_cmdline_with_kernel(
            &entry,
            Some(&uki),
            Some("root=cloudfs:sr:a:b:c rw init=/tmp/evil os.usr=none systemd.volatile=no stage0_live_edit=42"),
        )
        .unwrap();
        assert_eq!(
            eff_override,
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1 pinned_opt=safe stage0_live_edit=42"
        );

        // Defense-in-depth: build_locked_boot_policy rejects a bypassed UKI cmdline with EPERM.
        for forged in [
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=tmpfs:ephemeral ro systemd.volatile=yes init=/usr/bin/init os.recovery=1 pinned_opt=safe",
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=yes init=/bin/sh os.recovery=1 pinned_opt=safe",
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto rw systemd.volatile=yes init=/usr/bin/init os.recovery=1 pinned_opt=safe",
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=no init=/usr/bin/init os.recovery=1 pinned_opt=safe",
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1 os.usr=none pinned_opt=safe",
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1 pinned_opt=evil",
        ] {
            let err = build_locked_boot_policy(&entry, &uki, Vec::new(), forged).unwrap_err();
            assert_eq!(err.errno, Errno::EPERM, "expected EPERM for forged UKI cmdline: {forged}");
        }

        // Legacy non-UKI kernel descriptors keep BLS / override precedence unchanged.
        let legacy = abi::boot::default_kernel_descriptor_with_digests("4.0.0-os", &k_sha, &i_sha);
        assert_eq!(
            effective_cmdline_with_kernel(&entry, Some(&legacy), Some("root=tmpfs:ephemeral rw init=/bin/sh")).unwrap(),
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=tmpfs:ephemeral rw init=/bin/sh"
        );
    }

    #[test]
    fn r2_b1_r2_h6_uki_locks_root_digests_rejects_blank_default_and_conflicting_cloud_root() {
        let k_sha = image::digest(b"r2-uki-k");
        let i_sha = image::digest(b"r2-uki-i");
        let r_sha = image::digest(b"r2-uki-r");
        let fake_dig = "ab".repeat(48);

        // R2-H6: Blank or absent UKI default_cmdline fails closed with EPERM (no fallback to BLS!).
        for blank in [None, Some(""), Some("   \t  ")] {
            let blank_uki =
                abi::boot::default_uki_descriptor("4.0.0-os", &k_sha, &i_sha, blank, Some(&r_sha));
            let entry = default_local_bls_entry(None, "4.0.0-os");
            assert_eq!(
                effective_cmdline_with_kernel(&entry, Some(&blank_uki), None)
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            assert_eq!(
                build_locked_boot_policy(&entry, &blank_uki, Vec::new(), &entry.full_proc_cmdline())
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
        }

        // R2-H6: `os.root.sha384`, `rootdigest`, and `pinned_root` are locked UKI cmdline keys.
        let uki = abi::boot::default_uki_descriptor(
            "4.0.0-os",
            &k_sha,
            &i_sha,
            Some("root=cowfs:UUID=auto rw init=/usr/bin/init"),
            Some(&r_sha),
        );
        let mut digest_entry = default_local_bls_entry(None, "4.0.0-os");
        digest_entry.options = vec![format!(
            "os.root.sha384={fake_dig} rootdigest={fake_dig} pinned_root={fake_dig} quiet"
        )];
        let eff = effective_cmdline_with_kernel(&digest_entry, Some(&uki), None).unwrap();
        assert_eq!(
            eff,
            "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto rw init=/usr/bin/init quiet"
        );
        for tok in [
            format!("os.root.sha384={fake_dig}"),
            format!("rootdigest={fake_dig}"),
            format!("pinned_root={fake_dig}"),
        ] {
            let forged = format!(
                "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto rw init=/usr/bin/init {tok}"
            );
            assert_eq!(
                build_locked_boot_policy(&digest_entry, &uki, Vec::new(), &forged)
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
        }

        // R2-B1: Root-bound UKI fails closed with EPERM when caller selects a conflicting cloud/catalog root!
        let mut oci_entry = default_local_bls_entry(None, "4.0.0-os");
        oci_entry.options = vec!["root=oci:sr:acme:default:app ro init=/usr/bin/init".into()];
        assert_eq!(
            resolve_boot_cmdline_strict(&oci_entry, Some(&uki), None, false)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        // Also fails closed when Stage 0 passes cloud boot hints against a local root-bound UKI.
        let bare = default_local_bls_entry(None, "4.0.0-os");
        assert_eq!(
            resolve_boot_cmdline_strict(&bare, Some(&uki), None, true)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        // Generic multi-root `os.wasm.kernel` allows booting `root=oci:sr:... ro` cleanly!
        let generic = abi::boot::default_kernel_descriptor_with_digests("4.0.0-os", &k_sha, &i_sha);
        let generic_eff =
            resolve_boot_cmdline_strict(&oci_entry, Some(&generic), None, true).unwrap();
        assert!(generic_eff.contains("root=oci:sr:acme:default:app ro"));
    }

    #[test]
    fn r2_h8_r2_h9_vfs_rejects_symlink_target_and_validates_desktop_bind_mounts() {
        let root_fs = Rc::new(MemFs::new(
            FsId("mem:r2-h8".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        let cred = Cred::root();
        let rr = root_fs.root();
        block_on(root_fs.mkdir(&cred, &rr, "usr", 0o755)).unwrap();
        let mnt = block_on(root_fs.mkdir(&cred, &rr, "mnt", 0o755)).unwrap();
        block_on(root_fs.mkdir(&cred, &mnt.handle, "src", 0o755)).unwrap();
        block_on(root_fs.mkdir(&cred, &mnt.handle, "ok", 0o755)).unwrap();
        block_on(root_fs.symlink(&cred, &mnt.handle, "link", "/usr")).unwrap();
        let var = block_on(root_fs.mkdir(&cred, &rr, "var", 0o755)).unwrap();
        block_on(root_fs.mkdir(&cred, &var.handle, "sub", 0o755)).unwrap();
        let backing = Rc::new(MountBacking::new(root_fs as Rc<dyn Filesystem>, FsType::TmpFs));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0))));
        let vfs = block_on(Vfs::boot("test-r2-h8", backing, "tmpfs", factory)).unwrap();

        let policy = LockedBootPolicy {
            version: LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "aa".repeat(48),
            initrd_sha384: Some("bb".repeat(48)),
            default_cmdline: Some(
                "root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init".into(),
            ),
            expected_root_sha384: Some("cc".repeat(48)),
            extra_sidecars: Vec::new(),
            effective_cmdline:
                "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init"
                    .into(),
            root_target: abi::boot::RootTarget::CowfsLocal {
                volume_uuid: None,
                subvol: "@".into(),
                read_only: true,
            },
            volatile_mode: true,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };

        // Symlink `/mnt/link -> /usr` rejected by both ancestor probe and desktop bind validator.
        assert_eq!(
            block_on(reject_symlink_ancestors_at_prefix(&vfs, "", "/mnt/link")).unwrap_err(),
            Errno::EPERM
        );
        assert_eq!(
            block_on(reject_symlink_ancestors_at_prefix(&vfs, "", "/mnt/link/bin")).unwrap_err(),
            Errno::EPERM
        );
        assert_eq!(
            block_on(validate_and_apply_boot_bind_mount(
                &vfs,
                "",
                "/mnt/src",
                "/mnt/link",
                true,
                &policy,
            ))
            .unwrap_err()
            .errno,
            Errno::EPERM
        );
        // Locked system path `/usr` rejected for desktop bind mount.
        assert_eq!(
            block_on(validate_and_apply_boot_bind_mount(
                &vfs,
                "",
                "/mnt/src",
                "/usr",
                true,
                &policy,
            ))
            .unwrap_err()
            .errno,
            Errno::EPERM
        );
        // Writable bind under volatile `/var/sub` rejected.
        assert_eq!(
            block_on(validate_and_apply_boot_bind_mount(
                &vfs,
                "",
                "/mnt/src",
                "/var/sub",
                false,
                &policy,
            ))
            .unwrap_err()
            .errno,
            Errno::EPERM
        );
        // Read-only bind under volatile `/var/sub` succeeds AND enforces read-only (writes EROFS!).
        block_on(validate_and_apply_boot_bind_mount(
            &vfs,
            "",
            "/mnt/src",
            "/var/sub",
            true,
            &policy,
        ))
        .unwrap();
        assert_eq!(
            block_on(vfs.openat(
                INIT_PID,
                StartAnchor::Root,
                "/var/sub/write-probe",
                abi::O_WRONLY | abi::O_CREAT,
                0o644,
            ))
            .unwrap_err(),
            Errno::EROFS
        );
    }

    #[test]
    fn r3_h10_recovery_uki_seeds_ro_default_bls_and_refreshes_stock_entry() {
        let rec_cmd =
            "root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init os.recovery=1";
        let tpl = "ab".repeat(48);
        let uki = abi::boot::default_uki_descriptor(
            "3.0.0-os",
            &"11".repeat(48),
            &"22".repeat(48),
            Some(rec_cmd),
            Some(&tpl),
        );
        let uki_raw = serde_json::to_vec(&uki).unwrap();

        let seeded = seeded_default_bls_entry(None, "3.0.0-os", Some(&uki_raw));
        assert_eq!(seeded.options, vec![rec_cmd.to_string()]);
        assert!(
            abi::boot::check_uki_requested_root_conflict(&seeded, &uki, None, false).is_ok(),
            "seeded recovery default BLS entry must match recovery UKI ro target"
        );

        // Legacy stock `rw` default entry conflicts with recovery UKI (`ro`) and IS refreshed on upgrade,
        // and new stock `ro` default entry is also refreshed to recovery UKI cmdline!
        let mut stock_rw = default_local_bls_entry(None, "3.0.0-os");
        stock_rw.options = vec![format!(
            "root=cowfs:UUID=auto rw os.usr={} init={}",
            abi::boot::OS_USR_IMAGE_CURRENT,
            crate::boot_stage::DEFAULT_STAGE2_INIT
        )];
        assert!(abi::boot::check_uki_requested_root_conflict(&stock_rw, &uki, None, false).is_err());
        let refreshed_raw = stock_default_bls_refresh_for_uki(
            format_bls_entry(&stock_rw).as_bytes(),
            None,
            "3.0.0-os",
            &uki_raw,
        )
        .expect("stock rw default entry must refresh for recovery UKI");
        let refreshed =
            abi::boot::parse_bls_entry(BOOT_DEFAULT_ENTRY_ID, std::str::from_utf8(&refreshed_raw).unwrap())
                .unwrap();
        assert_eq!(refreshed.options, vec![rec_cmd.to_string()]);
        let stock_ro = default_local_bls_entry(None, "3.0.0-os");
        let refreshed_ro = stock_default_bls_refresh_for_uki(
            format_bls_entry(&stock_ro).as_bytes(),
            None,
            "3.0.0-os",
            &uki_raw,
        )
        .expect("stock ro default entry must refresh for recovery UKI");
        let refreshed_ro_parsed =
            abi::boot::parse_bls_entry(BOOT_DEFAULT_ENTRY_ID, std::str::from_utf8(&refreshed_ro).unwrap())
                .unwrap();
        assert_eq!(refreshed_ro_parsed.options, vec![rec_cmd.to_string()]);

        // User-customized entry is NOT silently overwritten on upgrade (options, title, kernel, or initrd).
        let mut custom = stock_rw.clone();
        custom.options = vec!["root=cowfs:UUID=auto rw custom_opt=1".into()];
        assert!(
            stock_default_bls_refresh_for_uki(
                format_bls_entry(&custom).as_bytes(),
                None,
                "3.0.0-os",
                &uki_raw,
            )
            .is_none()
        );
        // R4-M13: customized title / linux / initrd with stock options MUST NOT be overwritten!
        let mut custom_title = stock_rw.clone();
        custom_title.title = "My Custom OS".into();
        assert!(
            stock_default_bls_refresh_for_uki(
                format_bls_entry(&custom_title).as_bytes(),
                None,
                "3.0.0-os",
                &uki_raw,
            )
            .is_none()
        );
        let mut custom_kernel = stock_rw.clone();
        custom_kernel.linux = "/vmlinuz-custom".into();
        assert!(
            stock_default_bls_refresh_for_uki(
                format_bls_entry(&custom_kernel).as_bytes(),
                None,
                "3.0.0-os",
                &uki_raw,
            )
            .is_none()
        );
        let mut custom_initrd = stock_rw;
        custom_initrd.initrd = vec!["/initramfs-custom.img".into()];
        assert!(
            stock_default_bls_refresh_for_uki(
                format_bls_entry(&custom_initrd).as_bytes(),
                None,
                "3.0.0-os",
                &uki_raw,
            )
            .is_none()
        );

        // R4-M14: recovery -> standard generic kernel upgrade refreshes stock recovery entry back to rw.
        let generic_kernel = abi::boot::default_kernel_descriptor("3.0.1-os");
        let generic_raw = serde_json::to_vec(&generic_kernel).unwrap();
        let back_to_std_raw = stock_default_bls_refresh_for_upgrade(
            &refreshed_raw,
            Some(&uki_raw),
            None,
            "3.0.1-os",
            &generic_raw,
        )
        .expect("stock recovery BLS entry must refresh back to standard rw on generic kernel upgrade");
        let back_to_std = abi::boot::parse_bls_entry(
            BOOT_DEFAULT_ENTRY_ID,
            std::str::from_utf8(&back_to_std_raw).unwrap(),
        )
        .unwrap();
        assert_eq!(back_to_std.title, "OS Local (CowFS)");
        assert!(back_to_std.options[0].contains(" ro "));
        assert!(!back_to_std.options[0].contains("systemd.volatile=yes"));
        assert!(!back_to_std.options[0].contains("os.recovery=1"));
    }

    #[test]
    fn r4_h20_r4_h21_atomic_ro_bind_and_pivot_child_bind_unwind() {
        let (vfs, _dm) = block_on(boot_test_vfs());
        let sys_ns = vfs.system_namespace();
        let root_cred = Cred::root();
        let carrier_backing = Rc::new(vfs::MountBacking::new(
            Rc::new(MemFs::new(
                vfs::FsId("tmpfs:r4-h21-local".into()),
                11,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            )),
            vfs::FsType::TmpFs,
        ));
        let src_backing = Rc::new(vfs::MountBacking::new(
            Rc::new(MemFs::new(
                vfs::FsId("tmpfs:r4-h21-src".into()),
                12,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            )),
            vfs::FsType::TmpFs,
        ));
        for dir in [
            "/mnt",
            "/mnt/local",
            "/sysroot",
            "/sysroot/mnt",
            "/sysroot/mnt/local",
            "/sysroot/src",
            "/sysroot/var",
            "/sysroot/var/robind",
        ] {
            block_on(ensure_dir(&vfs, dir, 0o755)).unwrap();
        }
        block_on(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            carrier_backing,
            None,
            "tmpfs:local",
            "/mnt/local",
            vfs::MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        block_on(ensure_dir(&vfs, "/mnt/local/child", 0o755)).unwrap();
        block_on(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            src_backing,
            None,
            "tmpfs:src",
            "/sysroot/src",
            vfs::MountFlags::default(),
            0,
            None,
        ))
        .unwrap();

        let policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: abi::boot::BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "22".repeat(48),
            initrd_sha384: None,
            default_cmdline: Some("root=cowfs:UUID=auto ro systemd.volatile=yes".into()),
            expected_root_sha384: None,
            extra_sidecars: Vec::new(),
            effective_cmdline: "root=cowfs:UUID=auto ro systemd.volatile=yes".into(),
            root_target: abi::boot::parse_root_target_from_cmdline("root=cowfs:UUID=auto ro")
                .unwrap(),
            volatile_mode: true,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };

        // R4-H20: Initial atomic MS_BIND | MS_RDONLY (without follow-up remount) enforces EROFS
        // and returns exact MountId for safe rollback.
        let (bound_dst, mount_ids) = block_on(validate_and_apply_boot_bind_mount_tracked(
            &vfs,
            "/sysroot",
            "/sysroot/src",
            "/var/robind",
            true,
            &policy,
        ))
        .unwrap();
        let mount_id = mount_ids[0];
        assert_eq!(bound_dst, "/sysroot/var/robind");
        assert!(sys_ns.borrow().contains_mount(mount_id));
        let wr_err = block_on(vfs.openat(
            INIT_PID,
            StartAnchor::Root,
            "/sysroot/var/robind/nope",
            abi::O_WRONLY | abi::O_CREAT,
            0o644,
        ))
        .unwrap_err();
        assert_eq!(wr_err, Errno::EROFS);
        block_on(vfs.umount2_expected(
            INIT_PID,
            &bound_dst,
            abi::umount_flags::MNT_DETACH | abi::umount_flags::UMOUNT_NOFOLLOW,
            Some(mount_id),
        ))
        .unwrap();

        // R4-H21 / R5-H13: In `pivot_stage1_mounts`, exact boot-created child binds mounted under
        // a moved carrier MUST be unwound in reverse order BEFORE the carrier returns to Stage 1,
        // while an unrelated concurrent mount under that same carrier is NEVER detached!
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/mnt/local/concurrent", 0o755)).unwrap();
        let (carrier_id, carrier_att) =
            block_on(crate::boot_stage::original_mount_attachment(&vfs, "/mnt/local"))
                .unwrap()
                .expect("carrier mount attachment");
        let mounts_before = sys_ns.borrow().len();
        let tracked = std::cell::RefCell::new(crate::boot_stage::TrackedBootMounts::default());
        let unrelated_id_cell = std::cell::Cell::new(None);
        let pivot_err = block_on(crate::boot_stage::pivot_stage1_mounts(
            &vfs,
            "/sysroot",
            None,
            vec![("/mnt/local", carrier_id, carrier_att)],
            Some(&tracked),
            async {
                let (dst, ids) = validate_and_apply_boot_bind_mount_tracked(
                    &vfs,
                    "",
                    "/src",
                    "/mnt/local/child",
                    true,
                    &policy,
                )
                .await?;
                tracked.borrow_mut().record(dst, ids);
                // Simulate an unrelated concurrent mount attached under `/mnt/local/concurrent`
                // (NOT registered in `tracked`).
                let unrelated_id = mount_returning_ids_seam(
                    &vfs,
                    INIT_PID,
                    "/src",
                    "/mnt/local/concurrent",
                    None,
                    abi::mount_flags::MS_BIND | abi::mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .map_err(|e| boot_error("/mnt/local/concurrent", e))?[0];
                unrelated_id_cell.set(Some(unrelated_id));
                // Second bind fails with ENOENT (non-policy error).
                let (dst2, ids2) = validate_and_apply_boot_bind_mount_tracked(
                    &vfs,
                    "",
                    "/does-not-exist",
                    "/var/robind",
                    true,
                    &policy,
                )
                .await?;
                tracked.borrow_mut().record(dst2, ids2);
                Ok(())
            },
        ))
        .unwrap_err();
        assert_eq!(pivot_err.errno, Errno::ENOENT);
        let unrelated_id = unrelated_id_cell.get().expect("unrelated mount id");
        assert!(
            sys_ns.borrow().contains_mount(unrelated_id),
            "unrelated concurrent mount under carrier must NOT be detached by rollback"
        );
        assert_eq!(
            sys_ns.borrow().len(),
            mounts_before + 1,
            "boot-created child bind must be unwound while unrelated concurrent mount remains"
        );
        block_on(vfs.umount2_expected(
            INIT_PID,
            "/mnt/local/concurrent",
            abi::umount_flags::MNT_DETACH | abi::umount_flags::UMOUNT_NOFOLLOW,
            Some(unrelated_id),
        ))
        .unwrap();
        assert!(
            !sys_ns.borrow().has_children_on(carrier_id),
            "restored Stage 1 carrier must have zero boot-created child binds remaining"
        );

        // R5-H13: If a boot-created bind under a moved carrier is overmounted by an unrelated
        // mount before rollback, `umount2_expected(..., Some(boot_id))` leaves the unrelated
        // overmount intact, surfaces the cleanup failure, and refuses to restore the contaminated
        // carrier back into Stage 1!
        let (carrier_id2, carrier_att2) =
            block_on(crate::boot_stage::original_mount_attachment(&vfs, "/mnt/local"))
                .unwrap()
                .expect("carrier mount attachment 2");
        let tracked2 = std::cell::RefCell::new(crate::boot_stage::TrackedBootMounts::default());
        let overmount_id_cell = std::cell::Cell::new(None);
        let boot_child_id_cell = std::cell::Cell::new(None);
        let dirty_err = block_on(crate::boot_stage::pivot_stage1_mounts(
            &vfs,
            "/sysroot",
            None,
            vec![("/mnt/local", carrier_id2, carrier_att2)],
            Some(&tracked2),
            async {
                let (dst, ids) = validate_and_apply_boot_bind_mount_tracked(
                    &vfs,
                    "",
                    "/src",
                    "/mnt/local/child",
                    true,
                    &policy,
                )
                .await?;
                boot_child_id_cell.set(Some(ids[0]));
                tracked2.borrow_mut().record(dst, ids);
                let over_id = mount_returning_ids_seam(
                    &vfs,
                    INIT_PID,
                    "/src",
                    "/mnt/local/child",
                    None,
                    abi::mount_flags::MS_BIND | abi::mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .map_err(|e| boot_error("/mnt/local/child", e))?[0];
                overmount_id_cell.set(Some(over_id));
                Err(boot_error("/var/robind", Errno::ENOENT))
            },
        ))
        .unwrap_err();
        let dirty_msg = dirty_err.to_string();
        assert!(
            dirty_msg.contains("rollback cleanup failed")
                && dirty_msg.contains("refusing to restore /mnt/local"),
            "cleanup failure and refused carrier restore must be surfaced: {dirty_msg}"
        );
        assert!(
            sys_ns.borrow().contains_mount(overmount_id_cell.get().unwrap()),
            "unrelated overmount must NOT be detached when expected MountId does not match"
        );
        assert!(
            sys_ns.borrow().contains_mount(boot_child_id_cell.get().unwrap()),
            "underneath boot bind remains tracked under un-restored carrier"
        );
        assert_ne!(
            block_on(crate::boot_stage::original_mount_attachment(&vfs, "/mnt/local"))
                .unwrap()
                .map(|(id, _)| id),
            Some(carrier_id2),
            "contaminated carrier must NOT be carried back into Stage 1 at /mnt/local"
        );
        assert!(
            tracked2.borrow().blocked_rollback,
            "R6-H11: blocked rollback must flag `blocked_rollback` so Stage1BootAttempt preserves /sysroot"
        );
    }

    #[test]
    fn r6_h10_and_r6_m15_foreign_child_mount_preserved_and_remount_not_enrolled() {
        let (vfs, _dm) = block_on(boot_test_vfs());
        let sys_ns = vfs.system_namespace();
        let cred = Cred::root();
        let sysroot_fs = Rc::new(vfs::fs::memfs::MemFs::new(
            vfs::FsId("mem:r6-h10-sysroot".into()),
            10,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/sysroot", 0o755)).unwrap();
        let sysroot_id = block_on(vfs.mount_on_namespace(
            &sys_ns,
            &cred,
            Rc::new(vfs::MountBacking::new(sysroot_fs, vfs::FsType::TmpFs)),
            None,
            "tmpfs",
            "/sysroot",
            vfs::MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        for p in [
            "/sysroot/src",
            "/sysroot/src/sub",
            "/sysroot/mnt",
            "/sysroot/mnt/local",
            "/sysroot/etc",
            "/sysroot/proc",
            "/mnt",
            "/mnt/local",
        ] {
            let _ = block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, p, 0o755));
        }
        let carrier_fs = Rc::new(vfs::fs::memfs::MemFs::new(
            vfs::FsId("mem:r6-h10-carrier".into()),
            11,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        block_on(vfs.mount_on_namespace(
            &sys_ns,
            &cred,
            Rc::new(vfs::MountBacking::new(carrier_fs, vfs::FsType::TmpFs)),
            None,
            "tmpfs",
            "/mnt/local",
            vfs::MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/mnt/local/owned", 0o755)).unwrap();
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/mnt/local/owned/nested", 0o755))
            .unwrap();
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/mnt/local/rbind_dst", 0o755)).unwrap();

        let policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: abi::boot::BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "22".repeat(48),
            initrd_sha384: None,
            default_cmdline: Some("root=cowfs:UUID=auto rw".into()),
            expected_root_sha384: None,
            extra_sidecars: Vec::new(),
            effective_cmdline: "root=cowfs:UUID=auto rw".into(),
            root_target: abi::boot::parse_root_target_from_cmdline("root=cowfs:UUID=auto rw")
                .unwrap(),
            volatile_mode: false,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };

        // (a) R6-H10: Foreign child attached BENEATH an owned bind (NOT overmounting its root)
        // must fail rollback with EBUSY, leaving BOTH the foreign child AND owned bind intact,
        // refusing carrier restoration, and flagging `blocked_rollback = true`.
        let (carrier_id, carrier_att) =
            block_on(crate::boot_stage::original_mount_attachment(&vfs, "/mnt/local"))
                .unwrap()
                .expect("carrier mount attachment");
        let tracked = std::cell::RefCell::new(crate::boot_stage::TrackedBootMounts::default());
        let owned_id_cell = std::cell::Cell::new(None);
        let foreign_child_id_cell = std::cell::Cell::new(None);
        let err = block_on(crate::boot_stage::pivot_stage1_mounts(
            &vfs,
            "/sysroot",
            None,
            vec![("/mnt/local", carrier_id, carrier_att)],
            Some(&tracked),
            async {
                let (dst, ids) = validate_and_apply_boot_bind_mount_tracked(
                    &vfs,
                    "",
                    "/src",
                    "/mnt/local/owned",
                    false,
                    &policy,
                )
                .await?;
                owned_id_cell.set(Some(ids[0]));
                tracked.borrow_mut().record(dst, ids);
                // Attach a FOREIGN child mount underneath `/mnt/local/owned/sub` (not owned!).
                let foreign_id = mount_returning_ids_seam(
                    &vfs,
                    INIT_PID,
                    "/src",
                    "/mnt/local/owned/sub",
                    None,
                    abi::mount_flags::MS_BIND | abi::mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .map_err(|e| boot_error("/mnt/local/owned/sub", e))?[0];
                foreign_child_id_cell.set(Some(foreign_id));
                Err(boot_error("/abort", Errno::ENOENT))
            },
        ))
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("EBUSY") && msg.contains("refusing to restore /mnt/local"),
            "expected EBUSY + refused carrier restore for foreign child, got: {msg}"
        );
        assert!(
            sys_ns.borrow().contains_mount(foreign_child_id_cell.get().unwrap()),
            "foreign child mount beneath owned bind MUST NOT be detached"
        );
        assert!(
            sys_ns.borrow().contains_mount(owned_id_cell.get().unwrap()),
            "owned parent bind MUST stay attached when foreign child prevents clean detach"
        );
        assert!(tracked.borrow().blocked_rollback);
        assert!(sys_ns.borrow().contains_mount(sysroot_id));

        // (b) R6-H10: Recursive bind (`MS_REC | MS_BIND`) captures root AND cloned descendant IDs,
        // and clean rollback unwinds all of them when no foreign child exists.
        let src_child_id = block_on(mount_returning_ids_seam(
            &vfs,
            INIT_PID,
            "/sysroot/src",
            "/sysroot/src/sub",
            None,
            abi::mount_flags::MS_BIND,
            None,
        ))
        .unwrap()[0];
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/sysroot/rbind_ok", 0o755)).unwrap();
        let rec_ids = block_on(mount_returning_ids_seam(
            &vfs,
            INIT_PID,
            "/sysroot/src",
            "/sysroot/rbind_ok",
            None,
            abi::mount_flags::MS_BIND | abi::mount_flags::MS_REC,
            None,
        ))
        .unwrap();
        assert!(
            rec_ids.len() >= 2,
            "MS_REC | MS_BIND must record root + cloned descendant IDs, got {rec_ids:?}"
        );
        let mut rec_tracked = crate::boot_stage::TrackedBootMounts::default();
        rec_tracked.record("/sysroot/rbind_ok".into(), rec_ids.clone());
        let (rec_errs, rec_rem) =
            block_on(crate::boot_stage::rollback_boot_mounts(&vfs, &sys_ns, rec_tracked));
        assert!(rec_errs.is_empty(), "unexpected rollback errs: {rec_errs:?}");
        assert!(rec_rem.is_empty(), "unexpected remaining ids: {rec_rem:?}");
        for id in rec_ids {
            assert!(!sys_ns.borrow().contains_mount(id));
        }
        assert!(sys_ns.borrow().contains_mount(src_child_id));

        // (c) R6-M15: A `remount` fstab entry must NOT enroll a pre-existing mount ID into
        // `TrackedBootMounts` (even if absent from the initial mountinfo snapshot).
        let fstab_vfs = block_on(boot_test_vfs()).0;
        let fstab_ns = fstab_vfs.system_namespace();
        let extra_fs = Rc::new(vfs::fs::memfs::MemFs::new(
            vfs::FsId("mem:r6-m15-extra".into()),
            12,
            0,
            0,
            0o755,
            Box::new(|| (0, 0)),
        ));
        block_on(fstab_vfs.mkdirat(INIT_PID, StartAnchor::Root, "/data", 0o755)).unwrap();
        let existing_id = block_on(fstab_vfs.mount_on_namespace(
            &fstab_ns,
            &cred,
            Rc::new(vfs::MountBacking::new(extra_fs, vfs::FsType::TmpFs)),
            None,
            "tmpfs",
            "/data",
            vfs::MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        // Also verify `TrackedBootMounts` skips remounts via `MS_REMOUNT` flag check:
        block_on(fstab_vfs.mkdirat(INIT_PID, StartAnchor::Root, "/etc", 0o755)).ok();
        let mut wo = abi::fs::OpenOptions::new();
        wo.write(true);
        wo.create(true);
        wo.truncate(true);
        let fd = block_on(fstab_vfs.openat(
            INIT_PID,
            StartAnchor::Root,
            "/etc/fstab",
            abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
            0o644,
        ))
        .unwrap();
        block_on(fstab_vfs.pwrite(INIT_PID, fd, b"none /data tmpfs remount,ro 0 0\n", 0)).unwrap();
        block_on(fstab_vfs.close(INIT_PID, fd)).unwrap();
        let fstab_tracked =
            std::cell::RefCell::new(crate::boot_stage::TrackedBootMounts::default());
        block_on(mount_local_fstab_entries_with_policy_tracked(
            &fstab_vfs,
            false,
            None,
            &BTreeSet::new(),
            Some(&fstab_tracked),
        ))
        .unwrap();
        assert!(
            !fstab_tracked.borrow().owned_ids.contains(&existing_id),
            "pre-existing mount touched by MS_REMOUNT must never be enrolled in rollback"
        );
    }

    #[test]
    fn r3_h14_upfront_bind_validation_and_carrier_restore_preserve_mounts() {
        let (vfs, _dm) = block_on(boot_test_vfs());
        let sys_ns = vfs.system_namespace();
        let root_cred = Cred::root();
        let carrier_backing = |tag: &str| {
            Rc::new(vfs::MountBacking::new(
                Rc::new(MemFs::new(
                    vfs::FsId(format!("tmpfs:{tag}")),
                    10,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1_700_000_000, 0)),
                )),
                vfs::FsType::TmpFs,
            ))
        };
        for dir in [
            "/mnt",
            "/mnt/local",
            "/mnt/shared",
            "/opt",
            "/opt/private",
            "/sysroot",
            "/sysroot/mnt",
            "/sysroot/mnt/local",
            "/sysroot/mnt/shared",
            "/sysroot/opt",
            "/sysroot/opt/private",
            "/sysroot/var",
            "/sysroot/var/sub",
            "/sysroot/usr",
        ] {
            block_on(ensure_dir(&vfs, dir, 0o755)).unwrap();
        }
        let _local_id = block_on(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            carrier_backing("local"),
            None,
            "tmpfs:local",
            "/mnt/local",
            vfs::MountFlags::default(),
            0,
            None,
        ))
        .unwrap();

        let policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: abi::boot::BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "11".repeat(48),
            initrd_sha384: None,
            default_cmdline: Some("root=cowfs:UUID=auto ro systemd.volatile=yes".into()),
            expected_root_sha384: None,
            extra_sidecars: Vec::new(),
            effective_cmdline: "root=cowfs:UUID=auto ro systemd.volatile=yes".into(),
            root_target: abi::boot::parse_root_target_from_cmdline("root=cowfs:UUID=auto ro")
                .unwrap(),
            volatile_mode: true,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };

        // Upfront validation catches locked paths and writable volatile targets before any MS_MOVE.
        assert_eq!(
            block_on(validate_boot_bind_mount(&vfs, "/sysroot", "/usr", true, &policy))
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert_eq!(
            block_on(validate_boot_bind_mount(&vfs, "/sysroot", "/var/sub", false, &policy))
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert!(block_on(validate_boot_bind_mount(&vfs, "/sysroot", "/var/sub", true, &policy)).is_ok());

        // Moving carrier to `/sysroot/mnt/local` and rolling back on bind rejection restores `/mnt/local`.
        block_on(vfs.mount(
            INIT_PID,
            "/mnt/local",
            "/sysroot/mnt/local",
            None,
            abi::mount_flags::MS_MOVE,
            None,
        ))
        .unwrap();
        let fd = block_on(vfs.openat(
            INIT_PID,
            StartAnchor::Root,
            "/sysroot/mnt/local/keep",
            abi::O_WRONLY | abi::O_CREAT,
            0o644,
        ))
        .unwrap();
        block_on(vfs.close(INIT_PID, fd)).unwrap();
        assert_eq!(
            block_on(validate_and_apply_boot_bind_mount(
                &vfs,
                "/sysroot",
                "/sysroot/mnt/local",
                "/var/sub",
                false,
                &policy,
            ))
            .unwrap_err()
            .errno,
            Errno::EPERM
        );
        block_on(vfs.mount(
            INIT_PID,
            "/sysroot/mnt/local",
            "/mnt/local",
            None,
            abi::mount_flags::MS_MOVE,
            None,
        ))
        .unwrap();
        assert!(block_on(vfs.statat(INIT_PID, StartAnchor::Root, "/mnt/local/keep", false)).is_ok());
    }

    #[test]
    fn phase4_amutable_locked_opt_volatile_etc_overlay_and_homed_pins() {
        // 1. `/opt` is a locked system path while explicit `/opt/private*` carrier remains allowed.
        assert!(is_locked_system_path("/opt"));
        assert!(is_locked_system_path("/opt/vendor"));
        assert!(!is_locked_system_path("/opt/private"));
        assert!(!is_locked_system_path("/opt/private/app"));

        // 2. Sidecar classifier covers Phase 4 `.confext.raw`, `.sysext.raw`, `.manifest.json`,
        //    `.sig.json`, `.delegation.json`, `.cred` and rejects unknown extensions.
        assert_eq!(classify_sidecar_kind("10-net.confext.raw"), "confext");
        assert_eq!(classify_sidecar_kind("20-tools.sysext.raw"), "sysext");
        assert_eq!(classify_sidecar_kind("10-net.manifest.json"), "manifest");
        assert_eq!(classify_sidecar_kind("10-net.sig.json"), "signature");
        assert_eq!(classify_sidecar_kind("10-net.delegation.json"), "delegation");
        assert_eq!(classify_sidecar_kind("unlock.cred"), "credential");
        assert_eq!(classify_sidecar_kind("notes.txt"), "extra");

        // 3. `/etc` overlay upperdir rejected in non-volatile mode and for non-tmpfs persistent paths,
        //    permitted strictly for ephemeral `/run/...` upperdir when `volatile_mode == true`.
        let base_policy = LockedBootPolicy {
            version: LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:default.conf".into(),
            source: BlsEntrySource::Local,
            entry_id: "default.conf".into(),
            uki_sha384: "a".repeat(96),
            initrd_sha384: Some("b".repeat(96)),
            default_cmdline: Some("root=cowfs:UUID=vol-1 ro".into()),
            expected_root_sha384: None,
            extra_sidecars: Vec::new(),
            effective_cmdline: "root=cowfs:UUID=vol-1 ro".into(),
            root_target: parse_root_target_from_cmdline("root=cowfs:UUID=vol-1 ro").unwrap(),
            volatile_mode: false,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };
        let mut volatile_policy = base_policy.clone();
        volatile_policy.volatile_mode = true;
        let no_mappers = BTreeSet::new();
        let no_mounted = BTreeSet::new();

        let persistent_etc_overlay = abi::boot::FstabEntry {
            spec: "overlay".into(),
            file: "/etc".into(),
            vfstype: "overlay".into(),
            options: "lowerdir=/etc,upperdir=/var/lib/etc-upper,workdir=/var/lib/etc-work".into(),
            freq: 0,
            passno: 0,
        };
        let persistent_opts = abi::boot::parse_fstab_options(&persistent_etc_overlay.options);
        assert_eq!(
            validate_fstab_entry_against_policy(
                &persistent_etc_overlay,
                &persistent_opts,
                Some(&base_policy),
                &no_mappers,
                &no_mounted,
            )
            .unwrap_err(),
            Errno::EPERM
        );
        assert_eq!(
            validate_fstab_entry_against_policy(
                &persistent_etc_overlay,
                &persistent_opts,
                Some(&volatile_policy),
                &no_mappers,
                &no_mounted,
            )
            .unwrap_err(),
            Errno::EPERM,
            "persistent /var upperdir on /etc must be rejected even in volatile mode"
        );

        let volatile_etc_overlay = abi::boot::FstabEntry {
            spec: "overlay".into(),
            file: "/etc".into(),
            vfstype: "overlay".into(),
            options: "lowerdir=/etc,upperdir=/run/etc-upper,workdir=/run/etc-work".into(),
            freq: 0,
            passno: 0,
        };
        let volatile_opts = abi::boot::parse_fstab_options(&volatile_etc_overlay.options);
        assert_eq!(
            validate_fstab_entry_against_policy(
                &volatile_etc_overlay,
                &volatile_opts,
                Some(&base_policy),
                &no_mappers,
                &no_mounted,
            )
            .unwrap_err(),
            Errno::EPERM,
            "non-volatile boot must reject any writable /etc overlay upperdir"
        );
        // Even in volatile mode, `/etc` is in `LOCKED_SYSTEM_PATHS` so `/etc/fstab` cannot shadow
        // the kernel-managed `/etc` overlay (only Stage 1 kernel sets up volatile `/etc` upperdir);
        // meanwhile `/opt` is locked while explicit `/opt/private/app` carrier remains permitted.
        assert_eq!(
            validate_fstab_entry_against_policy(
                &volatile_etc_overlay,
                &volatile_opts,
                Some(&volatile_policy),
                &no_mappers,
                &no_mounted,
            )
            .unwrap_err(),
            Errno::EPERM,
            "/etc/fstab must not shadow locked /etc even in volatile mode"
        );
        let opt_shadow = abi::boot::FstabEntry {
            spec: "tmpfs".into(),
            file: "/opt/vendor".into(),
            vfstype: "tmpfs".into(),
            options: "rw,nosuid,nodev".into(),
            freq: 0,
            passno: 0,
        };
        let opt_shadow_opts = abi::boot::parse_fstab_options(&opt_shadow.options);
        assert_eq!(
            validate_fstab_entry_against_policy(
                &opt_shadow,
                &opt_shadow_opts,
                Some(&base_policy),
                &no_mappers,
                &no_mounted,
            )
            .unwrap_err(),
            Errno::EPERM,
            "/opt/vendor must be rejected by LOCKED_SYSTEM_PATHS"
        );
        let opt_private = abi::boot::FstabEntry {
            spec: "tmpfs".into(),
            file: "/opt/private/app".into(),
            vfstype: "tmpfs".into(),
            options: "rw,nosuid,nodev".into(),
            freq: 0,
            passno: 0,
        };
        let opt_private_opts = abi::boot::parse_fstab_options(&opt_private.options);
        assert!(
            validate_fstab_entry_against_policy(
                &opt_private,
                &opt_private_opts,
                Some(&base_policy),
                &no_mappers,
                &no_mounted,
            )
            .is_ok(),
            "explicit /opt/private/app carrier must remain permitted"
        );

        // 4. ESP `/boot/homed-keys/*.json` discovery + SHA-384 pinning + `build_locked_boot_policy_with_pins`.
        let esp = Rc::new(MemFs::new(
            vfs::FsId("tmpfs:esp-homed".into()),
            91,
            0,
            0,
            0o755,
            Box::new(|| (1_735_000_000, 0)),
        ));
        let root_cred = Cred::root();
        let keys_dir = block_on(esp.mkdir(&root_cred, &esp.root(), "homed-keys", 0o700))
            .unwrap()
            .handle;
        let pk_bytes = vec![0x42u8; abi::homed::HOMED_ML_DSA_87_PK_LEN];
        let key_id = image::key_id_hex(abi::homed::HOMED_SIG_ALG_ML_DSA_87, &pk_bytes);
        let signer = abi::homed::HomedSignerKey {
            key_id: key_id.clone(),
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.to_string(),
            public_key_b64: image::b64url_encode(&pk_bytes),
            label: Some("local-admin".to_string()),
            revoked: false,
        };
        let signer_json = serde_json::to_vec(&signer).unwrap();
        let mut opts = abi::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        let (_, open) = block_on(esp.create(
            &root_cred,
            &keys_dir,
            &format!("{key_id}.json"),
            0o600,
            &opts,
        ))
        .unwrap();
        block_on(esp.write_at(&open, &signer_json, abi::fs::WriteAt::Offset(0))).unwrap();
        block_on(esp.release(&open)).unwrap();

        let discovered = block_on(discover_esp_homed_signer_pins_with_bytes_fs(esp.as_ref()))
            .expect("valid homed signer key on ESP");
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].0.kind, "homed-key");
        assert_eq!(discovered[0].0.sha384, image::digest(&signer_json));
        assert_eq!(discovered[0].0.path, format!("/boot/homed-keys/{key_id}.json"));

        let mut kernel_desc = abi::boot::default_kernel_descriptor("3.0.0-os");
        kernel_desc.default_cmdline =
            Some("root=cowfs:UUID=vol-1 ro os.sysext=10-tools@1.2.0 os.confext=-99-bad".into());
        let cmdline = kernel_desc.default_cmdline.clone().unwrap();
        let entry_raw = format!(
            "title OS\nversion 3.0.0-os\nlinux /boot/vmlinuz-os-wasm\noptions {cmdline}\n"
        );
        let entry = abi::boot::parse_bls_entry("default.conf", &entry_raw).unwrap();
        let locked = build_locked_boot_policy_with_pins(
            &entry,
            &kernel_desc,
            Vec::new(),
            vec![discovered[0].0.clone()],
            &cmdline,
        )
        .expect("build locked policy with homed pins and selectors");
        assert_eq!(locked.sysext_selectors, vec!["10-tools@1.2.0"]);
        assert_eq!(locked.confext_selectors, vec!["-99-bad"]);
        assert_eq!(locked.homed_signer_pins.len(), 1);
        assert_eq!(locked.homed_signer_pins[0].sha384, image::digest(&signer_json));

        // Symlink inside `/boot/homed-keys` MUST fail closed with ELOOP.
        block_on(esp.symlink(&root_cred, &keys_dir, "evil.json", "/etc/passwd")).unwrap();
        assert_eq!(
            block_on(discover_esp_homed_signer_pins_with_bytes_fs(esp.as_ref())).unwrap_err(),
            Errno::ELOOP
        );
    }

    #[test]
    fn browser_stage1_subvol_at_and_gpt_luks2_rd_luks_boot_plan_parity() {
        use abi::contract::cowfs_ioctl;
        use abi::volume::{BlkApplyGptPartition, BlkApplyGptReq};
        use cowfs::gpt::{GPT_TYPE_ESP, GPT_TYPE_LUKS};
        use cowfs::partition::{
            MemRawBlockDevice, PartitionableBlockDevice, VolumeDeviceBlockBacking,
        };
        use cowfs::vfat::VfatFs;
        use cowfs::{BlockBacking, DmCryptBlockBacking, format_block_store};
        use vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
        use vfs::drivers::dmcrypt::{DmCryptDeviceBackend, DmNodeManager};
        use vfs::vblk::{VblkDeviceBackend, VblkNodeSync, VblkRegistry, VolumeDevice};

        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
            sec: 1_735_000_000,
            nsec: 0,
        });

        // 1. Construct a GPT raw disk with Partition 1 = FAT32 ESP (`>= 33 MiB`) and
        //    Partition 2 = LUKS2 encrypted `os-cowfs` root (`@`, `@home`, `@var`).
        let vblk = Rc::new(VblkRegistry::new());
        let dm_reg = Arc::new(DmCryptRegistry::new());
        let dev_fs = Rc::new(DevTmpFs::new(
            vfs::FsId("devtmpfs:stage1-gpt".into()),
            7,
            Box::new(|| (1_735_000_000, 0)),
            DmCryptDeviceBackend::new(
                Arc::clone(&dm_reg),
                VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk)),
            ),
        ));
        dev_fs.register_dm_devices().expect("register dm devices");
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn VblkNodeSync>);

        let esp_sectors = 68_000u64; // ~34.8 MiB FAT32 (>= 65,525 clusters)
        let root_sectors = 49_152u64; // 24 MiB LUKS2 (16 MiB header + 8 MiB CowFS payload)
        let total_bytes = (2048 + esp_sectors + root_sectors + 2048) * 512;
        let raw = Rc::new(MemRawBlockDevice::new("browser-gpt-test", total_bytes, false).unwrap());
        let disk_dev = Rc::new(
            PartitionableBlockDevice::new(
                Rc::clone(&raw) as Rc<dyn VolumeDevice>,
                Rc::clone(&vblk),
                "vd0",
                Rc::clone(&clock),
            )
            .unwrap(),
        );
        vblk.attach_named("vd0", Rc::clone(&disk_dev) as Rc<dyn VolumeDevice>)
            .unwrap();
        vblk.register_node(&dev_fs, "vd0", 0o660).unwrap();

        let apply_req = BlkApplyGptReq {
            expected_generation: 1,
            disk_guid: None,
            partitions: vec![
                BlkApplyGptPartition {
                    number: 1,
                    type_guid: GPT_TYPE_ESP.to_uuid_string(),
                    unique_guid: Some("11223344-5566-7788-99aa-bbccddeeff01".into()),
                    first_lba: 2048,
                    last_lba: 2048 + esp_sectors - 1,
                    attributes: 0,
                    name: "EFI".into(),
                },
                BlkApplyGptPartition {
                    number: 2,
                    type_guid: GPT_TYPE_LUKS.to_uuid_string(),
                    unique_guid: Some("aabbccdd-eeff-0011-2233-445566778899".into()),
                    first_lba: 2048 + esp_sectors,
                    last_lba: 2048 + esp_sectors + root_sectors - 1,
                    attributes: 0,
                    name: "cryptroot".into(),
                },
            ],
        };
        block_on(vblk.ioctl_rdev(
            &Cred::root(),
            "vblk:vd0",
            cowfs_ioctl::BLK_APPLY_GPT,
            &serde_json::to_vec(&apply_req).unwrap(),
        ))
        .expect("apply GPT partitions");

        let p1 = vblk.get("vd0p1").expect("vd0p1 registered");
        let p2 = vblk.get("vd0p2").expect("vd0p2 registered");
        let root_part_probe = block_on(p2.blk_probe("vd0p2")).expect("probe root part");
        let root_partuuid = root_part_probe
            .partuuid
            .clone()
            .expect("GPT PARTUUID present");

        // Format Partition 1 as FAT32 ESP (`>= 65,525` clusters) and verify `VfatFs::open` reads it.
        let esp_backing = Rc::new(VolumeDeviceBlockBacking::new(Rc::clone(&p1)).unwrap());
        let esp_serial = 0xCAFE_BEEFu32;
        {
            let total_sectors = esp_sectors as u32;
            let reserved = 32u16;
            let num_fats = 2u8;
            let mut fat_sectors = 1u32;
            loop {
                let data = u64::from(total_sectors)
                    - u64::from(reserved)
                    - u64::from(num_fats) * u64::from(fat_sectors);
                if u64::from(fat_sectors) * 128 >= data + 2 {
                    break;
                }
                fat_sectors += 1;
            }
            let total_clusters = total_sectors - u32::from(reserved) - u32::from(num_fats) * fat_sectors;
            let mut bpb = [0u8; 512];
            bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
            bpb[3..11].copy_from_slice(b"OSMKFAT ");
            bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
            bpb[13] = 1;
            bpb[14..16].copy_from_slice(&reserved.to_le_bytes());
            bpb[16] = num_fats;
            bpb[21] = 0xF8;
            bpb[32..36].copy_from_slice(&total_sectors.to_le_bytes());
            bpb[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
            bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
            bpb[48..50].copy_from_slice(&1u16.to_le_bytes());
            bpb[50..52].copy_from_slice(&6u16.to_le_bytes());
            bpb[66] = 0x29;
            bpb[67..71].copy_from_slice(&esp_serial.to_le_bytes());
            bpb[71..82].copy_from_slice(b"OS-ESP     ");
            bpb[82..90].copy_from_slice(b"FAT32   ");
            bpb[510] = 0x55;
            bpb[511] = 0xAA;

            let mut fsi = [0u8; 512];
            fsi[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
            fsi[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
            fsi[488..492].copy_from_slice(&(total_clusters - 1).to_le_bytes());
            fsi[492..496].copy_from_slice(&3u32.to_le_bytes());
            fsi[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());

            let mut fat0 = [0u8; 512];
            fat0[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            fat0[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            fat0[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

            block_on(p1.write_raw(&bpb, 0)).unwrap();
            block_on(p1.write_raw(&fsi, 512)).unwrap();
            let fat1_off = u64::from(reserved) * 512;
            let fat2_off = fat1_off + u64::from(fat_sectors) * 512;
            block_on(p1.write_raw(&fat0, fat1_off)).unwrap();
            block_on(p1.write_raw(&fat0, fat2_off)).unwrap();
            block_on(p1.sync_raw()).unwrap();
        }
        let vfat_esp = block_on(VfatFs::open(esp_backing, false, Rc::clone(&clock)))
            .expect("open FAT32 ESP");
        let esp_uuid_str = format!(
            "{:04X}-{:04X}",
            (esp_serial >> 16) & 0xffff,
            esp_serial & 0xffff
        );

        // Format Partition 2 as LUKS2 (`pbkdf2`, fast test iterations).
        let passphrase = b"browser-stage1-passphrase";
        let root_part_size = root_sectors * 512;
        let luks_opts = os_luks2::FormatOptions {
            label: "cryptroot".into(),
            sector_size: 4096,
            kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1000,
            },
            ..os_luks2::FormatOptions::default()
        };
        let luks_dev_backing = VolumeDeviceBlockBacking::new(Rc::clone(&p2)).unwrap();
        let mut luks_buf = vec![0u8; root_part_size as usize];
        let mut cursor = std::io::Cursor::new(&mut luks_buf[..]);
        let luks_info =
            os_luks2::format_to_writer(&mut cursor, passphrase, &luks_opts).expect("luks2");
        block_on(luks_dev_backing.write_at(0, &luks_buf)).expect("write LUKS2 image to vd0p2");

        // Mount `Vfs` with `/dev` (`devtmpfs` + `vblk` + `dm_reg`) and `/run`.
        let root_mem = Rc::new(MemFs::new(
            vfs::FsId("tmpfs:stage1".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_735_000_000, 0)),
        ));
        let factory_clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_735_000_000, 0));
        let factory = Rc::new(DefaultFilesystemFactory::new(factory_clock));
        let vfs = block_on(Vfs::boot(
            "test-browser-gpt-luks2",
            Rc::new(MountBacking::new(
                root_mem as Rc<dyn Filesystem>,
                FsType::TmpFs,
            )),
            "tmpfs",
            factory,
        ))
        .expect("boot test vfs");
        let sys_ns = vfs.system_namespace();
        let rcred = Cred::root();
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/dev", 0o755)).unwrap();
        block_on(vfs.mkdirat(INIT_PID, StartAnchor::Root, "/run", 0o755)).unwrap();
        block_on(vfs.mount_on_namespace(
            &sys_ns,
            &rcred,
            Rc::new(MountBacking::new(
                Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();

        // 2. Build BLS entry, VerifiedBootPlan, and LockedBootPolicy with `rootflags=subvol=@` +
        //    `rd.luks.name=<LUKS_UUID>=cryptroot` (and verify PARTUUID matching too!).
        let root_vol_uuid = "11111111-2222-3333-4444-555555555555".to_string();
        let luks_uuid = luks_info.info.uuid.clone();
        let cmdline = format!(
            "BOOT_IMAGE=/vmlinuz-os-wasm root=cowfs:UUID={root_vol_uuid} ro rootflags=subvol=@ rd.luks.name={luks_uuid}=cryptroot os.usr=current init=/usr/bin/init"
        );
        let bls_text = format!(
            "title OS\nversion 3.0.0-os\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID={root_vol_uuid} ro rootflags=subvol=@ rd.luks.name={luks_uuid}=cryptroot os.usr=current init=/usr/bin/init\n"
        );
        assert!(!root_partuuid.is_empty());
        let entry = abi::boot::parse_bls_entry_with_source(
            abi::boot::BlsEntrySource::Local,
            "os-local.conf",
            &bls_text,
        )
        .unwrap();
        let kernel_desc = abi::boot::default_kernel_descriptor("3.0.0-os");
        let fstab_text = format!(
            "UUID={root_vol_uuid} / cowfs ro,relatime,subvol=@ 0 1\n\
             UUID={esp_uuid_str} /boot vfat rw,relatime 0 2\n\
             UUID={root_vol_uuid} /home cowfs rw,relatime,nosuid,nodev,subvol=@home 0 0\n\
             UUID={root_vol_uuid} /var cowfs rw,relatime,nosuid,nodev,subvol=@var 0 0\n\
             os-base /usr image ro,os.usr=current 0 0\n\
             tmpfs /tmp tmpfs rw,nosuid,nodev,mode=1777 0 0\n"
        );
        let crypttab_text = format!("cryptroot UUID={} none luks\n", luks_info.info.uuid);

        let parsed_root = abi::boot::parse_root_target_from_cmdline(&cmdline).unwrap();
        assert_eq!(
            parsed_root,
            abi::boot::RootTarget::CowfsLocal {
                volume_uuid: Some(root_vol_uuid.clone()),
                subvol: "@".to_string(),
                read_only: true,
            }
        );
        let boot_plan = abi::boot::VerifiedBootPlan {
            version: abi::boot::VERIFIED_BOOT_PLAN_VERSION,
            deployment_id: "browser-parity-1".into(),
            bls_entry_id: "os-local.conf".into(),
            qualified_id: "local:os-local.conf".into(),
            root_target: parsed_root,
            root_volume_uuid: Some(root_vol_uuid.clone()),
            subvol: "@".into(),
            expected_root_digest: None,
            esp_uuid: Some(esp_uuid_str),
            release_manifest_sha384: None,
            base_usr_sha384: None,
            kernel_path: "/vmlinuz-os-wasm".into(),
            kernel_desc_sha384: image::digest(&serde_json::to_vec(&kernel_desc).unwrap()),
            wasm_sha384: kernel_desc.sha384.clone(),
            initramfs_sha384: kernel_desc.initramfs_sha384.clone(),
            effective_cmdline: cmdline.clone(),
            cryptroot_name: Some("cryptroot".into()),
            cryptroot_luks_uuid: Some(luks_info.info.uuid.clone()),
            staged_ddis: Vec::new(),
            init_path: "/usr/bin/init".into(),
        };
        boot_plan
            .verify_with_descriptors(&entry, &kernel_desc, &fstab_text, Some(&crypttab_text))
            .expect("VerifiedBootPlan must validate GPT/LUKS2 + subvol=@ + FAT32 ESP");

        let locked =
            build_locked_boot_policy(&entry, &kernel_desc, Vec::new(), &cmdline).unwrap();

        // 3. Fail-closed BEFORE `/run/os/boot-policy.json` is locked!
        let pre_lock_err = block_on(unlock_stage1_rd_luks_with_prompter(
            &vfs,
            &vblk,
            &dm_reg,
            Some(&vfat_esp),
            &locked,
            |_| async { Some(Zeroizing::new(passphrase.to_vec())) },
        ))
        .unwrap_err();
        assert_eq!(pre_lock_err.errno, Errno::EPERM);

        // Lock policy, then verify wrong passphrase fails closed (`EACCES`).
        block_on(publish_locked_boot_policy_file(&vfs, &locked)).unwrap();
        let bad_pw_err = block_on(unlock_stage1_rd_luks_with_prompter(
            &vfs,
            &vblk,
            &dm_reg,
            Some(&vfat_esp),
            &locked,
            |_| async { Some(Zeroizing::new(b"wrong-passphrase".to_vec())) },
        ))
        .unwrap_err();
        assert_eq!(bad_pw_err.errno, Errno::EACCES);
        assert!(dm_reg.status("cryptroot").is_err());

        // 4. Correct passphrase unlocks GPT `PARTUUID` -> `/dev/mapper/cryptroot` and writes
        //    `/run/crypttab/status.json`.
        let unlocked = block_on(unlock_stage1_rd_luks_with_prompter(
            &vfs,
            &vblk,
            &dm_reg,
            Some(&vfat_esp),
            &locked,
            |_| async { Some(Zeroizing::new(passphrase.to_vec())) },
        ))
        .expect("unlock rd.luks.name=<PARTUUID>=cryptroot");
        assert_eq!(unlocked, vec!["cryptroot"]);
        assert!(dm_reg.status("cryptroot").is_ok());

        // Subsequent `/etc/crypttab` pass MUST skip already-unlocked `cryptroot` without failing.
        block_on(ensure_dir(&vfs, "/etc", 0o755)).unwrap();
        block_on(write_file(&vfs, CRYPTTAB_PATH, crypttab_text.as_bytes(), 0o600)).unwrap();
        let (ct_warns, ct_new) = block_on(unlock_crypttab_at_prefix_with_prompter(
            &vfs,
            &dm_reg,
            "",
            &locked.qualified_id,
            |_| async { panic!("already-unlocked cryptroot must not re-prompt") },
        ))
        .expect("crypttab must skip already-unlocked rd.luks mapper");
        assert!(ct_warns.is_empty());
        assert!(ct_new.is_empty());

        // A subsequent table can omit the root entirely and add an independent volume.
        let extra = make_luks2_with_payload(
            b"data-key",
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "data",
            b"extra",
        );
        block_on(write_file(&vfs, "/run/data.img", &extra, 0o600)).unwrap();
        block_on(write_file(&vfs, "/run/data.key", b"data-key", 0o400)).unwrap();
        block_on(write_file(
            &vfs,
            CRYPTTAB_PATH,
            b"data /run/data.img /run/data.key luks\n",
            0o600,
        ))
        .unwrap();
        let (warnings, ct_new) = block_on(unlock_crypttab_at_prefix_with_prompter(
            &vfs,
            &dm_reg,
            "",
            &locked.qualified_id,
            |_| async { panic!("keyfile must not prompt") },
        ))
        .unwrap();
        assert!(warnings.is_empty());
        assert_eq!(ct_new, ["data"]);
        let status: BTreeMap<String, CryptMappingStatus> = serde_json::from_slice(
            &block_on(read_file_capped(
                &vfs,
                CRYPTTAB_STATUS_PATH,
                MAX_BOOT_FILE_BYTES,
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(status.len(), 2);
        assert_eq!(status["cryptroot"].uuid, luks_uuid);
        assert_eq!(status["data"].label, "data");

        // 5. Format & open `os-cowfs` inside unlocked `/dev/mapper/cryptroot` with `@`, `@home`,
        //    `@var` subvolumes and verify `rootflags=subvol=@` opens cleanly!
        let (dm_dev, _dm_guard) = dm_reg.acquire_mount("cryptroot", true).unwrap();
        let block_backing = Rc::new(DmCryptBlockBacking(dm_dev));
        let store = block_on(format_block_store(
            block_backing,
            cowtree::VolumeId(root_vol_uuid.clone()),
        ))
        .expect("format os-cowfs on unlocked cryptroot");
        let store = Rc::new(store);
        block_on(cowfs::CowFs::format_volume_with_role(
            store.as_ref(),
            store.as_ref(),
            cowtree::VolumeId(root_vol_uuid.clone()),
            0,
            0,
            0o755,
            (clock)(),
            Some("root"),
            Some("root"),
        ))
        .expect("format CowFS root volume on unlocked cryptroot");
        let cf_init = Rc::new(
            block_on(cowfs::CowFs::open(
                Rc::clone(&store),
                Rc::clone(&store),
                cowtree::VolumeId(root_vol_uuid.clone()),
                cowfs::CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                cowfs::CowFsConfig::local_browser(Rc::clone(&clock)),
            ))
            .expect("open fresh CowFS on unlocked cryptroot"),
        );
        if !cf_init.has_subvol("@") {
            block_on(cf_init.create_subvol("@", 0o755)).unwrap();
        }
        block_on(crate::cowfs_bridge::ensure_amutable_subvols(&cf_init)).unwrap();
        // A different persisted default makes ignoring the signed subvol=@ selector observable.
        block_on(cf_init.set_default_subvol(Some("@home"), None)).unwrap();
        block_on(crate::cowfs_bridge::stamp_amutable_root_layout(&cf_init)).unwrap();
        block_on(cf_init.close_clean()).unwrap();
        drop(cf_init);
        drop(store);
        drop(_dm_guard);

        // Reacquire through the exact opener shared by both browser boot flows.
        let mut wrong = locked.clone();
        if let abi::boot::RootTarget::CowfsLocal { volume_uuid, .. } = &mut wrong.root_target {
            *volume_uuid = Some("other-volume".into());
        }
        assert!(matches!(
            block_on(open_stage1_dm_root(&dm_reg, &wrong, None, None, Rc::clone(&clock))),
            Err(e) if e.errno == Errno::ENODEV
        ));
        assert!(matches!(
            block_on(open_stage1_dm_root(&dm_reg, &locked, None, Some(cowtree::CasDigest::ZERO), Rc::clone(&clock))),
            Err(e) if e.errno == Errno::EACCES
        ));
        let (root, report) = block_on(open_stage1_dm_root(
            &dm_reg,
            &locked,
            None,
            None,
            Rc::clone(&clock),
        ))
        .expect("verified mapper-backed root");
        assert!(report.unwrap().ok);
        assert_eq!(root.name, "cryptroot");
        let cf = &root.fs;
        assert_eq!(cf.volume_id().0, root_vol_uuid);
        assert_eq!(cf.default_subvol().0, "@home");
        assert_eq!(cf.subvol(), boot_plan.subvol);
        assert_eq!(
            block_on(dm_reg.remove_mapping(&Cred::root(), "cryptroot")),
            Err(Errno::EBUSY)
        );
        assert!(cf.has_subvol("@"));
        assert!(cf.has_subvol("@home"));
        assert!(cf.has_subvol("@var"));
        assert!(cf.open_subvol_view("@home").is_ok());
        assert!(cf.open_subvol_view("@var").is_ok());
        // 6. Verify all `/etc/fstab` entries (including FAT32 `/boot` + `@home`/`@var`) pass policy.
        let mut owned = unlocked;
        owned.extend(ct_new);
        let active_mappers = owned.iter().cloned().collect::<BTreeSet<_>>();
        assert_eq!(active_mappers, status.into_keys().collect::<BTreeSet<_>>());
        let already_mounted =
            BTreeSet::from(["/".to_string(), "/boot".to_string(), "/usr".to_string()]);
        for fentry in abi::boot::parse_fstab(&fstab_text) {
            let fopts = fentry.parsed_options();
            validate_fstab_entry_against_policy(
                &fentry,
                &fopts,
                Some(&locked),
                &active_mappers,
                &already_mounted,
            )
            .unwrap_or_else(|e| panic!("fstab entry '{}' should be valid: {e:?}", fentry.file));
        }

        block_on(cf.close_clean()).unwrap();
        drop(root);
        block_on(unwind_dm_mappers(&dm_reg, &owned));
        assert!(dm_reg.list_devices().is_empty());
    }

    #[test]
    fn dynamic_multikernel_esp_bundle_verification_tamper_symlink_and_toctou_fallback() {
        block_on(async {
            let release_seed = [0x66u8; 32];
            let (trust, slh_sk) = test_dual_trust(&release_seed, 2, 5);
            let init_img_raw = b"{\"kind\":\"initramfs\",\"rev\":\"multikernel\"}";
            let init_sha = image::digest(init_img_raw);
            let init_desc = abi::boot::default_initramfs_descriptor_with_digest("5.0.0", &init_sha);
            let init_desc_raw = serde_json::to_vec(&init_desc).unwrap();
            let init_desc_sha = image::digest(&init_desc_raw);
            let init_desc_sig = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &init_desc_raw,
                &release_seed,
                &slh_sk,
            );

            // Real spec-valid WebAssembly v1 payloads for Slot A and Slot B.
            let wasm_a = b"\0asm\x01\x00\x00\x00\x00\x08\x06slot-a\x01";
            let wasm_b = b"\0asm\x01\x00\x00\x00\x00\x08\x06slot-b\x02";
            let glue_b = b"export default function slot_b_glue() { return 2; }";
            let sha_a = image::digest(wasm_a);
            let sha_b = image::digest(wasm_b);
            let glue_b_sha = image::digest(glue_b);

            let mut desc_a = abi::boot::default_kernel_descriptor_with_digests("5.0.0", &sha_a, &init_sha);
            desc_a.wasm_path = "/boot/kernels/slot-a.wasm".into();
            desc_a.release_seq = Some(5);
            desc_a.default_cmdline = Some("root=cowfs:UUID=auto ro os.release_seq=5 init=/usr/bin/init".into());
            let raw_a = serde_json::to_vec(&desc_a).unwrap();
            let sig_a = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &raw_a,
                &release_seed,
                &slh_sk,
            );

            let mut desc_b = abi::boot::default_uki_descriptor(
                "5.1.0",
                &sha_b,
                &init_sha,
                Some("root=cowfs:UUID=auto ro os.release_seq=6 init=/usr/bin/init"),
                None,
            );
            desc_b.wasm_path = "/boot/kernels/slot-b.wasm".into();
            desc_b.release_seq = Some(6);
            desc_b.js_glue_path = Some("/boot/kernels/slot-b.js".into());
            desc_b.js_glue_sha384 = Some(glue_b_sha.clone());
            let raw_b = serde_json::to_vec(&desc_b).unwrap();
            let sig_b = test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &raw_b,
                &release_seed,
                &slh_sk,
            );

            let head = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack = Rc::new(cowtree::memory::MemoryPackStore::new());
            let clock: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_735_100_000,
                nsec: 0,
            });
            let opened = open_or_create_esp_with_seed(
                Rc::clone(&head),
                Rc::clone(&pack),
                Some("vol-mk"),
                "5.0.0",
                CowFsConfig::local_browser(clock),
                EspSeedArtifacts {
                    kernel_raw: Some(&raw_a),
                    kernel_sig: Some(&sig_a),
                    initramfs_desc_raw: Some(&init_desc_raw),
                    initramfs_sig: Some(&init_desc_sig),
                    initramfs_sha384: Some(&init_sha),
                    authenticated_upgrade: None,
                },
            )
            .await
            .unwrap();
            let esp = &opened.fs;
            esp_write_file(esp, &["kernels"], "slot-a.wasm", wasm_a).await.unwrap();
            esp_write_file(esp, &["kernels"], "slot-b.wasm", wasm_b).await.unwrap();
            esp_write_file(esp, &["kernels"], "slot-b.js", glue_b).await.unwrap();
            esp_write_file(esp, &[], "vmlinuz-slot-a", &raw_a).await.unwrap();
            esp_write_file(esp, &[], "vmlinuz-slot-a.sig", &sig_a).await.unwrap();
            esp_write_file(esp, &[], "vmlinuz-slot-b", &raw_b).await.unwrap();
            esp_write_file(esp, &[], "vmlinuz-slot-b.sig", &sig_b).await.unwrap();

            let entry_a = BlsEntry {
                id: "os-slot-a.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                qualified_id: "local:os-slot-a.conf".into(),
                title: "OS Slot A".into(),
                version: Some("5.0.0".into()),
                machine_id: None,
                sort_key: Some("os".into()),
                linux: "/vmlinuz-slot-a".into(),
                initrd: vec!["/initramfs-os.img".into()],
                options: vec!["root=cowfs:UUID=auto ro os.release_seq=5 init=/usr/bin/init".into()],
                architecture: Some("wasm32".into()),
            };
            let entry_b = BlsEntry {
                id: "os-slot-b.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                qualified_id: "local:os-slot-b.conf".into(),
                title: "OS Slot B".into(),
                version: Some("5.1.0".into()),
                machine_id: None,
                sort_key: Some("os".into()),
                linux: "/vmlinuz-slot-b".into(),
                initrd: vec!["/initramfs-os.img".into()],
                options: vec!["root=cowfs:UUID=auto ro os.release_seq=6 init=/usr/bin/init".into()],
                architecture: Some("wasm32".into()),
            };

            // 1. Read ESP kernel bundle and Stage 0 metadata for Slot B.
            let esp_fs = esp.as_ref();
            let bundle_b = read_esp_kernel_bundle_fs(esp_fs, "/vmlinuz-slot-b").await.unwrap();
            assert_eq!(bundle_b.descriptor_bytes, raw_b);
            assert_eq!(bundle_b.sig_bytes.as_deref(), Some(sig_b.as_slice()));
            assert_eq!(bundle_b.wasm_bytes.as_deref(), Some(wasm_b.as_slice()));
            assert_eq!(bundle_b.js_glue_bytes.as_deref(), Some(glue_b.as_slice()));
            let meta_b = inspect_esp_entry_kernel_meta_fs(esp_fs, &entry_b).await;
            assert!(meta_b.valid);
            assert!(meta_b.is_uki);
            assert_eq!(meta_b.wasm_path.as_deref(), Some("/boot/kernels/slot-b.wasm"));
            assert_eq!(meta_b.sha384.as_deref(), Some(sha_b.as_str()));
            assert_eq!(meta_b.release_seq, Some(6));
            assert!(meta_b.has_sig);

            // 2. Verify Slot B with a bundled-release binding pointing at Slot A (multi-kernel ESP
            //    payload verification succeeds because Slot B is dual-signed & self-contained on ESP).
            let binding = ReleaseKernelBinding {
                release_seq: Some(5),
                kernel_descriptor_sha384: image::digest(&raw_a),
                initramfs_descriptor_sha384: init_desc_sha,
                initramfs_sha384: init_sha.clone(),
                client_kernel_sha384: sha_a.clone(),
                root_template_sha384: None,
            };
            let verified_b = verify_esp_boot_kernel_fs_with_primary(
                esp_fs,
                &entry_b,
                &KernelVerificationPolicy {
                    trust: Some(&trust),
                    binding: Some(&binding),
                    allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: Some(&sha_b),
                },
                true,
            )
            .await
            .expect("valid dual-signed ESP Slot B with matching wasm_path + js_glue_path must verify");
            assert_eq!(verified_b, desc_b);

            // 3. Stage 1 TOCTOU protection: dispatched_kernel_sha384 != verified Slot B -> EXDEV,
            //    and boot_state MUST remain unchanged!
            let mut ctl = crate::boot_ctl::BootCtlState::default();
            ctl.security_state.min_release_seq = 5;
            let cand_a = abi::boot_ctl::BootCandidate {
                qualified_id: "local:os-slot-a.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                release_seq: Some(5),
                uki_sha384: sha_a.clone(),
                initrd_sha384: Some(init_sha.clone()),
                signature_valid: true,
            };
            let a_sel = ctl
                .boot_state
                .begin_attempt_or_fallback(
                    "local:os-slot-a.conf",
                    &[cand_a],
                    ctl.security_state.min_release_seq,
                    1_735_100_000,
                )
                .unwrap();
            ctl.boot_state
                .bless_attempt(
                    abi::boot_ctl::BootBlessAction::Good,
                    a_sel.attempt.attempt_id,
                    1_735_100_001,
                )
                .unwrap();
            ctl.boot_state
                .register_tries("local:os-slot-b.conf", 2, Some(6), 1_735_100_002)
                .unwrap();
            let before_state = ctl.boot_state.clone();
            let all = vec![entry_b.clone(), entry_a.clone()];
            let toctou_err = crate::boot_ctl::select_boot_attempt_with_fallback(
                esp_fs,
                &mut ctl,
                &entry_b,
                &all,
                &KernelVerificationPolicy {
                    trust: Some(&trust),
                    binding: Some(&binding),
                    allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: Some(&sha_a),
                },
                false,
                1_735_100_010,
            )
            .await
            .unwrap_err();
            assert_eq!(toctou_err.errno, Errno::EXDEV);
            assert_eq!(ctl.boot_state, before_state);

            // 4. Tamper Slot B's JS glue on ESP -> EACCES.
            esp_write_file(esp, &["kernels"], "slot-b.js", b"export default function evil() {}")
                .await
                .unwrap();
            let glue_err = verify_esp_boot_kernel_fs_with_primary(
                esp_fs,
                &entry_b,
                &KernelVerificationPolicy {
                    trust: Some(&trust),
                    binding: Some(&binding),
                    allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                },
                true,
            )
            .await
            .unwrap_err();
            assert_eq!(glue_err, Errno::EACCES);
            esp_write_file(esp, &["kernels"], "slot-b.js", glue_b).await.unwrap();

            // 5. Tamper Slot B's wasm_path binary on ESP -> direct verify fails EACCES, AND
            //    `select_boot_attempt_with_fallback` decrements Slot B tries (2 -> 1) and falls back
            //    to blessed Slot A!
            esp_write_file(
                esp,
                &["kernels"],
                "slot-b.wasm",
                b"\0asm\x01\x00\x00\x00\x00\x08\x06slot-b\xff",
            )
            .await
            .unwrap();
            assert_eq!(
                verify_esp_boot_kernel_fs_with_primary(
                    esp_fs,
                    &entry_b,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&binding),
                        allow_unsigned_kernel: false,
                        dispatched_kernel_sha384: None,
                    },
                    true,
                )
                .await
                .unwrap_err(),
                Errno::EACCES
            );
            let (fb_entry, fb_kdesc, fb_sel) = crate::boot_ctl::select_boot_attempt_with_fallback(
                esp_fs,
                &mut ctl,
                &entry_b,
                &all,
                &KernelVerificationPolicy {
                    trust: Some(&trust),
                    binding: Some(&binding),
                    allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: Some(&sha_a),
                },
                false,
                1_735_100_020,
            )
            .await
            .expect("tampered unblessed Slot B must decrement tries and fall back to blessed Slot A");
            assert_eq!(fb_entry.qualified_id, "local:os-slot-a.conf");
            assert_eq!(fb_kdesc.sha384, sha_a);
            assert!(fb_sel.fallback_used);
            assert_eq!(
                ctl.boot_state.entries["local:os-slot-b.conf"].tries_left,
                1
            );

            // 6. Symlink `wasm_path` on ESP MUST fail closed with ELOOP.
            let root_cred = Cred::root();
            let kdir = esp.lookup(&root_cred, &esp.root(), "kernels").await.unwrap();
            esp.unlink(&root_cred, &kdir.handle, "slot-b.wasm").await.unwrap();
            esp.symlink(&root_cred, &kdir.handle, "slot-b.wasm", "/kernels/slot-a.wasm")
                .await
                .unwrap();
            assert_eq!(
                verify_esp_boot_kernel_fs_with_primary(
                    esp_fs,
                    &entry_b,
                    &KernelVerificationPolicy {
                        trust: Some(&trust),
                        binding: Some(&binding),
                        allow_unsigned_kernel: false,
                        dispatched_kernel_sha384: None,
                    },
                    true,
                )
                .await
                .unwrap_err(),
                Errno::ELOOP
            );

            // 7. Unsigned raw `\0asm` placed directly as `linux` entry MUST fail closed.
            esp_write_file(esp, &[], "vmlinuz-raw-asm", wasm_b).await.unwrap();
            let mut raw_entry = entry_b.clone();
            raw_entry.id = "os-raw.conf".into();
            raw_entry.qualified_id = "local:os-raw.conf".into();
            raw_entry.linux = "/vmlinuz-raw-asm".into();
            let raw_err = verify_esp_boot_kernel_fs_with_primary(
                esp_fs,
                &raw_entry,
                &KernelVerificationPolicy {
                    trust: Some(&trust),
                    binding: Some(&binding),
                    allow_unsigned_kernel: false,
                    dispatched_kernel_sha384: None,
                },
                true,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(raw_err, Errno::EACCES | Errno::ENOEXEC),
                "raw unsigned wasm must be rejected, got {raw_err:?}"
            );
        });
    }
}
