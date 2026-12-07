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
    BOOT_ONESHOT_PATH, BlsEntry, CRYPT_KEYS_DIR, CRYPTTAB_PATH, CRYPTTAB_STATUS_PATH,
    CryptMappingStatus, ESP_VOLUME_ID, FSTAB_PATH, LoaderConfig, default_crypttab, default_fstab,
    default_initramfs_descriptor, default_kernel_descriptor, default_loader_conf_text,
    default_local_bls_entry, format_bls_entry, format_loader_conf, parse_bls_entry, parse_crypttab,
    parse_fstab, parse_kernel_descriptor, parse_loader_conf, resolve_boot_entry,
    resolve_fstab_source, sort_bls_entries, valid_bls_entry_id,
};
use abi::fs::SetAttr;
use abi::{Errno, Error, S_IFDIR, S_IFREG};
use cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
use cowtree::{HeadStore, PackStore, VolumeId, WriterMode};
use os_luks2::header::{
    LUKS2_BIN_HDR_LEN, LUKS2_MAGIC_PRIMARY, LUKS2_MAGIC_SECONDARY, VALID_HDR_SIZES,
};
use os_luks2::kdf::KdfLimits;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;
use vfs::dmcrypt::DmCryptRegistry;
use vfs::{Cred, FileRef, Filesystem, Handle, OpenOptions, StartAnchor, Vfs, WriteAt};
use zeroize::Zeroizing;

const INIT_PID: u32 = 1;
const MAX_BOOT_FILE_BYTES: usize = 512 * 1024;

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

pub(crate) async fn seed_local_tables(
    vfs: &Vfs,
    prefix: &str,
    uuid: Option<&str>,
) -> Result<(), Error> {
    seed_file(
        vfs,
        &join_prefix(prefix, FSTAB_PATH),
        default_fstab(uuid).as_bytes(),
        0o644,
    )
    .await?;
    seed_file(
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
    let cmdline = effective_cmdline(&entry, override_cmdline);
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

pub(crate) fn effective_cmdline(entry: &BlsEntry, cmdline: Option<&str>) -> String {
    match cmdline {
        Some(custom) => format!("BOOT_IMAGE={} {}", entry.kernel_path(), custom.trim()),
        None => entry.full_proc_cmdline(),
    }
}

fn select_entry(
    entries: &[BlsEntry],
    loader: &LoaderConfig,
    oneshot: Option<&str>,
    explicit: Option<&str>,
    cmdline_override: bool,
) -> Result<(BlsEntry, bool), Error> {
    if let Some(id) = explicit {
        return entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .map(|e| (e, false))
            .ok_or_else(|| boot_error(&format!("{BOOT_ENTRIES_DIR}/{id}"), Errno::ENOENT));
    }
    let entry = resolve_boot_entry(entries, loader, oneshot)
        .ok_or_else(|| boot_error(BOOT_ENTRIES_DIR, Errno::ENOENT))?;
    Ok((
        entry.clone(),
        !cmdline_override && oneshot == Some(entry.id.as_str()),
    ))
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
    if kernel.kind != "os.wasm.kernel"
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

/// Verify a detached `os.kernel.v3` ML-DSA-87 signature over raw `WasmKernelDescriptor` bytes
/// against `trust` before parsing and validating its SHA-384 digests.
pub fn verify_descriptor(
    raw_bytes: &[u8],
    detached_sig: &[u8],
    trust: &image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    trust
        .verify(image::SIGNING_DOMAIN_KERNEL_V3, raw_bytes, detached_sig)
        .map_err(|_| Errno::EACCES)?;
    validate_kernel(raw_bytes)
}

/// Verify a detached `os.kernel.v3` ML-DSA-87 signature over raw `os.wasm.initramfs` descriptor
/// bytes against `trust` before parsing and validating it.
pub fn verify_initramfs_descriptor(
    raw_bytes: &[u8],
    detached_sig: &[u8],
    trust: &image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    trust
        .verify(image::SIGNING_DOMAIN_KERNEL_V3, raw_bytes, detached_sig)
        .map_err(|_| Errno::EACCES)?;
    validate_initramfs(raw_bytes)
}

/// Release v3 artifact digests enforcing H2/C2 binding between verified ESP kernel/initramfs
/// descriptors, the mounted initramfs image, and an authenticated Release v3 manifest.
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
}

impl ReleaseKernelBinding {
    /// Cryptographically authenticate raw Release v3 manifest bytes against `trust`
    /// (`os.release.v3` ML-DSA-87 signature + signed `min_release_seq` floor + duplicate-key
    /// strict JSON parsing) BEFORE extracting H2/F1/C2 binding digests.
    pub fn verify_authenticated_release(
        release_bytes: &[u8],
        release_sig: &[u8],
        trust: &image::Trust,
    ) -> vfs::Result<Self> {
        trust
            .verify(image::SIGNING_DOMAIN_RELEASE_V3, release_bytes, release_sig)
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
        Ok(Self {
            client_kernel_sha384,
            initramfs_sha384,
            kernel_descriptor_sha384,
            initramfs_descriptor_sha384,
        })
    }

    /// Enforce C2/H2 binding on raw kernel descriptor bytes and parsed [`abi::boot::WasmKernelDescriptor`].
    pub fn verify_descriptor(
        &self,
        raw_bytes: &[u8],
        desc: &abi::boot::WasmKernelDescriptor,
    ) -> vfs::Result<()> {
        if image::digest(raw_bytes) != self.kernel_descriptor_sha384 {
            return Err(Errno::EACCES);
        }
        desc.validate_release_binding(&self.client_kernel_sha384, Some(&self.initramfs_sha384))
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
}

/// Publish the resolved [`ActiveBootEntry`] to `/run/os/boot-entry.json`, update `/proc/cmdline`,
/// and auto-unlock any non-`noauto` keyfile-backed `/etc/crypttab` entries on `prefix`, returning
/// both the active boot entry and the ordered list of mapper names created during this attempt
/// (so callers such as `Stage1BootAttempt` can unwind them in reverse order on pre-commit failure).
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
    let (warnings, unlocked_mappers) = unlock_crypttab_at_prefix(vfs, dm_reg, prefix).await?;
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
            kernel: Some(kernel),
        };
        ensure_dir(vfs, "/run/os", 0o755).await?;
        let bytes = serde_json::to_vec_pretty(&active).map_err(|_| Errno::EIO)?;
        write_file(vfs, ACTIVE_BOOT_ENTRY_PATH, &bytes, 0o444).await?;
        vfs.set_cmdline(cmdline.to_string());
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

async fn esp_read_file<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    rel_parts: &[&str],
) -> vfs::Result<Vec<u8>> {
    let cred = Cred::root();
    let mut cur = esp.root();
    for seg in rel_parts {
        let e = esp.lookup(&cred, &cur, seg).await?;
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
        if out.len().saturating_add(n) > MAX_BOOT_FILE_BYTES {
            let _ = esp.release(&open).await;
            return Err(Errno::EFBIG);
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    let _ = esp.release(&open).await;
    Ok(out)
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
            esp_write_file(
                &fs,
                &["loader", "entries"],
                BOOT_DEFAULT_ENTRY_ID,
                format_bls_entry(&default_local_bls_entry(uuid, version)).as_bytes(),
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
        for (name, expected) in defaults {
            match esp_read_file(&fs, &[name]).await {
                Ok(existing) if existing.as_slice() == expected => {}
                Ok(_) | Err(Errno::ENOENT) => {
                    needs_upgrade = true;
                    break;
                }
                Err(e) => {
                    let _ = fs.abort_close().await;
                    return Err(e);
                }
            }
        }
        if needs_upgrade {
            let upgrade: vfs::Result<()> = async {
                let _defer = fs.defer_auto_commit();
                for (name, bytes) in defaults {
                    esp_write_file(&fs, &[], name, bytes).await?;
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

/// Inspect the ESP without changing the loader configuration or consuming a selection.
pub async fn read_esp_boot_state<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    explicit: Option<&str>,
    cmdline_override: bool,
) -> Result<EspBootState, Error> {
    let loader = read_esp_loader(esp)
        .await
        .map_err(|e| boot_error(BOOT_LOADER_CONF, e))?;
    let oneshot = match esp_read_file(esp, &["loader", "oneshot"]).await {
        Ok(raw) => {
            let text = std::str::from_utf8(&raw)
                .map_err(|_| boot_error(BOOT_ONESHOT_PATH, Errno::EINVAL))?
                .trim();
            (!text.is_empty()).then(|| text.to_owned())
        }
        Err(Errno::ENOENT) => None,
        Err(e) => return Err(boot_error(BOOT_ONESHOT_PATH, e)),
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
        let raw = esp_read_file(esp, &["loader", "entries", &de.name])
            .await
            .map_err(|e| boot_error(&path, e))?;
        let text = std::str::from_utf8(&raw).map_err(|_| boot_error(&path, Errno::EINVAL))?;
        entries.push(
            parse_bls_entry(&de.name, text)
                .map_err(|e| Error::because(Errno::EINVAL, format!("{path}: {e}")))?,
        );
    }
    sort_bls_entries(&mut entries);
    let (selected, oneshot_used) = select_entry(
        &entries,
        &loader,
        oneshot.as_deref(),
        explicit,
        cmdline_override,
    )?;
    Ok(EspBootState {
        esp_volume: ESP_VOLUME_ID.into(),
        esp_read_only: esp.is_read_only(),
        loader,
        entries,
        oneshot,
        oneshot_used,
        selected,
    })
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

/// Update `default <entry_id>` inside the independent ESP's `/loader/loader.conf` durably.
pub async fn write_esp_default<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry_id: &str,
) -> vfs::Result<()> {
    let mut cfg = read_esp_loader(esp).await?;
    cfg.default = Some(entry_id.to_string());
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

/// Save a BLS entry into `/loader/entries/<id>` on the independent ESP (optionally setting default).
pub async fn save_esp_entry<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry: &BlsEntry,
    set_default: bool,
) -> vfs::Result<()> {
    if !valid_bls_entry_id(&entry.id) {
        return Err(Errno::EINVAL);
    }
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

/// Read a kernel descriptor directly from the independent ESP (path relative to `/boot`, e.g. `/boot/vmlinuz-os-wasm` or `/vmlinuz-os-wasm`).
pub async fn read_esp_kernel_descriptor<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    linux_path: &str,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let rel = linux_path
        .strip_prefix("/boot/")
        .or_else(|| linux_path.strip_prefix('/'))
        .unwrap_or(linux_path);
    let parts: Vec<_> = rel.split('/').collect();
    if parts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(Errno::EINVAL);
    }
    validate_kernel(&esp_read_file(esp, &parts).await?)
}

/// Read and cryptographically verify (`os.kernel.v3` ML-DSA-87) a kernel descriptor and its
/// adjacent `<linux_path>.sig` detached signature from the independent ESP.
pub async fn read_verified_esp_kernel_descriptor<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    linux_path: &str,
    trust: &image::Trust,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    read_verified_esp_kernel_descriptor_with_binding(esp, linux_path, trust, None).await
}

/// Read and cryptographically verify (`os.kernel.v3` ML-DSA-87) a kernel descriptor and its
/// adjacent `<linux_path>.sig` detached signature from the independent ESP, enforcing C2 release
/// artifact binding when `binding` is provided.
pub async fn read_verified_esp_kernel_descriptor_with_binding<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    esp: &CowFs<H, P>,
    linux_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let rel = linux_path
        .strip_prefix("/boot/")
        .or_else(|| linux_path.strip_prefix('/'))
        .unwrap_or(linux_path);
    let parts: Vec<_> = rel.split('/').collect();
    if parts.is_empty() || parts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(Errno::EINVAL);
    }
    let raw = esp_read_file(esp, &parts).await?;
    let mut sig_parts: Vec<String> = parts.iter().map(|s| (*s).to_string()).collect();
    if let Some(last) = sig_parts.last_mut() {
        last.push_str(".sig");
    }
    let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
    let sig = esp_read_file(esp, &sig_refs).await.map_err(|e| {
        if e == Errno::ENOENT {
            Errno::EACCES
        } else {
            e
        }
    })?;
    let desc = verify_descriptor(&raw, &sig, trust)?;
    if let Some(b) = binding {
        b.verify_descriptor(&raw, &desc)?;
    }
    Ok(desc)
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
    let raw = esp_read_file(esp, &parts).await?;
    validate_initramfs(&raw)
}

/// Read and cryptographically verify (`os.kernel.v3` ML-DSA-87) an `os.wasm.initramfs` descriptor
/// and its adjacent `<initrd_path>.sig` detached signature from the independent ESP, enforcing
/// F1/H2 release artifact binding when `binding` is provided.
pub async fn read_verified_esp_initramfs_descriptor_with_binding<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    esp: &CowFs<H, P>,
    initrd_path: &str,
    trust: &image::Trust,
    binding: Option<&ReleaseKernelBinding>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let rel = initrd_path
        .strip_prefix("/boot/")
        .or_else(|| initrd_path.strip_prefix('/'))
        .unwrap_or(initrd_path);
    let parts: Vec<_> = rel.split('/').collect();
    if parts.is_empty() || parts.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err(Errno::EINVAL);
    }
    let raw = esp_read_file(esp, &parts).await?;
    let mut sig_parts: Vec<String> = parts.iter().map(|s| (*s).to_string()).collect();
    if let Some(last) = sig_parts.last_mut() {
        last.push_str(".sig");
    }
    let sig_refs: Vec<&str> = sig_parts.iter().map(String::as_str).collect();
    let sig = esp_read_file(esp, &sig_refs).await.map_err(|e| {
        if e == Errno::ENOENT {
            Errno::EACCES
        } else {
            e
        }
    })?;
    let desc = verify_initramfs_descriptor(&raw, &sig, trust)?;
    if let Some(b) = binding {
        b.verify_initramfs_descriptor(&raw, &desc)?;
    }
    Ok(desc)
}

/// Fail-closed Stage 1 ESP kernel & initramfs verification shared by `boot_cowfs_root`,
/// `boot_stage1_standalone`, and `TwoStageBoot`.
///
/// - When `policy.trust` is `Some(trust)`: cryptographically verifies `<linux>` + `<linux>.sig`
///   under `os.kernel.v3` AND verifies ALL `entry.initrd` entries (falling back to
///   `kernel.initramfs` when `entry.initrd` is empty) with their adjacent `<initrd>.sig` under
///   `os.kernel.v3`, enforcing `policy.binding` (`kernel_descriptor_sha384`, `client_kernel_sha384`,
///   `initramfs_descriptor_sha384`, and `release.initramfs`). `allow_unsigned_kernel` is ignored
///   when trust is present.
/// - When `policy.trust` is `None`: fails closed with `Errno::EACCES` unless
///   `policy.allow_unsigned_kernel == true` AND `policy.binding.is_none()`.
pub async fn verify_esp_boot_kernel<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry: &BlsEntry,
    policy: &KernelVerificationPolicy<'_>,
) -> vfs::Result<abi::boot::WasmKernelDescriptor> {
    let linux_path = entry.kernel_path();
    if let Some(trust) = policy.trust {
        let desc = read_verified_esp_kernel_descriptor_with_binding(
            esp,
            &linux_path,
            trust,
            policy.binding,
        )
        .await?;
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
            let initrd_desc = read_verified_esp_initramfs_descriptor_with_binding(
                esp,
                initrd_path,
                trust,
                policy.binding,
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
        read_esp_kernel_descriptor(esp, &linux_path).await
    } else {
        Err(Errno::EACCES)
    }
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

async fn stream_open_luks2(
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

async fn unlock_crypttab_at_prefix(
    vfs: &Vfs,
    dm_reg: &DmCryptRegistry,
    prefix: &str,
) -> Result<(Vec<String>, Vec<String>), Error> {
    let text = read_optional_text(vfs, &join_prefix(prefix, CRYPTTAB_PATH))
        .await?
        .unwrap_or_default();
    let mut active_map = BTreeMap::new();
    let mut unlocked_names: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    let entries = parse_boot_table(&text, CRYPTTAB_PATH, parse_crypttab, &mut warnings)?;
    for entry in entries {
        let opts = entry.parsed_options();
        if opts.noauto {
            continue;
        }
        let result = async {
            let key = entry.key_file.as_ref().ok_or(Errno::EACCES)?;
            let key_bytes = read_secret_file_capped(
                vfs,
                &join_prefix(prefix, key),
                abi::boot::LUKS2_MAX_KEYFILE_BYTES,
            )
            .await?;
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

            let file_size = backing_file.metadata().await?.size;
            let unlocked = match stream_open_luks2(&backing_file, file_size, &key_bytes).await {
                Ok(u) => u,
                Err(e) => {
                    let _ = backing_file.close().await;
                    return Err(e);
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
            Ok(status) => {
                unlocked_names.push(entry.name.clone());
                active_map.insert(entry.name, status);
            }
            Err(e) if opts.nofail => warnings.push(boot_error(&entry.name, e).to_string()),
            Err(e) => {
                unwind_dm_mappers(dm_reg, &unlocked_names).await;
                return Err(boot_error(&entry.name, e));
            }
        }
    }
    if !active_map.is_empty() {
        let write_res: Result<(), Error> = async {
            ensure_dir(vfs, "/run/crypttab", 0o755).await?;
            write_file(
                vfs,
                CRYPTTAB_STATUS_PATH,
                &serde_json::to_vec_pretty(&active_map).map_err(|_| Errno::EIO)?,
                0o644,
            )
            .await?;
            Ok(())
        }
        .await;
        if let Err(e) = write_res {
            unwind_dm_mappers(dm_reg, &unlocked_names).await;
            return Err(e);
        }
    }
    Ok((warnings, unlocked_names))
}

/// Mount non-`noauto`, non-`_netdev` entries from `/etc/fstab` onto `system_namespace()` right
/// after `switch_root` pivots `/` (before user login sessions clone `system_namespace()`).
/// Already-mounted targets (`/`, `/home`, `/usr`, `/tmp`, `/proc`, `/dev`, `/run`) are skipped
/// idempotently. Respects `allow_mkdir` so unmodified `ForkOnBusy` forks are never dirtied.
pub async fn mount_local_fstab_entries(vfs: &Vfs, allow_mkdir: bool) -> Result<Vec<String>, Error> {
    let fstab_text = read_optional_text(vfs, FSTAB_PATH)
        .await?
        .unwrap_or_default();
    let mut warnings = Vec::new();
    if fstab_text.trim().is_empty() {
        return Ok(warnings);
    }
    let mut mounted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    {
        let mi_text = read_optional_text(vfs, "/proc/1/mountinfo")
            .await?
            .ok_or_else(|| boot_error("/proc/1/mountinfo", Errno::ENOENT))?;
        for line in mi_text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 {
                let t = abi::mount_ctl::unescape_mountinfo(cols[4]);
                let norm = t.trim_end_matches('/');
                mounted.insert(if norm.is_empty() { "/".into() } else { norm.into() });
            }
        }
    }

    for entry in parse_boot_table(&fstab_text, FSTAB_PATH, parse_fstab, &mut warnings)? {
        if entry.is_swap_or_ignore() {
            continue;
        }
        let opts = entry.parsed_options();
        if opts.noauto || opts.netdev {
            continue;
        }
        let norm_target = {
            let t = entry.file.trim_end_matches('/');
            if t.is_empty() {
                "/".to_string()
            } else {
                t.to_string()
            }
        };
        if mounted.contains(&norm_target) {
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
        let result = async {
            if allow_mkdir {
                ensure_dir(vfs, &entry.file, 0o755).await?;
            }
            vfs.mount(INIT_PID, &src, &entry.file, fstype, opts.mount_flags, data)
                .await
        }
        .await;
        match result {
            Ok(()) => {
                mounted.insert(norm_target);
            }
            Err(e) if opts.nofail => warnings.push(boot_error(&entry.file, e).to_string()),
            Err(e) => return Err(boot_error(&entry.file, e)),
        }
    }
    Ok(warnings)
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
            let result = crate::boot_stage::pivot_stage1_mounts(
                &vfs,
                "/sysroot",
                vec![("/proc", id, attachment)],
                async { mount_local_fstab_entries(&vfs, false).await.map(drop) },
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
            let release_pk = image::mldsa87_public_key_from_seed(&release_seed);
            let trust = image::Trust {
                format: "os.trust".to_string(),
                version: image::TRUST_VERSION,
                epoch: 1,
                min_release_seq: 0,
                root_mldsa_keys: BTreeMap::new(),
                root_slh_keys: BTreeMap::new(),
                release_keys: BTreeMap::from([
                    image::TrustKeyEntry::new(image::ALG_ML_DSA_87, &release_pk).unwrap(),
                ]),
                revoked: std::collections::BTreeSet::new(),
            };

            let desc = default_kernel_descriptor("3.0.0-os");
            let raw = serde_json::to_vec(&desc).unwrap();
            let sig = serde_json::to_vec(
                &image::sign_mldsa87(image::SIGNING_DOMAIN_KERNEL_V3, &raw, &release_seed).unwrap(),
            )
            .unwrap();

            // Valid os.kernel.v3 signature succeeds.
            let verified = verify_descriptor(&raw, &sig, &trust).unwrap();
            assert_eq!(verified, desc);

            // Wrong domain signature (os.release.v3) is rejected with EACCES.
            let wrong_domain_sig = serde_json::to_vec(
                &image::sign_mldsa87(image::SIGNING_DOMAIN_RELEASE_V3, &raw, &release_seed).unwrap(),
            )
            .unwrap();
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
            let release_pk = image::mldsa87_public_key_from_seed(&release_seed);
            let mut trust = image::Trust {
                format: "os.trust".to_string(),
                version: image::TRUST_VERSION,
                epoch: 1,
                min_release_seq: 1,
                root_mldsa_keys: BTreeMap::new(),
                root_slh_keys: BTreeMap::new(),
                release_keys: BTreeMap::from([
                    image::TrustKeyEntry::new(image::ALG_ML_DSA_87, &release_pk).unwrap(),
                ]),
                revoked: std::collections::BTreeSet::new(),
            };
            let k_sha = image::digest(b"client-kernel-wasm-v3");
            let init_img_raw = b"{\"kind\":\"initramfs\",\"rev\":\"v3\"}";
            let init_sha = image::digest(init_img_raw);
            let other_sha = image::digest(b"other-artifact");
            let desc = abi::boot::default_kernel_descriptor_with_digests("3.0.0", &k_sha, &init_sha);
            let raw = serde_json::to_vec(&desc).unwrap();
            let raw_sha = image::digest(&raw);
            let sig = serde_json::to_vec(
                &image::sign_mldsa87(image::SIGNING_DOMAIN_KERNEL_V3, &raw, &release_seed).unwrap(),
            )
            .unwrap();
            let init_desc = abi::boot::default_initramfs_descriptor_with_digest("3.0.0", &init_sha);
            let init_desc_raw = serde_json::to_vec(&init_desc).unwrap();
            let init_desc_sha = image::digest(&init_desc_raw);
            let init_desc_sig = serde_json::to_vec(
                &image::sign_mldsa87(
                    image::SIGNING_DOMAIN_KERNEL_V3,
                    &init_desc_raw,
                    &release_seed,
                )
                .unwrap(),
            )
            .unwrap();

            let release_json = serde_json::json!({
                "format": "os.release",
                "version": 3,
                "release_seq": 2,
                "initramfs": init_sha,
                "kernel_descriptor_sha384": raw_sha,
                "initramfs_descriptor_sha384": init_desc_sha,
                "loader": {
                    "client_kernel_sha384": k_sha,
                },
            });
            let release_bytes = serde_json::to_vec(&release_json).unwrap();
            let release_sig = serde_json::to_vec(
                &image::sign_mldsa87(
                    image::SIGNING_DOMAIN_RELEASE_V3,
                    &release_bytes,
                    &release_seed,
                )
                .unwrap(),
            )
            .unwrap();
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
                "version": 3,
                "release_seq": 2,
                "initramfs": init_sha,
                "kernel_descriptor_sha384": raw_sha,
                "loader": { "client_kernel_sha384": k_sha },
            });
            let missing_id_bytes = serde_json::to_vec(&missing_id).unwrap();
            let missing_id_sig = serde_json::to_vec(
                &image::sign_mldsa87(
                    image::SIGNING_DOMAIN_RELEASE_V3,
                    &missing_id_bytes,
                    &release_seed,
                )
                .unwrap(),
            )
            .unwrap();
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
            let evil_sig = serde_json::to_vec(
                &image::sign_mldsa87(image::SIGNING_DOMAIN_KERNEL_V3, &evil_raw, &release_seed)
                    .unwrap(),
            )
            .unwrap();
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
            let release_pk = image::mldsa87_public_key_from_seed(&release_seed);
            let trust = image::Trust {
                format: "os.trust".to_string(),
                version: image::TRUST_VERSION,
                epoch: 1,
                min_release_seq: 1,
                root_mldsa_keys: BTreeMap::new(),
                root_slh_keys: BTreeMap::new(),
                release_keys: BTreeMap::from([
                    image::TrustKeyEntry::new(image::ALG_ML_DSA_87, &release_pk).unwrap(),
                ]),
                revoked: std::collections::BTreeSet::new(),
            };
            let mk_release = |ver: &str, seq: u64, k_tag: &[u8], i_tag: &[u8]| {
                let k_sha = image::digest(k_tag);
                let i_sha = image::digest(i_tag);
                let k_desc = abi::boot::default_kernel_descriptor_with_digests(ver, &k_sha, &i_sha);
                let k_raw = serde_json::to_vec(&k_desc).unwrap();
                let k_sig = serde_json::to_vec(
                    &image::sign_mldsa87(image::SIGNING_DOMAIN_KERNEL_V3, &k_raw, &release_seed)
                        .unwrap(),
                )
                .unwrap();
                let i_desc = abi::boot::default_initramfs_descriptor_with_digest(ver, &i_sha);
                let i_raw = serde_json::to_vec(&i_desc).unwrap();
                let i_sig = serde_json::to_vec(
                    &image::sign_mldsa87(image::SIGNING_DOMAIN_KERNEL_V3, &i_raw, &release_seed)
                        .unwrap(),
                )
                .unwrap();
                let rel_bytes = serde_json::to_vec(&serde_json::json!({
                    "format": "os.release",
                    "version": 3,
                    "release_seq": seq,
                    "initramfs": i_sha,
                    "kernel_descriptor_sha384": image::digest(&k_raw),
                    "initramfs_descriptor_sha384": image::digest(&i_raw),
                    "loader": { "client_kernel_sha384": k_sha },
                }))
                .unwrap();
                let rel_sig = serde_json::to_vec(
                    &image::sign_mldsa87(
                        image::SIGNING_DOMAIN_RELEASE_V3,
                        &rel_bytes,
                        &release_seed,
                    )
                    .unwrap(),
                )
                .unwrap();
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
                    },
                )
                .await
                .unwrap(),
                k_desc_a
            );
            let custom_entry = BlsEntry {
                id: "os-user-custom.conf".into(),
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
}
