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
    CryptMappingStatus, DEV_MAPPER_DIR, ESP_VOLUME_ID, FSTAB_PATH, LoaderConfig,
    OS_USR_IMAGE_CURRENT, default_crypttab, default_fstab, default_initramfs_descriptor,
    default_kernel_descriptor, default_loader_conf_text, default_local_bls_entry, format_bls_entry,
    format_loader_conf, luks_open, parse_bls_entry, parse_crypttab, parse_fstab,
    parse_kernel_descriptor, parse_loader_conf, resolve_boot_entry, resolve_fstab_source,
    sort_bls_entries, valid_bls_entry_id,
};
use abi::fs::{SetAttr, Timespec};
use abi::{Errno, S_IFDIR, S_IFREG};
use cowfs::{ArenaConfig, CowFs, CowFsConfig, CowFsOpenMode};
use cowtree::{HeadStore, PackStore, VolumeId, WriterMode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::rc::Rc;
use vfs::{Cred, Filesystem, Handle, OpenOptions, StartAnchor, Vfs, WriteAt};

const INIT_PID: u32 = 1;
const MAX_BOOT_FILE_BYTES: usize = 512 * 1024;
const MAX_CRYPT_CONTAINER_BYTES: usize = 16 * 1024 * 1024;

fn join_prefix(prefix: &str, abs_path: &str) -> String {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() || p == "/" {
        abs_path.to_string()
    } else {
        format!("{p}{abs_path}")
    }
}

async fn ensure_dir(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    if let Ok(st) = vfs.statat(INIT_PID, StartAnchor::Root, path, false).await {
        return if st.kind() == S_IFDIR {
            Ok(())
        } else {
            Err(Errno::ENOTDIR)
        };
    }
    match vfs.mkdirat(INIT_PID, StartAnchor::Root, path, mode).await {
        Ok(_) | Err(Errno::EEXIST) => Ok(()),
        Err(e) => Err(e),
    }
}

async fn read_file_capped(vfs: &Vfs, path: &str, max_bytes: usize) -> vfs::Result<Vec<u8>> {
    let fd = vfs
        .openat(INIT_PID, StartAnchor::Root, path, abi::O_RDONLY, 0)
        .await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 65_536];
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

async fn write_file(vfs: &Vfs, path: &str, bytes: &[u8], mode: u16) -> vfs::Result<()> {
    let _ = vfs.unlinkat(INIT_PID, StartAnchor::Root, path, false).await;
    let fd = vfs
        .openat(
            INIT_PID,
            StartAnchor::Root,
            path,
            abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
            mode,
        )
        .await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let n = match vfs.pwrite(INIT_PID, fd, &bytes[off as usize..], off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(INIT_PID, fd).await;
                return Err(e);
            }
        };
        if n == 0 {
            let _ = vfs.close(INIT_PID, fd).await;
            return Err(Errno::EIO);
        }
        off += n as u64;
    }
    vfs.close(INIT_PID, fd).await?;
    let _ = vfs
        .setattrat(
            INIT_PID,
            StartAnchor::Root,
            path,
            &SetAttr {
                mode: Some(mode),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
            true,
        )
        .await;
    Ok(())
}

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
    prefix: &str,
    volume_uuid: Option<&str>,
    generation: Option<&str>,
    allow_seed: bool,
    override_entry: Option<&str>,
    override_cmdline: Option<&str>,
) -> ActiveBootEntry {
    let version = generation
        .filter(|g| !g.is_empty())
        .map(|g| format!("2.0.0-os+{}", &g[..g.len().min(12)]))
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
            let _ = ensure_dir(vfs, &join_prefix(prefix, rel), mode).await;
        }

        let kernel_path = join_prefix(prefix, BOOT_DEFAULT_KERNEL_PATH);
        if !file_exists(vfs, &kernel_path).await {
            let text = serde_json::to_string_pretty(&default_kernel_descriptor(&version))
                .unwrap_or_default()
                + "\n";
            let _ = write_file(vfs, &kernel_path, text.as_bytes(), 0o644).await;
        }

        let initrd_path = join_prefix(prefix, BOOT_DEFAULT_INITRD_PATH);
        if !file_exists(vfs, &initrd_path).await {
            let text = serde_json::to_string_pretty(&default_initramfs_descriptor(&version))
                .unwrap_or_default()
                + "\n";
            let _ = write_file(vfs, &initrd_path, text.as_bytes(), 0o644).await;
        }

        let loader_path = join_prefix(prefix, BOOT_LOADER_CONF);
        if !file_exists(vfs, &loader_path).await {
            let _ = write_file(
                vfs,
                &loader_path,
                default_loader_conf_text().as_bytes(),
                0o644,
            )
            .await;
        }

        let default_entry_path = join_prefix(
            prefix,
            &format!("{BOOT_ENTRIES_DIR}/{BOOT_DEFAULT_ENTRY_ID}"),
        );
        if !file_exists(vfs, &default_entry_path).await {
            let entry = default_local_bls_entry(concrete_uuid, &version);
            let _ = write_file(
                vfs,
                &default_entry_path,
                format_bls_entry(&entry).as_bytes(),
                0o644,
            )
            .await;
        } else if let Some(uuid) = concrete_uuid
            && let Ok(raw) = read_file_capped(vfs, &default_entry_path, MAX_BOOT_FILE_BYTES).await
            && let Ok(text) = String::from_utf8(raw)
            && text.contains("root=cowfs:UUID=auto")
        {
            let patched = text.replace("root=cowfs:UUID=auto", &format!("root=cowfs:UUID={uuid}"));
            let _ = write_file(vfs, &default_entry_path, patched.as_bytes(), 0o644).await;
        }

        let fstab_path = join_prefix(prefix, FSTAB_PATH);
        if !file_exists(vfs, &fstab_path).await {
            let _ = write_file(
                vfs,
                &fstab_path,
                default_fstab(concrete_uuid).as_bytes(),
                0o644,
            )
            .await;
        } else if let Some(uuid) = concrete_uuid
            && let Ok(raw) = read_file_capped(vfs, &fstab_path, MAX_BOOT_FILE_BYTES).await
            && let Ok(text) = String::from_utf8(raw)
            && text.contains("UUID=auto")
        {
            let patched = text.replace("UUID=auto", &format!("UUID={uuid}"));
            let _ = write_file(vfs, &fstab_path, patched.as_bytes(), 0o644).await;
        }

        let crypttab_path = join_prefix(prefix, CRYPTTAB_PATH);
        if !file_exists(vfs, &crypttab_path).await {
            let _ = write_file(
                vfs,
                &crypttab_path,
                default_crypttab().as_bytes(),
                0o600,
            )
            .await;
        }
    }

    // 2. Parse `/boot/loader/loader.conf`, consume `/boot/loader/oneshot` if set, and resolve BLS entry.
    let loader_cfg: LoaderConfig =
        match read_file_capped(vfs, &join_prefix(prefix, BOOT_LOADER_CONF), MAX_BOOT_FILE_BYTES)
            .await
        {
            Ok(raw) => String::from_utf8(raw)
                .map(|s| parse_loader_conf(&s))
                .unwrap_or_default(),
            Err(_) => LoaderConfig::default(),
        };

    let oneshot_path = join_prefix(prefix, BOOT_ONESHOT_PATH);
    let oneshot_id = match read_file_capped(vfs, &oneshot_path, 4096).await {
        Ok(raw) => {
            let s = String::from_utf8_lossy(&raw).trim().to_string();
            if allow_seed && !s.is_empty() {
                let _ = vfs
                    .unlinkat(INIT_PID, StartAnchor::Root, &oneshot_path, false)
                    .await;
            }
            (!s.is_empty()).then_some(s)
        }
        Err(_) => None,
    };

    let entries = list_bls_entries_at(vfs, prefix).await;
    let mut oneshot_used = false;
    let selected = if let Some(ov) = override_entry.map(str::trim).filter(|s| !s.is_empty()) {
        entries
            .iter()
            .find(|e| e.id == ov)
            .cloned()
            .or_else(|| resolve_boot_entry(&entries, &loader_cfg, oneshot_id.as_deref()).cloned())
    } else {
        if let Some(ref one) = oneshot_id
            && entries.iter().any(|e| e.id == *one)
        {
            oneshot_used = true;
        }
        resolve_boot_entry(&entries, &loader_cfg, oneshot_id.as_deref()).cloned()
    }
    .unwrap_or_else(|| default_local_bls_entry(concrete_uuid, &version));

    // 2b. Preserve the exact selected BLS entry — Stage 1 handles genuine `root=` mounting
    //     for both local `os-cowfs` and Cloud sysroots with zero silent fallback (#128).
    let effective_entry = selected;
    let fallback_used = false;

    let kernel_desc = read_file_capped(
        vfs,
        &join_prefix(prefix, &effective_entry.kernel_path()),
        MAX_BOOT_FILE_BYTES,
    )
    .await
    .ok()
    .and_then(|bytes| parse_kernel_descriptor(&bytes).ok());

    let cmdline = match override_cmdline.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => format!("BOOT_IMAGE={} {custom}", effective_entry.kernel_path()),
        None => effective_entry.full_proc_cmdline(),
    };

    publish_active_boot_entry(
        vfs,
        prefix,
        &effective_entry,
        &cmdline,
        oneshot_used,
        fallback_used,
        &version,
        kernel_desc,
    )
    .await
}

/// Publish the resolved [`ActiveBootEntry`] to `/run/os/boot-entry.json`, update `/proc/cmdline`,
/// and auto-unlock any non-`noauto` keyfile-backed `/etc/crypttab` entries on `prefix`.
#[allow(clippy::too_many_arguments)]
pub async fn publish_active_boot_entry(
    vfs: &Vfs,
    prefix: &str,
    entry: &BlsEntry,
    cmdline: &str,
    oneshot_used: bool,
    fallback_used: bool,
    fallback_version: &str,
    kernel_desc: Option<abi::boot::WasmKernelDescriptor>,
) -> ActiveBootEntry {
    let kernel = match kernel_desc {
        Some(k) => Some(k),
        None => read_file_capped(
            vfs,
            &join_prefix(prefix, &entry.kernel_path()),
            MAX_BOOT_FILE_BYTES,
        )
        .await
        .ok()
        .and_then(|bytes| parse_kernel_descriptor(&bytes).ok()),
    };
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
        fallback_used,
        kernel,
    };
    let _ = ensure_dir(vfs, "/run/os", 0o755).await;
    if let Ok(bytes) = serde_json::to_vec_pretty(&active) {
        let _ = write_file(vfs, ACTIVE_BOOT_ENTRY_PATH, &bytes, 0o444).await;
    }
    vfs.set_cmdline(cmdline.to_string());
    unlock_crypttab_at_prefix(vfs, prefix).await;
    active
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
    let _ = esp.unlink(&cred, &dir, name).await;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let (_entry, open) = esp.create(&cred, &dir, name, 0o644, &opts).await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let w = match esp
            .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
            .await
        {
            Ok(w) => w,
            Err(e) => {
                let _ = esp.release(&open).await;
                return Err(e);
            }
        };
        if w.len == 0 {
            let _ = esp.release(&open).await;
            return Err(Errno::EIO);
        }
        off += w.len as u64;
    }
    esp.release(&open).await?;
    Ok(())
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
    clock: Rc<dyn Fn() -> Timespec>,
) -> vfs::Result<OpenedEsp<H, P>> {
    let vol_id = VolumeId(ESP_VOLUME_ID.to_string());
    let cfg = CowFsConfig::local_browser(Rc::clone(&clock)).with_arena(ArenaConfig::fixed_32mib());

    let (fs, read_only) = match CowFs::open(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        vol_id.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        cfg.clone(),
    )
    .await
    {
        Ok(fs) => (Rc::new(fs), false),
        Err(Errno::ENOENT) => {
            match CowFs::format_volume_with_label(
                &*head_store,
                &*pack_store,
                vol_id.clone(),
                0,
                0,
                0o755,
                (clock)(),
                Some("OS_ESP"),
            )
            .await
            {
                Ok(_) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(e),
            }
            match CowFs::open(
                Rc::clone(&head_store),
                Rc::clone(&pack_store),
                vol_id.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg.clone(),
            )
            .await
            {
                Ok(fs) => (Rc::new(fs), false),
                Err(Errno::EBUSY) => {
                    let ro_fs = CowFs::open(
                        head_store,
                        pack_store,
                        vol_id,
                        CowFsOpenMode::ReadOnly,
                        cfg,
                    )
                    .await?;
                    (Rc::new(ro_fs), true)
                }
                Err(e) => return Err(e),
            }
        }
        Err(Errno::EBUSY) => {
            let ro_fs = CowFs::open(
                head_store,
                pack_store,
                vol_id,
                CowFsOpenMode::ReadOnly,
                cfg,
            )
            .await?;
            (Rc::new(ro_fs), true)
        }
        Err(e) => return Err(e),
    };

    let had_loader = esp_read_file(&fs, &["loader", "loader.conf"]).await.is_ok();
    let newly_created = !had_loader;

    if !read_only {
        let mut dirty = false;
        let _ = esp_ensure_dir(&fs, &["loader", "entries"]).await;

        if esp_read_file(&fs, &["vmlinuz-os-wasm"]).await.is_err() {
            let text =
                serde_json::to_string_pretty(&default_kernel_descriptor(version)).unwrap_or_default()
                    + "\n";
            esp_write_file(&fs, &[], "vmlinuz-os-wasm", text.as_bytes()).await?;
            dirty = true;
        }
        if esp_read_file(&fs, &["initramfs-os.img"]).await.is_err() {
            let text = serde_json::to_string_pretty(&default_initramfs_descriptor(version))
                .unwrap_or_default()
                + "\n";
            esp_write_file(&fs, &[], "initramfs-os.img", text.as_bytes()).await?;
            dirty = true;
        }
        if !had_loader {
            esp_write_file(
                &fs,
                &["loader"],
                "loader.conf",
                default_loader_conf_text().as_bytes(),
            )
            .await?;
            dirty = true;
        }
        let concrete_uuid =
            default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");
        if esp_read_file(&fs, &["loader", "entries", BOOT_DEFAULT_ENTRY_ID])
            .await
            .is_err()
        {
            let entry = default_local_bls_entry(concrete_uuid, version);
            esp_write_file(
                &fs,
                &["loader", "entries"],
                BOOT_DEFAULT_ENTRY_ID,
                format_bls_entry(&entry).as_bytes(),
            )
            .await?;
            dirty = true;
        }
        if dirty {
            let _ = fs.commit_tx_group().await;
        }
    }

    Ok(OpenedEsp {
        fs,
        read_only,
        newly_created,
    })
}

/// Non-destructively migrate legacy `/boot/loader/*` entries stored inside an older local root
/// volume into a freshly created independent ESP volume (runs at most once on upgrade).
pub async fn migrate_legacy_boot_to_esp<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    vfs: &Vfs,
    root_prefix: &str,
) {
    let mut dirty = false;
    if let Ok(raw) =
        read_file_capped(vfs, &join_prefix(root_prefix, BOOT_LOADER_CONF), MAX_BOOT_FILE_BYTES)
            .await
        && esp_write_file(esp, &["loader"], "loader.conf", &raw)
            .await
            .is_ok()
    {
        dirty = true;
    }
    if let Ok(raw) = read_file_capped(vfs, &join_prefix(root_prefix, BOOT_ONESHOT_PATH), 4096).await
        && !raw.is_empty()
        && esp_write_file(esp, &["loader"], "oneshot", &raw)
            .await
            .is_ok()
    {
        dirty = true;
    }
    let legacy_entries_dir = join_prefix(root_prefix, BOOT_ENTRIES_DIR);
    if let Ok(dir_entries) = vfs.readdir(INIT_PID, StartAnchor::Root, &legacy_entries_dir).await {
        for de in dir_entries {
            if !valid_bls_entry_id(&de.name) {
                continue;
            }
            let full = format!("{legacy_entries_dir}/{}", de.name);
            if let Ok(raw) = read_file_capped(vfs, &full, MAX_BOOT_FILE_BYTES).await
                && esp_write_file(esp, &["loader", "entries"], &de.name, &raw)
                    .await
                    .is_ok()
            {
                dirty = true;
            }
        }
    }
    let legacy_boot_dir = join_prefix(root_prefix, BOOT_DIR);
    if let Ok(boot_entries) = vfs.readdir(INIT_PID, StartAnchor::Root, &legacy_boot_dir).await {
        for de in boot_entries {
            if de.name.starts_with("vmlinuz-") || de.name.starts_with("initramfs-") {
                let full = format!("{legacy_boot_dir}/{}", de.name);
                if let Ok(raw) = read_file_capped(vfs, &full, MAX_BOOT_FILE_BYTES).await
                    && esp_write_file(esp, &[], &de.name, &raw).await.is_ok()
                {
                    dirty = true;
                }
            }
        }
    }
    if dirty {
        let _ = esp.commit_tx_group().await;
    }
}

/// Read Stage 0 loader config, oneshot, and sorted BLS entries directly from the independent ESP.
pub async fn read_esp_boot_state<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    default_local_uuid: Option<&str>,
    version: &str,
    consume_oneshot: bool,
    read_only: bool,
) -> EspBootState {
    let concrete_uuid =
        default_local_uuid.filter(|u| !u.is_empty() && *u != "ephemeral" && *u != "auto");

    // Upgrade legacy `os-local.conf` once: bind `UUID=auto` -> concrete UUID and ensure `os.usr=current`.
    if !read_only
        && let Ok(raw) = esp_read_file(esp, &["loader", "entries", BOOT_DEFAULT_ENTRY_ID]).await
        && let Ok(mut text) = String::from_utf8(raw)
    {
        let mut changed = false;
        if let Some(uuid) = concrete_uuid
            && text.contains("root=cowfs:UUID=auto")
        {
            text = text.replace("root=cowfs:UUID=auto", &format!("root=cowfs:UUID={uuid}"));
            changed = true;
        }
        if text.contains("init=/usr/bin/init") && !text.contains("os.usr=") {
            text = text.replace(
                "init=/usr/bin/init",
                &format!("os.usr={OS_USR_IMAGE_CURRENT} init=/usr/bin/init"),
            );
            changed = true;
        }
        if changed
            && esp_write_file(
                esp,
                &["loader", "entries"],
                BOOT_DEFAULT_ENTRY_ID,
                text.as_bytes(),
            )
            .await
            .is_ok()
        {
            let _ = esp.commit_tx_group().await;
        }
    }

    let loader = match esp_read_file(esp, &["loader", "loader.conf"]).await {
        Ok(raw) => String::from_utf8(raw)
            .map(|s| parse_loader_conf(&s))
            .unwrap_or_default(),
        Err(_) => LoaderConfig::default(),
    };

    let oneshot = match esp_read_file(esp, &["loader", "oneshot"]).await {
        Ok(raw) => {
            let s = String::from_utf8_lossy(&raw).trim().to_string();
            if consume_oneshot && !read_only && !s.is_empty() {
                let _ = esp_unlink_file(esp, &["loader"], "oneshot").await;
                let _ = esp.commit_tx_group().await;
            }
            (!s.is_empty()).then_some(s)
        }
        Err(_) => None,
    };

    let mut entries = Vec::new();
    let cred = Cred::root();
    if let Ok(loader_e) = esp.lookup(&cred, &esp.root(), "loader").await
        && let Ok(entries_e) = esp.lookup(&cred, &loader_e.handle, "entries").await
        && let Ok(dir_entries) = esp.read_dir(&cred, &entries_e.handle).await
    {
        for de in dir_entries {
            if !valid_bls_entry_id(&de.name) {
                continue;
            }
            if let Ok(raw) = esp_read_file(esp, &["loader", "entries", &de.name]).await
                && let Ok(text) = String::from_utf8(raw)
                && let Ok(entry) = parse_bls_entry(&de.name, &text)
            {
                entries.push(entry);
            }
        }
    }
    sort_bls_entries(&mut entries);

    let oneshot_used = oneshot
        .as_deref()
        .is_some_and(|one| entries.iter().any(|e| e.id == one));
    let selected = resolve_boot_entry(&entries, &loader, oneshot.as_deref())
        .cloned()
        .unwrap_or_else(|| default_local_bls_entry(concrete_uuid, version));

    EspBootState {
        esp_volume: ESP_VOLUME_ID.to_string(),
        esp_read_only: read_only,
        loader,
        entries,
        oneshot,
        oneshot_used,
        selected,
    }
}

/// Update `default <entry_id>` inside the independent ESP's `/loader/loader.conf` durably.
pub async fn write_esp_default<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
    entry_id: &str,
) -> vfs::Result<()> {
    let mut cfg = match esp_read_file(esp, &["loader", "loader.conf"]).await {
        Ok(raw) => String::from_utf8(raw)
            .map(|s| parse_loader_conf(&s))
            .unwrap_or_default(),
        Err(_) => LoaderConfig::default(),
    };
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
) -> Option<abi::boot::WasmKernelDescriptor> {
    let rel = linux_path
        .strip_prefix("/boot/")
        .or_else(|| linux_path.strip_prefix('/'))
        .unwrap_or(linux_path);
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    let raw = esp_read_file(esp, &parts).await.ok()?;
    parse_kernel_descriptor(&raw).ok()
}

async fn unlock_crypttab_at_prefix(vfs: &Vfs, prefix: &str) {
    let crypttab_path = join_prefix(prefix, CRYPTTAB_PATH);
    let Ok(raw) = read_file_capped(vfs, &crypttab_path, MAX_BOOT_FILE_BYTES).await else {
        return;
    };
    let Ok(text) = String::from_utf8(raw) else {
        return;
    };
    let entries = parse_crypttab(&text);
    if entries.is_empty() {
        return;
    }
    let mut active_map: BTreeMap<String, CryptMappingStatus> = BTreeMap::new();
    for entry in entries {
        let opts = entry.parsed_options();
        if opts.noauto {
            continue;
        }
        let Some(ref key_file) = entry.key_file else {
            continue;
        };
        let key_path = join_prefix(prefix, key_file);
        let dev_path = join_prefix(prefix, &entry.device);
        let Ok(key_bytes) = read_file_capped(vfs, &key_path, 65_536).await else {
            continue;
        };
        let Ok(container_bytes) =
            read_file_capped(vfs, &dev_path, MAX_CRYPT_CONTAINER_BYTES).await
        else {
            continue;
        };
        if let Ok((hdr, _mk, plaintext)) = luks_open(&container_bytes, &key_bytes) {
            let _ = ensure_dir(vfs, DEV_MAPPER_DIR, 0o755).await;
            let mapper_path = format!("{DEV_MAPPER_DIR}/{}", entry.name);
            let mode = if opts.readonly { 0o400 } else { 0o600 };
            if write_file(vfs, &mapper_path, &plaintext, mode).await.is_ok() {
                active_map.insert(
                    entry.name.clone(),
                    CryptMappingStatus {
                        name: entry.name,
                        mapper_path,
                        backing_device: entry.device,
                        cipher: hdr.cipher,
                        kdf: hdr.kdf,
                        key_bits: 256,
                        read_only: opts.readonly,
                        label: hdr.label,
                        uuid: hdr.uuid,
                    },
                );
            }
        }
    }
    if !active_map.is_empty() {
        let _ = ensure_dir(vfs, "/run/crypttab", 0o755).await;
        if let Ok(bytes) = serde_json::to_vec_pretty(&active_map) {
            let _ = write_file(vfs, CRYPTTAB_STATUS_PATH, &bytes, 0o644).await;
        }
    }
}

/// Mount non-`noauto`, non-`_netdev` entries from `/etc/fstab` onto `system_namespace()` right
/// after `switch_root` pivots `/` (before user login sessions clone `system_namespace()`).
/// Already-mounted targets (`/`, `/home`, `/usr`, `/tmp`, `/proc`, `/dev`, `/run`) are skipped
/// idempotently. Respects `allow_mkdir` so unmodified `ForkOnBusy` forks are never dirtied.
pub async fn mount_local_fstab_entries(vfs: &Vfs, allow_mkdir: bool) {
    let Ok(raw_fstab) = read_file_capped(vfs, FSTAB_PATH, MAX_BOOT_FILE_BYTES).await else {
        return;
    };
    let Ok(fstab_text) = String::from_utf8(raw_fstab) else {
        return;
    };

    let mut mounted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Ok(raw_mi) = read_file_capped(vfs, "/proc/1/mountinfo", MAX_BOOT_FILE_BYTES).await
        && let Ok(mi_text) = String::from_utf8(raw_mi)
    {
        for line in mi_text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 {
                let t = abi::mount_ctl::unescape_mountinfo(cols[4]);
                let norm = t.trim_end_matches('/');
                mounted.insert(if norm.is_empty() { "/".into() } else { norm.into() });
            }
        }
    }

    for entry in parse_fstab(&fstab_text) {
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
        if allow_mkdir {
            let _ = ensure_dir(vfs, &entry.file, 0o755).await;
        }
        let src = resolve_fstab_source(&entry.spec, &entry.vfstype);
        let is_bind = (opts.mount_flags & abi::mount_flags::MS_BIND) != 0;
        let fstype = if is_bind || entry.vfstype == "none" || entry.vfstype == "auto" {
            None
        } else {
            Some(entry.vfstype.as_str())
        };
        let data = (!opts.fs_data.is_empty()).then_some(opts.fs_data.as_str());
        if vfs
            .mount(INIT_PID, &src, &entry.file, fstype, opts.mount_flags, data)
            .await
            .is_ok()
        {
            mounted.insert(norm_target);
        }
    }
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

pub async fn inspect_boot_menu(vfs: &Vfs) -> BootMenuSnapshot {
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
    let crypt_active = read_file_capped(vfs, CRYPTTAB_STATUS_PATH, MAX_BOOT_FILE_BYTES)
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<BTreeMap<String, CryptMappingStatus>>(&b).ok())
        .map(|m| m.into_values().collect())
        .unwrap_or_default();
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
    use abi::boot::luks_format;
    use abi::contract::mount_flags;
    use std::future::Future;
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};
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

    async fn boot_test_vfs() -> Vfs {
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

        let proc_fs = Rc::new(ProcFs::new(FsId("proc".into()), ts, EmptyProcProvider));
        proc_fs.bind_bridge(vfs.proc_bridge());
        let proc_backing = Rc::new(
            MountBacking::new(proc_fs as Rc<dyn Filesystem>, FsType::Proc)
                .with_ceilings(true, true),
        );
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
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
        vfs
    }

    async fn read_text(vfs: &Vfs, path: &str) -> String {
        let bytes = read_file_capped(vfs, path, MAX_BOOT_FILE_BYTES)
            .await
            .unwrap_or_else(|e| panic!("read {path} failed: {e:?}"));
        String::from_utf8(bytes).expect("utf8")
    }

    #[test]
    fn prepare_linux_boot_seeds_nondestructively_and_patches_uuid_auto() {
        block_on(async {
            let vfs = boot_test_vfs().await;

            // First boot with `UUID=auto` seeds all files & directories with exact modes.
            let first = prepare_linux_boot_at_prefix(
                &vfs,
                "",
                Some("auto"),
                Some("deadbeef12345678"),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(first.entry_id, BOOT_DEFAULT_ENTRY_ID);
            assert!(!first.oneshot_used);
            assert!(!first.fallback_used);
            assert!(first.cmdline.contains("root=cowfs:UUID=auto"));
            assert_eq!(
                read_text(&vfs, "/proc/cmdline").await.trim(),
                first.cmdline
            );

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

            // Second boot with a concrete UUID patches `UUID=auto` in os-local.conf and /etc/fstab
            // without touching customized loader.conf or crypttab.
            let second = prepare_linux_boot_at_prefix(
                &vfs,
                "",
                Some("vol-1234-5678"),
                Some("deadbeef12345678"),
                true,
                None,
                None,
            )
            .await;
            assert!(second.cmdline.contains("root=cowfs:UUID=vol-1234-5678"));
            let entry_path = format!("{BOOT_ENTRIES_DIR}/{BOOT_DEFAULT_ENTRY_ID}");
            assert!(
                read_text(&vfs, &entry_path)
                    .await
                    .contains("root=cowfs:UUID=vol-1234-5678")
            );
            assert!(read_text(&vfs, FSTAB_PATH).await.contains("UUID=vol-1234-5678"));
            assert_eq!(read_text(&vfs, BOOT_LOADER_CONF).await, custom_loader);
            assert_eq!(read_text(&vfs, CRYPTTAB_PATH).await, custom_crypttab);

            // Third boot with a different UUID MUST NOT rewrite already-pinned non-auto files.
            let third = prepare_linux_boot_at_prefix(
                &vfs,
                "",
                Some("vol-9999"),
                Some("deadbeef12345678"),
                true,
                None,
                None,
            )
            .await;
            assert!(third.cmdline.contains("root=cowfs:UUID=vol-1234-5678"));
            assert!(!read_text(&vfs, FSTAB_PATH).await.contains("vol-9999"));
        });
    }

    #[test]
    fn prepare_linux_boot_oneshot_consumed_vs_preserved_and_overrides() {
        block_on(async {
            let vfs = boot_test_vfs().await;
            let _ = prepare_linux_boot_at_prefix(&vfs, "", Some("vol-1"), None, true, None, None)
                .await;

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

            // `allow_seed = false` selects oneshot but preserves `/boot/loader/oneshot`.
            let ro_boot =
                prepare_linux_boot_at_prefix(&vfs, "", Some("vol-1"), None, false, None, None)
                    .await;
            assert_eq!(ro_boot.entry_id, "os-alt.conf");
            assert!(ro_boot.oneshot_used);
            assert!(file_exists(&vfs, BOOT_ONESHOT_PATH).await);

            // `allow_seed = true` selects oneshot and consumes (unlinks) `/boot/loader/oneshot`.
            let rw_boot =
                prepare_linux_boot_at_prefix(&vfs, "", Some("vol-1"), None, true, None, None).await;
            assert_eq!(rw_boot.entry_id, "os-alt.conf");
            assert!(rw_boot.oneshot_used);
            assert!(!file_exists(&vfs, BOOT_ONESHOT_PATH).await);

            // Next boot returns to default entry.
            let next_boot =
                prepare_linux_boot_at_prefix(&vfs, "", Some("vol-1"), None, true, None, None).await;
            assert_eq!(next_boot.entry_id, BOOT_DEFAULT_ENTRY_ID);
            assert!(!next_boot.oneshot_used);

            // Explicit `override_entry` and `override_cmdline` take precedence over oneshot/default.
            write_file(&vfs, BOOT_ONESHOT_PATH, b"os-alt.conf\n", 0o644)
                .await
                .unwrap();
            let overridden = prepare_linux_boot_at_prefix(
                &vfs,
                "",
                Some("vol-1"),
                None,
                false,
                Some(BOOT_DEFAULT_ENTRY_ID),
                Some("root=cowfs:UUID=override rw quiet"),
            )
            .await;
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
            let vfs = boot_test_vfs().await;
            let _ = prepare_linux_boot_at_prefix(&vfs, "", Some("vol-fb"), None, true, None, None)
                .await;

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
                    "",
                    Some("vol-fb"),
                    None,
                    false,
                    None,
                    None,
                )
                .await;
                assert_eq!(active.entry_id, entry_name);
                assert!(!active.fallback_used);
            }

            // Independent local ESP (`os-esp-boot-v1`): open, seed, save entry, set default, migrate legacy `/boot`.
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
                Rc::clone(&clock),
            )
            .await
            .unwrap();
            assert!(opened.newly_created);
            assert!(!opened.read_only);

            let state = read_esp_boot_state(
                &opened.fs,
                Some("vol-local-1"),
                "2.0.0-os",
                false,
                false,
            )
            .await;
            assert_eq!(state.selected.id, BOOT_DEFAULT_ENTRY_ID);
            assert!(state.selected.cmdline().contains("root=cowfs:UUID=vol-local-1"));
            assert!(state.selected.cmdline().contains("os.usr=current"));

            let cloud_entry = abi::boot::cloud_sysroot_bls_entry(
                "acme",
                "prod",
                "app",
                "cloudfs",
                false,
                "2.0.0-os",
            );
            save_esp_entry(&opened.fs, &cloud_entry, true).await.unwrap();
            let state2 = read_esp_boot_state(
                &opened.fs,
                Some("vol-local-1"),
                "2.0.0-os",
                false,
                false,
            )
            .await;
            assert_eq!(state2.selected.id, "os-cloud-acme-prod-app.conf");
            assert_eq!(
                state2.loader.default.as_deref(),
                Some("os-cloud-acme-prod-app.conf")
            );
            assert!(read_esp_kernel_descriptor(&opened.fs, "/boot/vmlinuz-os-wasm").await.is_some());
        });
    }

    #[test]
    fn prepare_linux_boot_parses_json_and_raw_wasm_kernel_descriptors() {
        block_on(async {
            let vfs = boot_test_vfs().await;

            // Default JSON kernel descriptor.
            let json_boot =
                prepare_linux_boot_at_prefix(&vfs, "", Some("vol-k"), Some("gen1"), true, None, None)
                    .await;
            let k_json = json_boot.kernel.expect("JSON kernel descriptor");
            assert_eq!(k_json.abi_version, abi::boot::KERNEL_ABI_VERSION);
            assert!(!k_json.name.is_empty());

            // Raw `\0asm` WebAssembly binary kernel.
            let raw_wasm = b"\0asm\x01\x00\x00\x00custom-wasm-payload";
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
                "",
                Some("vol-k"),
                None,
                false,
                Some("os-raw.conf"),
                None,
            )
            .await;
            let k_raw = raw_boot.kernel.expect("raw wasm kernel descriptor");
            assert_eq!(k_raw.abi_version, abi::boot::KERNEL_ABI_VERSION);
            assert_eq!(k_raw.sha256.as_deref().expect("sha256").len(), 64);

            // Corrupt/unparseable kernel yields `None` gracefully.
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
                "",
                Some("vol-k"),
                None,
                false,
                Some("os-bad.conf"),
                None,
            )
            .await;
            assert!(bad_boot.kernel.is_none());
        });
    }

    #[test]
    fn unlock_crypttab_at_prefix_mounts_rw_ro_status_and_skips_non_unlockable() {
        block_on(async {
            let vfs = boot_test_vfs().await;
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

            let rw_img = luks_format(
                rw_key,
                b"plaintext-rw-data",
                "11111111-2222-3333-4444-555555555555",
                Some("rwvol".into()),
                2,
                [1u8; 16],
                [2u8; 32],
                [3u8; 12],
                [4u8; 12],
            )
            .expect("luks format rw");
            let ro_img = luks_format(
                ro_key,
                b"plaintext-ro-data",
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                Some("rovol".into()),
                2,
                [5u8; 16],
                [6u8; 32],
                [7u8; 12],
                [8u8; 12],
            )
            .expect("luks format ro");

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
skip_none /var/crypt/rw.img none luks
skip_wrong /var/crypt/rw.img /etc/cryptsetup-keys.d/ro.key luks
skip_missing /var/crypt/does-not-exist.img /etc/cryptsetup-keys.d/rw.key luks
";
            write_file(&vfs, CRYPTTAB_PATH, crypttab.as_bytes(), 0o600)
                .await
                .unwrap();

            unlock_crypttab_at_prefix(&vfs, "").await;

            // `rwdata` unlocked with mode 0600 and exact plaintext.
            let rw_st = vfs
                .statat(INIT_PID, StartAnchor::Root, "/dev/mapper/rwdata", false)
                .await
                .expect("rwdata mapper");
            assert_eq!(rw_st.mode & 0o777, 0o600);
            assert_eq!(
                read_file_capped(&vfs, "/dev/mapper/rwdata", 1024)
                    .await
                    .unwrap(),
                b"plaintext-rw-data"
            );

            // `rodata` unlocked with mode 0400 and exact plaintext.
            let ro_st = vfs
                .statat(INIT_PID, StartAnchor::Root, "/dev/mapper/rodata", false)
                .await
                .expect("rodata mapper");
            assert_eq!(ro_st.mode & 0o777, 0o400);
            assert_eq!(
                read_file_capped(&vfs, "/dev/mapper/rodata", 1024)
                    .await
                    .unwrap(),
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

            // `/run/crypttab/status.json` records only active mappings.
            let status_bytes = read_file_capped(&vfs, CRYPTTAB_STATUS_PATH, MAX_BOOT_FILE_BYTES)
                .await
                .expect("crypttab status.json");
            let status: BTreeMap<String, CryptMappingStatus> =
                serde_json::from_slice(&status_bytes).expect("parse status json");
            assert_eq!(status.len(), 2);
            assert!(!status["rwdata"].read_only);
            assert_eq!(status["rwdata"].label.as_deref(), Some("rwvol"));
            assert!(status["rodata"].read_only);
            assert_eq!(status["rodata"].label.as_deref(), Some("rovol"));
        });
    }

    #[test]
    fn mount_local_fstab_entries_skips_mounted_octal_escapes_and_respects_allow_mkdir() {
        block_on(async {
            let vfs = boot_test_vfs().await;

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
            mount_local_fstab_entries(&vfs, false).await;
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
            mount_local_fstab_entries(&vfs, true).await;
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
            let vfs = boot_test_vfs().await;
            ensure_dir(&vfs, CRYPT_KEYS_DIR, 0o700).await.unwrap();
            ensure_dir(&vfs, "/var", 0o755).await.unwrap();
            ensure_dir(&vfs, "/var/crypt", 0o700).await.unwrap();

            let key = b"snap-key";
            write_file(&vfs, "/etc/cryptsetup-keys.d/s.key", key, 0o400)
                .await
                .unwrap();
            let img = luks_format(
                key,
                b"snap-plain",
                "99999999-8888-7777-6666-555555555555",
                Some("snap".into()),
                1,
                [9u8; 16],
                [10u8; 32],
                [11u8; 12],
                [12u8; 12],
            )
            .unwrap();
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
                "",
                Some("vol-snap"),
                Some("abc123"),
                true,
                None,
                None,
            )
            .await;
            write_file(&vfs, BOOT_ONESHOT_PATH, b"os-local.conf\n", 0o644)
                .await
                .unwrap();

            let snap = inspect_boot_menu(&vfs).await;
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
            assert_eq!(snap.loader.default.as_deref(), Some(BOOT_DEFAULT_ENTRY_ID));
        });
    }
}
