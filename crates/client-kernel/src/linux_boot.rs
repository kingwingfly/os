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
    CryptMappingStatus, DEV_MAPPER_DIR, FSTAB_PATH, LoaderConfig, default_crypttab, default_fstab,
    default_initramfs_descriptor, default_kernel_descriptor, default_loader_conf_text,
    default_local_bls_entry, format_bls_entry, luks_open, parse_bls_entry, parse_crypttab,
    parse_fstab, parse_kernel_descriptor, parse_loader_conf, resolve_boot_entry,
    resolve_fstab_source, sort_bls_entries, valid_bls_entry_id,
};
use abi::fs::SetAttr;
use abi::{Errno, S_IFDIR, S_IFREG};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vfs::{StartAnchor, Vfs};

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

    // Check if the selected entry is a Cloud root entry running during offline/local Stage 1
    // and record fallback metadata cleanly while preserving the chosen entry's intent.
    let mut fallback_used = false;
    let effective_entry = if selected
        .param("root")
        .is_some_and(|r| r.starts_with("cloudfs:") || r.starts_with("cowfs:sr:"))
        && concrete_uuid.is_some()
    {
        if let Some(fb_id) = selected.fallback_entry()
            && let Some(fb) = entries.iter().find(|e| e.id == fb_id)
        {
            fallback_used = true;
            fb.clone()
        } else {
            selected.clone()
        }
    } else {
        selected.clone()
    };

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

    let active = ActiveBootEntry {
        entry_id: effective_entry.id.clone(),
        title: effective_entry.title.clone(),
        version: effective_entry
            .version
            .clone()
            .unwrap_or_else(|| version.clone()),
        linux: effective_entry.kernel_path(),
        initrd: effective_entry.initrd.clone(),
        cmdline: cmdline.clone(),
        oneshot_used,
        fallback_used,
        kernel: kernel_desc,
    };

    // 3. Publish `/run/os/boot-entry.json` and live `/proc/cmdline`.
    let _ = ensure_dir(vfs, "/run/os", 0o755).await;
    if let Ok(bytes) = serde_json::to_vec_pretty(&active) {
        let _ = write_file(vfs, ACTIVE_BOOT_ENTRY_PATH, &bytes, 0o444).await;
    }
    vfs.set_cmdline(cmdline);

    // 4. Stage 1 `/etc/crypttab` auto-unlock for keyfile-backed encrypted containers.
    unlock_crypttab_at_prefix(vfs, prefix).await;

    active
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
