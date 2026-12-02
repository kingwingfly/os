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
    fn prepare_linux_boot_cloud_entry_triggers_fallback_on_local_volume() {
        block_on(async {
            let vfs = boot_test_vfs().await;
            let _ = prepare_linux_boot_at_prefix(&vfs, "", Some("vol-fb"), None, true, None, None)
                .await;

            for (entry_name, root_opt) in [
                ("os-cloud.conf", "root=cloudfs:default"),
                ("os-sr.conf", "root=cowfs:sr:sr-prod-1"),
            ] {
                let text = format!(
                    "title Cloud Entry\nlinux /boot/vmlinuz-os-wasm\noptions {root_opt} rw fallback={BOOT_DEFAULT_ENTRY_ID}\n"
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

                // Concrete local UUID triggers fallback to `os-local.conf`.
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
                assert_eq!(active.entry_id, BOOT_DEFAULT_ENTRY_ID);
                assert!(active.fallback_used, "expected fallback for {root_opt}");

                // Without a concrete local UUID (`None` or `"ephemeral"`), keeps Cloud entry.
                let no_uuid =
                    prepare_linux_boot_at_prefix(&vfs, "", None, None, false, None, None).await;
                assert_eq!(no_uuid.entry_id, entry_name);
                assert!(!no_uuid.fallback_used);

                let eph = prepare_linux_boot_at_prefix(
                    &vfs,
                    "",
                    Some("ephemeral"),
                    None,
                    false,
                    None,
                    None,
                )
                .await;
                assert_eq!(eph.entry_id, entry_name);
                assert!(!eph.fallback_used);
            }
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
