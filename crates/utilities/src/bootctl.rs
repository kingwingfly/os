//! `/usr/bin/bootctl` — systemd-boot / Boot Loader Specification (BLS) manager for `/boot` (`#125`).
//!
//! Operates directly on `/boot/loader/loader.conf`, `/boot/loader/oneshot`,
//! `/boot/loader/entries/*.conf`, `/boot/vmlinuz-*`, `/run/os/boot-entry.json`, and
//! `/proc/cmdline`.

use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BOOT_DEFAULT_ENTRY_ID, BOOT_DEFAULT_INITRD_PATH,
    BOOT_DEFAULT_KERNEL_PATH, BOOT_DIR, BOOT_ENTRIES_DIR, BOOT_LOADER_CONF, BOOT_LOADER_DIR,
    BOOT_ONESHOT_PATH, BlsEntry, BlsEntrySource, EMPTY_SHA384, LoaderConfig, LoaderTimeout,
    PROC_CMDLINE_PATH, default_initramfs_descriptor, default_kernel_descriptor,
    default_kernel_descriptor_with_digests, default_loader_conf_text, default_local_bls_entry,
    default_uki_descriptor, format_bls_entry, format_loader_conf, format_qualified_bls_id,
    is_lower_hex_sha384, parse_bls_entry_with_source, parse_kernel_descriptor, parse_loader_conf,
    parse_local_or_qualified_bls_id, resolve_boot_entry, resolve_kernel_wasm_location,
    sort_bls_entries, valid_bls_entry_id, valid_boot_cmdline,
};
use abi::boot_ctl::{BootAttemptStatus, BootRegisterTriesReq, BootStateStore, MAX_BOOT_TRIES};
use os_utilities::bless_boot::{BootCtlBackend, OsBootCtlBackend};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
Usage:
  bootctl [status] [--json] [--esp-path PATH]
  bootctl list [--json] [--esp-path PATH]
  bootctl set-default ENTRY [--esp-path PATH]
  bootctl set-oneshot [ENTRY] [--esp-path PATH]
  bootctl set-timeout SECONDS|menu-force|menu-hidden [--esp-path PATH]
  bootctl add ID --title TITLE --linux PATH [--initrd PATH] [--version VER] [--options OPTS] [--sort-key KEY] [--esp-path PATH]
  bootctl add-entry ID [--title TITLE] [--linux PATH] [--initrd PATH] [--version VER] [--options OPTS] [--root SPEC] [--catalog-id ID] [--uki | --kernel] [--wasm-path PATH] [--kernel-sha384 HEX] [--initramfs-sha384 HEX] [--expected-root-sha384 HEX] [--default-cmdline CMD] [--release-seq N] [--js-glue-path PATH] [--js-glue-sha384 HEX] [--tries N] [--sort-key KEY] [--set-default] [--esp-path PATH]
  bootctl remove ID [--force] [--esp-path PATH]
  bootctl install|update [--esp-path PATH]
";

fn current_uid() -> Result<u32, String> {
    crate::mountctl::current_uid().map_err(|e| e.to_string())
}

fn require_root(uid: Option<u32>, action: &str) -> Result<(), String> {
    let uid = match uid {
        Some(u) => u,
        None => current_uid()?,
    };
    if uid != 0 {
        return Err(format!("bootctl: {action}: Permission denied (run with sudo)"));
    }
    Ok(())
}

const ESP_LOCK_STALE_AGE_MS: u64 = 30_000;
const ESP_LOCK_MAX_RECLAIM_ROUNDS: usize = 2;

static ESP_STALE_SEQ: AtomicU64 = AtomicU64::new(1);

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
}

fn current_pid() -> u32 {
    #[cfg(target_os = "wasi")]
    {
        #[link(wasm_import_module = "wasix_32v1")]
        unsafe extern "C" {
            fn proc_id(pid: *mut u32) -> u32;
        }
        let mut pid = 0u32;
        // SAFETY: scalar out-pointer valid for the duration of the import call.
        if unsafe { proc_id(&mut pid) } == 0 && pid != 0 {
            return pid;
        }
        if let Ok(reply) = os_posix::batch(&[abi::Call::Getpid])
            && let Some(Ok(val)) = reply.results.into_iter().next().map(|r| r.into_result())
            && let Some(p) = val
                .as_u64()
                .or_else(|| val.get("pid").and_then(|v| v.as_u64()))
                .and_then(|v| u32::try_from(v).ok())
            && p != 0
        {
            return p;
        }
        0
    }
    #[cfg(not(target_os = "wasi"))]
    {
        std::process::id()
    }
}

fn esp_lock_is_stale(lock_path: &Path, now_ms: u64) -> bool {
    let text = match fs::read_to_string(lock_path) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut parts = text.split_whitespace();
    if let (Some(pid_s), Some(ts_s)) = (parts.next(), parts.next())
        && let (Ok(pid), Ok(epoch_ms)) = (pid_s.parse::<u32>(), ts_s.parse::<u64>())
    {
        if epoch_ms > 0 && now_ms.saturating_sub(epoch_ms) > ESP_LOCK_STALE_AGE_MS {
            return true;
        }
        if pid > 0 && Path::new("/proc").is_dir() {
            match fs::metadata(format!("/proc/{pid}/status")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return true,
                _ => {}
            }
        }
        return false;
    }
    if let Ok(meta) = fs::metadata(lock_path)
        && let Ok(mtime) = meta.modified()
        && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
    {
        let mtime_ms = dur.as_millis().min(u64::MAX as u128) as u64;
        if now_ms.saturating_sub(mtime_ms) > ESP_LOCK_STALE_AGE_MS {
            return true;
        }
    }
    false
}

fn try_reclaim_stale_esp_lock(lock_path: &Path, my_pid: u32, now_ms: u64) -> bool {
    if !esp_lock_is_stale(lock_path, now_ms) {
        return false;
    }
    let Some(parent) = lock_path.parent() else {
        return false;
    };
    let seq = ESP_STALE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stale_path = parent.join(format!(".bootctl.lock.stale.{my_pid}.{now_ms:x}.{seq}"));
    match fs::rename(lock_path, &stale_path) {
        Ok(()) => {
            let _ = fs::remove_file(&stale_path);
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Exclusive RAII lockfile serializing ESP mutations (`USER2-P2-08`, `USER3-P2-02`) across both
/// native Unix and `wasm32-wasip1` targets using atomic `O_CREAT | O_EXCL` creation with
/// dead-PID / >30s stale-lock recovery.
struct EspLockGuard {
    path: PathBuf,
}

impl EspLockGuard {
    fn acquire(esp: &Path) -> Result<Self, String> {
        let loader_dir = esp.join("loader");
        fs::create_dir_all(&loader_dir)
            .map_err(|e| format!("bootctl: mkdir {}: {e}", loader_dir.display()))?;
        let lock_path = loader_dir.join(".bootctl.lock");
        let my_pid = current_pid();
        for round in 0..=ESP_LOCK_MAX_RECLAIM_ROUNDS {
            for attempt in 0..200 {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_path)
                {
                    Ok(mut f) => {
                        let _ = writeln!(f, "{} {}", my_pid, current_epoch_ms());
                        let _ = f.sync_all();
                        return Ok(Self { path: lock_path });
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 199 => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        break;
                    }
                    Err(e) => {
                        return Err(format!("bootctl: lock {}: {e}", lock_path.display()));
                    }
                }
            }
            if round < ESP_LOCK_MAX_RECLAIM_ROUNDS
                && try_reclaim_stale_esp_lock(&lock_path, my_pid, current_epoch_ms())
            {
                continue;
            }
            return Err(format!(
                "bootctl: ESP lock {} is busy; retry once the concurrent update finishes",
                lock_path.display()
            ));
        }
        Err(format!("bootctl: ESP lock {} timed out", lock_path.display()))
    }
}

impl Drop for EspLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn read_entries_strict(esp: &Path) -> Result<Vec<BlsEntry>, String> {
    let dir = esp.join("loader/entries");
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("bootctl: read_dir {}: {e}", dir.display())),
    };
    let mut out = Vec::new();
    for item in rd {
        let item = item.map_err(|e| format!("bootctl: read_dir {}: {e}", dir.display()))?;
        let name = item.file_name().to_string_lossy().into_owned();
        if !valid_bls_entry_id(&name) {
            continue;
        }
        let text = fs::read_to_string(item.path())
            .map_err(|e| format!("bootctl: read {}: {e}", item.path().display()))?;
        if let Ok(entry) = parse_bls_entry_with_source(BlsEntrySource::Local, &name, &text) {
            out.push(entry);
        }
    }
    sort_bls_entries(&mut out);
    Ok(out)
}

fn read_entries(esp: &Path) -> Vec<BlsEntry> {
    read_entries_strict(esp).unwrap_or_default()
}

fn read_loader_strict(esp: &Path) -> Result<LoaderConfig, String> {
    let path = esp.join("loader/loader.conf");
    match fs::read_to_string(&path) {
        Ok(s) => Ok(parse_loader_conf(&s)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(LoaderConfig::default()),
        Err(e) => Err(format!("bootctl: read {}: {e}", path.display())),
    }
}

fn read_loader(esp: &Path) -> LoaderConfig {
    read_loader_strict(esp).unwrap_or_default()
}

fn read_oneshot(esp: &Path) -> Option<String> {
    let path = esp.join("loader/oneshot");
    fs::read_to_string(&path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_esp_boot_state_strict(esp: &Path) -> Result<Option<BootStateStore>, String> {
    let path = esp.join("loader/boot-state.json");
    let raw = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("bootctl: read {}: {e}", path.display())),
    };
    let store: BootStateStore = serde_json::from_slice(&raw)
        .map_err(|e| format!("bootctl: parse {} (refusing to overwrite): {e}", path.display()))?;
    store
        .validate()
        .map_err(|e| format!("bootctl: invalid {} (refusing to overwrite): {e}", path.display()))?;
    Ok(Some(store))
}

fn read_esp_boot_state(esp: &Path) -> Option<BootStateStore> {
    read_esp_boot_state_strict(esp).ok().flatten()
}

fn infer_entry_slot(entry: &BlsEntry) -> Option<String> {
    let lower_id = entry.id.to_ascii_lowercase();
    if lower_id.contains("slot-a") || lower_id.contains("slot_a") || lower_id.ends_with("-a.conf") {
        return Some("A".to_string());
    }
    if lower_id.contains("slot-b") || lower_id.contains("slot_b") || lower_id.ends_with("-b.conf") {
        return Some("B".to_string());
    }
    if let Some(ref sk) = entry.sort_key {
        let lower_sk = sk.to_ascii_lowercase();
        if lower_sk.contains("slot-a") || lower_sk == "a" {
            return Some("A".to_string());
        }
        if lower_sk.contains("slot-b") || lower_sk == "b" {
            return Some("B".to_string());
        }
    }
    None
}

/// Atomically publish `text` to `path` via sibling temp file (`O_CREAT | O_EXCL`), `sync_all`,
/// and `rename` so readers never observe truncated ESP files (`USER2-P2-08`).
fn write_text_file(path: &Path, text: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("bootctl: invalid target path {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("bootctl: mkdir {}: {e}", parent.display()))?;
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bootctl");
    let tmp_path = parent.join(format!(".{base}.tmp.{stamp:x}.{seq}"));
    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("bootctl: write {}: {e}", path.display()));
    }
    Ok(())
}

fn kernel_artifact_path(esp: &Path, linux: &str) -> PathBuf {
    let rel = linux
        .trim()
        .strip_prefix("/boot/")
        .or_else(|| linux.trim().strip_prefix('/'))
        .unwrap_or(linux.trim());
    esp.join(rel)
}

fn timeout_display(t: &LoaderTimeout) -> String {
    match t {
        LoaderTimeout::Seconds(s) => format!("{s}s"),
        LoaderTimeout::MenuForce => "menu-force".into(),
        LoaderTimeout::MenuHidden => "menu-hidden".into(),
    }
}

pub(crate) fn run_with_context(
    args: &[String],
    default_esp: &Path,
    override_uid: Option<u32>,
) -> (String, Vec<String>, i32) {
    let mut json_mode = false;
    let mut esp = default_esp.to_path_buf();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    let mut after_ddash = false;
    while i < args.len() {
        if after_ddash {
            positional.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => {
                after_ddash = true;
                i += 1;
            }
            "-h" | "--help" => return (USAGE.to_string(), Vec::new(), 0),
            "--json" | "-J" => {
                json_mode = true;
                i += 1;
            }
            "--esp-path" => {
                let Some(val) = args.get(i + 1) else {
                    return (String::new(), vec!["bootctl: --esp-path requires a path".into()], 2);
                };
                esp = PathBuf::from(val);
                i += 2;
            }
            other if other.starts_with("--esp-path=") => {
                esp = PathBuf::from(&other["--esp-path=".len()..]);
                i += 1;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }

    let cmd = positional.first().map(String::as_str).unwrap_or("status");
    let rest = if positional.len() > 1 {
        &positional[1..]
    } else {
        &[]
    };

    match cmd {
        "status" => {
            let loader = read_loader(&esp);
            let oneshot = read_oneshot(&esp);
            let entries = read_entries(&esp);
            let boot_state = read_esp_boot_state(&esp);
            let resolved_default = resolve_boot_entry(&entries, &loader, None);
            let active: Option<ActiveBootEntry> = fs::read_to_string(ACTIVE_BOOT_ENTRY_PATH)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok());
            let cmdline = fs::read_to_string(PROC_CMDLINE_PATH)
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            if json_mode {
                let payload = json!({
                    "firmware": "OS Stage 0 WASM Bootloader",
                    "boot_loader": "systemd-boot (BLS Type #1)",
                    "esp_path": esp.to_string_lossy(),
                    "loader": loader,
                    "oneshot": oneshot,
                    "default_entry": resolved_default.map(|e| &e.id),
                    "default_qualified_id": resolved_default.and_then(|e| e.effective_qualified_id().ok()),
                    "active": active,
                    "active_wasm_path": active.as_ref().and_then(|a| a.kernel.as_ref()).map(|k| k.wasm_path.as_str()),
                    "active_wasm_sha384": active.as_ref().and_then(|a| a.kernel.as_ref()).map(|k| k.sha384.as_str()),
                    "active_release_seq": active.as_ref().and_then(|a| a.release_seq.or_else(|| a.kernel.as_ref().and_then(|k| k.effective_release_seq()))),
                    "boot_state_entries": boot_state.as_ref().map_or(0, |s| s.entries.len()),
                    "cmdline": cmdline,
                    "entries_count": entries.len(),
                });
                return (
                    format!("{}\n", serde_json::to_string_pretty(&payload).unwrap()),
                    Vec::new(),
                    0,
                );
            }

            let mut out = String::new();
            out.push_str("System:\n");
            out.push_str("      Firmware: OS Stage 0 WASM Bootloader (ABI v1)\n");
            out.push_str(&format!("      ESP Path: {}\n", esp.display()));
            if !cmdline.is_empty() {
                out.push_str(&format!(" Kernel Cmdline: {cmdline}\n"));
            }
            out.push_str("\nCurrent Boot Loader:\n");
            out.push_str("       Product: systemd-boot (OS BLS Type #1)\n");
            out.push_str(&format!(
                "       Default: {}\n",
                loader.default.as_deref().unwrap_or("(auto)")
            ));
            if let Some(ref one) = oneshot {
                out.push_str(&format!("       OneShot: {one}\n"));
            }
            out.push_str(&format!("       Timeout: {}\n", timeout_display(&loader.timeout)));
            out.push_str(&format!(
                "        Editor: {}\n",
                if loader.editor { "yes" } else { "no" }
            ));
            out.push_str(&format!("       Entries: {}\n", entries.len()));
            if let Some(act) = active {
                let qid = if act.qualified_id.is_empty() {
                    format_qualified_bls_id(&act.source, &act.entry_id)
                        .unwrap_or_else(|_| act.entry_id.clone())
                } else {
                    act.qualified_id.clone()
                };
                out.push_str("\nBooted Entry:\n");
                out.push_str(&format!("            ID: {}\n", act.entry_id));
                out.push_str(&format!("  Qualified ID: {qid}\n"));
                out.push_str(&format!("        Source: {:?}\n", act.source));
                out.push_str(&format!("         Title: {}\n", act.title));
                out.push_str(&format!("       Version: {}\n", act.version));
                out.push_str(&format!("         Linux: {}\n", act.linux));
                if let Some(k) = act.kernel {
                    out.push_str(&format!(
                        "        Kernel: {} ({}, kind={}, wasm={})\n",
                        k.name, k.architecture, k.kind, k.wasm_path
                    ));
                    out.push_str(&format!("   WASM SHA384: {}\n", k.sha384));
                    if let Some(seq) = act.release_seq.or_else(|| k.effective_release_seq()) {
                        out.push_str(&format!("   Release Seq: {seq}\n"));
                    }
                    if let Some(ref dc) = k.default_cmdline {
                        out.push_str(&format!("   UKI Cmdline: {dc}\n"));
                    }
                    if let Some(ref rs) = k.expected_root_sha384 {
                        out.push_str(&format!("  ExpectedRoot: {rs}\n"));
                    }
                }
                if act.oneshot_used {
                    out.push_str("       OneShot: yes (consumed)\n");
                }
                if act.fallback_used {
                    out.push_str("      Fallback: yes (fell back to local root)\n");
                }
            }
            (out, Vec::new(), 0)
        }

        "list" => {
            let loader = read_loader(&esp);
            let oneshot = read_oneshot(&esp);
            let entries = read_entries(&esp);
            let boot_state = read_esp_boot_state(&esp);
            let default_id = resolve_boot_entry(&entries, &loader, None).map(|e| e.id.clone());
            let active_qid = fs::read_to_string(ACTIVE_BOOT_ENTRY_PATH)
                .ok()
                .and_then(|s| serde_json::from_str::<ActiveBootEntry>(&s).ok())
                .map(|a| {
                    if a.qualified_id.is_empty() {
                        format_qualified_bls_id(&a.source, &a.entry_id)
                            .unwrap_or_else(|_| a.entry_id.clone())
                    } else {
                        a.qualified_id
                    }
                });

            if json_mode {
                let items: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        let kpath = kernel_artifact_path(&esp, &e.linux);
                        let sig_path = PathBuf::from(format!("{}.sig", kpath.display()));
                        let has_signature = sig_path.is_file();
                        let parsed_kernel = fs::read(&kpath)
                            .ok()
                            .and_then(|b| parse_kernel_descriptor(&b).ok());
                        let kernel_valid = parsed_kernel.is_some();
                        let qid = e
                            .effective_qualified_id()
                            .unwrap_or_else(|_| format!("local:{}", e.id));
                        let attempt = boot_state
                            .as_ref()
                            .and_then(|s| s.entries.get(&qid));
                        let blessed = attempt.is_some_and(|r| r.status == BootAttemptStatus::Good);
                        let boot_status = attempt.map_or("untracked", |r| match r.status {
                            BootAttemptStatus::Good => "good",
                            BootAttemptStatus::Unblessed => "unblessed",
                            BootAttemptStatus::Bad => "bad",
                            BootAttemptStatus::Indeterminate => "indeterminate",
                        });
                        let release_seq = parsed_kernel
                            .as_ref()
                            .and_then(|k| k.effective_release_seq())
                            .or_else(|| attempt.and_then(|r| r.release_seq));
                        json!({
                            "id": e.id,
                            "qualified_id": qid,
                            "source": e.source,
                            "slot": infer_entry_slot(e),
                            "title": e.title,
                            "version": e.version,
                            "sort_key": e.sort_key,
                            "linux": e.linux,
                            "initrd": e.initrd,
                            "options": e.cmdline(),
                            "is_default": default_id.as_deref() == Some(e.id.as_str()),
                            "is_oneshot": oneshot.as_deref() == Some(e.id.as_str()),
                            "is_selected": active_qid.as_deref() == Some(qid.as_str()),
                            "boot_status": boot_status,
                            "blessed": blessed,
                            "tries_left": attempt.map(|r| r.tries_left),
                            "tries_done": attempt.map(|r| r.tries_done),
                            "kernel_valid": kernel_valid,
                            "has_signature": has_signature,
                            "is_uki": parsed_kernel.as_ref().is_some_and(|k| k.is_uki()),
                            "abi_version": parsed_kernel.as_ref().map(|k| k.abi_version),
                            "wasm_path": parsed_kernel.as_ref().map(|k| k.wasm_path.as_str()),
                            "wasm_sha384": parsed_kernel.as_ref().map(|k| k.sha384.as_str()),
                            "release_seq": release_seq,
                            "default_cmdline": parsed_kernel.as_ref().and_then(|k| k.default_cmdline.as_deref()),
                            "expected_root_sha384": parsed_kernel.as_ref().and_then(|k| k.expected_root_sha384.as_deref()),
                        })
                    })
                    .collect();
                return (
                    format!(
                        "{}\n",
                        serde_json::to_string_pretty(&json!({ "entries": items })).unwrap()
                    ),
                    Vec::new(),
                    0,
                );
            }

            if entries.is_empty() {
                return ("No boot loader entries found.\n".into(), Vec::new(), 0);
            }
            let mut out = String::from("Boot Loader Entries:\n");
            for e in &entries {
                let mut tags = Vec::new();
                if default_id.as_deref() == Some(e.id.as_str()) {
                    tags.push("default");
                }
                if oneshot.as_deref() == Some(e.id.as_str()) {
                    tags.push("oneshot");
                }
                let qid = e
                    .effective_qualified_id()
                    .unwrap_or_else(|_| format!("local:{}", e.id));
                if active_qid.as_deref() == Some(qid.as_str()) {
                    tags.push("selected");
                }
                let attempt = boot_state.as_ref().and_then(|s| s.entries.get(&qid));
                if let Some(rec) = attempt {
                    match rec.status {
                        BootAttemptStatus::Good => tags.push("blessed"),
                        BootAttemptStatus::Bad => tags.push("bad"),
                        BootAttemptStatus::Unblessed => tags.push("unblessed"),
                        BootAttemptStatus::Indeterminate => tags.push("indeterminate"),
                    }
                }
                let tag_suffix = if tags.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", tags.join(", "))
                };
                out.push_str(&format!("        title: {}{}\n", e.title, tag_suffix));
                out.push_str(&format!("           id: {}\n", e.id));
                out.push_str(&format!(" qualified-id: {qid}\n"));
                if let Some(slot) = infer_entry_slot(e) {
                    out.push_str(&format!("         slot: {slot}\n"));
                }
                if let Some(ref v) = e.version {
                    out.push_str(&format!("      version: {v}\n"));
                }
                if let Some(rec) = attempt {
                    out.push_str(&format!(
                        "        tries: left={}, done={} ({:?})\n",
                        rec.tries_left, rec.tries_done, rec.status
                    ));
                }
                out.push_str(&format!("        linux: {}\n", e.linux));
                let kpath = kernel_artifact_path(&esp, &e.linux);
                if let Ok(raw) = fs::read(&kpath)
                    && let Ok(kdesc) = parse_kernel_descriptor(&raw)
                {
                    out.push_str(&format!("    wasm-path: {}\n", kdesc.wasm_path));
                    out.push_str(&format!("  wasm-sha384: {}\n", kdesc.sha384));
                    if let Some(seq) = kdesc.effective_release_seq() {
                        out.push_str(&format!("  release-seq: {seq}\n"));
                    }
                }
                for initrd in &e.initrd {
                    out.push_str(&format!("       initrd: {initrd}\n"));
                }
                let cmd = e.cmdline();
                if !cmd.is_empty() {
                    out.push_str(&format!("      options: {cmd}\n"));
                }
                out.push('\n');
            }
            (out, Vec::new(), 0)
        }

        "set-default" => {
            if let Err(e) = require_root(override_uid, "set-default") {
                return (String::new(), vec![e], 1);
            }
            let Some(target_raw) = rest.first().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                return (
                    String::new(),
                    vec!["bootctl: set-default requires ENTRY id".into()],
                    2,
                );
            };
            let target = match target_raw.strip_prefix("local:") {
                Some(bare) => bare,
                None if target_raw.starts_with("cloud:") => {
                    return (
                        String::new(),
                        vec!["bootctl: local loader.conf default cannot target a cloud: entry (select in Stage 0 menu)".into()],
                        2,
                    );
                }
                None => target_raw,
            };
            let _lock = match EspLockGuard::acquire(&esp) {
                Ok(g) => g,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let entries = match read_entries_strict(&esp) {
                Ok(e) => e,
                Err(e) => return (String::new(), vec![e], 1),
            };
            if !entries.iter().any(|e| e.id == target || abi::boot::bls_glob_match(target, &e.id)) {
                return (
                    String::new(),
                    vec![format!("bootctl: entry '{target}' not found in {}/loader/entries", esp.display())],
                    1,
                );
            }
            let mut loader = match read_loader_strict(&esp) {
                Ok(l) => l,
                Err(e) => return (String::new(), vec![e], 1),
            };
            loader.default = Some(target.to_string());
            if let Err(e) = write_text_file(&esp.join("loader/loader.conf"), &format_loader_conf(&loader)) {
                return (String::new(), vec![e], 1);
            }
            (format!("Default boot entry set to {target}\n"), Vec::new(), 0)
        }

        "set-oneshot" => {
            if let Err(e) = require_root(override_uid, "set-oneshot") {
                return (String::new(), vec![e], 1);
            }
            let _lock = match EspLockGuard::acquire(&esp) {
                Ok(g) => g,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let oneshot_file = esp.join("loader/oneshot");
            let target_raw = rest.first().map(|s| s.trim()).unwrap_or("");
            let target = match target_raw.strip_prefix("local:") {
                Some(bare) => bare,
                None if target_raw.starts_with("cloud:") => {
                    return (
                        String::new(),
                        vec!["bootctl: local oneshot cannot target a cloud: entry".into()],
                        2,
                    );
                }
                None => target_raw,
            };
            if target.is_empty() {
                match fs::remove_file(&oneshot_file) {
                    Ok(()) => return ("Cleared one-shot boot entry\n".into(), Vec::new(), 0),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        return ("Cleared one-shot boot entry\n".into(), Vec::new(), 0);
                    }
                    Err(e) => {
                        return (
                            String::new(),
                            vec![format!(
                                "bootctl: clear {}: {e}",
                                oneshot_file.display()
                            )],
                            1,
                        );
                    }
                }
            }
            let entries = match read_entries_strict(&esp) {
                Ok(e) => e,
                Err(e) => return (String::new(), vec![e], 1),
            };
            if !entries.iter().any(|e| e.id == target || abi::boot::bls_glob_match(target, &e.id)) {
                return (
                    String::new(),
                    vec![format!("bootctl: entry '{target}' not found in {}/loader/entries", esp.display())],
                    1,
                );
            }
            if let Err(e) = write_text_file(&oneshot_file, &format!("{target}\n")) {
                return (String::new(), vec![e], 1);
            }
            (format!("One-shot boot entry set to {target}\n"), Vec::new(), 0)
        }

        "set-timeout" => {
            if let Err(e) = require_root(override_uid, "set-timeout") {
                return (String::new(), vec![e], 1);
            }
            let Some(raw) = rest.first().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                return (
                    String::new(),
                    vec!["bootctl: set-timeout requires SECONDS, menu-force, or menu-hidden".into()],
                    2,
                );
            };
            let timeout = match raw {
                "menu-force" => LoaderTimeout::MenuForce,
                "menu-hidden" => LoaderTimeout::MenuHidden,
                n => match n.parse::<u32>() {
                    Ok(secs) => LoaderTimeout::Seconds(secs),
                    Err(_) => {
                        return (
                            String::new(),
                            vec![format!("bootctl: invalid timeout '{raw}'")],
                            2,
                        );
                    }
                },
            };
            let _lock = match EspLockGuard::acquire(&esp) {
                Ok(g) => g,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let mut loader = match read_loader_strict(&esp) {
                Ok(l) => l,
                Err(e) => return (String::new(), vec![e], 1),
            };
            loader.timeout = timeout;
            if let Err(e) = write_text_file(&esp.join("loader/loader.conf"), &format_loader_conf(&loader)) {
                return (String::new(), vec![e], 1);
            }
            (format!("Boot menu timeout set to {raw}\n"), Vec::new(), 0)
        }

        "add" | "add-entry" => {
            if let Err(e) = require_root(override_uid, cmd) {
                return (String::new(), vec![e], 1);
            }
            let Some(raw_id) = rest.first() else {
                return (
                    String::new(),
                    vec![format!("bootctl: {cmd} requires entry ID")],
                    2,
                );
            };
            let id = if raw_id.contains(':') {
                match parse_local_or_qualified_bls_id(raw_id) {
                    Ok((BlsEntrySource::Local, bare)) => bare,
                    Ok((BlsEntrySource::Cloud { .. }, _)) => {
                        return (
                            String::new(),
                            vec!["bootctl: cannot write cloud: entries into the local ESP".into()],
                            2,
                        );
                    }
                    Err(e) => return (String::new(), vec![format!("bootctl: {e}")], 2),
                }
            } else if raw_id.ends_with(".conf") {
                raw_id.clone()
            } else {
                format!("{raw_id}.conf")
            };
            if !valid_bls_entry_id(&id) {
                return (
                    String::new(),
                    vec![format!("bootctl: invalid entry id '{id}'")],
                    2,
                );
            }
            let mut title: Option<String> = None;
            let mut linux: Option<String> = None;
            let mut version: Option<String> = None;
            let mut sort_key: Option<String> = None;
            let mut initrd: Vec<String> = Vec::new();
            let mut options: Vec<String> = Vec::new();
            let mut root_spec: Option<String> = None;
            let mut catalog_id: Option<String> = None;
            let mut uki_mode = false;
            let mut kernel_mode = false;
            let mut wasm_path_opt: Option<String> = None;
            let mut kernel_sha384: Option<String> = None;
            let mut initramfs_sha384: Option<String> = None;
            let mut expected_root_sha384: Option<String> = None;
            let mut default_cmdline: Option<String> = None;
            let mut release_seq: Option<u64> = None;
            let mut js_glue_path: Option<String> = None;
            let mut js_glue_sha384: Option<String> = None;
            let mut tries_opt: Option<u32> = None;
            let mut set_default = false;
            let mut j = 1;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--title" => {
                        title = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--linux" => {
                        linux = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--version" => {
                        version = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--sort-key" => {
                        sort_key = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--initrd" => {
                        if let Some(v) = rest.get(j + 1) {
                            initrd.push(v.clone());
                        }
                        j += 2;
                    }
                    "--options" => {
                        if let Some(v) = rest.get(j + 1) {
                            options.push(v.clone());
                        }
                        j += 2;
                    }
                    "--root" => {
                        root_spec = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--catalog-id" => {
                        catalog_id = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--uki" => {
                        uki_mode = true;
                        j += 1;
                    }
                    "--kernel" => {
                        kernel_mode = true;
                        j += 1;
                    }
                    "--wasm-path" => {
                        wasm_path_opt = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--kernel-sha384" => {
                        kernel_sha384 = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--initramfs-sha384" => {
                        initramfs_sha384 = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--expected-root-sha384" => {
                        expected_root_sha384 = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--default-cmdline" => {
                        default_cmdline = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--release-seq" => {
                        let Some(raw) = rest.get(j + 1) else {
                            return (String::new(), vec!["bootctl: --release-seq requires a positive integer".into()], 2);
                        };
                        match raw.parse::<u64>() {
                            Ok(n) if n >= 1 => release_seq = Some(n),
                            _ => return (String::new(), vec![format!("bootctl: invalid --release-seq '{raw}'")], 2),
                        }
                        j += 2;
                    }
                    "--js-glue-path" => {
                        js_glue_path = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--js-glue-sha384" => {
                        js_glue_sha384 = rest.get(j + 1).cloned();
                        j += 2;
                    }
                    "--tries" => {
                        let Some(raw) = rest.get(j + 1) else {
                            return (String::new(), vec!["bootctl: --tries requires 1..=16".into()], 2);
                        };
                        match raw.parse::<u32>() {
                            Ok(n) if (1..=MAX_BOOT_TRIES).contains(&n) => tries_opt = Some(n),
                            _ => return (String::new(), vec![format!("bootctl: --tries must be in 1..={MAX_BOOT_TRIES}")], 2),
                        }
                        j += 2;
                    }
                    "--set-default" => {
                        set_default = true;
                        j += 1;
                    }
                    bad => {
                        return (
                            String::new(),
                            vec![format!("bootctl: unknown option '{bad}'")],
                            2,
                        );
                    }
                }
            }
            if let Some(ref dc) = default_cmdline
                && !valid_boot_cmdline(dc)
            {
                return (
                    String::new(),
                    vec!["bootctl: --default-cmdline contains invalid control chars or exceeds max length".into()],
                    2,
                );
            }
            if let Some(ref wp) = wasm_path_opt
                && let Err(e) = resolve_kernel_wasm_location(wp)
            {
                return (
                    String::new(),
                    vec![format!("bootctl: invalid --wasm-path: {e}")],
                    2,
                );
            }
            for (flag, val) in [
                ("--kernel-sha384", kernel_sha384.as_deref()),
                ("--initramfs-sha384", initramfs_sha384.as_deref()),
                ("--expected-root-sha384", expected_root_sha384.as_deref()),
                ("--js-glue-sha384", js_glue_sha384.as_deref()),
            ] {
                if let Some(h) = val
                    && !is_lower_hex_sha384(h)
                {
                    return (
                        String::new(),
                        vec![format!("bootctl: {flag} must be a 96-character lowercase hex SHA-384 digest")],
                        2,
                    );
                }
            }
            if let Some(ref cid) = catalog_id {
                if cid.is_empty() || cid.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return (
                        String::new(),
                        vec!["bootctl: invalid --catalog-id".into()],
                        2,
                    );
                }
                if root_spec.is_none() {
                    root_spec = Some(format!("oci:{cid}"));
                }
            }
            if let Some(ref rs) = root_spec {
                let mut parts = vec![format!("root={rs}"), "ro".to_string()];
                if let Some(ref cid) = catalog_id {
                    parts.push(format!("os.catalog={cid}"));
                }
                parts.push("init=/usr/bin/init".into());
                let synthesized = parts.join(" ");
                if !valid_boot_cmdline(&synthesized) {
                    return (
                        String::new(),
                        vec!["bootctl: synthesized boot options contain invalid characters".into()],
                        2,
                    );
                }
                options.push(synthesized);
            }
            let linux = match linux {
                Some(l) => l,
                None if cmd == "add-entry" => {
                    if uki_mode {
                        format!("/vmlinuz-uki-{}", id.trim_end_matches(".conf"))
                    } else if kernel_mode || wasm_path_opt.is_some() {
                        format!("/vmlinuz-{}", id.trim_end_matches(".conf"))
                    } else {
                        BOOT_DEFAULT_KERNEL_PATH
                            .strip_prefix("/boot")
                            .unwrap_or(BOOT_DEFAULT_KERNEL_PATH)
                            .to_string()
                    }
                }
                None => {
                    return (
                        String::new(),
                        vec!["bootctl: add requires --linux PATH".into()],
                        2,
                    );
                }
            };
            if cmd == "add-entry" && initrd.is_empty() {
                initrd.push(
                    BOOT_DEFAULT_INITRD_PATH
                        .strip_prefix("/boot")
                        .unwrap_or(BOOT_DEFAULT_INITRD_PATH)
                        .to_string(),
                );
            }
            let qualified_id = match format_qualified_bls_id(&BlsEntrySource::Local, &id) {
                Ok(q) => q,
                Err(e) => return (String::new(), vec![format!("bootctl: {e}")], 2),
            };
            let entry = BlsEntry {
                id: id.clone(),
                source: BlsEntrySource::Local,
                qualified_id: qualified_id.clone(),
                title: title.unwrap_or_else(|| id.trim_end_matches(".conf").to_string()),
                version: version.clone(),
                machine_id: None,
                sort_key,
                linux: linux.clone(),
                initrd,
                options: options.clone(),
                architecture: Some("wasm32".into()),
            };
            let _lock = match EspLockGuard::acquire(&esp) {
                Ok(g) => g,
                Err(e) => return (String::new(), vec![e], 1),
            };
            if uki_mode || kernel_mode || wasm_path_opt.is_some() {
                let ver = version.as_deref().unwrap_or("3.0.0-os");
                let computed_ksha = if kernel_sha384.is_none()
                    && let Some(ref wp) = wasm_path_opt
                    && let Ok(abi::boot::KernelWasmLocation::EspPath { rel_parts, .. }) =
                        resolve_kernel_wasm_location(wp)
                {
                    let mut p = esp.clone();
                    for seg in &rel_parts {
                        p.push(seg);
                    }
                    fs::read(&p).ok().map(|b| os_sha256::sha384_hex(&b))
                } else {
                    None
                };
                let ksha = kernel_sha384
                    .as_deref()
                    .or(computed_ksha.as_deref())
                    .unwrap_or(EMPTY_SHA384);
                let isha = initramfs_sha384.as_deref().unwrap_or(EMPTY_SHA384);
                let eff_default_cmd = default_cmdline
                    .clone()
                    .or_else(|| (!options.is_empty()).then(|| options.join(" ")));
                let mut desc = if uki_mode {
                    default_uki_descriptor(
                        ver,
                        ksha,
                        isha,
                        eff_default_cmd.as_deref(),
                        expected_root_sha384.as_deref(),
                    )
                } else {
                    let mut d = default_kernel_descriptor_with_digests(ver, ksha, isha);
                    d.default_cmdline = default_cmdline.clone();
                    d.expected_root_sha384 = expected_root_sha384.clone();
                    d
                };
                if let Some(ref wp) = wasm_path_opt {
                    desc.wasm_path = wp.clone();
                }
                desc.release_seq = release_seq;
                desc.js_glue_path = js_glue_path.clone();
                desc.js_glue_sha384 = js_glue_sha384.clone();
                if let Err(e) = desc.validate() {
                    return (String::new(), vec![format!("bootctl: invalid kernel descriptor: {e}")], 2);
                }
                let desc_path = kernel_artifact_path(&esp, &linux);
                let desc_json = serde_json::to_string_pretty(&desc).unwrap_or_default() + "\n";
                if let Err(e) = write_text_file(&desc_path, &desc_json) {
                    return (String::new(), vec![e], 1);
                }
            }
            let dst = esp.join("loader/entries").join(&id);
            if let Err(e) = write_text_file(&dst, &format_bls_entry(&entry)) {
                return (String::new(), vec![e], 1);
            }
            if let Some(tries_left) = tries_opt {
                let mut registered_authoritative = false;
                if esp == Path::new(BOOT_DIR) {
                    let req = BootRegisterTriesReq {
                        qualified_id: qualified_id.clone(),
                        tries_left,
                        release_seq,
                    };
                    let mut backend = OsBootCtlBackend::new();
                    match backend.register_tries(&req) {
                        Ok(_) => {
                            registered_authoritative = true;
                        }
                        Err(e)
                            if matches!(
                                os_posix::errno_of(&e),
                                Some(abi::Errno::ENOENT | abi::Errno::ENODEV | abi::Errno::ENOSYS)
                            ) || e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return (
                                String::new(),
                                vec![format!("bootctl: BOOT_IOC_REGISTER_TRIES failed: {e}")],
                                1,
                            );
                        }
                    }
                }
                if !registered_authoritative {
                    let mut bstate = match read_esp_boot_state_strict(&esp) {
                        Ok(Some(s)) => s,
                        Ok(None) => BootStateStore::new(),
                        Err(e) => return (String::new(), vec![e], 1),
                    };
                    let now_sec = current_epoch_ms() / 1000;
                    if let Err(e) =
                        bstate.register_tries(&qualified_id, tries_left, release_seq, now_sec)
                    {
                        return (String::new(), vec![format!("bootctl: register tries: {e}")], 1);
                    }
                    let raw_bs = serde_json::to_string_pretty(&bstate).unwrap_or_default() + "\n";
                    if let Err(e) = write_text_file(&esp.join("loader/boot-state.json"), &raw_bs) {
                        return (String::new(), vec![e], 1);
                    }
                }
            }
            if set_default {
                let mut loader = match read_loader_strict(&esp) {
                    Ok(l) => l,
                    Err(e) => return (String::new(), vec![e], 1),
                };
                loader.default = Some(id.clone());
                if let Err(e) =
                    write_text_file(&esp.join("loader/loader.conf"), &format_loader_conf(&loader))
                {
                    return (String::new(), vec![e], 1);
                }
            }
            (
                format!("Installed BLS entry {} ({qualified_id})\n", dst.display()),
                Vec::new(),
                0,
            )
        }

        "remove" => {
            if let Err(e) = require_root(override_uid, "remove") {
                return (String::new(), vec![e], 1);
            }
            let force = rest.iter().any(|a| a == "--force" || a == "-f");
            let Some(raw_id) = rest.iter().find(|a| !a.starts_with('-')) else {
                return (String::new(), vec!["bootctl: remove requires entry ID".into()], 2);
            };
            let id = if let Some(bare) = raw_id.strip_prefix("local:") {
                bare.to_string()
            } else if raw_id.starts_with("cloud:") {
                return (
                    String::new(),
                    vec!["bootctl: cannot remove cloud: entry from local ESP".into()],
                    2,
                );
            } else if raw_id.ends_with(".conf") {
                raw_id.clone()
            } else {
                format!("{raw_id}.conf")
            };
            if !valid_bls_entry_id(&id) {
                return (String::new(), vec![format!("bootctl: invalid entry id '{id}'")], 2);
            }
            let _lock = match EspLockGuard::acquire(&esp) {
                Ok(g) => g,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let entries = match read_entries_strict(&esp) {
                Ok(e) => e,
                Err(e) => return (String::new(), vec![e], 1),
            };
            if entries.len() <= 1 && !force {
                return (
                    String::new(),
                    vec!["bootctl: refusing to remove the sole remaining boot entry (pass --force to override)".into()],
                    1,
                );
            }
            let target = esp.join("loader/entries").join(&id);
            if let Err(e) = fs::remove_file(&target) {
                return (
                    String::new(),
                    vec![format!("bootctl: remove {}: {e}", target.display())],
                    1,
                );
            }
            (format!("Removed BLS entry {id}\n"), Vec::new(), 0)
        }

        "install" | "update" => {
            if let Err(e) = require_root(override_uid, cmd) {
                return (String::new(), vec![e], 1);
            }
            let _lock = match EspLockGuard::acquire(&esp) {
                Ok(g) => g,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let version = "2.0.0-os";
            let loader_path = esp.join("loader/loader.conf");
            match fs::metadata(&loader_path) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if let Err(e) = write_text_file(&loader_path, &default_loader_conf_text()) {
                        return (String::new(), vec![e], 1);
                    }
                }
                Err(e) => {
                    return (
                        String::new(),
                        vec![format!("bootctl: stat {}: {e}", loader_path.display())],
                        1,
                    );
                }
            }
            let entry_path = esp.join("loader/entries").join(BOOT_DEFAULT_ENTRY_ID);
            match fs::metadata(&entry_path) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let root_uuid = fs::read_to_string("/run/os/root")
                        .ok()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                        .and_then(|v| v["volume_uuid"].as_str().map(str::to_string));
                    let entry = default_local_bls_entry(root_uuid.as_deref(), version);
                    if let Err(e) = write_text_file(&entry_path, &format_bls_entry(&entry)) {
                        return (String::new(), vec![e], 1);
                    }
                }
                Err(e) => {
                    return (
                        String::new(),
                        vec![format!("bootctl: stat {}: {e}", entry_path.display())],
                        1,
                    );
                }
            }
            let k_rel = BOOT_DEFAULT_KERNEL_PATH.trim_start_matches("/boot/");
            let i_rel = BOOT_DEFAULT_INITRD_PATH.trim_start_matches("/boot/");
            let kernel_path = esp.join(k_rel);
            let initrd_path = esp.join(i_rel);
            let k_json = serde_json::to_string_pretty(&default_kernel_descriptor(version))
                .unwrap_or_default()
                + "\n";
            let i_json = serde_json::to_string_pretty(&default_initramfs_descriptor(version))
                .unwrap_or_default()
                + "\n";
            if let Err(e) = write_text_file(&kernel_path, &k_json) {
                return (String::new(), vec![e], 1);
            }
            if let Err(e) = write_text_file(&initrd_path, &i_json) {
                return (String::new(), vec![e], 1);
            }
            let _ = BOOT_LOADER_DIR;
            let _ = BOOT_LOADER_CONF;
            let _ = BOOT_ENTRIES_DIR;
            let _ = BOOT_ONESHOT_PATH;
            (
                format!("Boot loader installed/updated in {}\n", esp.display()),
                Vec::new(),
                0,
            )
        }

        other => (
            String::new(),
            vec![format!("bootctl: unknown command '{other}'; bootctl -h shows usage")],
            2,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let (out, errs, code) = run_with_context(args, Path::new(BOOT_DIR), None);
    if !out.is_empty() {
        print!("{out}");
    }
    for e in errs {
        eprintln!("{e}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn bootctl_install_add_list_set_default_oneshot_and_remove() {
        let dir = std::env::temp_dir().join(format!("os-bootctl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Non-root cannot mutate /boot.
        let (_, errs, code) = run_with_context(&s(&["install"]), &dir, Some(1000));
        assert_eq!(code, 1);
        assert!(errs[0].contains("Permission denied"));

        // Root installs default BLS tree.
        let (_, errs, code) = run_with_context(&s(&["install"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(dir.join("loader/loader.conf").exists());
        assert!(dir.join("loader/entries/os-local.conf").exists());
        assert!(dir.join("vmlinuz-os-wasm").exists());

        // Add custom multi-kernel entry.
        let (_, errs, code) = run_with_context(
            &s(&[
                "add",
                "os-alt",
                "--title",
                "OS Alt Kernel",
                "--linux",
                "/vmlinuz-os-wasm",
                "--version",
                "2.5.0",
                "--options",
                "root=cowfs:UUID=test rw quiet",
            ]),
            &dir,
            Some(0),
        );
        assert_eq!(code, 0, "errs={errs:?}");

        // Set default & oneshot.
        let (_, errs, code) = run_with_context(&s(&["set-default", "os-alt.conf"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        let (_, errs, code) =
            run_with_context(&s(&["set-oneshot", "os-local.conf"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        let (_, errs, code) = run_with_context(&s(&["set-timeout", "5"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");

        let (out, errs, code) = run_with_context(&s(&["list", "--json"]), &dir, Some(1000));
        assert_eq!(code, 0, "errs={errs:?}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        let alt = entries.iter().find(|e| e["id"] == "os-alt.conf").unwrap();
        assert_eq!(alt["is_default"], true);
        assert_eq!(alt["kernel_valid"], true);
        let loc = entries.iter().find(|e| e["id"] == "os-local.conf").unwrap();
        assert_eq!(loc["is_oneshot"], true);

        // Remove entry cleanly.
        let (_, errs, code) = run_with_context(&s(&["remove", "os-alt"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        // Refuses to remove sole remaining entry without --force.
        let (_, _, code) = run_with_context(&s(&["remove", "os-local"]), &dir, Some(0));
        assert_eq!(code, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootctl_status_timeout_oneshot_clear_glob_validation_force_remove_and_update() {
        let dir = std::env::temp_dir().join(format!("os-bootctl-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Install base tree as root.
        let (_, errs, code) = run_with_context(&s(&["install"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");

        // Non-root EPERM on EVERY mutating subcommand.
        for args in [
            s(&["set-default", "os-local.conf"]),
            s(&["set-oneshot", "os-local.conf"]),
            s(&["set-timeout", "5"]),
            s(&["add", "os-x", "--linux", "/boot/vmlinuz-os-wasm"]),
            s(&["remove", "os-local.conf", "--force"]),
            s(&["install"]),
            s(&["update"]),
        ] {
            let (_, errs, code) = run_with_context(&args, &dir, Some(1000));
            assert_eq!(code, 1, "expected EPERM for {args:?}");
            assert!(
                errs[0].contains("Permission denied"),
                "expected Permission denied for {args:?}, got {errs:?}"
            );
        }

        // `status` text & `--json`, plus `--esp-path` flag form.
        let esp_str = dir.to_string_lossy().into_owned();
        let (txt, errs, code) = run_with_context(
            &s(&["status", "--esp-path", &esp_str]),
            Path::new("/nonexistent"),
            Some(1000),
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(txt.contains("systemd-boot"));
        assert!(txt.contains("Entries: 1"));

        let (js, errs, code) = run_with_context(
            &s(&["status", "--json", &format!("--esp-path={esp_str}")]),
            Path::new("/nonexistent"),
            Some(1000),
        );
        assert_eq!(code, 0, "errs={errs:?}");
        let st: serde_json::Value = serde_json::from_str(&js).unwrap();
        assert_eq!(st["entries_count"], 1);
        assert_eq!(st["default_entry"], "os-local.conf");

        // `set-timeout menu-force`, `menu-hidden`, and invalid value.
        let (_, errs, code) = run_with_context(&s(&["set-timeout", "menu-force"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        let (txt, _, code) = run_with_context(&s(&["status"]), &dir, Some(1000));
        assert_eq!(code, 0);
        assert!(txt.contains("Timeout: menu-force"));

        let (_, errs, code) = run_with_context(&s(&["set-timeout", "menu-hidden"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        let (txt, _, code) = run_with_context(&s(&["status"]), &dir, Some(1000));
        assert_eq!(code, 0);
        assert!(txt.contains("Timeout: menu-hidden"));

        let (_, errs, code) = run_with_context(&s(&["set-timeout", "not-a-number"]), &dir, Some(0));
        assert_eq!(code, 2);
        assert!(errs[0].contains("invalid timeout"));

        // `set-default` missing entry fails; glob pattern matches existing entry.
        let (_, errs, code) = run_with_context(&s(&["set-default", "no-such.conf"]), &dir, Some(0));
        assert_eq!(code, 1);
        assert!(errs[0].contains("not found"));

        let (_, errs, code) = run_with_context(&s(&["set-default", "os-*.conf"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");

        // `set-oneshot` set then clear via `""` (empty arg) and omitted arg.
        let (_, errs, code) =
            run_with_context(&s(&["set-oneshot", "os-local.conf"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(dir.join("loader/oneshot").exists());
        let (_, errs, code) = run_with_context(&s(&["set-oneshot", ""]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(!dir.join("loader/oneshot").exists());

        // `add` rejects traversal IDs, hidden IDs, missing `--linux`, and unknown flags.
        for bad_id in ["../evil", "sub/entry", ".hidden"] {
            let (_, errs, code) = run_with_context(
                &s(&["add", bad_id, "--linux", "/boot/vmlinuz-os-wasm"]),
                &dir,
                Some(0),
            );
            assert_eq!(code, 2, "bad_id={bad_id}");
            assert!(errs[0].contains("invalid entry id"), "errs={errs:?}");
        }
        let (_, errs, code) =
            run_with_context(&s(&["add", "os-nolinux", "--title", "No Linux"]), &dir, Some(0));
        assert_eq!(code, 2);
        assert!(errs[0].contains("--linux"));

        // `update` preserves existing `loader.conf` and `os-local.conf`.
        let custom_loader = "default os-*.conf\ntimeout menu-hidden\n# preserve-me\n";
        fs::write(dir.join("loader/loader.conf"), custom_loader).unwrap();
        let custom_entry = "title Preserved Entry\nlinux /boot/vmlinuz-os-wasm\n";
        fs::write(dir.join("loader/entries/os-local.conf"), custom_entry).unwrap();
        let (_, errs, code) = run_with_context(&s(&["update"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(fs::read_to_string(dir.join("loader/loader.conf")).unwrap(), custom_loader);
        assert_eq!(
            fs::read_to_string(dir.join("loader/entries/os-local.conf")).unwrap(),
            custom_entry
        );

        // `remove --force` removes even the sole remaining entry.
        let (_, errs, code) =
            run_with_context(&s(&["remove", "os-local", "--force"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        let (list_out, _, code) = run_with_context(&s(&["list"]), &dir, Some(1000));
        assert_eq!(code, 0);
        assert_eq!(list_out, "No boot loader entries found.\n");

        // Unknown subcommand exits 2; `--help` exits 0.
        let (_, _, code) = run_with_context(&s(&["bogus-cmd"]), &dir, Some(0));
        assert_eq!(code, 2);
        let (help, _, code) = run_with_context(&s(&["--help"]), &dir, Some(1000));
        assert_eq!(code, 0);
        assert!(help.contains("Usage:"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootctl_transactional_updates_fail_closed_on_read_remove_and_lock_errors() {
        let dir = std::env::temp_dir().join(format!("os-bootctl-tx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (_, errs, code) = run_with_context(&s(&["install"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        // Lockfile must be released after mutation.
        assert!(!dir.join("loader/.bootctl.lock").exists());

        // Clearing oneshot when already absent succeeds cleanly.
        let (_, errs, code) = run_with_context(&s(&["set-oneshot", ""]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");

        // Clearing oneshot when removal genuinely fails (oneshot is a directory) MUST fail non-zero!
        fs::create_dir(dir.join("loader/oneshot")).unwrap();
        let (_, errs, code) = run_with_context(&s(&["set-oneshot", ""]), &dir, Some(0));
        assert_eq!(code, 1);
        assert!(errs[0].contains("clear"), "errs={errs:?}");
        fs::remove_dir(dir.join("loader/oneshot")).unwrap();

        // Reading loader.conf fails closed on non-ENOENT error (directory instead of file)
        // instead of silently overwriting with defaults.
        fs::remove_file(dir.join("loader/loader.conf")).unwrap();
        fs::create_dir(dir.join("loader/loader.conf")).unwrap();
        let (_, errs, code) = run_with_context(&s(&["set-timeout", "5"]), &dir, Some(0));
        assert_eq!(code, 1);
        assert!(errs[0].contains("read"), "errs={errs:?}");
        assert!(dir.join("loader/loader.conf").is_dir());
        fs::remove_dir(dir.join("loader/loader.conf")).unwrap();

        // No leftover temp files in loader/ after atomic updates.
        let (_, errs, code) = run_with_context(&s(&["set-timeout", "3"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        for entry in fs::read_dir(dir.join("loader")).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".tmp."), "leftover tmp file: {name}");
        }

        // Stale-lock recovery: dead PID or >30s timestamp is reclaimed, fresh live PID blocks.
        let lock_path = dir.join("loader/.bootctl.lock");
        fs::write(&lock_path, format!("999999999 {}\n", current_epoch_ms())).unwrap();
        let (_, errs, code) = run_with_context(&s(&["set-timeout", "4"]), &dir, Some(0));
        assert_eq!(code, 0, "dead-pid lock should be reclaimed: errs={errs:?}");
        assert!(!lock_path.exists());

        let old_ts = current_epoch_ms().saturating_sub(ESP_LOCK_STALE_AGE_MS + 5_000);
        fs::write(&lock_path, format!("{} {}\n", current_pid(), old_ts)).unwrap();
        let (_, errs, code) = run_with_context(&s(&["set-timeout", "5"]), &dir, Some(0));
        assert_eq!(code, 0, "expired lock should be reclaimed: errs={errs:?}");
        assert!(!lock_path.exists());

        fs::write(
            &lock_path,
            format!("{} {}\n", current_pid(), current_epoch_ms()),
        )
        .unwrap();
        let (_, errs, code) = run_with_context(&s(&["set-timeout", "6"]), &dir, Some(0));
        assert_eq!(code, 1, "fresh live-pid lock must not be stolen");
        assert!(errs.iter().any(|e| e.contains("busy")), "errs={errs:?}");
        assert!(lock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase3_bootctl_add_entry_uki_and_qualified_ids() {
        let dir = std::env::temp_dir().join(format!("bootctl-p3-uki-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root_hex = "ab".repeat(48);
        let k_hex = "cd".repeat(48);
        let i_hex = "ef".repeat(48);
        let (out, errs, code) = run_with_context(
            &s(&[
                "add-entry",
                "catalog-app",
                "--title",
                "Catalog App UKI",
                "--catalog-id",
                "ddi:official_public:app:1.0.0",
                "--uki",
                "--kernel-sha384",
                &k_hex,
                "--initramfs-sha384",
                &i_hex,
                "--expected-root-sha384",
                &root_hex,
                "--default-cmdline",
                "root=oci:ddi:official_public:app:1.0.0 ro init=/usr/bin/init",
                "--set-default",
            ]),
            &dir,
            Some(0),
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("local:catalog-app.conf"), "out={out}");

        let uki_raw = fs::read(dir.join("vmlinuz-uki-catalog-app")).unwrap();
        let uki = parse_kernel_descriptor(&uki_raw).unwrap();
        assert!(uki.is_uki());
        assert_eq!(uki.kind, abi::boot::KERNEL_KIND_UKI);
        assert_eq!(uki.sha384, k_hex);
        assert_eq!(uki.initramfs_sha384.as_deref(), Some(i_hex.as_str()));
        assert_eq!(uki.expected_root_sha384.as_deref(), Some(root_hex.as_str()));

        let (list_json, errs, code) = run_with_context(&s(&["list", "--json"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        let v: serde_json::Value = serde_json::from_str(&list_json).unwrap();
        let e0 = &v["entries"][0];
        assert_eq!(e0["qualified_id"], "local:catalog-app.conf");
        assert_eq!(e0["source"]["kind"], "local");
        assert_eq!(e0["is_uki"], true);
        assert_eq!(e0["expected_root_sha384"], root_hex);

        let (_, _, code) = run_with_context(
            &s(&["set-default", "cloud:acme/vol1/os.conf"]),
            &dir,
            Some(0),
        );
        assert_eq!(code, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multikernel_bootctl_add_entry_list_and_status_metadata() {
        let dir = std::env::temp_dir().join(format!("bootctl-multikernel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("kernels")).unwrap();

        let wasm_a = b"\0asm\x01\x00\x00\x00slot-a-binary";
        let wasm_b = b"\0asm\x01\x00\x00\x00slot-b-binary";
        fs::write(dir.join("kernels/slot-a.wasm"), wasm_a).unwrap();
        fs::write(dir.join("kernels/slot-b.wasm"), wasm_b).unwrap();
        let sha_a = os_sha256::sha384_hex(wasm_a);
        let sha_b = os_sha256::sha384_hex(wasm_b);

        // Add Slot A (auto-computing SHA-384 from ESP wasm file).
        let (out_a, errs_a, code_a) = run_with_context(
            &s(&[
                "add-entry",
                "os-slot-a",
                "--title",
                "OS Slot A",
                "--version",
                "5.0.0",
                "--kernel",
                "--wasm-path",
                "/kernels/slot-a.wasm",
                "--release-seq",
                "10",
                "--set-default",
            ]),
            &dir,
            Some(0),
        );
        assert_eq!(code_a, 0, "errs={errs_a:?}");
        assert!(out_a.contains("local:os-slot-a.conf"), "out={out_a}");

        // Mark Slot A as blessed Good in boot-state.json.
        let mut bstate = abi::boot_ctl::BootStateStore::new();
        let cand_a = abi::boot_ctl::BootCandidate {
            qualified_id: "local:os-slot-a.conf".into(),
            source: BlsEntrySource::Local,
            release_seq: Some(10),
            uki_sha384: sha_a.clone(),
            initrd_sha384: None,
            signature_valid: true,
        };
        let sel = bstate
            .begin_attempt_or_fallback("local:os-slot-a.conf", &[cand_a], 0, 1_700_000_000)
            .unwrap();
        bstate
            .bless_attempt(
                abi::boot_ctl::BootBlessAction::Good,
                sel.attempt.attempt_id,
                1_700_000_001,
            )
            .unwrap();
        fs::write(
            dir.join("loader/boot-state.json"),
            serde_json::to_vec_pretty(&bstate).unwrap(),
        )
        .unwrap();

        // Add Slot B with explicit tries + signature placeholder.
        let (out_b, errs_b, code_b) = run_with_context(
            &s(&[
                "add-entry",
                "os-slot-b",
                "--title",
                "OS Slot B",
                "--version",
                "5.1.0",
                "--uki",
                "--wasm-path",
                "/kernels/slot-b.wasm",
                "--release-seq",
                "11",
                "--tries",
                "3",
                "--set-default",
            ]),
            &dir,
            Some(0),
        );
        assert_eq!(code_b, 0, "errs={errs_b:?}");
        assert!(out_b.contains("local:os-slot-b.conf"), "out={out_b}");
        fs::write(dir.join("vmlinuz-uki-os-slot-b.sig"), b"{}").unwrap();

        let (list_json, errs, code) = run_with_context(&s(&["list", "--json"]), &dir, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        let v: serde_json::Value = serde_json::from_str(&list_json).unwrap();
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);

        let slot_b = entries
            .iter()
            .find(|e| e["id"] == "os-slot-b.conf")
            .expect("slot-b entry");
        assert_eq!(slot_b["slot"], "B");
        assert_eq!(slot_b["is_uki"], true);
        assert_eq!(slot_b["wasm_path"], "/kernels/slot-b.wasm");
        assert_eq!(slot_b["wasm_sha384"], sha_b);
        assert_eq!(slot_b["release_seq"], 11);
        assert_eq!(slot_b["tries_left"], 3);
        assert_eq!(slot_b["blessed"], false);
        assert_eq!(slot_b["has_signature"], true);

        let slot_a = entries
            .iter()
            .find(|e| e["id"] == "os-slot-a.conf")
            .expect("slot-a entry");
        assert_eq!(slot_a["slot"], "A");
        assert_eq!(slot_a["wasm_path"], "/kernels/slot-a.wasm");
        assert_eq!(slot_a["wasm_sha384"], sha_a);
        assert_eq!(slot_a["release_seq"], 10);
        assert_eq!(slot_a["blessed"], true);
        assert_eq!(slot_a["boot_status"], "good");

        let (list_txt, errs_txt, code_txt) = run_with_context(&s(&["list"]), &dir, Some(0));
        assert_eq!(code_txt, 0, "errs={errs_txt:?}");
        assert!(list_txt.contains("/kernels/slot-b.wasm"), "list={list_txt}");
        assert!(list_txt.contains("tries: left=3"), "list={list_txt}");
        assert!(list_txt.contains("blessed"), "list={list_txt}");

        // Corrupt/unreadable boot-state.json MUST fail closed without overwriting!
        let corrupt = b"{not-valid-json";
        fs::write(dir.join("loader/boot-state.json"), corrupt).unwrap();
        let (_, corrupt_errs, corrupt_code) = run_with_context(
            &s(&[
                "add-entry",
                "os-slot-c",
                "--title",
                "OS Slot C",
                "--kernel",
                "--wasm-path",
                "/kernels/slot-b.wasm",
                "--release-seq",
                "12",
                "--tries",
                "3",
            ]),
            &dir,
            Some(0),
        );
        assert_eq!(corrupt_code, 1, "corrupt boot-state.json must fail closed");
        assert!(
            corrupt_errs.iter().any(|e| e.contains("refusing to overwrite")),
            "corrupt_errs={corrupt_errs:?}"
        );
        assert_eq!(
            fs::read(dir.join("loader/boot-state.json")).unwrap(),
            corrupt,
            "corrupt boot-state.json must be preserved untouched"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
