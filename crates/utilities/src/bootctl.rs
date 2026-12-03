//! `/usr/bin/bootctl` — systemd-boot / Boot Loader Specification (BLS) manager for `/boot` (`#125`).
//!
//! Operates directly on `/boot/loader/loader.conf`, `/boot/loader/oneshot`,
//! `/boot/loader/entries/*.conf`, `/boot/vmlinuz-*`, `/run/os/boot-entry.json`, and
//! `/proc/cmdline`.

use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BOOT_DEFAULT_ENTRY_ID, BOOT_DEFAULT_INITRD_PATH,
    BOOT_DEFAULT_KERNEL_PATH, BOOT_DIR, BOOT_ENTRIES_DIR, BOOT_LOADER_CONF, BOOT_LOADER_DIR,
    BOOT_ONESHOT_PATH, BlsEntry, LoaderConfig, LoaderTimeout, PROC_CMDLINE_PATH,
    default_initramfs_descriptor, default_kernel_descriptor, default_loader_conf_text,
    default_local_bls_entry, format_bls_entry, format_loader_conf, parse_bls_entry,
    parse_kernel_descriptor, parse_loader_conf, resolve_boot_entry, sort_bls_entries,
    valid_bls_entry_id,
};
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
        if let Ok(entry) = parse_bls_entry(&name, &text) {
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
                    "active": active,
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
                out.push_str("\nBooted Entry:\n");
                out.push_str(&format!("            ID: {}\n", act.entry_id));
                out.push_str(&format!("         Title: {}\n", act.title));
                out.push_str(&format!("       Version: {}\n", act.version));
                out.push_str(&format!("         Linux: {}\n", act.linux));
                if let Some(k) = act.kernel {
                    out.push_str(&format!(
                        "        Kernel: {} ({}, wasm={})\n",
                        k.name, k.architecture, k.wasm_path
                    ));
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
            let default_id = resolve_boot_entry(&entries, &loader, None).map(|e| e.id.clone());
            let active_id = fs::read_to_string(ACTIVE_BOOT_ENTRY_PATH)
                .ok()
                .and_then(|s| serde_json::from_str::<ActiveBootEntry>(&s).ok())
                .map(|a| a.entry_id);

            if json_mode {
                let items: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        let kpath = kernel_artifact_path(&esp, &e.linux);
                        let kernel_valid = fs::read(&kpath)
                            .ok()
                            .and_then(|b| parse_kernel_descriptor(&b).ok())
                            .is_some();
                        json!({
                            "id": e.id,
                            "title": e.title,
                            "version": e.version,
                            "sort_key": e.sort_key,
                            "linux": e.linux,
                            "initrd": e.initrd,
                            "options": e.cmdline(),
                            "is_default": default_id.as_deref() == Some(e.id.as_str()),
                            "is_oneshot": oneshot.as_deref() == Some(e.id.as_str()),
                            "is_selected": active_id.as_deref() == Some(e.id.as_str()),
                            "kernel_valid": kernel_valid,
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
                if active_id.as_deref() == Some(e.id.as_str()) {
                    tags.push("selected");
                }
                let tag_suffix = if tags.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", tags.join(", "))
                };
                out.push_str(&format!("        title: {}{}\n", e.title, tag_suffix));
                out.push_str(&format!("           id: {}\n", e.id));
                if let Some(ref v) = e.version {
                    out.push_str(&format!("      version: {v}\n"));
                }
                out.push_str(&format!("        linux: {}\n", e.linux));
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
            let Some(target) = rest.first().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                return (
                    String::new(),
                    vec!["bootctl: set-default requires ENTRY id".into()],
                    2,
                );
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
            let target = rest.first().map(|s| s.trim()).unwrap_or("");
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

        "add" => {
            if let Err(e) = require_root(override_uid, "add") {
                return (String::new(), vec![e], 1);
            }
            let Some(raw_id) = rest.first() else {
                return (
                    String::new(),
                    vec!["bootctl: add requires entry ID".into()],
                    2,
                );
            };
            let id = if raw_id.ends_with(".conf") {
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
                    bad => {
                        return (
                            String::new(),
                            vec![format!("bootctl: unknown option '{bad}'")],
                            2,
                        );
                    }
                }
            }
            let Some(linux) = linux else {
                return (
                    String::new(),
                    vec!["bootctl: add requires --linux PATH".into()],
                    2,
                );
            };
            let entry = BlsEntry {
                id: id.clone(),
                title: title.unwrap_or_else(|| id.trim_end_matches(".conf").to_string()),
                version,
                machine_id: None,
                sort_key,
                linux,
                initrd,
                options,
                architecture: Some("wasm32".into()),
            };
            let _lock = match EspLockGuard::acquire(&esp) {
                Ok(g) => g,
                Err(e) => return (String::new(), vec![e], 1),
            };
            let dst = esp.join("loader/entries").join(&id);
            if let Err(e) = write_text_file(&dst, &format_bls_entry(&entry)) {
                return (String::new(), vec![e], 1);
            }
            (format!("Installed BLS entry {}\n", dst.display()), Vec::new(), 0)
        }

        "remove" => {
            if let Err(e) = require_root(override_uid, "remove") {
                return (String::new(), vec![e], 1);
            }
            let force = rest.iter().any(|a| a == "--force" || a == "-f");
            let Some(raw_id) = rest.iter().find(|a| !a.starts_with('-')) else {
                return (String::new(), vec!["bootctl: remove requires entry ID".into()], 2);
            };
            let id = if raw_id.ends_with(".conf") {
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
}
