//! `/usr/bin/cryptsetup` — `OSLUKS1` encrypted container & `/dev/mapper` manager (`#125`).
//!
//! Formats, opens, closes, and inspects ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256 authenticated
//! encrypted containers (`OSLUKS1`), exposing unlocked plaintext under `/dev/mapper/<name>` (in
//! volatile RAM `devtmpfs`) and honoring `/etc/crypttab`.

use abi::boot::{
    CRYPTTAB_PATH, CRYPTTAB_STATUS_PATH, CryptMappingStatus, DEV_MAPPER_DIR,
    OSLUKS_DEFAULT_ITERATIONS, OsLuksHeader, is_osluks_container, luks_format, luks_inspect_header,
    luks_open, luks_reseal_payload, parse_crypttab, valid_mapper_name,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const USAGE: &str = "\
Usage:
  cryptsetup luksFormat DEVICE [--key-file FILE | --passphrase PASS] [--label LABEL] [--iterations N]
  cryptsetup open|luksOpen DEVICE NAME [--key-file FILE | --passphrase PASS] [--readonly]
  cryptsetup close|luksClose NAME
  cryptsetup status NAME [--json]
  cryptsetup isLuks DEVICE
  cryptsetup unlock-all [--crypttab FILE]
";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActiveKeyRecord {
    status: CryptMappingStatus,
    header: OsLuksHeader,
    master_key_b64: String,
}

struct CryptPaths {
    mapper_dir: PathBuf,
    status_path: PathBuf,
    keys_runtime_path: PathBuf,
}

impl Default for CryptPaths {
    fn default() -> Self {
        Self {
            mapper_dir: PathBuf::from(DEV_MAPPER_DIR),
            status_path: PathBuf::from(CRYPTTAB_STATUS_PATH),
            keys_runtime_path: PathBuf::from("/run/crypttab/active-keys.json"),
        }
    }
}

fn fill_entropy(buf: &mut [u8]) {
    // Use `/dev/urandom` if available (real CSPRNG in OS kernel & Linux), falling back to a
    // SHA-256 counter mix seeded from time + stack address for isolated unit tests.
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut seed = Vec::with_capacity(32);
    seed.extend_from_slice(&now.to_le_bytes());
    seed.extend_from_slice(&(buf.as_ptr() as usize).to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    let mut produced = 0;
    let mut ctr = 0u64;
    while produced < buf.len() {
        let mut block = seed.clone();
        block.extend_from_slice(&ctr.to_le_bytes());
        let h = os_sha256::sha256_bytes(&block);
        let take = (buf.len() - produced).min(32);
        buf[produced..produced + take].copy_from_slice(&h[..take]);
        produced += take;
        ctr += 1;
    }
}

fn random_uuid() -> String {
    let mut b = [0u8; 16];
    fill_entropy(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-4{}-8{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

fn require_root(override_uid: Option<u32>, action: &str) -> Result<(), String> {
    let uid = match override_uid {
        Some(u) => u,
        None => crate::mountctl::current_uid().map_err(|e| e.to_string())?,
    };
    if uid != 0 {
        return Err(format!("cryptsetup: {action}: Permission denied (run with sudo)"));
    }
    Ok(())
}

fn chmod_best_effort(path: &Path, mode: u32) {
    if os_posix::chmod(path, mode).is_err() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
    }
}

fn load_active_keys(paths: &CryptPaths) -> BTreeMap<String, ActiveKeyRecord> {
    fs::read_to_string(&paths.keys_runtime_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_active_maps(
    paths: &CryptPaths,
    records: &BTreeMap<String, ActiveKeyRecord>,
) -> Result<(), String> {
    if let Some(p) = paths.status_path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("cryptsetup: mkdir {}: {e}", p.display()))?;
    }
    let status_map: BTreeMap<String, CryptMappingStatus> = records
        .iter()
        .map(|(k, v)| (k.clone(), v.status.clone()))
        .collect();
    let status_json = serde_json::to_string_pretty(&status_map).map_err(|e| e.to_string())?;
    fs::write(&paths.status_path, status_json)
        .map_err(|e| format!("cryptsetup: write {}: {e}", paths.status_path.display()))?;
    let keys_json = serde_json::to_string_pretty(records).map_err(|e| e.to_string())?;
    fs::write(&paths.keys_runtime_path, keys_json)
        .map_err(|e| format!("cryptsetup: write {}: {e}", paths.keys_runtime_path.display()))?;
    chmod_best_effort(&paths.keys_runtime_path, 0o600);
    Ok(())
}

fn read_secret(key_file: Option<&str>, passphrase: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(kf) = key_file {
        return fs::read(kf).map_err(|e| format!("cryptsetup: cannot read key file {kf}: {e}"));
    }
    if let Some(pw) = passphrase {
        return Ok(pw.as_bytes().to_vec());
    }
    Err("cryptsetup: provide --key-file FILE or --passphrase PASS".into())
}

fn open_single_device(
    paths: &CryptPaths,
    device: &str,
    name: &str,
    secret: &[u8],
    readonly: bool,
) -> Result<CryptMappingStatus, String> {
    if !valid_mapper_name(name) {
        return Err(format!("cryptsetup: invalid mapper name '{name}'"));
    }
    let raw = fs::read(device).map_err(|e| format!("cryptsetup: read {device}: {e}"))?;
    let (hdr, master_key, plaintext) =
        luks_open(&raw, secret).map_err(|e| format!("cryptsetup: {e}"))?;
    fs::create_dir_all(&paths.mapper_dir)
        .map_err(|e| format!("cryptsetup: mkdir {}: {e}", paths.mapper_dir.display()))?;
    let mapper_path = paths.mapper_dir.join(name);
    fs::write(&mapper_path, &plaintext)
        .map_err(|e| format!("cryptsetup: write {}: {e}", mapper_path.display()))?;
    chmod_best_effort(&mapper_path, if readonly { 0o400 } else { 0o600 });

    let status = CryptMappingStatus {
        name: name.to_string(),
        mapper_path: mapper_path.to_string_lossy().into_owned(),
        backing_device: device.to_string(),
        cipher: hdr.cipher.clone(),
        kdf: hdr.kdf.clone(),
        key_bits: 256,
        read_only: readonly,
        label: hdr.label.clone(),
        uuid: hdr.uuid.clone(),
    };
    let mut records = load_active_keys(paths);
    records.insert(
        name.to_string(),
        ActiveKeyRecord {
            status: status.clone(),
            header: hdr,
            master_key_b64: STANDARD.encode(master_key),
        },
    );
    save_active_maps(paths, &records)?;
    Ok(status)
}

fn run_with_paths(
    args: &[String],
    paths: &CryptPaths,
    override_uid: Option<u32>,
) -> (String, Vec<String>, i32) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        return (USAGE.to_string(), Vec::new(), 0);
    }

    let mut key_file: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut label: Option<String> = None;
    let mut crypttab_path: String = CRYPTTAB_PATH.to_string();
    let mut iterations: u32 = OSLUKS_DEFAULT_ITERATIONS;
    let mut readonly = false;
    let mut json_mode = false;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key-file" | "-d" => {
                key_file = args.get(i + 1).cloned();
                i += 2;
            }
            "--passphrase" | "-p" => {
                passphrase = args.get(i + 1).cloned();
                i += 2;
            }
            "--label" => {
                label = args.get(i + 1).cloned();
                i += 2;
            }
            "--crypttab" => {
                if let Some(v) = args.get(i + 1) {
                    crypttab_path = v.clone();
                }
                i += 2;
            }
            "--iterations" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                    iterations = v.max(1);
                }
                i += 2;
            }
            "--readonly" | "-r" => {
                readonly = true;
                i += 1;
            }
            "--json" | "-J" => {
                json_mode = true;
                i += 1;
            }
            _ => {
                pos.push(args[i].clone());
                i += 1;
            }
        }
    }

    let Some(cmd) = pos.first().map(String::as_str) else {
        return (USAGE.to_string(), Vec::new(), 0);
    };

    match cmd {
        "luksFormat" | "format" => {
            if let Err(e) = require_root(override_uid, "luksFormat") {
                return (String::new(), vec![e], 1);
            }
            let Some(device) = pos.get(1) else {
                return (
                    String::new(),
                    vec!["cryptsetup: luksFormat requires DEVICE".into()],
                    2,
                );
            };
            let secret = match read_secret(key_file.as_deref(), passphrase.as_deref()) {
                Ok(s) => s,
                Err(e) => return (String::new(), vec![e], 2),
            };
            let initial_plain = fs::read(device).unwrap_or_default();
            let mut salt = [0u8; 16];
            let mut master_key = [0u8; 32];
            let mut key_nonce = [0u8; 12];
            let mut payload_nonce = [0u8; 12];
            fill_entropy(&mut salt);
            fill_entropy(&mut master_key);
            fill_entropy(&mut key_nonce);
            fill_entropy(&mut payload_nonce);
            let uuid = random_uuid();
            let container = match luks_format(
                &secret,
                &initial_plain,
                &uuid,
                label,
                iterations,
                salt,
                master_key,
                key_nonce,
                payload_nonce,
            ) {
                Ok(c) => c,
                Err(e) => return (String::new(), vec![format!("cryptsetup: {e}")], 1),
            };
            if let Some(parent) = Path::new(device).parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(e) = fs::write(device, &container) {
                return (
                    String::new(),
                    vec![format!("cryptsetup: write {device}: {e}")],
                    1,
                );
            }
            chmod_best_effort(Path::new(device), 0o600);
            (
                format!("Formatted OSLUKS1 container {device} (UUID={uuid})\n"),
                Vec::new(),
                0,
            )
        }

        "open" | "luksOpen" => {
            if let Err(e) = require_root(override_uid, "open") {
                return (String::new(), vec![e], 1);
            }
            let (Some(device), Some(name)) = (pos.get(1), pos.get(2)) else {
                return (
                    String::new(),
                    vec!["cryptsetup: open requires DEVICE and NAME".into()],
                    2,
                );
            };
            let secret = match read_secret(key_file.as_deref(), passphrase.as_deref()) {
                Ok(s) => s,
                Err(e) => return (String::new(), vec![e], 2),
            };
            match open_single_device(paths, device, name, &secret, readonly) {
                Ok(st) => (
                    format!("Unlocked {} -> {} (UUID={})\n", st.backing_device, st.mapper_path, st.uuid),
                    Vec::new(),
                    0,
                ),
                Err(e) => (String::new(), vec![e], 1),
            }
        }

        "close" | "luksClose" => {
            if let Err(e) = require_root(override_uid, "close") {
                return (String::new(), vec![e], 1);
            }
            let Some(name) = pos.get(1) else {
                return (String::new(), vec!["cryptsetup: close requires NAME".into()], 2);
            };
            let mut records = load_active_keys(paths);
            let Some(rec) = records.remove(name) else {
                return (
                    String::new(),
                    vec![format!("cryptsetup: device '{name}' is not active")],
                    4,
                );
            };
            let mapper_path = PathBuf::from(&rec.status.mapper_path);
            if !rec.status.read_only
                && let Ok(updated_plain) = fs::read(&mapper_path)
                && let Ok(mk_raw) = STANDARD.decode(&rec.master_key_b64)
                && let Ok(mk) = <[u8; 32]>::try_from(mk_raw.as_slice())
            {
                let mut new_nonce = [0u8; 12];
                fill_entropy(&mut new_nonce);
                match luks_reseal_payload(&rec.header, &mk, &updated_plain, new_nonce) {
                    Ok(sealed) => {
                        if let Err(e) = fs::write(&rec.status.backing_device, &sealed) {
                            return (
                                String::new(),
                                vec![format!(
                                    "cryptsetup: failed to flush encrypted data to {}: {e}",
                                    rec.status.backing_device
                                )],
                                1,
                            );
                        }
                    }
                    Err(e) => return (String::new(), vec![format!("cryptsetup: reseal: {e}")], 1),
                }
            }
            let _ = fs::remove_file(&mapper_path);
            if let Err(e) = save_active_maps(paths, &records) {
                return (String::new(), vec![e], 1);
            }
            (format!("Closed /dev/mapper/{name}\n"), Vec::new(), 0)
        }

        "status" => {
            let Some(name) = pos.get(1) else {
                return (String::new(), vec!["cryptsetup: status requires NAME".into()], 2);
            };
            let status_map: BTreeMap<String, CryptMappingStatus> =
                fs::read_to_string(&paths.status_path)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
            let Some(st) = status_map.get(name) else {
                if json_mode {
                    return (
                        format!(
                            "{}\n",
                            serde_json::to_string_pretty(&json!({ "active": false, "name": name })).unwrap()
                        ),
                        Vec::new(),
                        4,
                    );
                }
                return (format!("/dev/mapper/{name} is inactive.\n"), Vec::new(), 4);
            };
            if json_mode {
                return (
                    format!(
                        "{}\n",
                        serde_json::to_string_pretty(&json!({ "active": true, "mapping": st })).unwrap()
                    ),
                    Vec::new(),
                    0,
                );
            }
            let mut out = format!("{} is active.\n", st.mapper_path);
            out.push_str("  type:    OSLUKS1\n");
            out.push_str(&format!("  cipher:  {}\n", st.cipher));
            out.push_str(&format!("  kdf:     {}\n", st.kdf));
            out.push_str(&format!("  keysize: {} bits\n", st.key_bits));
            out.push_str(&format!("  device:  {}\n", st.backing_device));
            out.push_str(&format!("  uuid:    {}\n", st.uuid));
            out.push_str(&format!(
                "  mode:    {}\n",
                if st.read_only { "readonly" } else { "read/write" }
            ));
            (out, Vec::new(), 0)
        }

        "isLuks" => {
            let Some(device) = pos.get(1) else {
                return (String::new(), vec!["cryptsetup: isLuks requires DEVICE".into()], 2);
            };
            match fs::read(device) {
                Ok(raw) if is_osluks_container(&raw) && luks_inspect_header(&raw).is_ok() => {
                    (String::new(), Vec::new(), 0)
                }
                _ => (String::new(), Vec::new(), 1),
            }
        }

        "unlock-all" => {
            if let Err(e) = require_root(override_uid, "unlock-all") {
                return (String::new(), vec![e], 1);
            }
            let text = match fs::read_to_string(&crypttab_path) {
                Ok(t) => t,
                Err(e) => {
                    return (
                        String::new(),
                        vec![format!("cryptsetup: cannot read {crypttab_path}: {e}")],
                        1,
                    );
                }
            };
            let mut out = String::new();
            let mut errs = Vec::new();
            let mut code = 0;
            for entry in parse_crypttab(&text) {
                let opts = entry.parsed_options();
                if opts.noauto {
                    continue;
                }
                let Some(ref kf) = entry.key_file else {
                    if !opts.nofail {
                        errs.push(format!(
                            "cryptsetup: {}: missing keyfile for non-interactive unlock",
                            entry.name
                        ));
                        code = 1;
                    }
                    continue;
                };
                match fs::read(kf)
                    .map_err(|e| format!("read keyfile {kf}: {e}"))
                    .and_then(|sec| {
                        open_single_device(paths, &entry.device, &entry.name, &sec, opts.readonly)
                    }) {
                    Ok(st) => out.push_str(&format!("Unlocked {}\n", st.mapper_path)),
                    Err(e) => {
                        if !opts.nofail {
                            errs.push(format!("cryptsetup: {}: {e}", entry.name));
                            code = 1;
                        }
                    }
                }
            }
            (out, errs, code)
        }

        other => (
            String::new(),
            vec![format!("cryptsetup: unknown action '{other}'; cryptsetup -h shows usage")],
            2,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let paths = CryptPaths::default();
    let (out, errs, code) = run_with_paths(args, &paths, None);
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
    fn cryptsetup_format_open_modify_close_reopen_and_crypttab_unlock() {
        let base = std::env::temp_dir().join(format!("os-cryptsetup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = CryptPaths {
            mapper_dir: base.join("mapper"),
            status_path: base.join("run/status.json"),
            keys_runtime_path: base.join("run/keys.json"),
        };

        let container = base.join("vault.luks");
        let keyfile = base.join("vault.key");
        fs::write(&keyfile, b"super-secret-keyfile-material").unwrap();

        let dev_str = container.to_string_lossy().into_owned();
        let key_str = keyfile.to_string_lossy().into_owned();

        // Format encrypted container.
        let (_, errs, code) = run_with_paths(
            &s(&[
                "luksFormat",
                &dev_str,
                "--key-file",
                &key_str,
                "--label",
                "vault",
                "--iterations",
                "100",
            ]),
            &paths,
            Some(0),
        );
        assert_eq!(code, 0, "errs={errs:?}");

        // isLuks succeeds.
        let (_, _, code) = run_with_paths(&s(&["isLuks", &dev_str]), &paths, Some(1000));
        assert_eq!(code, 0);

        // Wrong passphrase rejected.
        let (_, _, code) = run_with_paths(
            &s(&["open", &dev_str, "vault", "--passphrase", "wrong"]),
            &paths,
            Some(0),
        );
        assert_eq!(code, 1);

        // Open with keyfile, write secret data into mapper, close -> re-encrypts!
        let (_, errs, code) = run_with_paths(
            &s(&["open", &dev_str, "vault", "--key-file", &key_str]),
            &paths,
            Some(0),
        );
        assert_eq!(code, 0, "errs={errs:?}");
        fs::write(paths.mapper_dir.join("vault"), b"top-secret-payload").unwrap();

        let (status_out, _, code) =
            run_with_paths(&s(&["status", "vault", "--json"]), &paths, Some(1000));
        assert_eq!(code, 0);
        assert!(status_out.contains("chacha20-poly1305"));

        let (_, errs, code) = run_with_paths(&s(&["close", "vault"]), &paths, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(!paths.mapper_dir.join("vault").exists());
        // Raw container on disk MUST NOT contain plaintext!
        let raw_on_disk = fs::read(&container).unwrap();
        assert!(!raw_on_disk.windows(18).any(|w| w == b"top-secret-payload"));

        // Unlock via `/etc/crypttab` (`unlock-all`) and verify plaintext recovered!
        let crypttab = base.join("crypttab");
        fs::write(&crypttab, format!("vault {dev_str} {key_str} luks\n")).unwrap();
        let ct_str = crypttab.to_string_lossy().into_owned();
        let (_, errs, code) =
            run_with_paths(&s(&["unlock-all", "--crypttab", &ct_str]), &paths, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(
            fs::read(paths.mapper_dir.join("vault")).unwrap(),
            b"top-secret-payload"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cryptsetup_eperm_readonly_tamper_inactive_isluks_and_unlock_all_edge_cases() {
        let base = std::env::temp_dir().join(format!("os-cryptsetup-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let paths = CryptPaths {
            mapper_dir: base.join("mapper"),
            status_path: base.join("run/status.json"),
            keys_runtime_path: base.join("run/keys.json"),
        };

        let container = base.join("ro.luks");
        let keyfile = base.join("ro.key");
        let wrong_keyfile = base.join("wrong.key");
        let plain_file = base.join("plain.txt");
        fs::write(&keyfile, b"ro-key-material").unwrap();
        fs::write(&wrong_keyfile, b"wrong-key-material").unwrap();
        fs::write(&plain_file, b"not a luks container").unwrap();
        fs::write(&container, b"initial-ro-plaintext").unwrap();

        let dev_str = container.to_string_lossy().into_owned();
        let key_str = keyfile.to_string_lossy().into_owned();
        let wrong_key_str = wrong_keyfile.to_string_lossy().into_owned();
        let plain_str = plain_file.to_string_lossy().into_owned();

        // Non-root EPERM on every mutating verb.
        for args in [
            s(&["luksFormat", &dev_str, "--key-file", &key_str]),
            s(&["open", &dev_str, "rovol", "--key-file", &key_str]),
            s(&["close", "rovol"]),
            s(&["unlock-all"]),
        ] {
            let (_, errs, code) = run_with_paths(&args, &paths, Some(1000));
            assert_eq!(code, 1, "expected EPERM for {args:?}");
            assert!(
                errs[0].contains("Permission denied"),
                "expected Permission denied for {args:?}, got {errs:?}"
            );
        }

        // `isLuks` returns exit 1 on non-LUKS and missing files.
        let (_, _, code) = run_with_paths(&s(&["isLuks", &plain_str]), &paths, Some(1000));
        assert_eq!(code, 1);
        let missing_str = base.join("missing.luks").to_string_lossy().into_owned();
        let (_, _, code) = run_with_paths(&s(&["isLuks", &missing_str]), &paths, Some(1000));
        assert_eq!(code, 1);

        // `status` (text and `--json`) and `close` on inactive mapper return exit 4.
        let (st_txt, _, code) = run_with_paths(&s(&["status", "ghost"]), &paths, Some(1000));
        assert_eq!(code, 4);
        assert!(st_txt.contains("is inactive"));
        let (st_json, _, code) =
            run_with_paths(&s(&["status", "ghost", "--json"]), &paths, Some(1000));
        assert_eq!(code, 4);
        let parsed: serde_json::Value = serde_json::from_str(&st_json).unwrap();
        assert_eq!(parsed["active"], false);
        let (_, errs, code) = run_with_paths(&s(&["close", "ghost"]), &paths, Some(0));
        assert_eq!(code, 4);
        assert!(errs[0].contains("not active"));

        // Format container cleanly.
        let (_, errs, code) = run_with_paths(
            &s(&[
                "luksFormat",
                &dev_str,
                "--key-file",
                &key_str,
                "--iterations",
                "10",
            ]),
            &paths,
            Some(0),
        );
        assert_eq!(code, 0, "errs={errs:?}");
        let original_container_bytes = fs::read(&container).unwrap();

        // Invalid mapper name is rejected on `open`.
        for bad_name in ["../escape", "sub/vol", ".hidden", ""] {
            let (_, errs, code) = run_with_paths(
                &s(&["open", &dev_str, bad_name, "--key-file", &key_str]),
                &paths,
                Some(0),
            );
            assert_eq!(code, 1, "bad_name={bad_name}");
            assert!(errs[0].contains("invalid mapper name"), "errs={errs:?}");
        }

        // `open --readonly` sets mode 0400, reports readonly status, and does NOT reseal on `close`.
        let (_, errs, code) = run_with_paths(
            &s(&["open", &dev_str, "rovol", "--key-file", &key_str, "--readonly"]),
            &paths,
            Some(0),
        );
        assert_eq!(code, 0, "errs={errs:?}");
        let mapper_file = paths.mapper_dir.join("rovol");
        assert_eq!(fs::read(&mapper_file).unwrap(), b"initial-ro-plaintext");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&mapper_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o400);
        }
        let (st_out, _, code) = run_with_paths(&s(&["status", "rovol"]), &paths, Some(1000));
        assert_eq!(code, 0);
        assert!(st_out.contains("readonly"));

        // Even if the volatile mapper file were altered, closing a `--readonly` mapping MUST NOT
        // overwrite/reseal the backing container.
        chmod_best_effort(&mapper_file, 0o600);
        fs::write(&mapper_file, b"attempted-mutation").unwrap();
        let (_, errs, code) = run_with_paths(&s(&["close", "rovol"]), &paths, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(fs::read(&container).unwrap(), original_container_bytes);

        // Tamper detection: flipping a ciphertext byte causes `open` to fail with exit 1.
        let tampered = base.join("tampered.luks");
        let mut tampered_bytes = original_container_bytes.clone();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] ^= 0xFF;
        fs::write(&tampered, &tampered_bytes).unwrap();
        let tampered_str = tampered.to_string_lossy().into_owned();
        let (_, errs, code) = run_with_paths(
            &s(&["open", &tampered_str, "tvol", "--key-file", &key_str]),
            &paths,
            Some(0),
        );
        assert_eq!(code, 1);
        assert!(!errs.is_empty());

        // `unlock-all`:
        // (a) skips `noauto`, fails on missing keyfile / `none` / wrong key without `nofail`.
        let strict_ct = base.join("crypttab.strict");
        fs::write(
            &strict_ct,
            format!(
                "\
skip_noauto {dev_str} {key_str} luks,noauto
fail_none {dev_str} none luks
fail_wrong {dev_str} {wrong_key_str} luks
fail_missing_key {dev_str} /nonexistent/keyfile luks
"
            ),
        )
        .unwrap();
        let strict_str = strict_ct.to_string_lossy().into_owned();
        let (_, errs, code) =
            run_with_paths(&s(&["unlock-all", "--crypttab", &strict_str]), &paths, Some(0));
        assert_eq!(code, 1);
        assert_eq!(errs.len(), 3, "errs={errs:?}");
        assert!(!paths.mapper_dir.join("skip_noauto").exists());

        // (b) succeeds when failing entries carry `nofail`, while unlocking valid entries.
        let nofail_ct = base.join("crypttab.nofail");
        fs::write(
            &nofail_ct,
            format!(
                "\
skip_noauto {dev_str} {key_str} luks,noauto
tolerate_none {dev_str} none luks,nofail
tolerate_wrong {dev_str} {wrong_key_str} luks,nofail
tolerate_missing {dev_str} /nonexistent/keyfile luks,nofail
okvol {dev_str} {key_str} luks,readonly
"
            ),
        )
        .unwrap();
        let nofail_str = nofail_ct.to_string_lossy().into_owned();
        let (out, errs, code) =
            run_with_paths(&s(&["unlock-all", "--crypttab", &nofail_str]), &paths, Some(0));
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(errs.is_empty());
        assert!(out.contains("okvol"));
        assert!(!paths.mapper_dir.join("skip_noauto").exists());
        assert_eq!(
            fs::read(paths.mapper_dir.join("okvol")).unwrap(),
            b"initial-ro-plaintext"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
