//! Bidirectional interoperability tests against host Linux `/usr/bin/cryptsetup` (LUKS2).
//!
//! Verifies both directions for hardened AES-256-XTS (`--key-size 512`) + SHA-512 (`--hash sha512`):
//! 1. Images formatted by host `cryptsetup luksFormat --type luks2 --hash sha512 --key-size 512`
//!    (`argon2id`, `argon2i`, and `pbkdf2`; 512-bit `aes-xts-plain64`; 512 B and 4096 B sectors;
//!    compact 1 MiB and standard 16 MiB headers; deterministic `--volume-key-file`) are inspected,
//!    unlocked to the EXACT volume key, and sector-decrypted by `os-luks2`.
//! 2. Images formatted by `os-luks2::format_to_writer` (`argon2id` and `pbkdf2`; compact 1 MiB and
//!    standard 16 MiB headers; 512-bit keys; 512 B and 4096 B sectors) pass host
//!    `cryptsetup isLuks`, `cryptsetup luksDump --dump-json-metadata`, and
//!    `cryptsetup open --test-passphrase` (and reject wrong passphrases, and recover when the
//!    primary header is corrupted).
//! 3. Weak/legacy host containers (`--key-size 256` AES-128-XTS or `--hash sha256` AF/PBKDF2) are
//!    strictly rejected with `Luks2Error::Unsupported`.

use os_luks2::cipher::{XtsCipher, plain64_iv_sector};
use os_luks2::header::{COMPACT_DATA_OFFSET, KeyslotPriority, STANDARD_DATA_OFFSET};
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{
    FormatOptions, Luks2Error, format_to_writer, inspect_from_reader, is_luks2, open_from_reader,
};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(tag: &str, ext: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "os-luks2-interop-{}-{tag}-{seq}.{ext}",
            std::process::id()
        ));
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn cryptsetup_bin() -> &'static str {
    if Path::new("/usr/bin/cryptsetup").exists() {
        "/usr/bin/cryptsetup"
    } else {
        "cryptsetup"
    }
}

fn create_zero_image(path: &Path, size: u64) {
    let f = File::create(path).expect("create image file");
    f.set_len(size).expect("set image file length");
}

fn run_cryptsetup(args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(cryptsetup_bin());
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .expect("spawn host cryptsetup binary (required for LUKS2 interop tests)");
    if let Some(bytes) = stdin_bytes {
        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(bytes)
            .expect("write passphrase to cryptsetup stdin");
    }
    child.wait_with_output().expect("wait for cryptsetup")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Independently encrypt a single XTS sector using host OpenSSL `libcrypto` (`EVP_aes_128_xts` /
/// `EVP_aes_256_xts`) with the exact Linux `dm-crypt` `plain64` 16-byte little-endian tweak
/// (`u128::from(plain64_iv).to_le_bytes()`).
fn openssl_xts_encrypt_sector(key: &[u8], plain64_iv: u64, plaintext: &[u8]) -> Vec<u8> {
    let fn_name = match key.len() {
        32 => "EVP_aes_128_xts",
        64 => "EVP_aes_256_xts",
        other => panic!("unexpected XTS key length {other}"),
    };
    let iv_le = u128::from(plain64_iv).to_le_bytes();
    let script = r#"
import ctypes, ctypes.util, sys
fn_name, key_hex, iv_hex = sys.argv[1], sys.argv[2], sys.argv[3]
key = bytes.fromhex(key_hex)
iv = bytes.fromhex(iv_hex)
pt = sys.stdin.buffer.read()
lib = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
cipher_fn = getattr(lib, fn_name)
cipher_fn.restype = ctypes.c_void_p
lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
ctx = lib.EVP_CIPHER_CTX_new()
assert ctx, "EVP_CIPHER_CTX_new failed"
out = ctypes.create_string_buffer(len(pt) + 32)
n1, n2 = ctypes.c_int(0), ctypes.c_int(0)
try:
    assert lib.EVP_EncryptInit_ex(ctx, cipher_fn(), None, key, iv) == 1
    assert lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(n1), pt, len(pt)) == 1
    assert lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(out, n1.value), ctypes.byref(n2)) == 1
finally:
    lib.EVP_CIPHER_CTX_free(ctx)
sys.stdout.buffer.write(out.raw[:n1.value + n2.value])
"#;
    let mut child = Command::new("python3")
        .args(["-c", script, fn_name, &hex_encode(key), &hex_encode(&iv_le)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 with OpenSSL libcrypto (required for independent XTS ciphertext interop)");
    child
        .stdin
        .as_mut()
        .expect("stdin pipe")
        .write_all(plaintext)
        .expect("write plaintext to openssl helper");
    let out = child.wait_with_output().expect("wait for openssl helper");
    assert_cmd_ok(&out, "host OpenSSL libcrypto EVP AES-XTS encrypt");
    assert_eq!(out.stdout.len(), plaintext.len());
    out.stdout
}

fn assert_cmd_ok(out: &Output, ctx: &str) {
    assert!(
        out.status.success(),
        "{ctx} failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn host_cryptsetup_argon2id_512bit_compact_opened_by_os_luks2() {
    let img = TempPath::new("host-argon2id-compact", "img");
    let vk_file = TempPath::new("host-argon2id-vk", "bin");
    create_zero_image(img.path(), 2 * 1024 * 1024);

    let expected_vk: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(11).wrapping_add(5)).collect();
    fs::write(vk_file.path(), &expected_vk).unwrap();

    let passphrase = b"argon2id-interop-passphrase!";
    let out = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha512",
            "--sector-size",
            "512",
            "--pbkdf",
            "argon2id",
            "--pbkdf-memory",
            "32768",
            "--pbkdf-force-iterations",
            "4",
            "--pbkdf-parallel",
            "1",
            "--luks2-keyslots-size",
            "992k",
            "--label",
            "host-argon",
            "--subsystem",
            "host-subsys",
            "--volume-key-file",
            vk_file.path().to_str().unwrap(),
            img.path().to_str().unwrap(),
            "-",
        ],
        Some(passphrase),
    );
    assert_cmd_ok(&out, "host cryptsetup luksFormat argon2id");

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(img.path())
        .unwrap();

    assert!(is_luks2(&mut f).unwrap());
    let info = inspect_from_reader(&mut f).unwrap();
    assert_eq!(info.label, "host-argon");
    assert_eq!(info.subsystem, "host-subsys");
    assert_eq!(info.data_offset, COMPACT_DATA_OFFSET);
    assert_eq!(info.sector_size, 512);
    assert_eq!(info.key_bits, 512);
    assert_eq!(info.cipher, "aes-xts-plain64");
    assert_eq!(info.kdf, "argon2id");
    assert!(info.primary_valid && info.secondary_valid);

    let unlocked = open_from_reader(&mut f, passphrase, &KdfLimits::default()).unwrap();
    assert_eq!(unlocked.volume_key.as_bytes(), expected_vk.as_slice());

    let err = open_from_reader(&mut f, b"wrong-passphrase", &KdfLimits::default()).unwrap_err();
    assert!(matches!(err, Luks2Error::WrongPassphrase));

    // Encrypt a data sector on disk and read + decrypt it back via the unlocked volume key.
    let cipher = unlocked.cipher().unwrap();
    let plain_sector = [0x6b_u8; 512];
    let mut disk_sector = plain_sector;
    cipher
        .encrypt_sector(3, unlocked.info.iv_tweak, &mut disk_sector)
        .unwrap();
    assert_ne!(disk_sector, plain_sector);

    let sector_byte_off = unlocked.info.data_offset + 3 * 512;
    f.seek(SeekFrom::Start(sector_byte_off)).unwrap();
    f.write_all(&disk_sector).unwrap();
    f.flush().unwrap();

    let mut read_back = [0u8; 512];
    f.seek(SeekFrom::Start(sector_byte_off)).unwrap();
    f.read_exact(&mut read_back).unwrap();
    assert_eq!(read_back, disk_sector);
    cipher
        .decrypt_sector(3, unlocked.info.iv_tweak, &mut read_back)
        .unwrap();
    assert_eq!(read_back, plain_sector);
}

#[test]
fn host_cryptsetup_pbkdf2_512bit_4k_standard_16mib_opened_by_os_luks2() {
    let img = TempPath::new("host-pbkdf2-16m", "img");
    let vk_file = TempPath::new("host-pbkdf2-vk", "bin");
    create_zero_image(img.path(), 18 * 1024 * 1024);

    let expected_vk: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(17).wrapping_add(9)).collect();
    fs::write(vk_file.path(), &expected_vk).unwrap();

    let passphrase = b"pbkdf2-512-4k-pass";
    let out = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha512",
            "--sector-size",
            "4096",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--volume-key-file",
            vk_file.path().to_str().unwrap(),
            img.path().to_str().unwrap(),
            "-",
        ],
        Some(passphrase),
    );
    assert_cmd_ok(&out, "host cryptsetup luksFormat pbkdf2 512-bit 4k");

    let mut f = File::open(img.path()).unwrap();
    assert!(is_luks2(&mut f).unwrap());

    let info = inspect_from_reader(&mut f).unwrap();
    assert_eq!(info.data_offset, STANDARD_DATA_OFFSET);
    assert_eq!(info.sector_size, 4096);
    assert_eq!(info.key_bits, 512);
    assert_eq!(info.kdf, "pbkdf2");

    // Keyslot area must decrypt using 512-byte sectors even though data segment uses 4096-byte sectors.
    let unlocked = open_from_reader(&mut f, passphrase, &KdfLimits::default()).unwrap();
    assert_eq!(unlocked.volume_key.as_bytes(), expected_vk.as_slice());

    let cipher = unlocked.cipher().unwrap();
    assert_eq!(cipher.key_bits(), 512);

    // Real multi-sector 4 KiB ciphertext verification against independent host OpenSSL
    // AES-256-XTS using Linux `dm-crypt` plain64 512-byte IV units:
    // byte offsets 0, 4096, 8192, 49152 -> plain64 IVs 0, 8, 16, 96 (NOT 0, 1, 2, 12!).
    let multi_plain: Vec<u8> = (0..3 * 4096)
        .map(|i| ((i * 29 + 7) & 0xff) as u8)
        .collect();
    let mut multi_ct = multi_plain.clone();
    let start_iv = plain64_iv_sector(0, 4096).unwrap();
    cipher
        .encrypt_area(start_iv, unlocked.info.iv_tweak, 4096, &mut multi_ct)
        .unwrap();
    for (idx, expected_iv) in [0u64, 8, 16].into_iter().enumerate() {
        let pt_slice = &multi_plain[idx * 4096..(idx + 1) * 4096];
        let openssl_ct = openssl_xts_encrypt_sector(
            &expected_vk,
            unlocked.info.iv_tweak + expected_iv,
            pt_slice,
        );
        assert_eq!(
            &multi_ct[idx * 4096..(idx + 1) * 4096],
            openssl_ct.as_slice(),
            "4 KiB sector {idx} (plain64 IV {expected_iv}) must match independent OpenSSL ciphertext"
        );
    }
    cipher
        .decrypt_area(start_iv, unlocked.info.iv_tweak, 4096, &mut multi_ct)
        .unwrap();
    assert_eq!(multi_ct, multi_plain);

    // Nonzero offset (byte offset 49152 = 4 KiB sector 12 -> plain64 IV 96) and nonzero iv_tweak.
    let sector12_plain: Vec<u8> = (0..4096).map(|i| ((i * 13 + 0x91) & 0xff) as u8).collect();
    let iv12 = plain64_iv_sector(12 * 4096, 4096).unwrap();
    assert_eq!(iv12, 96);
    let mut sector12_ct = sector12_plain.clone();
    cipher
        .encrypt_area(iv12, 7, 4096, &mut sector12_ct)
        .unwrap();
    let expected_s12 = openssl_xts_encrypt_sector(&expected_vk, 96 + 7, &sector12_plain);
    assert_eq!(sector12_ct, expected_s12);
    cipher
        .decrypt_area(iv12, 7, 4096, &mut sector12_ct)
        .unwrap();
    assert_eq!(sector12_ct, sector12_plain);
}

#[test]
fn host_cryptsetup_argon2i_opened_by_os_luks2() {
    let img = TempPath::new("host-argon2i", "img");
    let vk_file = TempPath::new("host-argon2i-vk", "bin");
    create_zero_image(img.path(), 2 * 1024 * 1024);

    let expected_vk: Vec<u8> = (0u8..64).map(|i| 0xff - i).collect();
    fs::write(vk_file.path(), &expected_vk).unwrap();

    let passphrase = b"argon2i-legacy-pass";
    let out = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha512",
            "--pbkdf",
            "argon2i",
            "--pbkdf-memory",
            "16384",
            "--pbkdf-force-iterations",
            "4",
            "--pbkdf-parallel",
            "1",
            "--luks2-keyslots-size",
            "992k",
            "--volume-key-file",
            vk_file.path().to_str().unwrap(),
            img.path().to_str().unwrap(),
            "-",
        ],
        Some(passphrase),
    );
    assert_cmd_ok(&out, "host cryptsetup luksFormat argon2i");

    let mut f = File::open(img.path()).unwrap();
    let unlocked = open_from_reader(&mut f, passphrase, &KdfLimits::default()).unwrap();
    assert_eq!(unlocked.info.kdf, "argon2i");
    assert_eq!(unlocked.volume_key.as_bytes(), expected_vk.as_slice());
}

#[test]
fn os_luks2_argon2id_compact_1mib_verified_by_host_cryptsetup() {
    let img = TempPath::new("os-argon2id-compact", "img");
    create_zero_image(img.path(), 2 * 1024 * 1024);

    let passphrase = b"os-luks2-argon2id-secret";
    let opts = FormatOptions {
        label: "os-argon-lbl".into(),
        subsystem: "os-crypt".into(),
        kdf: KdfParams::default_argon2id(), // 32 MiB, 4 iter, 1 thread
        device_size: Some(2 * 1024 * 1024),
        ..Default::default()
    };

    let formatted = {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(img.path())
            .unwrap();
        format_to_writer(&mut f, passphrase, &opts).unwrap()
    };
    assert_eq!(formatted.info.data_offset, COMPACT_DATA_OFFSET);

    // 1. cryptsetup isLuks
    let out = run_cryptsetup(&["isLuks", img.path().to_str().unwrap()], None);
    assert_cmd_ok(&out, "cryptsetup isLuks on os-luks2 argon2id compact");

    // 2. cryptsetup luksDump --dump-json-metadata
    let out = run_cryptsetup(
        &[
            "luksDump",
            "--dump-json-metadata",
            img.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&out, "cryptsetup luksDump --dump-json-metadata");
    let dumped: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from cryptsetup luksDump");
    assert_eq!(dumped["config"]["json_size"], "12288");
    assert_eq!(dumped["config"]["keyslots_size"], "1015808");
    assert_eq!(dumped["segments"]["0"]["offset"], "1048576");
    assert_eq!(dumped["segments"]["0"]["sector_size"], 512);
    assert_eq!(dumped["keyslots"]["0"]["kdf"]["type"], "argon2id");
    assert_eq!(dumped["keyslots"]["0"]["kdf"]["memory"], 32768);
    assert_eq!(dumped["keyslots"]["0"]["kdf"]["time"], 4);
    assert_eq!(dumped["keyslots"]["0"]["kdf"]["cpus"], 1);
    assert_eq!(dumped["keyslots"]["0"]["key_size"], 64);
    assert_eq!(dumped["keyslots"]["0"]["area"]["key_size"], 64);
    assert_eq!(dumped["keyslots"]["0"]["af"]["hash"], "sha512");
    assert_eq!(dumped["digests"]["0"]["hash"], "sha512");

    // 3. cryptsetup luksDump human-readable header metadata check
    let out = run_cryptsetup(&["luksDump", img.path().to_str().unwrap()], None);
    assert_cmd_ok(&out, "cryptsetup luksDump");
    let dump_txt = String::from_utf8_lossy(&out.stdout);
    assert!(dump_txt.contains(&formatted.info.uuid));
    assert!(dump_txt.contains("os-argon-lbl"));
    assert!(dump_txt.contains("os-crypt"));

    // 4. cryptsetup open --test-passphrase (right and wrong passphrase)
    let out = run_cryptsetup(
        &[
            "open",
            "--test-passphrase",
            "--key-file",
            "-",
            img.path().to_str().unwrap(),
        ],
        Some(passphrase),
    );
    assert_cmd_ok(&out, "cryptsetup open --test-passphrase (right passphrase)");

    let bad = run_cryptsetup(
        &[
            "open",
            "--test-passphrase",
            "--key-file",
            "-",
            img.path().to_str().unwrap(),
        ],
        Some(b"definitely-wrong-passphrase"),
    );
    assert!(
        !bad.status.success(),
        "cryptsetup open --test-passphrase must reject wrong passphrase"
    );
}

#[test]
fn os_luks2_pbkdf2_standard_16mib_512bit_4k_verified_by_host_cryptsetup() {
    let img = TempPath::new("os-pbkdf2-16m", "img");
    create_zero_image(img.path(), 18 * 1024 * 1024);

    let passphrase = b"os-luks2-pbkdf2-16mib-pass";
    let opts = FormatOptions {
        label: "os-std-16m".into(),
        key_bits: 512,
        sector_size: 4096,
        kdf: KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1000,
        },
        // Explicit None device_size selects standard Linux 16 MiB data offset.
        device_size: None,
        ..Default::default()
    };

    let formatted = {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(img.path())
            .unwrap();
        format_to_writer(&mut f, passphrase, &opts).unwrap()
    };
    assert_eq!(formatted.info.data_offset, STANDARD_DATA_OFFSET);
    assert_eq!(formatted.info.key_bits, 512);
    assert_eq!(formatted.info.sector_size, 4096);

    let out = run_cryptsetup(&["isLuks", img.path().to_str().unwrap()], None);
    assert_cmd_ok(&out, "cryptsetup isLuks on standard 16 MiB os-luks2 image");

    let out = run_cryptsetup(
        &[
            "luksDump",
            "--dump-json-metadata",
            img.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&out, "cryptsetup luksDump --dump-json-metadata (16 MiB)");
    let dumped: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dumped["config"]["json_size"], "12288");
    assert_eq!(dumped["config"]["keyslots_size"], "16744448");
    assert_eq!(dumped["segments"]["0"]["offset"], "16777216");
    assert_eq!(dumped["segments"]["0"]["sector_size"], 4096);
    assert_eq!(dumped["keyslots"]["0"]["key_size"], 64);
    assert_eq!(dumped["keyslots"]["0"]["area"]["key_size"], 64);
    assert_eq!(dumped["keyslots"]["0"]["area"]["size"], "258048");
    assert_eq!(dumped["keyslots"]["0"]["af"]["hash"], "sha512");
    assert_eq!(dumped["keyslots"]["0"]["kdf"]["type"], "pbkdf2");
    assert_eq!(dumped["keyslots"]["0"]["kdf"]["hash"], "sha512");
    assert_eq!(dumped["digests"]["0"]["hash"], "sha512");

    let out = run_cryptsetup(
        &[
            "open",
            "--test-passphrase",
            "--key-file",
            "-",
            img.path().to_str().unwrap(),
        ],
        Some(passphrase),
    );
    assert_cmd_ok(
        &out,
        "cryptsetup open --test-passphrase on standard 16 MiB 512-bit 4k image",
    );
}

#[test]
fn os_luks2_corrupt_primary_header_recovers_in_both_os_luks2_and_host_cryptsetup() {
    let img = TempPath::new("os-corrupt-primary", "img");
    create_zero_image(img.path(), 2 * 1024 * 1024);

    let passphrase = b"recovery-passphrase";
    let opts = FormatOptions {
        kdf: KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1000,
        },
        device_size: Some(2 * 1024 * 1024),
        ..Default::default()
    };

    let formatted = {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(img.path())
            .unwrap();
        format_to_writer(&mut f, passphrase, &opts).unwrap()
    };

    // Corrupt the primary binary header magic & checksum area while keeping secondary intact.
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(img.path())
            .unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&[0xde; 32]).unwrap();
        f.flush().unwrap();
    }

    // os-luks2 recovers cleanly from the secondary SKUL\xba\xbe header.
    {
        let mut f = File::open(img.path()).unwrap();
        let unlocked = open_from_reader(&mut f, passphrase, &KdfLimits::default()).unwrap();
        assert!(!unlocked.info.primary_valid);
        assert!(unlocked.info.secondary_valid);
        assert!(unlocked.info.recovered_from_secondary);
        assert_eq!(unlocked.volume_key.as_bytes(), formatted.volume_key.as_bytes());
    }

    // Host cryptsetup also recovers from the secondary header and verifies the passphrase!
    let out = run_cryptsetup(
        &[
            "open",
            "--test-passphrase",
            "--key-file",
            "-",
            img.path().to_str().unwrap(),
        ],
        Some(passphrase),
    );
    assert_cmd_ok(
        &out,
        "cryptsetup open --test-passphrase after corrupting primary header",
    );
}

#[test]
fn host_cryptsetup_explicit_keyslot_priorities_and_aes256_4k_openssl_parity() {
    let img = TempPath::new("host-priority", "img");
    let vk_file = TempPath::new("host-priority-vk", "bin");
    let kf0 = TempPath::new("host-priority-k0", "key");
    let kf1 = TempPath::new("host-priority-k1", "key");
    create_zero_image(img.path(), 2 * 1024 * 1024);

    let expected_vk: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(23).wrapping_add(1)).collect();
    fs::write(vk_file.path(), &expected_vk).unwrap();
    fs::write(kf0.path(), b"slot0-ignored-pass").unwrap();
    fs::write(kf1.path(), b"slot1-preferred-pass").unwrap();

    // Format with slot 0, add slot 1, then set slot 0 = ignore (0) and slot 1 = prefer (2).
    let out = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha512",
            "--sector-size",
            "4096",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--luks2-keyslots-size",
            "992k",
            "--volume-key-file",
            vk_file.path().to_str().unwrap(),
            img.path().to_str().unwrap(),
            kf0.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&out, "host cryptsetup luksFormat priority test");

    let out = run_cryptsetup(
        &[
            "luksAddKey",
            "--batch-mode",
            "--hash",
            "sha512",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--key-file",
            kf0.path().to_str().unwrap(),
            img.path().to_str().unwrap(),
            kf1.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&out, "host cryptsetup luksAddKey slot 1");

    let out = run_cryptsetup(
        &[
            "config",
            "--key-slot",
            "0",
            "--priority",
            "ignore",
            img.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&out, "host cryptsetup config --priority ignore slot 0");

    let out = run_cryptsetup(
        &[
            "config",
            "--key-slot",
            "1",
            "--priority",
            "prefer",
            img.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&out, "host cryptsetup config --priority prefer slot 1");

    // Verify host JSON actually emitted wire integer priorities 0 and 2 and os-luks2 parses them.
    let dump = run_cryptsetup(
        &[
            "luksDump",
            "--dump-json-metadata",
            img.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&dump, "host cryptsetup luksDump --dump-json-metadata");
    let dumped: serde_json::Value = serde_json::from_slice(&dump.stdout).unwrap();
    assert_eq!(dumped["keyslots"]["0"]["priority"], 0);
    assert_eq!(dumped["keyslots"]["1"]["priority"], 2);

    let mut f = File::open(img.path()).unwrap();
    let info = inspect_from_reader(&mut f).unwrap();
    assert_eq!(
        info.metadata.keyslots["0"].priority,
        Some(KeyslotPriority::Ignore)
    );
    assert_eq!(
        info.metadata.keyslots["1"].priority,
        Some(KeyslotPriority::Prefer)
    );

    // Slot 0 is marked `ignore` (0), so its passphrase is skipped by normal unlock; slot 1 unlocks!
    assert!(matches!(
        open_from_reader(&mut f, b"slot0-ignored-pass", &KdfLimits::default()),
        Err(Luks2Error::WrongPassphrase)
    ));
    let unlocked = open_from_reader(&mut f, b"slot1-preferred-pass", &KdfLimits::default()).unwrap();
    assert_eq!(unlocked.keyslot_id, "1");
    assert_eq!(unlocked.volume_key.as_bytes(), expected_vk.as_slice());

    // Also verify AES-256-XTS (512-bit key) 4 KiB multi-sector ciphertext at nonzero offsets against OpenSSL.
    let cipher = XtsCipher::new("aes-xts-plain64", unlocked.volume_key.as_bytes()).unwrap();
    let plain: Vec<u8> = (0..2 * 4096).map(|i| ((i * 37 + 19) & 0xff) as u8).collect();
    let mut ct = plain.clone();
    let start_iv = plain64_iv_sector(4096, 4096).unwrap();
    assert_eq!(start_iv, 8);
    cipher.encrypt_area(start_iv, 5, 4096, &mut ct).unwrap();
    assert_eq!(
        &ct[..4096],
        openssl_xts_encrypt_sector(&expected_vk, 8 + 5, &plain[..4096]).as_slice()
    );
    assert_eq!(
        &ct[4096..],
        openssl_xts_encrypt_sector(&expected_vk, 16 + 5, &plain[4096..]).as_slice()
    );
    cipher.decrypt_area(start_iv, 5, 4096, &mut ct).unwrap();
    assert_eq!(ct, plain);
}

#[test]
fn host_cryptsetup_bidirectional_4k_multi_sector_ciphertext_parity() {
    // 1. Host Linux `cryptsetup reencrypt --encrypt` encrypts 16 x 4 KiB sectors (64 KiB) ->
    //    `os-luks2` unlocks and decrypts ALL 16 sectors byte-for-byte identically!
    let img1 = TempPath::new("host-reenc-4k-enc", "img");
    let kf = TempPath::new("host-reenc-4k", "key");
    let plain: Vec<u8> = (0..16 * 4096)
        .map(|i| ((i * 53 + (i >> 12) * 17 + 3) & 0xff) as u8)
        .collect();
    fs::write(kf.path(), b"reencrypt-4k-bidirectional-secret").unwrap();
    {
        let mut f = File::create(img1.path()).unwrap();
        f.write_all(&plain).unwrap();
        f.set_len(2 * 1024 * 1024).unwrap();
    }

    let out = run_cryptsetup(
        &[
            "reencrypt",
            "--encrypt",
            "--type",
            "luks2",
            "--batch-mode",
            "--disable-locks",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha512",
            "--sector-size",
            "4096",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--luks2-keyslots-size",
            "992k",
            "--reduce-device-size",
            "1M",
            "--key-file",
            kf.path().to_str().unwrap(),
            img1.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&out, "host cryptsetup reencrypt --encrypt 4 KiB");

    {
        let mut f = File::open(img1.path()).unwrap();
        let unlocked =
            open_from_reader(&mut f, b"reencrypt-4k-bidirectional-secret", &KdfLimits::default())
                .unwrap();
        assert_eq!(unlocked.info.sector_size, 4096);
        assert_eq!(unlocked.info.key_bits, 512);

        let mut ct = vec![0u8; plain.len()];
        f.seek(SeekFrom::Start(unlocked.info.data_offset)).unwrap();
        f.read_exact(&mut ct).unwrap();
        assert_ne!(ct, plain);

        let cipher = unlocked.cipher().unwrap();
        let mut dec = ct.clone();
        cipher
            .decrypt_area(
                plain64_iv_sector(0, 4096).unwrap(),
                unlocked.info.iv_tweak,
                4096,
                &mut dec,
            )
            .unwrap();
        assert_eq!(
            dec, plain,
            "os-luks2 4 KiB multi-sector decryption must match host Linux cryptsetup byte-for-byte"
        );

        // Also verify decrypting a non-zero 4 KiB sector slice (sectors 3..11 = byte offset 12288)
        // matches plaintext directly!
        let mut sub = ct[3 * 4096..11 * 4096].to_vec();
        cipher
            .decrypt_area(
                plain64_iv_sector(3 * 4096, 4096).unwrap(),
                unlocked.info.iv_tweak,
                4096,
                &mut sub,
            )
            .unwrap();
        assert_eq!(sub, &plain[3 * 4096..11 * 4096]);
    }

    // 2. Reverse direction: `os-luks2` formats & encrypts 16 x 4 KiB sectors (AES-256-XTS, 512-bit
    //    key) -> host Linux `cryptsetup reencrypt --decrypt` recovers the EXACT 64 KiB plaintext!
    let img2 = TempPath::new("os-reenc-4k-dec", "img");
    let detached_hdr = TempPath::new("os-reenc-4k-hdr", "img");
    let data_bin = TempPath::new("os-reenc-4k-data", "bin");
    let vk2_file = TempPath::new("os-reenc-4k-vk", "bin");
    create_zero_image(img2.path(), 2 * 1024 * 1024);
    let opts = FormatOptions {
        label: "rev-4k-interop".into(),
        key_bits: 512,
        sector_size: 4096,
        kdf: KdfParams::Pbkdf2 {
            hash: "sha512".into(),
            iterations: 1000,
        },
        device_size: Some(2 * 1024 * 1024),
        ..Default::default()
    };
    let formatted = {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(img2.path())
            .unwrap();
        let formatted = format_to_writer(&mut f, b"reencrypt-4k-bidirectional-secret", &opts).unwrap();
        let cipher = formatted.cipher().unwrap();
        let mut ct = plain.clone();
        cipher
            .encrypt_area(
                plain64_iv_sector(0, 4096).unwrap(),
                formatted.info.iv_tweak,
                4096,
                &mut ct,
            )
            .unwrap();
        f.seek(SeekFrom::Start(formatted.info.data_offset)).unwrap();
        f.write_all(&ct).unwrap();
        f.flush().unwrap();
        fs::write(data_bin.path(), &ct).unwrap();
        fs::write(vk2_file.path(), formatted.volume_key.as_bytes()).unwrap();
        formatted
    };

    // Host cryptsetup verifies our `os-luks2` header directly, and `reencrypt --decrypt`
    // (which requires a detached header with data offset 0) decrypts `os-luks2`'s exact 4 KiB
    // ciphertext sectors in `data_bin` using the exact same volume key!
    let test_pass = run_cryptsetup(
        &[
            "open",
            "--test-passphrase",
            "--key-file",
            kf.path().to_str().unwrap(),
            img2.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&test_pass, "host cryptsetup open --test-passphrase on os-luks2 4 KiB");

    create_zero_image(detached_hdr.path(), 2 * 1024 * 1024);
    let fmt_hdr = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha512",
            "--sector-size",
            "4096",
            "--offset",
            "0",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--luks2-keyslots-size",
            "992k",
            "--volume-key-file",
            vk2_file.path().to_str().unwrap(),
            "--header",
            detached_hdr.path().to_str().unwrap(),
            data_bin.path().to_str().unwrap(),
            kf.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&fmt_hdr, "host cryptsetup detached header for decrypt parity");
    assert_eq!(formatted.info.sector_size, 4096);

    let dec_out = run_cryptsetup(
        &[
            "reencrypt",
            "--decrypt",
            "--force-offline-reencrypt",
            "--batch-mode",
            "--disable-locks",
            "--header",
            detached_hdr.path().to_str().unwrap(),
            "--key-file",
            kf.path().to_str().unwrap(),
            data_bin.path().to_str().unwrap(),
        ],
        None,
    );
    assert_cmd_ok(&dec_out, "host cryptsetup reencrypt --decrypt 4 KiB");

    let decrypted_on_disk = fs::read(data_bin.path()).unwrap();
    assert_eq!(
        decrypted_on_disk, plain,
        "host Linux cryptsetup 4 KiB multi-sector decryption must match os-luks2 plaintext byte-for-byte"
    );
}

#[test]
fn rejects_host_cryptsetup_aes128_256bit_and_sha256_af_pbkdf2_headers() {
    let passphrase = b"reject-weak-luks2-pass";

    // 1. Host AES-128-XTS (--key-size 256, even with --hash sha512) MUST be rejected.
    let img_aes128 = TempPath::new("host-reject-aes128", "img");
    create_zero_image(img_aes128.path(), 2 * 1024 * 1024);
    let out = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "256",
            "--hash",
            "sha512",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--luks2-keyslots-size",
            "992k",
            img_aes128.path().to_str().unwrap(),
            "-",
        ],
        Some(passphrase),
    );
    assert_cmd_ok(&out, "host cryptsetup luksFormat AES-128-XTS negative fixture");

    let mut f = File::open(img_aes128.path()).unwrap();
    assert!(matches!(is_luks2(&mut f), Err(Luks2Error::Unsupported(_))));
    assert!(matches!(
        inspect_from_reader(&mut f),
        Err(Luks2Error::Unsupported(_))
    ));
    assert!(matches!(
        open_from_reader(&mut f, passphrase, &KdfLimits::default()),
        Err(Luks2Error::Unsupported(_))
    ));

    // 2. Host SHA-256 AF + digest with Argon2id (--key-size 512 --hash sha256) MUST be rejected.
    let img_sha256_argon = TempPath::new("host-reject-sha256-argon", "img");
    create_zero_image(img_sha256_argon.path(), 2 * 1024 * 1024);
    let out = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha256",
            "--pbkdf",
            "argon2id",
            "--pbkdf-memory",
            "16384",
            "--pbkdf-force-iterations",
            "4",
            "--pbkdf-parallel",
            "1",
            "--luks2-keyslots-size",
            "992k",
            img_sha256_argon.path().to_str().unwrap(),
            "-",
        ],
        Some(passphrase),
    );
    assert_cmd_ok(
        &out,
        "host cryptsetup luksFormat SHA-256 Argon2id negative fixture",
    );

    let mut f = File::open(img_sha256_argon.path()).unwrap();
    assert!(matches!(is_luks2(&mut f), Err(Luks2Error::Unsupported(_))));
    assert!(matches!(
        inspect_from_reader(&mut f),
        Err(Luks2Error::Unsupported(_))
    ));
    assert!(matches!(
        open_from_reader(&mut f, passphrase, &KdfLimits::default()),
        Err(Luks2Error::Unsupported(_))
    ));

    // 3. Host SHA-256 PBKDF2 + AF + digest (--key-size 512 --hash sha256 --pbkdf pbkdf2) MUST be rejected.
    let img_sha256_pbkdf2 = TempPath::new("host-reject-sha256-pbkdf2", "img");
    create_zero_image(img_sha256_pbkdf2.path(), 2 * 1024 * 1024);
    let out = run_cryptsetup(
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--cipher",
            "aes-xts-plain64",
            "--key-size",
            "512",
            "--hash",
            "sha256",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--luks2-keyslots-size",
            "992k",
            img_sha256_pbkdf2.path().to_str().unwrap(),
            "-",
        ],
        Some(passphrase),
    );
    assert_cmd_ok(
        &out,
        "host cryptsetup luksFormat SHA-256 PBKDF2 negative fixture",
    );

    let mut f = File::open(img_sha256_pbkdf2.path()).unwrap();
    assert!(matches!(is_luks2(&mut f), Err(Luks2Error::Unsupported(_))));
    assert!(matches!(
        inspect_from_reader(&mut f),
        Err(Luks2Error::Unsupported(_))
    ));
    assert!(matches!(
        open_from_reader(&mut f, passphrase, &KdfLimits::default()),
        Err(Luks2Error::Unsupported(_))
    ));
}
