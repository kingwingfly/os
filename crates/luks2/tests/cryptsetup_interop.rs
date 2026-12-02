//! Bidirectional interoperability tests against host Linux `/usr/bin/cryptsetup` (LUKS2).
//!
//! Verifies both directions:
//! 1. Images formatted by host `cryptsetup luksFormat --type luks2` (`argon2id`, `argon2i`, and
//!    `pbkdf2`; 512-bit and 256-bit `aes-xts-plain64`; 512 B and 4096 B sectors; compact 1 MiB and
//!    standard 16 MiB headers; deterministic `--volume-key-file`) are inspected, unlocked to the
//!    EXACT volume key, and sector-decrypted by `os-luks2`.
//! 2. Images formatted by `os-luks2::format_to_writer` (`argon2id` and `pbkdf2`; compact 1 MiB and
//!    standard 16 MiB headers; 512-bit and 256-bit keys; 512 B and 4096 B sectors) pass host
//!    `cryptsetup isLuks`, `cryptsetup luksDump --dump-json-metadata`, and
//!    `cryptsetup open --test-passphrase` (and reject wrong passphrases, and recover when the
//!    primary header is corrupted).

use os_luks2::header::{COMPACT_DATA_OFFSET, STANDARD_DATA_OFFSET};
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
fn host_cryptsetup_pbkdf2_256bit_4k_standard_16mib_opened_by_os_luks2() {
    let img = TempPath::new("host-pbkdf2-16m", "img");
    let vk_file = TempPath::new("host-pbkdf2-vk", "bin");
    create_zero_image(img.path(), 18 * 1024 * 1024);

    let expected_vk: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(17).wrapping_add(9)).collect();
    fs::write(vk_file.path(), &expected_vk).unwrap();

    let passphrase = b"pbkdf2-256-4k-pass";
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
    assert_cmd_ok(&out, "host cryptsetup luksFormat pbkdf2 256-bit 4k");

    let mut f = File::open(img.path()).unwrap();
    assert!(is_luks2(&mut f).unwrap());

    let info = inspect_from_reader(&mut f).unwrap();
    assert_eq!(info.data_offset, STANDARD_DATA_OFFSET);
    assert_eq!(info.sector_size, 4096);
    assert_eq!(info.key_bits, 256);
    assert_eq!(info.kdf, "pbkdf2");

    // Keyslot area must decrypt using 512-byte sectors even though data segment uses 4096-byte sectors.
    let unlocked = open_from_reader(&mut f, passphrase, &KdfLimits::default()).unwrap();
    assert_eq!(unlocked.volume_key.as_bytes(), expected_vk.as_slice());

    let cipher = unlocked.cipher().unwrap();
    assert_eq!(cipher.key_bits(), 256);
    let mut sector_4k = [0x91_u8; 4096];
    cipher
        .encrypt_sector(12, unlocked.info.iv_tweak, &mut sector_4k)
        .unwrap();
    assert_ne!(sector_4k, [0x91_u8; 4096]);
    cipher
        .decrypt_sector(12, unlocked.info.iv_tweak, &mut sector_4k)
        .unwrap();
    assert_eq!(sector_4k, [0x91_u8; 4096]);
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
fn os_luks2_pbkdf2_standard_16mib_256bit_4k_verified_by_host_cryptsetup() {
    let img = TempPath::new("os-pbkdf2-16m", "img");
    create_zero_image(img.path(), 18 * 1024 * 1024);

    let passphrase = b"os-luks2-pbkdf2-16mib-pass";
    let opts = FormatOptions {
        label: "os-std-16m".into(),
        key_bits: 256,
        sector_size: 4096,
        kdf: KdfParams::Pbkdf2 {
            hash: "sha256".into(),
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
    assert_eq!(formatted.info.key_bits, 256);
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
    assert_eq!(dumped["keyslots"]["0"]["key_size"], 32);
    assert_eq!(dumped["keyslots"]["0"]["area"]["size"], "131072");
    assert_eq!(dumped["keyslots"]["0"]["kdf"]["type"], "pbkdf2");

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
        "cryptsetup open --test-passphrase on standard 16 MiB 256-bit 4k image",
    );
}

#[test]
fn os_luks2_corrupt_primary_header_recovers_in_both_os_luks2_and_host_cryptsetup() {
    let img = TempPath::new("os-corrupt-primary", "img");
    create_zero_image(img.path(), 2 * 1024 * 1024);

    let passphrase = b"recovery-passphrase";
    let opts = FormatOptions {
        kdf: KdfParams::Pbkdf2 {
            hash: "sha256".into(),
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
