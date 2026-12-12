//! Adversarial LUKS2 binary/JSON header corruption, interval-overlap property oracle,
//! truncated KDF/digest/backing EOF, PQC/TPM2 token lifecycle, KdfUnlockBudget, AF-splitter,
//! XtsCipher high-tweak, VolumeKey CT-eq, and PRNG header fuzz test suites for `os-luks2`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use os_luks2::af::{AfHash, af_merge, af_split_with_random};
use os_luks2::cipher::{CIPHER_AES_XTS_PLAIN64, KEYSLOT_SECTOR_SIZE, XtsCipher};
use os_luks2::header::{
    BinaryHeader, ChecksumAlg, DEFAULT_HDR_SIZE, DigestEntry, Keyslot, KeyslotArea, KeyslotKdf,
    KeyslotPriority, LUKS2_BIN_HDR_LEN, LUKS2_MAGIC_PRIMARY, LUKS2_MAGIC_SECONDARY, Luks2Config,
    Luks2Metadata, MAX_KEYSLOTS_AREA_SIZE, MAX_SINGLE_KEYSLOT_AREA_SIZE, Segment, SegmentSize,
    VALID_HDR_SIZES, aligned_keyslot_area_size, default_luks1_af, load_headers,
    load_headers_structural, validate_header_structure, validate_json_no_duplicate_keys,
    validate_token_value,
};
use os_luks2::kdf::{KdfLimits, KdfParams, KdfUnlockBudget, derive_key};
use os_luks2::{
    FormatOptions, Luks2Error, VolumeKey, add_passphrase_keyslot_with_limits,
    change_passphrase_with_limits, format_to_writer, inspect_from_reader,
    kill_keyslot_and_put_token, open_from_reader, read_tokens, remove_token, write_token,
};
use std::collections::BTreeMap;
use std::io::{Cursor, ErrorKind};

// ============================================================================
// Shared Zero-Dependency Deterministic SplitMix64 PRNG & Mutator
// ============================================================================

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn mutate_bytes(&mut self, seed_corpus: &[u8]) -> Vec<u8> {
        const INTERESTING_U32: [u32; 8] = [
            0,
            1,
            0x7f,
            0xff,
            0xffff,
            0x7fff_ffff,
            0xffff_fffe,
            u32::MAX,
        ];
        let mut buf = seed_corpus.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] ^= 1u8 << self.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] = self.next_u8();
                }
                2 if buf.len() >= 4 => {
                    let i = self.next_usize(buf.len() - 3);
                    let v = INTERESTING_U32[self.next_usize(INTERESTING_U32.len())];
                    let bytes = if self.next_usize(2) == 0 {
                        v.to_be_bytes()
                    } else {
                        v.to_le_bytes()
                    };
                    buf[i..i + 4].copy_from_slice(&bytes);
                }
                3 if !buf.is_empty() => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                4 => {
                    let extra = 1 + self.next_usize(32);
                    let start = buf.len();
                    buf.resize(start + extra, 0);
                    self.fill_bytes(&mut buf[start..]);
                }
                _ if buf.len() >= 2 => {
                    let a = self.next_usize(buf.len());
                    let b = self.next_usize(buf.len());
                    buf.swap(a, b);
                }
                _ => {}
            }
        }
        buf
    }
}

fn fast_pbkdf2() -> KdfParams {
    KdfParams::Pbkdf2 {
        hash: "sha512".to_string(),
        iterations: 1000,
    }
}

fn fast_argon2id() -> KdfParams {
    KdfParams::Argon2id {
        time: 1,
        memory_kib: 64,
        cpus: 1,
    }
}

fn format_fast_container(passphrase: &[u8], hdr_size: Option<u64>) -> Vec<u8> {
    let hs = hdr_size.unwrap_or(DEFAULT_HDR_SIZE);
    let keyslots_size = 512 * 1024;
    let data_offset = hs * 2 + keyslots_size;
    let total_size = (data_offset + 64 * 1024) as usize;
    let mut img = vec![0u8; total_size];
    let opts = FormatOptions {
        label: "adv-test".to_string(),
        subsystem: "os-luks2".to_string(),
        kdf: fast_pbkdf2(),
        digest_iterations: 1000,
        hdr_size: Some(hs),
        keyslots_size: Some(keyslots_size),
        data_offset: Some(data_offset),
        device_size: Some(total_size as u64),
        ..FormatOptions::default()
    };
    let mut cur = Cursor::new(&mut img[..]);
    format_to_writer(&mut cur, passphrase, &opts).expect("format fast LUKS2 container");
    img
}

/// Recompute the exact LUKS2 SHA-256/SHA-512 checksum over the binary header + JSON area at `offset`
/// so crafted structural/semantic corruptions pass checksum verification!
fn resign_header(buf: &mut [u8], offset: usize, hdr_size: usize) {
    let hdr = &mut buf[offset..offset + hdr_size];
    let alg_slice = &hdr[0x048..0x068];
    let nul = alg_slice.iter().position(|&b| b == 0).unwrap_or(alg_slice.len());
    let alg_name = std::str::from_utf8(&alg_slice[..nul]).unwrap_or("sha256");
    let alg = ChecksumAlg::parse(alg_name).unwrap_or(ChecksumAlg::Sha256);

    let mut bin_zeroed = [0u8; LUKS2_BIN_HDR_LEN];
    bin_zeroed.copy_from_slice(&hdr[..LUKS2_BIN_HDR_LEN]);
    bin_zeroed[0x1c0..0x200].fill(0);
    let csum = alg.compute(&bin_zeroed, &hdr[LUKS2_BIN_HDR_LEN..]);
    hdr[0x1c0..0x200].copy_from_slice(&csum);
}

fn replace_header_json_and_resign(buf: &mut [u8], offset: usize, hdr_size: usize, new_json: &[u8]) {
    let json_area = &mut buf[offset + LUKS2_BIN_HDR_LEN..offset + hdr_size];
    json_area.fill(0);
    json_area[..new_json.len()].copy_from_slice(new_json);
    resign_header(buf, offset, hdr_size);
}

fn replace_both_headers_json_and_resign(buf: &mut [u8], hdr_size: usize, new_json: &[u8]) {
    replace_header_json_and_resign(buf, 0, hdr_size, new_json);
    replace_header_json_and_resign(buf, hdr_size, hdr_size, new_json);
}

fn make_base_binary(hdr_size: u64) -> BinaryHeader {
    BinaryHeader {
        is_secondary: false,
        version: 2,
        hdr_size,
        seqid: 1,
        label: "test".to_string(),
        csum_alg: ChecksumAlg::Sha256,
        salt: [0x11; 64],
        uuid: "12345678-1234-4123-8123-123456789abc".to_string(),
        subsystem: String::new(),
        hdr_offset: 0,
        csum: [0; 64],
    }
}

fn make_valid_keyslot(offset: u64, size: u64) -> Keyslot {
    Keyslot {
        slot_type: "luks2".to_string(),
        key_size: 64,
        af: Some(default_luks1_af()),
        area: KeyslotArea {
            area_type: "raw".to_string(),
            offset,
            size,
            encryption: Some(CIPHER_AES_XTS_PLAIN64.to_string()),
            key_size: Some(64),
        },
        kdf: Some(KeyslotKdf::from_params(&fast_pbkdf2(), &[0x22; 32])),
        priority: Some(KeyslotPriority::Normal),
    }
}

fn make_valid_metadata(hdr_size: u64, keyslots_size: u64) -> Luks2Metadata {
    let area_size = aligned_keyslot_area_size(64, 4000).unwrap();
    let ks_start = hdr_size * 2;
    let ks_end = ks_start + keyslots_size;
    let mut keyslots = BTreeMap::new();
    keyslots.insert("0".to_string(), make_valid_keyslot(ks_start, area_size));

    let mut segments = BTreeMap::new();
    segments.insert(
        "0".to_string(),
        Segment {
            segment_type: "crypt".to_string(),
            offset: ks_end,
            size: SegmentSize::Dynamic,
            iv_tweak: 0,
            encryption: CIPHER_AES_XTS_PLAIN64.to_string(),
            sector_size: 512,
            integrity: None,
            flags: None,
        },
    );

    let mut digests = BTreeMap::new();
    digests.insert(
        "0".to_string(),
        DigestEntry {
            digest_type: "pbkdf2".to_string(),
            keyslots: vec!["0".to_string()],
            segments: vec!["0".to_string()],
            hash: "sha512".to_string(),
            iterations: 1000,
            salt: BASE64.encode([0x33u8; 32]),
            digest: BASE64.encode([0x44u8; 64]),
        },
    );

    Luks2Metadata {
        keyslots,
        tokens: BTreeMap::new(),
        segments,
        digests,
        config: Luks2Config {
            json_size: hdr_size - LUKS2_BIN_HDR_LEN as u64,
            keyslots_size,
            flags: None,
            requirements: None,
        },
    }
}

// ============================================================================
// Suite 1: Valid-Checksum Corrupt Binary & JSON Headers + All 9 VALID_HDR_SIZES
// ============================================================================

#[test]
fn luks2_valid_checksum_corrupt_binary_and_json_headers() {
    let base_img = format_fast_container(b"pw-suite1", None);
    let hs = DEFAULT_HDR_SIZE as usize;

    // Helper: corrupt BOTH primary and secondary with identical mutation + valid checksums,
    // verifying load_headers_structural rejects with expected InvalidHeader/Unsupported.
    let assert_both_rejected = |label: &str, mutate_hdr: &dyn Fn(&mut [u8], usize)| {
        let mut img = base_img.clone();
        mutate_hdr(&mut img, 0);
        resign_header(&mut img, 0, hs);
        mutate_hdr(&mut img, hs);
        resign_header(&mut img, hs, hs);
        let err = load_headers_structural(&mut Cursor::new(&img)).expect_err(&format!(
            "{label}: must be rejected even with valid checksum"
        ));
        assert!(
            matches!(
                err,
                Luks2Error::InvalidHeader(_) | Luks2Error::Unsupported(_) | Luks2Error::NotLuks2
            ),
            "{label}: unexpected error {err:?}"
        );
    };

    // 1. Non-zero byte in reserved padding regions 0x108..0x1c0 (PAD1) and 0x200..4096 (PAD2).
    assert_both_rejected("nonzero_pad1_start", &|b, off| b[off + 0x108] = 0x01);
    assert_both_rejected("nonzero_pad1_end", &|b, off| b[off + 0x1bf] = 0x80);
    assert_both_rejected("nonzero_pad2_start", &|b, off| b[off + 0x200] = 0x01);
    assert_both_rejected("nonzero_pad2_end", &|b, off| b[off + 4095] = 0xff);

    // 2. Non-zero trailing garbage AFTER NUL terminator in label, csum_alg, uuid, subsystem, json_area.
    assert_both_rejected("label_trailing_after_nul", &|b, off| b[off + 0x018 + 47] = b'X');
    assert_both_rejected("csum_alg_trailing_after_nul", &|b, off| b[off + 0x048 + 31] = b'X');
    assert_both_rejected("uuid_trailing_after_nul", &|b, off| b[off + 0x0a8 + 39] = b'X');
    assert_both_rejected("subsystem_trailing_after_nul", &|b, off| b[off + 0x0d0 + 47] = b'X');
    assert_both_rejected("json_area_trailing_after_nul", &|b, off| b[off + hs - 1] = b'Z');

    // 3. Missing NUL terminator in label and json_area.
    assert_both_rejected("label_no_nul", &|b, off| {
        b[off + 0x018..off + 0x018 + 48].fill(b'a');
    });
    assert_both_rejected("json_area_no_nul", &|b, off| {
        b[off + LUKS2_BIN_HDR_LEN..off + hs].fill(b' ');
    });

    // 4. Invalid UTF-8 in label and json_area.
    assert_both_rejected("label_invalid_utf8", &|b, off| {
        b[off + 0x018] = 0xff;
        b[off + 0x019] = 0xfe;
        b[off + 0x01a] = 0x00;
    });
    assert_both_rejected("json_invalid_utf8", &|b, off| {
        b[off + LUKS2_BIN_HDR_LEN..off + hs].fill(0);
        b[off + LUKS2_BIN_HDR_LEN] = 0xff;
        b[off + LUKS2_BIN_HDR_LEN + 1] = 0xfe;
    });

    // 5. seqid == 0, hdr_offset != expected_offset, secondary hdr_offset != hdr_size.
    assert_both_rejected("seqid_zero", &|b, off| {
        b[off + 0x010..off + 0x018].copy_from_slice(&0u64.to_be_bytes());
    });
    assert_both_rejected("wrong_hdr_offset", &|b, off| {
        b[off + 0x100..off + 0x108].copy_from_slice(&(off as u64 + 4096).to_be_bytes());
    });

    // 6. Invalid hdr_size (8192, 24576, 8 MiB).
    for bad_hs in [8192u64, 24_576, 8 * 1024 * 1024] {
        let mut img = base_img.clone();
        img[0x008..0x010].copy_from_slice(&bad_hs.to_be_bytes());
        img[hs + 0x008..hs + 0x010].copy_from_slice(&bad_hs.to_be_bytes());
        assert!(matches!(
            load_headers_structural(&mut Cursor::new(&img)),
            Err(Luks2Error::InvalidHeader(_))
        ));
    }

    // 7. Dual-header reconciliation matrix (same seqid conflicts).
    {
        // Same seqid + identical salt -> InvalidHeader
        let mut same_salt = base_img.clone();
        let prim_salt = same_salt[0x068..0x0a8].to_vec();
        same_salt[hs + 0x068..hs + 0x0a8].copy_from_slice(&prim_salt);
        resign_header(&mut same_salt, hs, hs);
        assert!(matches!(
            load_headers_structural(&mut Cursor::new(&same_salt)),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // Same seqid + different UUID -> InvalidHeader
        let mut diff_uuid = base_img.clone();
        diff_uuid[hs + 0x0a8] = if diff_uuid[hs + 0x0a8] == b'a' {
            b'b'
        } else {
            b'a'
        };
        resign_header(&mut diff_uuid, hs, hs);
        assert!(matches!(
            load_headers_structural(&mut Cursor::new(&diff_uuid)),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // Same seqid + different JSON metadata -> InvalidHeader
        let mut diff_meta = base_img.clone();
        let mut meta = load_headers(&mut Cursor::new(&diff_meta))
            .unwrap()
            .active
            .metadata;
        meta.tokens
            .insert("0".into(), serde_json::json!({"type": "custom", "keyslots": []}));
        let new_json = serde_json::to_vec(&meta).unwrap();
        replace_header_json_and_resign(&mut diff_meta, hs, hs, &new_json);
        assert!(matches!(
            load_headers_structural(&mut Cursor::new(&diff_meta)),
            Err(Luks2Error::InvalidHeader(_))
        ));
    }

    // 8. Primary corrupted (bad magic OR bad checksum) + valid secondary across ALL 9 VALID_HDR_SIZES!
    for &hdr_size in &VALID_HDR_SIZES {
        // Keep image fast: only allocate 2 * hdr_size + 512 KiB (no keyslot KDF needed for load_headers!).
        let keyslots_size = 512 * 1024;
        let meta = make_valid_metadata(hdr_size, keyslots_size);
        let json = serde_json::to_vec(&meta).unwrap();
        let mut prim = make_base_binary(hdr_size);
        prim.salt = [0x11; 64];
        let mut sec = make_base_binary(hdr_size);
        sec.is_secondary = true;
        sec.hdr_offset = hdr_size;
        sec.salt = [0x22; 64];

        let prim_bytes = prim.serialize_with_json(&json).unwrap();
        let sec_bytes = sec.serialize_with_json(&json).unwrap();
        let mut disk = vec![0u8; (hdr_size * 2) as usize];
        disk[..hdr_size as usize].copy_from_slice(&prim_bytes);
        disk[hdr_size as usize..].copy_from_slice(&sec_bytes);

        // Corrupt primary magic -> secondary recovered cleanly.
        let mut bad_magic = disk.clone();
        bad_magic[0] ^= 0xff;
        let rec1 = load_headers(&mut Cursor::new(&bad_magic)).unwrap_or_else(|e| {
            panic!("hdr_size={hdr_size}: bad primary magic recovery failed: {e}")
        });
        assert!(!rec1.primary_valid);
        assert!(rec1.secondary_valid);
        assert!(rec1.recovered_from_secondary);
        assert_eq!(rec1.active.binary.hdr_size, hdr_size);

        // Corrupt primary checksum -> secondary recovered cleanly.
        let mut bad_csum = disk;
        bad_csum[0x1c0] ^= 0x01;
        let rec2 = load_headers(&mut Cursor::new(&bad_csum)).unwrap_or_else(|e| {
            panic!("hdr_size={hdr_size}: bad primary checksum recovery failed: {e}")
        });
        assert!(!rec2.primary_valid);
        assert!(rec2.secondary_valid);
        assert!(rec2.recovered_from_secondary);
        assert_eq!(rec2.active.binary.hdr_size, hdr_size);
    }

    // 9. Error precedence when both headers fail: Unsupported + ChecksumMismatch -> Unsupported wins!
    {
        let mut img = base_img.clone();
        // Primary: bad checksum (ChecksumMismatch)
        img[0x1c0] ^= 0x01;
        // Secondary: version 1 (Unsupported)
        img[hs + 0x006..hs + 0x008].copy_from_slice(&1u16.to_be_bytes());
        assert!(matches!(
            load_headers_structural(&mut Cursor::new(&img)),
            Err(Luks2Error::Unsupported(_))
        ));

        // Reversed: primary Unsupported (version 1), secondary ChecksumMismatch -> Unsupported wins!
        let mut img2 = base_img.clone();
        img2[0x006..0x008].copy_from_slice(&1u16.to_be_bytes());
        img2[hs + 0x1c0] ^= 0x01;
        assert!(matches!(
            load_headers_structural(&mut Cursor::new(&img2)),
            Err(Luks2Error::Unsupported(_))
        ));
    }

    // 10. Strict JSON attacks: unicode-escaped duplicate keys, nesting depth 64 vs 65, trailing token,
    //     parse_strict_u64 invalid strings, leading-zero & u32::MAX+1 IDs.
    {
        assert!(validate_json_no_duplicate_keys(r#"{"config":{},"conf\u0069g":{}}"#).is_err());
        assert!(validate_json_no_duplicate_keys(r#"{"a":{"b":1,"\u0062":2}}"#).is_err());
        assert!(validate_json_no_duplicate_keys(r#"{"a":1} 1"#).is_err());

        // Nesting depth exact boundary: 64 nested containers around a leaf ok, 65 err.
        let depth_64 = format!("{}0{}", "[".repeat(64), "]".repeat(64));
        let depth_65 = format!("{}0{}", "[".repeat(65), "]".repeat(65));
        assert!(validate_json_no_duplicate_keys(&depth_64).is_ok());
        assert!(matches!(
            validate_json_no_duplicate_keys(&depth_65),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // Invalid u64 string representations in JSON metadata.
        let valid_loaded = load_headers(&mut Cursor::new(&base_img)).unwrap();
        let valid_json_val: serde_json::Value =
            serde_json::from_str(&valid_loaded.active.raw_json).unwrap();
        for bad_u64 in ["", "-1", "+1", " 1", "0x10", "18446744073709551616"] {
            let mut v = valid_json_val.clone();
            v["config"]["json_size"] = serde_json::Value::String(bad_u64.to_string());
            let mut img = base_img.clone();
            let bytes = serde_json::to_vec(&v).unwrap();
            replace_both_headers_json_and_resign(&mut img, hs, &bytes);
            assert!(
                matches!(
                    load_headers_structural(&mut Cursor::new(&img)),
                    Err(Luks2Error::InvalidHeader(_))
                ),
                "bad u64 '{bad_u64}' must fail InvalidHeader"
            );
        }

        // Leading-zero & u32::MAX+1 token/slot IDs.
        for bad_id in ["00", "01", "4294967296"] {
            let mut v = valid_json_val.clone();
            v["tokens"] = serde_json::json!({
                bad_id: { "type": "custom", "keyslots": ["0"] }
            });
            let mut img = base_img.clone();
            let bytes = serde_json::to_vec(&v).unwrap();
            replace_both_headers_json_and_resign(&mut img, hs, &bytes);
            assert!(
                matches!(
                    load_headers_structural(&mut Cursor::new(&img)),
                    Err(Luks2Error::InvalidHeader(_))
                ),
                "bad token id '{bad_id}' must fail InvalidHeader"
            );
        }
    }
}

// ============================================================================
// Suite 2: Overlapping Areas, u64 Overflow & 200-Trial PRNG Interval Oracle
// ============================================================================

#[test]
fn luks2_overlapping_areas_overflow_and_prng_interval_property() {
    let hdr_size = DEFAULT_HDR_SIZE;
    let keyslots_size = 4 * 1024 * 1024; // 4 MiB
    let ks_start = hdr_size * 2;
    let ks_end = ks_start + keyslots_size;
    let min_area = aligned_keyslot_area_size(64, 4000).unwrap(); // 258_048

    let bin = make_base_binary(hdr_size);
    let base = make_valid_metadata(hdr_size, keyslots_size);
    validate_header_structure(&bin, &base).unwrap();

    // Targeted boundary & overflow checks.
    // 1. Keyslot area.offset + area.size u64 overflow
    {
        let mut m = base.clone();
        m.keyslots.get_mut("0").unwrap().area.offset = u64::MAX - 4095;
        m.keyslots.get_mut("0").unwrap().area.size = 8192;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_) | Luks2Error::Overlap(_))
        ));
    }
    // 2. Keyslot area.offset < 2 * hdr_size (overlaps secondary header)
    {
        let mut m = base.clone();
        m.keyslots.get_mut("0").unwrap().area.offset = hdr_size;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::Overlap(_))
        ));
    }
    // 3. Keyslot area.offset + area.size > keyslots_end
    {
        let mut m = base.clone();
        m.keyslots.get_mut("0").unwrap().area.offset = ks_end - min_area + 4096;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::Overlap(_))
        ));
    }
    // 4. area.size == 0, > MAX_SINGLE_KEYSLOT_AREA_SIZE, < af_padded, unaligned offset/size
    {
        let mut m = base.clone();
        m.keyslots.get_mut("0").unwrap().area.size = 0;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let mut m2 = base.clone();
        m2.keyslots.get_mut("0").unwrap().area.size = MAX_SINGLE_KEYSLOT_AREA_SIZE + 4096;
        assert!(matches!(
            validate_header_structure(&bin, &m2),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // 64 * 4000 = 256_000 bytes (af_padded); 255_488 is 512B-aligned yet smaller than af_padded.
        let mut m3 = base.clone();
        m3.keyslots.get_mut("0").unwrap().area.size = 64 * 4000 - 512;
        assert!(matches!(
            validate_header_structure(&bin, &m3),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let mut m4 = base.clone();
        m4.keyslots.get_mut("0").unwrap().area.offset = ks_start + 1;
        assert!(matches!(
            validate_header_structure(&bin, &m4),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let mut m5 = base.clone();
        m5.keyslots.get_mut("0").unwrap().area.size = min_area + 1;
        assert!(matches!(
            validate_header_structure(&bin, &m5),
            Err(Luks2Error::InvalidHeader(_))
        ));
    }
    // 5. Partial keyslot-keyslot overlap vs exact abutment
    {
        let mut abut = base.clone();
        abut.keyslots
            .insert("1".into(), make_valid_keyslot(ks_start + min_area, min_area));
        abut.digests.get_mut("0").unwrap().keyslots.push("1".into());
        validate_header_structure(&bin, &abut).expect("exact abutment must succeed");

        let mut overlap = abut;
        overlap.keyslots.get_mut("1").unwrap().area.offset = ks_start + min_area - 512;
        assert!(matches!(
            validate_header_structure(&bin, &overlap),
            Err(Luks2Error::Overlap(_))
        ));
    }
    // 6. Segment bounds, Fixed(0), overflow, unaligned, sector_size==0, Dynamic + higher segment, keyslots_size
    {
        let mut m = base.clone();
        m.segments.get_mut("0").unwrap().offset = ks_end - 512;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::Overlap(_))
        ));

        let mut m = base.clone();
        m.segments.get_mut("0").unwrap().size = SegmentSize::Fixed(0);
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let mut m = base.clone();
        m.segments.get_mut("0").unwrap().offset = u64::MAX - 4095;
        m.segments.get_mut("0").unwrap().size = SegmentSize::Fixed(8192);
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::Overlap(_) | Luks2Error::InvalidHeader(_))
        ));

        let mut m = base.clone();
        m.segments.get_mut("0").unwrap().sector_size = 4096;
        m.segments.get_mut("0").unwrap().size = SegmentSize::Fixed(512);
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let mut m = base.clone();
        m.segments.get_mut("0").unwrap().sector_size = 0;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));

        // Dynamic segment coexisting with a second segment at higher offset -> Overlap!
        let mut m = base.clone();
        m.segments.insert(
            "1".into(),
            Segment {
                segment_type: "crypt".into(),
                offset: ks_end + 1024 * 1024,
                size: SegmentSize::Fixed(4096),
                iv_tweak: 0,
                encryption: CIPHER_AES_XTS_PLAIN64.into(),
                sector_size: 512,
                integrity: None,
                flags: None,
            },
        );
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::Overlap(_))
        ));

        // Unaligned & oversized keyslots_size
        let mut m = base.clone();
        m.config.keyslots_size = keyslots_size + 512;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let mut m = base.clone();
        m.config.keyslots_size = MAX_KEYSLOTS_AREA_SIZE + 4096;
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));
    }
    // 7. Dangling digest references missing keyslot or missing segment
    {
        let mut m = base.clone();
        m.digests.get_mut("0").unwrap().keyslots.push("99".into());
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));

        let mut m = base.clone();
        m.digests.get_mut("0").unwrap().segments.push("99".into());
        assert!(matches!(
            validate_header_structure(&bin, &m),
            Err(Luks2Error::InvalidHeader(_))
        ));
    }

    // 8. 200-trial PRNG interval-overlap & OOB property oracle!
    let seed = 0x10C5_2002_u64;
    let mut rng = Rng::new(seed);
    let mut accepted = 0usize;
    let mut rejected = 0usize;

    for iter in 0..200usize {
        let mut meta = Luks2Metadata {
            keyslots: BTreeMap::new(),
            tokens: BTreeMap::new(),
            segments: BTreeMap::new(),
            digests: BTreeMap::new(),
            config: Luks2Config {
                json_size: hdr_size - LUKS2_BIN_HDR_LEN as u64,
                keyslots_size,
                flags: None,
                requirements: None,
            },
        };

        // Independent reference interval list: [start, end)
        let mut ref_intervals: Vec<(u64, u64)> = vec![(0, hdr_size), (hdr_size, ks_start)];
        let mut oracle_ok = true;

        let n_slots = 1 + rng.next_usize(6);
        let mut ks_ids = Vec::new();
        for i in 0..n_slots {
            let id = i.to_string();
            let size = min_area + (rng.next_usize(4) as u64) * 4096;
            // Generate either packed valid offset, random in-region offset, or OOB offset.
            let offset = match rng.next_usize(5) {
                0 => ks_start + (i as u64) * (min_area + 16_384), // cleanly spaced
                1 => ks_start + (i as u64) * min_area,            // exact abutment
                2 => ks_start + (rng.next_usize(800) as u64) * 4096, // random in-region
                3 => hdr_size + (rng.next_usize(4) as u64) * 4096, // overlaps secondary hdr
                _ => ks_end - 4096,                               // extends past keyslots_end
            };
            let end = offset.saturating_add(size);
            if offset < ks_start || end > ks_end || offset.checked_add(size).is_none() {
                oracle_ok = false;
            }
            ref_intervals.push((offset, end));
            meta.keyslots.insert(id.clone(), make_valid_keyslot(offset, size));
            ks_ids.push(id);
        }

        let n_segs = 1 + rng.next_usize(3);
        let mut seg_ids = Vec::new();
        for i in 0..n_segs {
            let id = i.to_string();
            let is_dynamic = i + 1 == n_segs && rng.next_usize(2) == 0;
            let offset = match rng.next_usize(4) {
                0 => ks_end + (i as u64) * (256 * 1024),
                1 => ks_end + (rng.next_usize(200) as u64) * 4096,
                2 => ks_end - 4096, // overlaps keyslots region!
                _ => ks_end + (i as u64) * (64 * 1024),
            };
            let (seg_size, seg_end) = if is_dynamic {
                (SegmentSize::Dynamic, u64::MAX)
            } else {
                let len = (1 + rng.next_usize(16) as u64) * 4096;
                (SegmentSize::Fixed(len), offset.saturating_add(len))
            };
            if offset < ks_end {
                oracle_ok = false;
            }
            ref_intervals.push((offset, seg_end));
            meta.segments.insert(
                id.clone(),
                Segment {
                    segment_type: "crypt".into(),
                    offset,
                    size: seg_size,
                    iv_tweak: 0,
                    encryption: CIPHER_AES_XTS_PLAIN64.into(),
                    sector_size: 4096,
                    integrity: None,
                    flags: None,
                },
            );
            seg_ids.push(id);
        }

        meta.digests.insert(
            "0".into(),
            DigestEntry {
                digest_type: "pbkdf2".into(),
                keyslots: ks_ids,
                segments: seg_ids,
                hash: "sha512".into(),
                iterations: 1000,
                salt: BASE64.encode([0x33u8; 32]),
                digest: BASE64.encode([0x44u8; 64]),
            },
        );

        // Pairwise O(N^2) independent overlap oracle.
        if oracle_ok {
            'outer: for i in 0..ref_intervals.len() {
                for j in (i + 1)..ref_intervals.len() {
                    let (a0, a1) = ref_intervals[i];
                    let (b0, b1) = ref_intervals[j];
                    if a0 < b1 && b0 < a1 {
                        oracle_ok = false;
                        break 'outer;
                    }
                }
            }
        }

        let res = validate_header_structure(&bin, &meta);
        if oracle_ok {
            assert!(
                res.is_ok(),
                "seed={seed:#x} iter={iter}: oracle expected Ok, got {res:?}"
            );
            accepted += 1;
        } else {
            assert!(
                matches!(res, Err(Luks2Error::Overlap(_) | Luks2Error::InvalidHeader(_))),
                "seed={seed:#x} iter={iter}: oracle expected Overlap/InvalidHeader, got {res:?}"
            );
            rejected += 1;
        }
    }
    assert!(accepted > 10 && rejected > 50, "accepted={accepted} rejected={rejected}");
}

// ============================================================================
// Suite 3: Truncated KDF/Digest, Backing EOF, PQC & TPM2 Token Lifecycle
// ============================================================================

#[test]
fn luks2_truncated_kdf_pqc_tpm2_tokens_and_backing_eof() {
    let base_img = format_fast_container(b"pw-suite3", None);
    let hs = DEFAULT_HDR_SIZE as usize;
    let limits = KdfLimits::default();
    let loaded = load_headers(&mut Cursor::new(&base_img)).unwrap();
    let base_meta = loaded.active.metadata;

    // 1. Truncated / oversized KDF & digest fields (recomputed valid checksums!)
    let mutate_meta_and_open = |mutate: &dyn Fn(&mut Luks2Metadata)| -> Result<(), Luks2Error> {
        let mut meta = base_meta.clone();
        mutate(&mut meta);
        let json = serde_json::to_vec(&meta).unwrap();
        let mut img = base_img.clone();
        replace_both_headers_json_and_resign(&mut img, hs, &json);
        open_from_reader(&mut Cursor::new(&img), b"pw-suite3", &limits).map(|_| ())
    };

    // KDF salt length 0..=7 and 1025 rejected; 8 and 1024 pass salt-length validation (WrongPassphrase).
    for bad_salt_len in [0usize, 1, 7, 1025] {
        let err = mutate_meta_and_open(&|m| {
            m.keyslots.get_mut("0").unwrap().kdf =
                Some(KeyslotKdf::from_params(&fast_pbkdf2(), &vec![0xaa; bad_salt_len]));
        })
        .unwrap_err();
        assert!(
            matches!(err, Luks2Error::InvalidHeader(_)),
            "KDF salt len={bad_salt_len} must fail InvalidHeader, got {err:?}"
        );
    }
    for ok_salt_len in [8usize, 1024] {
        let err = mutate_meta_and_open(&|m| {
            m.keyslots.get_mut("0").unwrap().kdf =
                Some(KeyslotKdf::from_params(&fast_pbkdf2(), &vec![0xbb; ok_salt_len]));
        })
        .unwrap_err();
        assert!(
            matches!(err, Luks2Error::WrongPassphrase),
            "KDF salt len={ok_salt_len} must be accepted by length check (WrongPassphrase), got {err:?}"
        );
    }

    // Invalid base64 in KDF salt, digest salt, digest value.
    assert!(matches!(
        mutate_meta_and_open(&|m| {
            if let Some(KeyslotKdf::Pbkdf2 { salt, .. }) = m.keyslots.get_mut("0").unwrap().kdf.as_mut() {
                *salt = "!!!not-base64!!!".into();
            }
        }),
        Err(Luks2Error::InvalidHeader(_))
    ));
    assert!(matches!(
        mutate_meta_and_open(&|m| m.digests.get_mut("0").unwrap().salt = "!!!bad!!!".into()),
        Err(Luks2Error::InvalidHeader(_))
    ));
    assert!(matches!(
        mutate_meta_and_open(&|m| m.digests.get_mut("0").unwrap().digest = "!!!bad!!!".into()),
        Err(Luks2Error::InvalidHeader(_))
    ));

    // Digest length 0..=19 and 65 rejected; empty digest salt rejected.
    for bad_dig_len in [0usize, 19, 65] {
        assert!(
            matches!(
                mutate_meta_and_open(&|m| {
                    m.digests.get_mut("0").unwrap().digest = BASE64.encode(vec![0x11; bad_dig_len]);
                }),
                Err(Luks2Error::InvalidHeader(_))
            ),
            "digest len={bad_dig_len} must fail InvalidHeader"
        );
    }
    assert!(matches!(
        mutate_meta_and_open(&|m| m.digests.get_mut("0").unwrap().salt = String::new()),
        Err(Luks2Error::InvalidHeader(_))
    ));

    // Argon2id/Argon2i invalid params & PBKDF2 weak hash / invalid iterations.
    let bad_kdfs = [
        KeyslotKdf::Argon2id { time: 0, memory: 64, cpus: 1, salt: BASE64.encode([1u8; 32]) },
        KeyslotKdf::Argon2id { time: 1, memory: 64, cpus: 0, salt: BASE64.encode([1u8; 32]) },
        KeyslotKdf::Argon2i { time: 1, memory: 16, cpus: 4, salt: BASE64.encode([1u8; 32]) }, // < 8*cpus
        KeyslotKdf::Argon2id { time: 1, memory: limits.max_memory_kib + 1, cpus: 1, salt: BASE64.encode([1u8; 32]) },
        KeyslotKdf::Pbkdf2 { hash: "sha512".into(), iterations: 0, salt: BASE64.encode([1u8; 32]) },
        KeyslotKdf::Pbkdf2 { hash: "sha512".into(), iterations: limits.max_pbkdf2_iterations + 1, salt: BASE64.encode([1u8; 32]) },
        KeyslotKdf::Pbkdf2 { hash: "sha1".into(), iterations: 1000, salt: BASE64.encode([1u8; 32]) },
        KeyslotKdf::Pbkdf2 { hash: "md5".into(), iterations: 1000, salt: BASE64.encode([1u8; 32]) },
    ];
    for kdf in bad_kdfs {
        let err = mutate_meta_and_open(&|m| m.keyslots.get_mut("0").unwrap().kdf = Some(kdf.clone()))
            .unwrap_err();
        assert!(
            matches!(
                err,
                Luks2Error::KdfLimitExceeded(_) | Luks2Error::Unsupported(_) | Luks2Error::InvalidHeader(_)
            ),
            "bad kdf {kdf:?} returned unexpected error {err:?}"
        );
    }

    // 2. Truncated backing image EOF matrix (mid-binary, mid-JSON, mid-secondary, and 1B shy of keyslot AF area!).
    {
        let ks0 = &base_meta.keyslots["0"];
        let af_len = 64usize * 4000;
        let read_len = af_len.div_ceil(KEYSLOT_SECTOR_SIZE) * KEYSLOT_SECTOR_SIZE;

        // Mid-binary header (511 B) -> NotLuks2 (never panics or WrongPassphrase).
        assert!(matches!(
            open_from_reader(&mut Cursor::new(&base_img[..511]), b"pw-suite3", &limits),
            Err(Luks2Error::NotLuks2)
        ));
        // Mid-JSON area (4096 + 100 B) -> InvalidHeader (truncated JSON metadata area).
        assert!(matches!(
            open_from_reader(
                &mut Cursor::new(&base_img[..LUKS2_BIN_HDR_LEN + 100]),
                b"pw-suite3",
                &limits,
            ),
            Err(Luks2Error::InvalidHeader(_))
        ));
        // Mid-secondary header (hdr_size + 512 B): primary valid, secondary truncated -> keyslot read hits UnexpectedEof!
        assert!(matches!(
            open_from_reader(&mut Cursor::new(&base_img[..hs + 512]), b"pw-suite3", &limits),
            Err(Luks2Error::Io(ref io_e)) if io_e.kind() == ErrorKind::UnexpectedEof
        ));
        // 1 byte shy of end of active keyslot raw AF-split area -> Io(UnexpectedEof)!
        let cut = ks0.area.offset as usize + read_len - 1;
        assert!(matches!(
            open_from_reader(&mut Cursor::new(&base_img[..cut]), b"pw-suite3", &limits),
            Err(Luks2Error::Io(ref io_e)) if io_e.kind() == ErrorKind::UnexpectedEof
        ));
    }

    // 3. PQC (`os.homed.record`) & TPM2 (`systemd-tpm2`) token adversarial suite!
    {
        // validate_token_value negative matrix
        assert!(validate_token_value(&serde_json::json!("not-an-object")).is_err());
        assert!(validate_token_value(&serde_json::json!({"keyslots": ["0"]})).is_err());
        assert!(validate_token_value(&serde_json::json!({"type": "", "keyslots": ["0"]})).is_err());
        assert!(validate_token_value(&serde_json::json!({"type": "a\0b", "keyslots": ["0"]})).is_err());
        assert!(validate_token_value(&serde_json::json!({"type": "systemd-tpm2", "keyslots": "0"})).is_err());
        assert!(validate_token_value(&serde_json::json!({"type": "systemd-tpm2", "keyslots": [0]})).is_err());
        assert!(validate_token_value(&serde_json::json!({"type": "systemd-tpm2", "keyslots": ["01"]})).is_err());

        // Token nesting depth 64 ok vs 65 err.
        let make_nested_token = |depth: usize| -> serde_json::Value {
            // Root token object is depth 1; nest `depth - 1` arrays inside `"nested"`.
            let mut cur = serde_json::Value::Null;
            for _ in 0..depth.saturating_sub(1) {
                cur = serde_json::Value::Array(vec![cur]);
            }
            serde_json::json!({ "type": "custom-depth", "keyslots": [], "nested": cur })
        };
        assert!(validate_token_value(&make_nested_token(64)).is_ok());
        assert!(validate_token_value(&make_nested_token(65)).is_err());

        // Exact JSON area capacity boundary: `json_size - 1` fits, `json_size` fails NoSpace atomically!
        let mut cap_img = base_img.clone();
        let before_tokens = read_tokens(&mut Cursor::new(&cap_img)).unwrap();
        assert!(before_tokens.is_empty());

        // Measure exact overhead of adding token "0" with empty `"pad": ""`.
        let mut probe_meta = base_meta.clone();
        probe_meta.tokens.insert(
            "0".into(),
            serde_json::json!({"type": "pad-test", "keyslots": [], "pad": ""}),
        );
        let base_json_len = serde_json::to_string(&probe_meta).unwrap().len();
        let json_area_len = (DEFAULT_HDR_SIZE as usize) - LUKS2_BIN_HDR_LEN; // 12288
        let max_pad_fit = (json_area_len - 1) - base_json_len;

        // Exact fit (`json_area_len - 1` bytes + 1 NUL) MUST succeed!
        let exact_fit_tok = serde_json::json!({
            "type": "pad-test",
            "keyslots": [],
            "pad": "a".repeat(max_pad_fit),
        });
        write_token(&mut Cursor::new(&mut cap_img[..]), "0", exact_fit_tok).unwrap();

        // +1 byte (`json_area_len` bytes, leaving 0 NUL bytes) MUST fail NoSpace & leave disk intact!
        let snapshot = cap_img.clone();
        let overflow_tok = serde_json::json!({
            "type": "pad-test",
            "keyslots": [],
            "pad": "a".repeat(max_pad_fit + 1),
        });
        assert!(matches!(
            write_token(&mut Cursor::new(&mut cap_img[..]), "0", overflow_tok),
            Err(Luks2Error::NoSpace(_))
        ));
        assert_eq!(cap_img, snapshot, "failed NoSpace write must leave headers byte-for-byte intact");
        remove_token(&mut Cursor::new(&mut cap_img[..]), "0").unwrap();

        // Opaque `systemd-tpm2` & `os.homed.record` tokens preserved verbatim across
        // add_passphrase_keyslot / change_passphrase and atomically updated by kill_keyslot_and_put_token!
        let tpm2_tok = serde_json::json!({
            "type": "systemd-tpm2",
            "keyslots": ["0"],
            "tpm2-blob": "!!!truncated-or-opaque-b64",
            "tpm2-policy-hash": "deadbeef"
        });
        let homed_tok = serde_json::json!({
            "type": "os.homed.record",
            "keyslots": ["0"],
            "mldsa_sig": "opaque-pqc-sig-data",
            "mlkem_ct": "opaque-kem-ct-data"
        });
        write_token(&mut Cursor::new(&mut cap_img[..]), "0", tpm2_tok.clone()).unwrap();
        write_token(&mut Cursor::new(&mut cap_img[..]), "1", homed_tok.clone()).unwrap();

        let (old_id, new_id) = add_passphrase_keyslot_with_limits(
            &mut Cursor::new(&mut cap_img[..]),
            b"pw-suite3",
            b"pw-suite3-new",
            &fast_pbkdf2(),
            &limits,
        )
        .unwrap();
        assert_eq!(old_id, "0");
        assert_eq!(new_id, "1");

        let toks_after_add = read_tokens(&mut Cursor::new(&cap_img)).unwrap();
        assert_eq!(toks_after_add["0"]["tpm2-blob"], tpm2_tok["tpm2-blob"]);
        assert_eq!(toks_after_add["1"]["mldsa_sig"], homed_tok["mldsa_sig"]);
        assert_eq!(toks_after_add["1"]["mlkem_ct"], homed_tok["mlkem_ct"]);

        // kill_keyslot_and_put_token negative guards!
        let snap2 = cap_img.clone();
        assert!(matches!(
            kill_keyslot_and_put_token(&mut Cursor::new(&mut cap_img[..]), "0", Some("2"), None),
            Err(Luks2Error::InvalidArgument(_))
        ));
        assert!(matches!(
            kill_keyslot_and_put_token(
                &mut Cursor::new(&mut cap_img[..]),
                "0",
                None,
                Some(serde_json::json!({"type": "x", "keyslots": ["1"]})),
            ),
            Err(Luks2Error::InvalidArgument(_))
        ));
        // Replacement token referencing killed slot "0" rejected!
        assert!(matches!(
            kill_keyslot_and_put_token(
                &mut Cursor::new(&mut cap_img[..]),
                "0",
                Some("1"),
                Some(serde_json::json!({"type": "os.homed.record", "keyslots": ["0"]})),
            ),
            Err(Luks2Error::InvalidArgument(_))
        ));
        // Nonexistent slot rejected!
        assert!(matches!(
            kill_keyslot_and_put_token(&mut Cursor::new(&mut cap_img[..]), "99", None, None),
            Err(Luks2Error::InvalidArgument(_))
        ));
        assert_eq!(cap_img, snap2, "rejected kill_keyslot must leave disk intact");

        // Valid kill of slot "0" + atomic replacement of token "1" referencing only slot "1".
        let replacement_homed = serde_json::json!({
            "type": "os.homed.record",
            "keyslots": ["1"],
            "mldsa_sig": "rotated-sig-v2",
            "mlkem_ct": "rotated-ct-v2"
        });
        kill_keyslot_and_put_token(
            &mut Cursor::new(&mut cap_img[..]),
            "0",
            Some("1"),
            Some(replacement_homed.clone()),
        )
        .unwrap();

        // Killing the LAST remaining active keyslot "1" MUST fail atomically!
        let snap3 = cap_img.clone();
        assert!(matches!(
            kill_keyslot_and_put_token(&mut Cursor::new(&mut cap_img[..]), "1", None, None),
            Err(Luks2Error::InvalidArgument(_))
        ));
        assert_eq!(cap_img, snap3);

        // change_passphrase preserves opaque token fields and remaps keyslots.
        change_passphrase_with_limits(
            &mut Cursor::new(&mut cap_img[..]),
            b"pw-suite3-new",
            b"pw-suite3-final",
            &fast_pbkdf2(),
            &limits,
        )
        .unwrap();
        let toks_final = read_tokens(&mut Cursor::new(&cap_img)).unwrap();
        assert_eq!(toks_final["1"]["mldsa_sig"], "rotated-sig-v2");
        assert_eq!(toks_final["0"]["tpm2-blob"], "!!!truncated-or-opaque-b64");
        assert!(open_from_reader(&mut Cursor::new(&cap_img), b"pw-suite3-final", &limits).is_ok());
    }
}

// ============================================================================
// Suite 4: VolumeKey CT-Eq, KdfUnlockBudget, AF-Splitter, XTS & 500-Iter Fuzz
// ============================================================================

#[test]
fn luks2_kdf_budget_af_splitter_xts_and_prng_fuzz() {
    // 1. VolumeKey constant-time PartialEq, wrong-length rejection & redacted Debug.
    {
        let k1 = VolumeKey::from_bytes(vec![0x5a; 64]).unwrap();
        let k2 = VolumeKey::from_bytes(vec![0x5a; 64]).unwrap();
        let mut diff_bytes = vec![0x5a; 64];
        diff_bytes[63] ^= 0x01;
        let k3 = VolumeKey::from_bytes(diff_bytes).unwrap();
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert!(VolumeKey::from_bytes(vec![0xaa; 32]).is_err());
        assert!(VolumeKey::from_bytes(vec![0xaa; 65]).is_err());
        assert!(format!("{k1:?}").contains("<redacted>"));
    }

    // 2. KdfUnlockBudget exact cumulative work/memory/PBKDF2-iteration exhaustion!
    {
        // Cumulative Argon2 memory & work limits: slot 0 fits, slot 1 trips KdfLimitExceeded!
        let tight_a2 = KdfLimits {
            max_total_argon2_memory_kib: 64,
            max_total_argon2_work_kib_iters: 64,
            ..KdfLimits::default()
        };
        let mut budget = KdfUnlockBudget::new(tight_a2);
        assert!(budget.try_reserve(&fast_argon2id(), 1000).is_ok());
        assert!(matches!(
            budget.try_reserve(&fast_argon2id(), 1000),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));

        // Cumulative PBKDF2 iterations: 1 slot fits (1000 + 1000 = 2000), 2nd trips!
        let tight_pb = KdfLimits {
            max_total_pbkdf2_iterations: 2500,
            ..KdfLimits::default()
        };
        let mut img = format_fast_container(b"pw-slot0", None);
        add_passphrase_keyslot_with_limits(
            &mut Cursor::new(&mut img[..]),
            b"pw-slot0",
            b"pw-slot1",
            &fast_pbkdf2(),
            &KdfLimits::default(),
        )
        .unwrap();
        // Slot 0 succeeds within tight budget (2000 <= 2500).
        assert!(open_from_reader(&mut Cursor::new(&img), b"pw-slot0", &tight_pb).is_ok());
        // Slot 1 needs 4000 cumulative iterations -> trips KdfLimitExceeded!
        assert!(matches!(
            open_from_reader(&mut Cursor::new(&img), b"pw-slot1", &tight_pb),
            Err(Luks2Error::KdfLimitExceeded(_))
        ));

        // derive_key direct smoke check with Argon2id minimal params.
        let dk = derive_key(b"pass", &[0x55; 32], &fast_argon2id(), 64, &KdfLimits::default())
            .unwrap();
        assert_eq!(dk.len(), 64);
    }

    // 3. af_split_with_random / af_merge property loop across non-64-aligned key lengths x stripes!
    {
        let seed = 0xAF51_2004_u64;
        let mut rng = Rng::new(seed);
        for &key_len in &[1usize, 15, 32, 48, 63, 64, 65, 96, 128] {
            for &stripes in &[1u32, 2, 3, 17, 64] {
                let mut key = vec![0u8; key_len];
                rng.fill_bytes(&mut key);
                let mut rand_buf = vec![0u8; key_len * (stripes as usize - 1)];
                rng.fill_bytes(&mut rand_buf);

                let split = af_split_with_random(&key, stripes, AfHash::Sha512, &rand_buf)
                    .unwrap_or_else(|e| {
                        panic!("seed={seed:#x} key_len={key_len} stripes={stripes}: split err {e}")
                    });
                let merged = af_merge(&split, key_len, stripes, AfHash::Sha512).unwrap();
                assert_eq!(
                    merged.as_slice(),
                    key.as_slice(),
                    "seed={seed:#x} key_len={key_len} stripes={stripes}: roundtrip mismatch"
                );

                // Flip 1 bit in a stripe (first, middle, last) -> merged output MUST change!
                // (For 1-byte keys, a single SHA-512 truncation has 1/256 collision odds, so
                // verify across all 8 bit positions of the byte that diffusion detects tampering.)
                for &stripe_idx in &[0usize, (stripes as usize) / 2, (stripes as usize) - 1] {
                    if key_len == 1 {
                        let mut changed = false;
                        for bit in 0..8usize {
                            let mut tampered = split.to_vec();
                            tampered[stripe_idx] ^= 1u8 << bit;
                            let bad = af_merge(&tampered, key_len, stripes, AfHash::Sha512).unwrap();
                            if bad.as_slice() != key.as_slice() {
                                changed = true;
                                break;
                            }
                        }
                        assert!(
                            changed,
                            "seed={seed:#x} key_len=1 stripes={stripes} stripe={stripe_idx}: no bit flip changed output"
                        );
                    } else {
                        let mut tampered = split.to_vec();
                        let pos = stripe_idx * key_len + rng.next_usize(key_len);
                        tampered[pos] ^= 1u8 << rng.next_usize(8);
                        let bad = af_merge(&tampered, key_len, stripes, AfHash::Sha512).unwrap();
                        assert_ne!(
                            bad.as_slice(),
                            key.as_slice(),
                            "seed={seed:#x} key_len={key_len} stripes={stripes} stripe={stripe_idx}: 1-bit flip went undetected"
                        );
                    }
                }
            }
        }
    }

    // 4. XtsCipher high iv_tweak (u64::MAX - 2..=u64::MAX) & multi-sector 512B/4096B parity!
    {
        let key: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(13).wrapping_add(5)).collect();
        let cipher = XtsCipher::new(CIPHER_AES_XTS_PLAIN64, &key).unwrap();

        for iv_tweak in (u64::MAX - 2)..=u64::MAX {
            let mut sector = [0x42u8; 512];
            cipher.encrypt_sector(0, iv_tweak, &mut sector).unwrap();
            assert_ne!(&sector[..], &[0x42u8; 512][..]);
            cipher.decrypt_sector(0, iv_tweak, &mut sector).unwrap();
            assert_eq!(&sector[..], &[0x42u8; 512][..]);
            if iv_tweak == u64::MAX {
                assert!(cipher.encrypt_sector(1, iv_tweak, &mut sector).is_err());
            }
        }

        for sector_size in [512usize, 4096] {
            let iv_step = (sector_size / 512) as u64;
            let count = 4usize;
            let plain: Vec<u8> = (0..sector_size * count)
                .map(|i| ((i * 29 + 7) & 0xff) as u8)
                .collect();
            let mut area = plain.clone();
            let first_iv = 16u64;
            let iv_tweak = u64::MAX - 100;
            cipher
                .encrypt_area(first_iv, iv_tweak, sector_size, &mut area)
                .unwrap();

            for i in 0..count {
                let mut single = plain[i * sector_size..(i + 1) * sector_size].to_vec();
                cipher
                    .encrypt_sector(first_iv + (i as u64) * iv_step, iv_tweak, &mut single)
                    .unwrap();
                assert_eq!(&area[i * sector_size..(i + 1) * sector_size], &single[..]);
            }
            cipher
                .decrypt_area(first_iv, iv_tweak, sector_size, &mut area)
                .unwrap();
            assert_eq!(area, plain);
        }
    }

    // 5. 500-iter PRNG byte-mutation fuzz loop over load_headers, inspect_from_reader, open_from_reader!
    {
        let valid_img = format_fast_container(b"fuzz-pw", None);
        // Only fuzz the 32 KiB header region (fast!) + short random inputs.
        let hdr_corpus = valid_img[..DEFAULT_HDR_SIZE as usize * 2].to_vec();
        let seed = 0xF022_10C5_u64;
        let mut rng = Rng::new(seed);
        let tight_limits = KdfLimits {
            max_memory_kib: 256,
            max_time: 2,
            max_pbkdf2_iterations: 2000,
            max_total_pbkdf2_iterations: 4000,
            ..KdfLimits::default()
        };

        for iter in 0..500usize {
            let input = if iter % 5 == 0 {
                let len = rng.next_usize(1024);
                let mut raw = vec![0u8; len];
                rng.fill_bytes(&mut raw);
                if iter % 10 == 0 && raw.len() >= 6 {
                    raw[..6].copy_from_slice(if iter % 20 == 0 {
                        &LUKS2_MAGIC_PRIMARY
                    } else {
                        &LUKS2_MAGIC_SECONDARY
                    });
                }
                raw
            } else {
                rng.mutate_bytes(&hdr_corpus)
            };

            let _ = load_headers(&mut Cursor::new(&input));
            let _ = inspect_from_reader(&mut Cursor::new(&input));
            let _ = open_from_reader(&mut Cursor::new(&input), b"fuzz-pw", &tight_limits);
        }
    }
}
