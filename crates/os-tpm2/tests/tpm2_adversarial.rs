//! Adversarial wire-protocol, `PolicyAuthorize`/`pcrlock` (H1/M1), SHA-256 fallback,
//! fault-injection, `swtpm` framing, and quote-tamper test suites for `os-tpm2`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use os_abi::Errno;
use os_abi::tpm_ctl::{
    AttestationBackend, Luks2Tpm2Token, PCR_CMDLINE_TRUST, PCR_EXTRA_SIDECARS, PCR_UKI,
    PRE_UNLOCK_PCRS, PcrBank, TpmMeasureReq, TpmPcrlockUpdateReq, TpmQuoteReq, TpmReadPcrsReq,
    TpmSealReq, TpmUnsealReq,
};
use os_tpm2::pcrlock::{compute_policy_or_tree_root, policy_or_steps_for_leaf};
use os_tpm2::wire::{
    self, AttestQuote, AuthCommand, MAX_TPM_PACKET_BYTES, PcrSelection, TPM_ALG_ECC, TPM_ALG_ECDSA,
    TPM_ALG_KEYEDHASH, TPM_ALG_NULL, TPM_ALG_RSA, TPM_ALG_RSASSA, TPM_ALG_SHA1, TPM_ALG_SHA256,
    TPM_ALG_SHA384, TPM_CAP_PCRS, TPM_GENERATED_VALUE, TPM_HEADER_LEN, TPM_RC_AUTH_FAIL,
    TPM_RC_BAD_AUTH, TPM_RC_HANDLE, TPM_RC_INITIALIZE, TPM_RC_INTEGRITY, TPM_RC_POLICY_FAIL,
    TPM_RC_SIGNATURE, TPM_RC_SUCCESS, TPM_RC_TICKET, TPM_RC_VALUE, TPM_RH_ENDORSEMENT,
    TPM_RH_NULL, TPM_RH_OWNER, TPM_SE_HMAC, TPM_SE_POLICY, TPM_SE_TRIAL, TPM_ST_ATTEST_QUOTE,
    TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TPM_SU_CLEAR, TPM2_CC_FLUSH_CONTEXT,
    TPM2_CC_GET_CAPABILITY, TPM2_CC_PCR_READ, TPM2_CC_STARTUP, TpmSignature, WireError,
    WireReader, WireWriter,
};
use os_tpm2::{
    BoxedTransport, NativeTpm2Backend, PCRLOCK_AUTHORITY_STATE_FILENAME, PCRLOCK_STATE_FILENAME,
    PcrlockStore, SimTpm2Config, SimTpm2Transport, SwtpmFraming, SwtpmSocketTransport,
    Tpm2Transport, hash_for_bank, open_device, predict_pcr_extend, verify_quote_attestation,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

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

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).expect("CSPRNG available");
        let dir = std::env::temp_dir().join(format!(
            "os-tpm2-adv-{label}-{}-{}",
            std::process::id(),
            wire::encode_hex(&rand_bytes)
        ));
        fs::create_dir_all(&dir).expect("create test temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn measure_data(backend: &mut NativeTpm2Backend, pcr: u8, tag: &str, data: &[u8]) {
    backend
        .measure_event(&TpmMeasureReq {
            pcr,
            event_type: tag.to_owned(),
            description: tag.to_owned(),
            digest_hex: None,
            data_b64: Some(STANDARD.encode(data)),
        })
        .expect("measure_event succeeds");
}

fn make_boot_pcrs(bank: PcrBank, tag: &[u8]) -> BTreeMap<u8, String> {
    let mut m = BTreeMap::new();
    let d11 = hash_for_bank(bank, &[b"uki:", tag].concat());
    let d12 = hash_for_bank(bank, &[b"cmd:", tag].concat());
    let d13 = hash_for_bank(bank, &[b"ext:", tag].concat());
    m.insert(PCR_UKI, predict_pcr_extend(bank, None, &[&d11]).unwrap());
    m.insert(
        PCR_CMDLINE_TRUST,
        predict_pcr_extend(bank, None, &[&d12]).unwrap(),
    );
    m.insert(
        PCR_EXTRA_SIDECARS,
        predict_pcr_extend(bank, None, &[&d13]).unwrap(),
    );
    m
}

fn measure_boot(backend: &mut NativeTpm2Backend, tag: &[u8]) {
    measure_data(backend, PCR_UKI, "uki", &[b"uki:", tag].concat());
    measure_data(backend, PCR_CMDLINE_TRUST, "cmd", &[b"cmd:", tag].concat());
    measure_data(backend, PCR_EXTRA_SIDECARS, "ext", &[b"ext:", tag].concat());
}

// ============================================================================
// Suite 1: All 17 TCG 2.0 Wire Decoders — Truncation, Tag Swap, Targeted & Fuzz
// ============================================================================

#[test]
fn tpm2_all_17_wire_decoders_truncated_bad_tag_and_prng_fuzz() {
    let mut sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let bank = PcrBank::Sha384;

    // Capture genuine valid response packets for ALL 17 commands from live SimTpm2Transport.
    let resp_startup = sim
        .transact(&wire::encode_startup(TPM_SU_CLEAR).unwrap())
        .unwrap();
    wire::decode_startup_response(&resp_startup).unwrap();

    let resp_get_cap = sim
        .transact(&wire::encode_get_capability(TPM_CAP_PCRS, 0, 16).unwrap())
        .unwrap();
    wire::decode_get_capability_pcrs_response(&resp_get_cap).unwrap();

    let d11 = hash_for_bank(bank, b"adv-wire-pcr11");
    let resp_pcr_extend = sim
        .transact(&wire::encode_pcr_extend(PCR_UKI, &[(bank, d11.as_slice())]).unwrap())
        .unwrap();
    wire::decode_pcr_extend_response(&resp_pcr_extend).unwrap();

    let sel11 = PcrSelection::from_bank_and_pcrs(bank, &[PCR_UKI]).unwrap();
    let resp_pcr_read = sim
        .transact(&wire::encode_pcr_read(std::slice::from_ref(&sel11)).unwrap())
        .unwrap();
    let pcr_read_dec = wire::decode_pcr_read_response(&resp_pcr_read).unwrap();
    assert_eq!(pcr_read_dec.pcr_values.len(), 1);

    let resp_start_sess = sim
        .transact(&wire::encode_start_auth_session(TPM_SE_POLICY, bank, &[0x11u8; 16]).unwrap())
        .unwrap();
    let sess = wire::decode_start_auth_session_response(&resp_start_sess).unwrap();

    let resp_policy_pcr = sim
        .transact(
            &wire::encode_policy_pcr(sess.session_handle, &[], std::slice::from_ref(&sel11))
                .unwrap(),
        )
        .unwrap();
    wire::decode_policy_pcr_response(&resp_policy_pcr).unwrap();

    let resp_policy_get_digest = sim
        .transact(&wire::encode_policy_get_digest(sess.session_handle).unwrap())
        .unwrap();
    let branch_a = wire::decode_policy_get_digest_response(&resp_policy_get_digest).unwrap();
    let branch_b = hash_for_bank(bank, b"branch-b");

    let resp_policy_or = sim
        .transact(
            &wire::encode_policy_or(sess.session_handle, &[branch_a.clone(), branch_b.clone()])
                .unwrap(),
        )
        .unwrap();
    wire::decode_policy_or_response(&resp_policy_or).unwrap();

    let approved_or = wire::compute_policy_or_digest(bank, &[branch_a, branch_b]).unwrap();
    let a_hash =
        wire::compute_policy_authorize_a_hash(bank, &approved_or, wire::PCRLOCK_POLICY_REF)
            .unwrap();

    // Create SRK + child signing authority + sign + verify + PolicyAuthorize.
    let srk_pub = wire::build_srk_ecc_p256_public(TPM_ALG_SHA256);
    let resp_create_primary = sim
        .transact(&wire::encode_create_primary(TPM_RH_OWNER, &srk_pub).unwrap())
        .unwrap();
    let srk = wire::decode_create_primary_response(&resp_create_primary).unwrap();

    let auth_tpl = wire::build_pcrlock_authority_child_public(bank);
    let user_auth = [0x42u8; 32];
    let resp_create_auth = sim
        .transact(
            &wire::encode_create_zeroizing(srk.object_handle, &user_auth, &[], &auth_tpl).unwrap(),
        )
        .unwrap();
    let auth_created = wire::decode_create_response(&resp_create_auth).unwrap();

    let resp_load_auth = sim
        .transact(
            &wire::encode_load(
                srk.object_handle,
                &auth_created.out_private,
                &auth_created.out_public,
            )
            .unwrap(),
        )
        .unwrap();
    let auth_loaded = wire::decode_load_response(&resp_load_auth).unwrap();

    let resp_sign = sim
        .transact(&wire::encode_sign_with_auth(auth_loaded.object_handle, &user_auth, &a_hash).unwrap())
        .unwrap();
    let sig = wire::decode_sign_response(&resp_sign).unwrap();

    let resp_verify_sig = sim
        .transact(&wire::encode_verify_signature(auth_loaded.object_handle, &a_hash, &sig).unwrap())
        .unwrap();
    let ticket = wire::decode_verify_signature_response(&resp_verify_sig).unwrap();

    let resp_policy_authorize = sim
        .transact(
            &wire::encode_policy_authorize(
                sess.session_handle,
                &approved_or,
                wire::PCRLOCK_POLICY_REF,
                &auth_loaded.name,
                &ticket,
            )
            .unwrap(),
        )
        .unwrap();
    wire::decode_policy_authorize_response(&resp_policy_authorize).unwrap();

    let authz_policy =
        wire::compute_policy_authorize_digest(bank, &auth_loaded.name, wire::PCRLOCK_POLICY_REF)
            .unwrap();
    let sealed_pub = wire::build_sealed_data_public(bank, &authz_policy).unwrap();
    let resp_create = sim
        .transact(&wire::encode_create(srk.object_handle, b"sealed-32b-secret-material-01234", &sealed_pub).unwrap())
        .unwrap();
    let sealed_created = wire::decode_create_response(&resp_create).unwrap();

    let resp_load = sim
        .transact(
            &wire::encode_load(
                srk.object_handle,
                &sealed_created.out_private,
                &sealed_created.out_public,
            )
            .unwrap(),
        )
        .unwrap();
    let sealed_loaded = wire::decode_load_response(&resp_load).unwrap();

    let resp_unseal = sim
        .transact(
            &wire::encode_unseal(
                sealed_loaded.object_handle,
                &AuthCommand::policy_session(sess.session_handle, false),
            )
            .unwrap(),
        )
        .unwrap();
    let unsealed = wire::decode_unseal_response(&resp_unseal).unwrap();
    assert_eq!(unsealed.as_slice(), b"sealed-32b-secret-material-01234");

    // Quote using AK.
    let ak_pub = wire::build_keyedhash_ak_public(bank);
    let ak = wire::decode_create_primary_response(
        &sim.transact(&wire::encode_create_primary(TPM_RH_ENDORSEMENT, &ak_pub).unwrap())
            .unwrap(),
    )
    .unwrap();
    let resp_quote = sim
        .transact(&wire::encode_quote(ak.object_handle, b"quote-nonce-1234", &[sel11]).unwrap())
        .unwrap();
    wire::decode_quote_response(&resp_quote).unwrap();

    let resp_flush = sim
        .transact(&wire::encode_flush_context(ak.object_handle).unwrap())
        .unwrap();
    wire::decode_flush_context_response(&resp_flush).unwrap();

    // Table of all 17 decoders: (name, expected_tag, valid_packet, decoder_fn)
    type DecoderFn = fn(&[u8]) -> Result<(), WireError>;
    let decoders: Vec<(&str, u16, Vec<u8>, DecoderFn)> = vec![
        ("startup", TPM_ST_NO_SESSIONS, resp_startup, |b| wire::decode_startup_response(b)),
        ("get_capability_pcrs", TPM_ST_NO_SESSIONS, resp_get_cap, |b| {
            wire::decode_get_capability_pcrs_response(b).map(|_| ())
        }),
        ("pcr_read", TPM_ST_NO_SESSIONS, resp_pcr_read, |b| {
            wire::decode_pcr_read_response(b).map(|_| ())
        }),
        ("pcr_extend", TPM_ST_SESSIONS, resp_pcr_extend, |b| wire::decode_pcr_extend_response(b)),
        ("start_auth_session", TPM_ST_NO_SESSIONS, resp_start_sess, |b| {
            wire::decode_start_auth_session_response(b).map(|_| ())
        }),
        ("policy_pcr", TPM_ST_NO_SESSIONS, resp_policy_pcr, |b| {
            wire::decode_policy_pcr_response(b)
        }),
        ("policy_or", TPM_ST_NO_SESSIONS, resp_policy_or, |b| wire::decode_policy_or_response(b)),
        ("policy_authorize", TPM_ST_NO_SESSIONS, resp_policy_authorize, |b| {
            wire::decode_policy_authorize_response(b)
        }),
        ("policy_get_digest", TPM_ST_NO_SESSIONS, resp_policy_get_digest, |b| {
            wire::decode_policy_get_digest_response(b).map(|_| ())
        }),
        ("create_primary", TPM_ST_SESSIONS, resp_create_primary, |b| {
            wire::decode_create_primary_response(b).map(|_| ())
        }),
        ("create", TPM_ST_SESSIONS, resp_create, |b| wire::decode_create_response(b).map(|_| ())),
        ("load", TPM_ST_SESSIONS, resp_load, |b| wire::decode_load_response(b).map(|_| ())),
        ("unseal", TPM_ST_SESSIONS, resp_unseal, |b| wire::decode_unseal_response(b).map(|_| ())),
        ("quote", TPM_ST_SESSIONS, resp_quote, |b| wire::decode_quote_response(b).map(|_| ())),
        ("sign", TPM_ST_SESSIONS, resp_sign, |b| wire::decode_sign_response(b).map(|_| ())),
        ("verify_signature", TPM_ST_NO_SESSIONS, resp_verify_sig, |b| {
            wire::decode_verify_signature_response(b).map(|_| ())
        }),
        ("flush_context", TPM_ST_NO_SESSIONS, resp_flush, |b| {
            wire::decode_flush_context_response(b)
        }),
    ];
    assert_eq!(decoders.len(), 17);

    // 1. Exhaustive prefix truncation, tag swap, trailing byte, and length mismatch for all 17!
    for (name, expected_tag, valid, decode) in &decoders {
        assert!(decode(valid).is_ok(), "{name}: valid packet must decode");

        // Exhaustive prefix truncation: 0..valid.len()
        for cut in 0..valid.len() {
            let err = decode(&valid[..cut]).expect_err(&format!(
                "{name}: prefix truncation len={cut}/{} must fail",
                valid.len()
            ));
            assert!(
                matches!(
                    err,
                    WireError::Truncated
                        | WireError::InvalidHeader
                        | WireError::MalformedField(_)
                        | WireError::Oversized
                ),
                "{name}: unexpected truncation error at len={cut}: {err:?}"
            );
        }

        // Tag swap: TPM_ST_NO_SESSIONS <-> TPM_ST_SESSIONS
        let swapped_tag = if *expected_tag == TPM_ST_NO_SESSIONS {
            TPM_ST_SESSIONS
        } else {
            TPM_ST_NO_SESSIONS
        };
        let mut swapped = valid.clone();
        swapped[0..2].copy_from_slice(&swapped_tag.to_be_bytes());
        assert_eq!(
            decode(&swapped),
            Err(WireError::UnexpectedTag {
                expected: *expected_tag,
                got: swapped_tag,
            }),
            "{name}: swapped tag must fail UnexpectedTag"
        );

        // Bogus tag 0x8003
        let mut bogus = valid.clone();
        bogus[0..2].copy_from_slice(&0x8003u16.to_be_bytes());
        assert_eq!(
            decode(&bogus),
            Err(WireError::InvalidHeader),
            "{name}: bogus tag must fail InvalidHeader"
        );

        // Trailing byte without updating header size
        let mut extra_raw = valid.clone();
        extra_raw.push(0xaa);
        assert_eq!(
            decode(&extra_raw),
            Err(WireError::TrailingBytes(1)),
            "{name}: raw trailing byte must fail TrailingBytes(1)"
        );

        // Trailing byte WITH updated header size (+1)
        let mut extra_hdr = valid.clone();
        extra_hdr.push(0x55);
        let new_sz = (extra_hdr.len() as u32).to_be_bytes();
        extra_hdr[2..6].copy_from_slice(&new_sz);
        assert!(
            decode(&extra_hdr).is_err(),
            "{name}: updated-size trailing byte must fail"
        );

        // For SESSIONS responses, corrupt parameterSize to overflow past auth area.
        if *expected_tag == TPM_ST_SESSIONS {
            let handle_count = match *name {
                "create_primary" | "load" => 1usize,
                _ => 0usize,
            };
            let param_sz_off = TPM_HEADER_LEN + handle_count * 4;
            let mut bad_psz = valid.clone();
            bad_psz[param_sz_off..param_sz_off + 4].copy_from_slice(&0x00ff_ffffu32.to_be_bytes());
            assert!(
                decode(&bad_psz).is_err(),
                "{name}: corrupted parameterSize must fail"
            );
        }
    }

    // 2. Targeted wire parser edge cases.
    // 2a. decode_get_capability_pcrs_response: wrong capability, count > 16, sizeofSelect in {0, 5}
    {
        let mut w = WireWriter::with_header_placeholder();
        w.write_u8(0);
        w.write_u32(TPM_CAP_PCRS + 1);
        w.write_u32(0);
        let pkt = w.finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS).unwrap();
        assert!(matches!(
            wire::decode_get_capability_pcrs_response(&pkt),
            Err(WireError::MalformedField(_))
        ));

        let mut w_many = WireWriter::with_header_placeholder();
        w_many.write_u8(0);
        w_many.write_u32(TPM_CAP_PCRS);
        w_many.write_u32(17);
        let pkt_many = w_many
            .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
            .unwrap();
        assert_eq!(
            wire::decode_get_capability_pcrs_response(&pkt_many),
            Err(WireError::Oversized)
        );

        for bad_sz in [0u8, 5u8] {
            let mut ws = WireWriter::with_header_placeholder();
            ws.write_u8(0);
            ws.write_u32(TPM_CAP_PCRS);
            ws.write_u32(1);
            ws.write_u16(TPM_ALG_SHA256);
            ws.write_u8(bad_sz);
            ws.write_bytes(&vec![0u8; usize::from(bad_sz)]);
            let pkts = ws
                .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
                .unwrap();
            assert!(matches!(
                wire::decode_get_capability_pcrs_response(&pkts),
                Err(WireError::MalformedField(_))
            ));
        }
    }

    // 2b. decode_start_auth_session_response: nonce_tpm > 64 bytes
    {
        let mut w = WireWriter::with_header_placeholder();
        w.write_u32(0x0300_0001);
        w.write_tpm2b(&[0xaa; 65]).unwrap();
        let pkt = w.finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS).unwrap();
        assert_eq!(
            wire::decode_start_auth_session_response(&pkt),
            Err(WireError::Oversized)
        );
    }

    // 2c. parse_public_area: KeyedHash, ECC (sym/scheme/kdf), RSA, unsupported type/scheme, trailing
    {
        // Valid ECC with ECDSA scheme + KDF
        let mut w_ecc = WireWriter::new();
        w_ecc.write_u16(TPM_ALG_ECC);
        w_ecc.write_u16(TPM_ALG_SHA256);
        w_ecc.write_u32(0);
        w_ecc.write_u16(0); // authPolicy
        w_ecc.write_u16(TPM_ALG_NULL); // sym
        w_ecc.write_u16(TPM_ALG_ECDSA);
        w_ecc.write_u16(TPM_ALG_SHA256);
        w_ecc.write_u16(wire::TPM_ECC_NIST_P256);
        w_ecc.write_u16(TPM_ALG_SHA256); // non-null kdf
        w_ecc.write_u16(TPM_ALG_SHA256); // kdf_hash
        w_ecc.write_tpm2b(&[1u8; 32]).unwrap();
        w_ecc.write_tpm2b(&[2u8; 32]).unwrap();
        let ecc_raw = w_ecc.finish_raw();
        let parsed_ecc = wire::parse_public_area(&ecc_raw).unwrap();
        assert_eq!(parsed_ecc.scheme_alg, TPM_ALG_ECDSA);
        let mut ecc_trailing = ecc_raw.clone();
        ecc_trailing.push(0);
        assert_eq!(
            wire::parse_public_area(&ecc_trailing),
            Err(WireError::TrailingBytes(1))
        );

        // Valid RSA with RSASSA
        let mut w_rsa = WireWriter::new();
        w_rsa.write_u16(TPM_ALG_RSA);
        w_rsa.write_u16(TPM_ALG_SHA256);
        w_rsa.write_u32(0);
        w_rsa.write_u16(0);
        w_rsa.write_u16(TPM_ALG_NULL);
        w_rsa.write_u16(TPM_ALG_RSASSA);
        w_rsa.write_u16(TPM_ALG_SHA256);
        w_rsa.write_u16(2048);
        w_rsa.write_u32(65537);
        w_rsa.write_tpm2b(&[3u8; 256]).unwrap();
        let rsa_raw = w_rsa.finish_raw();
        assert_eq!(wire::parse_public_area(&rsa_raw).unwrap().obj_type, TPM_ALG_RSA);

        // Unsupported public type & unsupported keyedhash scheme
        let mut w_bad_type = WireWriter::new();
        w_bad_type.write_u16(0x9999);
        w_bad_type.write_u16(TPM_ALG_SHA256);
        w_bad_type.write_u32(0);
        w_bad_type.write_u16(0);
        assert!(matches!(
            wire::parse_public_area(&w_bad_type.finish_raw()),
            Err(WireError::MalformedField(_))
        ));

        let mut w_bad_kh = WireWriter::new();
        w_bad_kh.write_u16(TPM_ALG_KEYEDHASH);
        w_bad_kh.write_u16(TPM_ALG_SHA256);
        w_bad_kh.write_u32(0);
        w_bad_kh.write_u16(0);
        w_bad_kh.write_u16(TPM_ALG_ECDSA); // invalid scheme for keyedhash
        assert!(matches!(
            wire::parse_public_area(&w_bad_kh.finish_raw()),
            Err(WireError::MalformedField(_))
        ));
    }

    // 2d. AttestQuote::parse: bad magic, bad attest_type, oversized signer/extra, trailing
    {
        let valid_attest = AttestQuote {
            magic: TPM_GENERATED_VALUE,
            attest_type: TPM_ST_ATTEST_QUOTE,
            qualified_signer: vec![0x11; 34],
            extra_data: vec![0x22; 16],
            clock_info: wire::TpmClockInfo {
                clock: 1,
                reset_count: 1,
                restart_count: 0,
                safe: 1,
            },
            firmware_version: 1,
            pcr_select: vec![PcrSelection::from_bank_and_pcrs(bank, &[11]).unwrap()],
            pcr_digest: vec![0x33; 48],
        };
        let raw = valid_attest.marshal().unwrap();
        assert_eq!(AttestQuote::parse(&raw).unwrap(), valid_attest);

        let mut bad_magic = raw.clone();
        bad_magic[0] ^= 0xff;
        assert!(matches!(
            AttestQuote::parse(&bad_magic),
            Err(WireError::MalformedField(_))
        ));

        let mut bad_type = raw.clone();
        bad_type[4..6].copy_from_slice(&0x8019u16.to_be_bytes());
        assert!(matches!(
            AttestQuote::parse(&bad_type),
            Err(WireError::MalformedField(_))
        ));

        let mut trailing = raw.clone();
        trailing.push(0x00);
        assert_eq!(AttestQuote::parse(&trailing), Err(WireError::TrailingBytes(1)));

        let mut oversized_signer = valid_attest.clone();
        oversized_signer.qualified_signer = vec![0x11; 129];
        let raw_ov = oversized_signer.marshal().unwrap();
        assert_eq!(AttestQuote::parse(&raw_ov), Err(WireError::Oversized));

        let mut oversized_extra = valid_attest;
        oversized_extra.extra_data = vec![0x22; 129];
        let raw_ex = oversized_extra.marshal().unwrap();
        assert_eq!(AttestQuote::parse(&raw_ex), Err(WireError::Oversized));
    }

    // 2e. TpmSignature::parse: HMAC/ECDSA/RSASSA bad hash, truncated, oversized, trailing
    {
        let sigs = [
            TpmSignature::Hmac {
                hash_alg: TPM_ALG_SHA384,
                digest: vec![0xab; 48],
            },
            TpmSignature::Ecdsa {
                hash_alg: TPM_ALG_SHA256,
                r: vec![0xcd; 32],
                s: vec![0xef; 32],
            },
            TpmSignature::Rsassa {
                hash_alg: TPM_ALG_SHA256,
                sig: vec![0x55; 256],
            },
        ];
        for s in &sigs {
            let b = s.marshal().unwrap();
            assert_eq!(TpmSignature::parse(&b).unwrap(), *s);
            assert!(TpmSignature::parse(&b[..b.len() - 1]).is_err());
            let mut tr = b.clone();
            tr.push(0);
            assert_eq!(TpmSignature::parse(&tr), Err(WireError::TrailingBytes(1)));
        }
        // Unknown HMAC hash alg & unknown sig alg
        let bad_hmac_hash = [0x00, 0x05, 0x99, 0x99, 0x00];
        assert!(matches!(
            TpmSignature::parse(&bad_hmac_hash),
            Err(WireError::MalformedField(_))
        ));
        let bad_sig_alg = [0x99, 0x99, 0x00, 0x0b];
        assert!(matches!(
            TpmSignature::parse(&bad_sig_alg),
            Err(WireError::MalformedField(_))
        ));
        // Oversized ECDSA r (> 128)
        let mut w_ov = WireWriter::new();
        w_ov.write_u16(TPM_ALG_ECDSA);
        w_ov.write_u16(TPM_ALG_SHA256);
        w_ov.write_tpm2b(&[1u8; 129]).unwrap();
        w_ov.write_tpm2b(&[2u8; 32]).unwrap();
        assert_eq!(
            TpmSignature::parse(&w_ov.finish_raw()),
            Err(WireError::Oversized)
        );
    }

    // 2f. AuthCommand::read_area (auth_size==0, >3 sessions) & validate_auth_responses (0B, >3, trunc)
    {
        let zero_auth_sz = 0u32.to_be_bytes();
        let mut r_empty = WireReader::new(&zero_auth_sz);
        assert!(matches!(
            AuthCommand::read_area(&mut r_empty),
            Err(WireError::MalformedField(_))
        ));

        let mut four_sess_body = WireWriter::new();
        for _ in 0..4 {
            four_sess_body.write_u32(wire::TPM_RS_PW);
            four_sess_body.write_u16(0);
            four_sess_body.write_u8(0);
            four_sess_body.write_u16(0);
        }
        let body = four_sess_body.finish_raw();
        let mut outer = WireWriter::new();
        outer.write_u32(body.len() as u32);
        outer.write_bytes(&body);
        let raw_four = outer.finish_raw();
        let mut r_four = WireReader::new(&raw_four);
        assert!(matches!(
            AuthCommand::read_area(&mut r_four),
            Err(WireError::MalformedField(_))
        ));

        // Sessions response with 0 auth response bytes -> Truncated
        let mut w_no_auth = WireWriter::with_header_placeholder();
        w_no_auth.write_u32(0); // param_size = 0, no auth response bytes
        let pkt_no_auth = w_no_auth
            .finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .unwrap();
        assert_eq!(
            wire::decode_pcr_extend_response(&pkt_no_auth),
            Err(WireError::Truncated)
        );

        // Sessions response with 4 auth responses -> MalformedField("too many auth responses")
        let mut w_four_auth = WireWriter::with_header_placeholder();
        w_four_auth.write_u32(0);
        for _ in 0..4 {
            wire::write_empty_auth_response(&mut w_four_auth);
        }
        let pkt_four_auth = w_four_auth
            .finish_packet(TPM_ST_SESSIONS, TPM_RC_SUCCESS)
            .unwrap();
        assert!(matches!(
            wire::decode_pcr_extend_response(&pkt_four_auth),
            Err(WireError::MalformedField(_))
        ));
    }

    // 2g. decode_hex & is_policy_or_auth_failure FMT1 P/S/N modifier bitmask matrix
    {
        assert!(wire::decode_hex("ABC0").is_err()); // uppercase rejected
        assert!(wire::decode_hex("abc").is_err()); // odd len rejected
        assert!(wire::decode_hex("0g").is_err()); // non-hex rejected
        assert_eq!(wire::decode_hex("01ab").unwrap(), vec![0x01, 0xab]);

        for base in [
            TPM_RC_POLICY_FAIL,
            TPM_RC_AUTH_FAIL,
            TPM_RC_BAD_AUTH,
            TPM_RC_INTEGRITY,
            TPM_RC_VALUE,
            TPM_RC_SIGNATURE,
            TPM_RC_TICKET,
        ] {
            for modifier in [0x0000u32, 0x0040, 0x0100, 0x0800, 0x0900, 0x0f40] {
                assert!(
                    wire::is_policy_or_auth_failure(base | modifier),
                    "expected policy/auth failure for rc=0x{:08x}",
                    base | modifier
                );
            }
        }
        assert!(!wire::is_policy_or_auth_failure(TPM_RC_SUCCESS));
        assert!(!wire::is_policy_or_auth_failure(TPM_RC_INITIALIZE));
        assert!(!wire::is_policy_or_auth_failure(TPM_RC_HANDLE));
    }

    // 3. 400-iter PRNG byte-mutation fuzz across all 17 decoders AND SimTpm2Transport::transact!
    let seed = 0x7050_2001_u64;
    let mut rng = Rng::new(seed);
    let seed_cmds = [
        wire::encode_startup(TPM_SU_CLEAR).unwrap(),
        wire::encode_get_capability(TPM_CAP_PCRS, 0, 16).unwrap(),
        wire::encode_pcr_read(&[PcrSelection::from_bank_and_pcrs(bank, &[11]).unwrap()]).unwrap(),
        wire::encode_pcr_extend(11, &[(bank, &[0xaa; 48])]).unwrap(),
        wire::encode_start_auth_session(TPM_SE_POLICY, bank, &[0x22u8; 16]).unwrap(),
        wire::encode_flush_context(0x8000_0000).unwrap(),
    ];

    for iter in 0..400usize {
        let (_, _, ref corpus, decode) = decoders[iter % decoders.len()];
        let mutated_resp = rng.mutate_bytes(corpus);
        let _ = decode(&mutated_resp);

        let base_cmd = &seed_cmds[iter % seed_cmds.len()];
        let mutated_cmd = if iter % 4 == 0 {
            let mut raw = vec![0u8; rng.next_usize(96)];
            rng.fill_bytes(&mut raw);
            raw
        } else {
            rng.mutate_bytes(base_cmd)
        };
        let sim_resp = sim
            .transact(&mutated_cmd)
            .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: sim.transact IO err: {e}"));
        let (hdr, _) = wire::parse_packet_header(&sim_resp).unwrap_or_else(|e| {
            panic!("seed={seed:#x} iter={iter}: sim returned invalid TCG header: {e:?}")
        });
        assert_eq!(
            hdr.size as usize,
            sim_resp.len(),
            "seed={seed:#x} iter={iter}: sim response size mismatch"
        );
    }
}

// ============================================================================
// Suite 2: PolicyAuthorize (H1/M1), Sim Tampering, PcrlockStore & PolicyOR 1..65
// ============================================================================

#[test]
fn tpm2_policy_authorize_sim_and_pcrlock_tampering() {
    let bank = PcrBank::Sha384;

    // --- Part A (H1): Forged authority CANNOT unseal after PCR 11 change ---
    {
        let dir = TempTestDir::new("h1-forged-auth");
        let state_dir = dir.path().join("state");
        let sim_state = dir.path().join("sim-seed.json");
        let spec = format!("sim:{}", sim_state.display());

        let secret = b"h1-pcrlock-luks2-volume-master-key";
        let (sealed_blob, real_authority_name) = {
            let mut b = open_device(&spec, Some(&state_dir)).unwrap();
            measure_boot(&mut b, b"legit-v1");
            let sealed = b
                .seal_secret(&TpmSealReq {
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    pre_unlock_only: true,
                    purpose: "luks2-var".into(),
                    plaintext_b64: STANDARD.encode(secret),
                    use_pcrlock: true,
                })
                .unwrap();
            let auth_name = b.pcrlock_authority_name().to_vec();
            (sealed, auth_name)
        };

        // Verify `$STATE/tpm2-pcrlock-authority.json` was persisted with `0o600` perms on Unix.
        let auth_path = state_dir.join(PCRLOCK_AUTHORITY_STATE_FILENAME);
        assert!(auth_path.is_file(), "pcrlock authority file must be persisted");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pcrlock authority file must be mode 0600");
        }

        // Reboot into EVIL boot (same persistent TPM hardware seed, different PCR 11).
        let mut raw_sim = SimTpm2Transport::new(SimTpm2Config {
            state_file: Some(sim_state.clone()),
            ..SimTpm2Config::default()
        })
        .unwrap();
        wire::decode_startup_response(
            &raw_sim
                .transact(&wire::encode_startup(TPM_SU_CLEAR).unwrap())
                .unwrap(),
        )
        .unwrap();
        let evil_d11 = hash_for_bank(bank, b"evil-kernel-uki");
        wire::decode_pcr_extend_response(
            &raw_sim
                .transact(&wire::encode_pcr_extend(PCR_UKI, &[(bank, &evil_d11)]).unwrap())
                .unwrap(),
        )
        .unwrap();

        // Extract plaintext envelope fields from LUKS2 token blob.
        let env_json: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(&sealed_blob.blob_b64).unwrap()).unwrap();
        let tpm_priv = STANDARD
            .decode(env_json["tpm_private_b64"].as_str().unwrap())
            .unwrap();
        let tpm_pub = STANDARD
            .decode(env_json["tpm_public_b64"].as_str().unwrap())
            .unwrap();

        let srk = wire::decode_create_primary_response(
            &raw_sim
                .transact(
                    &wire::encode_create_primary(
                        TPM_RH_OWNER,
                        &wire::build_srk_ecc_p256_public(TPM_ALG_SHA256),
                    )
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        let loaded_sealed = wire::decode_load_response(
            &raw_sim
                .transact(&wire::encode_load(srk.object_handle, &tpm_priv, &tpm_pub).unwrap())
                .unwrap(),
        )
        .unwrap();

        // H1 Attack 1: Attacker recreates legacy empty-auth TPM_RH_OWNER HMAC primary, signs live
        // evil PCR digest, gets a real TPMT_TK_VERIFIED ticket, calls PolicyAuthorize -> Unseal
        // MUST FAIL TPM_RC_POLICY_FAIL because authority_name != forged primary name!
        {
            let forged_primary = wire::decode_create_primary_response(
                &raw_sim
                    .transact(
                        &wire::encode_create_primary(
                            TPM_RH_OWNER,
                            &wire::build_pcrlock_authority_public(bank),
                        )
                        .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();
            assert_ne!(forged_primary.name, real_authority_name);

            let sess = wire::decode_start_auth_session_response(
                &raw_sim
                    .transact(
                        &wire::encode_start_auth_session(TPM_SE_POLICY, bank, &[0x31u8; 16])
                            .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();
            let sel = PcrSelection::from_bank_and_pcrs(bank, &PRE_UNLOCK_PCRS).unwrap();
            wire::decode_policy_pcr_response(
                &raw_sim
                    .transact(&wire::encode_policy_pcr(sess.session_handle, &[], &[sel]).unwrap())
                    .unwrap(),
            )
            .unwrap();
            let evil_policy = wire::decode_policy_get_digest_response(
                &raw_sim
                    .transact(&wire::encode_policy_get_digest(sess.session_handle).unwrap())
                    .unwrap(),
            )
            .unwrap();
            let evil_a_hash = wire::compute_policy_authorize_a_hash(
                bank,
                &evil_policy,
                wire::PCRLOCK_POLICY_REF,
            )
            .unwrap();
            let forged_sig = wire::decode_sign_response(
                &raw_sim
                    .transact(&wire::encode_sign(forged_primary.object_handle, &evil_a_hash).unwrap())
                    .unwrap(),
            )
            .unwrap();
            let forged_ticket = wire::decode_verify_signature_response(
                &raw_sim
                    .transact(
                        &wire::encode_verify_signature(
                            forged_primary.object_handle,
                            &evil_a_hash,
                            &forged_sig,
                        )
                        .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();

            // Using forged ticket with real_authority_name -> TPM_RC_TICKET!
            assert_eq!(
                wire::decode_policy_authorize_response(
                    &raw_sim
                        .transact(
                            &wire::encode_policy_authorize(
                                sess.session_handle,
                                &evil_policy,
                                wire::PCRLOCK_POLICY_REF,
                                &real_authority_name,
                                &forged_ticket,
                            )
                            .unwrap(),
                        )
                        .unwrap(),
                ),
                Err(WireError::TpmError(TPM_RC_TICKET))
            );

            // Using forged ticket with forged_primary.name succeeds PolicyAuthorize, then Unseal
            // MUST fail TPM_RC_POLICY_FAIL!
            wire::decode_policy_authorize_response(
                &raw_sim
                    .transact(
                        &wire::encode_policy_authorize(
                            sess.session_handle,
                            &evil_policy,
                            wire::PCRLOCK_POLICY_REF,
                            &forged_primary.name,
                            &forged_ticket,
                        )
                        .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                wire::decode_unseal_response(
                    &raw_sim
                        .transact(
                            &wire::encode_unseal(
                                loaded_sealed.object_handle,
                                &AuthCommand::policy_session(sess.session_handle, false),
                            )
                            .unwrap(),
                        )
                        .unwrap(),
                ),
                Err(WireError::TpmError(TPM_RC_POLICY_FAIL))
            );
        }

        // H1 Attack 2: Attacker creates a fresh SRK child authority with empty userAuth ->
        // different random Name -> Unseal MUST fail TPM_RC_POLICY_FAIL!
        {
            let child_tpl = wire::build_pcrlock_authority_child_public(bank);
            let child_created = wire::decode_create_response(
                &raw_sim
                    .transact(
                        &wire::encode_create_zeroizing(srk.object_handle, &[], &[], &child_tpl)
                            .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();
            let child_loaded = wire::decode_load_response(
                &raw_sim
                    .transact(
                        &wire::encode_load(
                            srk.object_handle,
                            &child_created.out_private,
                            &child_created.out_public,
                        )
                        .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();
            assert_ne!(child_loaded.name, real_authority_name);
        }

        // H1 Attack 3: Even if an attacker obtains the sealed `out_private` + `out_public`
        // (WITHOUT the 32B `user_auth` secret), `TPM2_Sign` with empty or wrong password MUST
        // fail closed with `TPM_RC_BAD_AUTH`!
        {
            let auth_json: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&auth_path).unwrap()).unwrap();
            let auth_priv = STANDARD
                .decode(auth_json["tpm_private_b64"].as_str().unwrap())
                .unwrap();
            let auth_pub = STANDARD
                .decode(auth_json["tpm_public_b64"].as_str().unwrap())
                .unwrap();
            let loaded_real = wire::decode_load_response(
                &raw_sim
                    .transact(
                        &wire::encode_load(srk.object_handle, &auth_priv, &auth_pub).unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();
            let evil_hash = hash_for_bank(bank, b"evil-approval");
            // Empty password rejected.
            assert_eq!(
                wire::decode_sign_response(
                    &raw_sim
                        .transact(&wire::encode_sign(loaded_real.object_handle, &evil_hash).unwrap())
                        .unwrap(),
                ),
                Err(WireError::TpmError(TPM_RC_BAD_AUTH))
            );
            // Wrong 32-byte password rejected.
            assert_eq!(
                wire::decode_sign_response(
                    &raw_sim
                        .transact(
                            &wire::encode_sign_with_auth(
                                loaded_real.object_handle,
                                &[0xffu8; 32],
                                &evil_hash,
                            )
                            .unwrap(),
                        )
                        .unwrap(),
                ),
                Err(WireError::TpmError(TPM_RC_BAD_AUTH))
            );
        }
    }

    // --- Part B (M1): Offline policy injection & signature corruption in tpm2-pcrlock.json ---
    {
        let dir = TempTestDir::new("m1-offline-launder");
        let state_dir = dir.path().join("state");
        let sim_state = dir.path().join("sim-seed.json");
        let spec = format!("sim:{}", sim_state.display());

        let pcrs_b = make_boot_pcrs(bank, b"legit-v2");
        let pcrs_evil = make_boot_pcrs(bank, b"evil-injected");

        let sealed = {
            let mut b = open_device(&spec, Some(&state_dir)).unwrap();
            measure_boot(&mut b, b"legit-v1");
            b.seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(b"m1-secret"),
                use_pcrlock: true,
            })
            .unwrap()
        };

        // Offline attacker injects `"evil-boot"` into `$STATE/tpm2-pcrlock.json` policies.
        let pcrlock_path = state_dir.join(PCRLOCK_STATE_FILENAME);
        let original_json = fs::read_to_string(&pcrlock_path).unwrap();
        let mut tampered: serde_json::Value = serde_json::from_str(&original_json).unwrap();
        tampered["policies"]["evil-boot"] = serde_json::to_value(&pcrs_evil).unwrap();
        fs::write(&pcrlock_path, serde_json::to_string_pretty(&tampered).unwrap()).unwrap();

        let mut reopened = open_device(&spec, Some(&state_dir)).unwrap();
        measure_boot(&mut reopened, b"legit-v1");

        // 1. unseal_secret fails closed EACCES.
        assert_eq!(
            reopened.unseal_secret(
                &Luks2Tpm2Token::from_seal_resp(0, &sealed).to_unseal_req(Some("luks2-var".into()))
            ),
            Err(Errno::EACCES)
        );
        // 2. M1: update_pcrlock(prune_others: false) MUST reject EACCES and NOT launder evil-boot!
        assert_eq!(
            reopened.update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: "legit-v2".into(),
                expected_pcrs: pcrs_b.clone(),
                prune_others: false,
            }),
            Err(Errno::EACCES)
        );
        // 3. seal_secret subset derivation (`[11]` instead of `[11,12,13]`) MUST reject EACCES!
        assert_eq!(
            reopened.seal_secret(&TpmSealReq {
                pcrs: vec![PCR_UKI],
                pre_unlock_only: true,
                purpose: "luks2-subset".into(),
                plaintext_b64: STANDARD.encode(b"sub"),
                use_pcrlock: true,
            }),
            Err(Errno::EACCES)
        );

        // 4. M1 early-return path: restore valid policies, flip 1 bit in signature_b64 ->
        //    seal_secret (exact selection `[11,12,13]`) AND update_pcrlock(prune_others=false)
        //    MUST BOTH fail closed with EACCES!
        let mut bad_sig_json: serde_json::Value = serde_json::from_str(&original_json).unwrap();
        let sig_str = bad_sig_json["approvals"]["11,12,13"]["signature_b64"]
            .as_str()
            .unwrap();
        let mut sig_bytes = STANDARD.decode(sig_str).unwrap();
        let last_idx = sig_bytes.len() - 1;
        sig_bytes[last_idx] ^= 0x01;
        bad_sig_json["approvals"]["11,12,13"]["signature_b64"] =
            serde_json::Value::String(STANDARD.encode(&sig_bytes));
        fs::write(
            &pcrlock_path,
            serde_json::to_string_pretty(&bad_sig_json).unwrap(),
        )
        .unwrap();

        let mut reopened2 = open_device(&spec, Some(&state_dir)).unwrap();
        measure_boot(&mut reopened2, b"legit-v1");
        assert_eq!(
            reopened2.seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(b"should-fail"),
                use_pcrlock: true,
            }),
            Err(Errno::EACCES)
        );
        assert_eq!(
            reopened2.update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: "legit-v2".into(),
                expected_pcrs: pcrs_b,
                prune_others: false,
            }),
            Err(Errno::EACCES)
        );
    }

    // --- Part C: Direct wire SimTpm2Transport PolicyAuthorize & Unseal tampering ---
    {
        let mut sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
        wire::decode_startup_response(
            &sim.transact(&wire::encode_startup(TPM_SU_CLEAR).unwrap())
                .unwrap(),
        )
        .unwrap();

        let srk = wire::decode_create_primary_response(
            &sim.transact(
                &wire::encode_create_primary(
                    TPM_RH_OWNER,
                    &wire::build_srk_ecc_p256_public(TPM_ALG_SHA256),
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let user_auth = [0x99u8; 32];
        let auth_created = wire::decode_create_response(
            &sim.transact(
                &wire::encode_create_zeroizing(
                    srk.object_handle,
                    &user_auth,
                    &[],
                    &wire::build_pcrlock_authority_child_public(bank),
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let auth_key = wire::decode_load_response(
            &sim.transact(
                &wire::encode_load(
                    srk.object_handle,
                    &auth_created.out_private,
                    &auth_created.out_public,
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();

        let sel = PcrSelection::from_bank_and_pcrs(bank, &[PCR_UKI]).unwrap();
        let policy_sess = wire::decode_start_auth_session_response(
            &sim.transact(
                &wire::encode_start_auth_session(TPM_SE_POLICY, bank, &[0x11u8; 16]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        wire::decode_policy_pcr_response(
            &sim.transact(
                &wire::encode_policy_pcr(
                    policy_sess.session_handle,
                    &[],
                    std::slice::from_ref(&sel),
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let live_digest = wire::decode_policy_get_digest_response(
            &sim.transact(&wire::encode_policy_get_digest(policy_sess.session_handle).unwrap())
                .unwrap(),
        )
        .unwrap();

        let a_hash =
            wire::compute_policy_authorize_a_hash(bank, &live_digest, wire::PCRLOCK_POLICY_REF)
                .unwrap();
        let sig = wire::decode_sign_response(
            &sim.transact(
                &wire::encode_sign_with_auth(auth_key.object_handle, &user_auth, &a_hash).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let valid_ticket = wire::decode_verify_signature_response(
            &sim.transact(&wire::encode_verify_signature(auth_key.object_handle, &a_hash, &sig).unwrap())
                .unwrap(),
        )
        .unwrap();

        // Wrong approved_policy -> TPM_RC_VALUE
        let mut wrong_approved = live_digest.clone();
        wrong_approved[0] ^= 0x01;
        assert_eq!(
            wire::decode_policy_authorize_response(
                &sim.transact(
                    &wire::encode_policy_authorize(
                        policy_sess.session_handle,
                        &wrong_approved,
                        wire::PCRLOCK_POLICY_REF,
                        &auth_key.name,
                        &valid_ticket,
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
            Err(WireError::TpmError(TPM_RC_VALUE))
        );

        // Swapped policy_ref -> TPM_RC_TICKET
        assert_eq!(
            wire::decode_policy_authorize_response(
                &sim.transact(
                    &wire::encode_policy_authorize(
                        policy_sess.session_handle,
                        &live_digest,
                        b"wrong-policy-ref",
                        &auth_key.name,
                        &valid_ticket,
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
            Err(WireError::TpmError(TPM_RC_TICKET))
        );

        // Wrong key_sign -> TPM_RC_TICKET
        let mut wrong_key_sign = auth_key.name.clone();
        wrong_key_sign[2] ^= 0xff;
        assert_eq!(
            wire::decode_policy_authorize_response(
                &sim.transact(
                    &wire::encode_policy_authorize(
                        policy_sess.session_handle,
                        &live_digest,
                        wire::PCRLOCK_POLICY_REF,
                        &wrong_key_sign,
                        &valid_ticket,
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
            Err(WireError::TpmError(TPM_RC_TICKET))
        );

        // Forged ticket hierarchy = TPM_RH_NULL or TPM_RH_ENDORSEMENT -> TPM_RC_TICKET
        for bad_hier in [TPM_RH_NULL, TPM_RH_ENDORSEMENT] {
            let mut bad_t = valid_ticket.clone();
            bad_t.hierarchy = bad_hier;
            assert_eq!(
                wire::decode_policy_authorize_response(
                    &sim.transact(
                        &wire::encode_policy_authorize(
                            policy_sess.session_handle,
                            &live_digest,
                            wire::PCRLOCK_POLICY_REF,
                            &auth_key.name,
                            &bad_t,
                        )
                        .unwrap(),
                    )
                    .unwrap(),
                ),
                Err(WireError::TpmError(TPM_RC_TICKET))
            );
        }

        // Wrong ticket tag (!= TPM_ST_VERIFIED) on wire -> TPM_RC_TICKET
        let mut raw_authz = wire::encode_policy_authorize(
            policy_sess.session_handle,
            &live_digest,
            wire::PCRLOCK_POLICY_REF,
            &auth_key.name,
            &valid_ticket,
        )
        .unwrap();
        let ticket_tag_pos = raw_authz.len() - (2 + 4 + 2 + valid_ticket.digest.len());
        raw_authz[ticket_tag_pos..ticket_tag_pos + 2].copy_from_slice(&0x8021u16.to_be_bytes());
        assert_eq!(
            wire::decode_policy_authorize_response(&sim.transact(&raw_authz).unwrap()),
            Err(WireError::TpmError(TPM_RC_TICKET))
        );

        // HMAC session rejected for PolicyAuthorize -> TPM_RC_HANDLE
        let hmac_sess = wire::decode_start_auth_session_response(
            &sim.transact(
                &wire::encode_start_auth_session(TPM_SE_HMAC, bank, &[0x22u8; 16]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            wire::decode_policy_authorize_response(
                &sim.transact(
                    &wire::encode_policy_authorize(
                        hmac_sess.session_handle,
                        &live_digest,
                        wire::PCRLOCK_POLICY_REF,
                        &auth_key.name,
                        &valid_ticket,
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
            Err(WireError::TpmError(TPM_RC_HANDLE))
        );

        // Seal an object under SHA-384 policy and test TRIAL session, password bypass, & cross-bank mismatch.
        let sealed_pub = wire::build_sealed_data_public(bank, &live_digest).unwrap();
        let created = wire::decode_create_response(
            &sim.transact(&wire::encode_create(srk.object_handle, b"secret-bytes", &sealed_pub).unwrap())
                .unwrap(),
        )
        .unwrap();
        let loaded = wire::decode_load_response(
            &sim.transact(
                &wire::encode_load(srk.object_handle, &created.out_private, &created.out_public)
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();

        // TRIAL session for Unseal -> TPM_RC_POLICY_FAIL
        let trial_sess = wire::decode_start_auth_session_response(
            &sim.transact(
                &wire::encode_start_auth_session(TPM_SE_TRIAL, bank, &[0x33u8; 16]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        wire::decode_policy_pcr_response(
            &sim.transact(&wire::encode_policy_pcr(trial_sess.session_handle, &[], &[sel]).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            wire::decode_unseal_response(
                &sim.transact(
                    &wire::encode_unseal(
                        loaded.object_handle,
                        &AuthCommand::policy_session(trial_sess.session_handle, false),
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
            Err(WireError::TpmError(TPM_RC_POLICY_FAIL))
        );

        // Password auth bypass -> TPM_RC_POLICY_FAIL
        assert_eq!(
            wire::decode_unseal_response(
                &sim.transact(
                    &wire::encode_unseal(loaded.object_handle, &AuthCommand::password_empty())
                        .unwrap(),
                )
                .unwrap(),
            ),
            Err(WireError::TpmError(TPM_RC_POLICY_FAIL))
        );

        // Cross-bank (SHA-256 session vs SHA-384 sealed object) -> TPM_RC_POLICY_FAIL
        let sha256_sess = wire::decode_start_auth_session_response(
            &sim.transact(
                &wire::encode_start_auth_session(TPM_SE_POLICY, PcrBank::Sha256, &[0x44u8; 16])
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let sel256 = PcrSelection::from_bank_and_pcrs(PcrBank::Sha256, &[PCR_UKI]).unwrap();
        wire::decode_policy_pcr_response(
            &sim.transact(
                &wire::encode_policy_pcr(sha256_sess.session_handle, &[], &[sel256]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            wire::decode_unseal_response(
                &sim.transact(
                    &wire::encode_unseal(
                        loaded.object_handle,
                        &AuthCommand::policy_session(sha256_sess.session_handle, false),
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
            Err(WireError::TpmError(TPM_RC_POLICY_FAIL))
        );
    }

    // --- Part D: Corrupt PcrlockStore JSON matrix & disjoint PCR sets ---
    {
        let dir = TempTestDir::new("pcrlock-json-corrupt");
        let state_dir = dir.path();
        let sim_path = state_dir.join("sim.json");
        let spec = format!("sim:{}", sim_path.display());

        let mut b = open_device(&spec, Some(state_dir)).unwrap();
        measure_boot(&mut b, b"json-v1");
        b.seal_secret(&TpmSealReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(b"x"),
            use_pcrlock: true,
        })
        .unwrap();

        // Disjoint PCR sets across policies -> EINVAL!
        let mut p11 = BTreeMap::new();
        p11.insert(PCR_UKI, "aa".repeat(48));
        let mut p12 = BTreeMap::new();
        p12.insert(PCR_CMDLINE_TRUST, "bb".repeat(48));
        let mut store = PcrlockStore::open(bank, None).unwrap();
        let dummy_name = vec![0x00, 0x0c, 0x11, 0x22];
        let dummy_pol =
            wire::compute_policy_authorize_digest(bank, &dummy_name, wire::PCRLOCK_POLICY_REF)
                .unwrap();
        let fake_sig = TpmSignature::Hmac {
            hash_alg: TPM_ALG_SHA384,
            digest: vec![0xab; 48],
        }
        .marshal()
        .unwrap();
        store
            .update_signed(
                &TpmPcrlockUpdateReq {
                    policy_id: "only-11".into(),
                    expected_pcrs: p11,
                    prune_others: false,
                },
                &dummy_name,
                &dummy_pol,
                |_| Ok(fake_sig.clone()),
            )
            .unwrap();
        assert_eq!(
            store.update_signed(
                &TpmPcrlockUpdateReq {
                    policy_id: "only-12".into(),
                    expected_pcrs: p12,
                    prune_others: false,
                },
                &dummy_name,
                &dummy_pol,
                |_| Ok(fake_sig.clone()),
            ),
            Err(Errno::EINVAL)
        );

        let pcrlock_path = state_dir.join(PCRLOCK_STATE_FILENAME);
        let valid_text = fs::read_to_string(&pcrlock_path).unwrap();
        let base_val: serde_json::Value = serde_json::from_str(&valid_text).unwrap();

        type JsonMutator = (&'static str, Box<dyn Fn(&mut serde_json::Value)>);
        let corruptions: Vec<JsonMutator> = vec![
            ("wrong_version", Box::new(|v| v["version"] = serde_json::json!(99))),
            ("wrong_bank", Box::new(|v| v["bank"] = serde_json::json!("sha256"))),
            (
                "inconsistent_authorize_policy",
                Box::new(|v| v["authorize_policy_hex"] = serde_json::json!("ff".repeat(48))),
            ),
            (
                "unknown_field",
                Box::new(|v| {
                    v.as_object_mut()
                        .unwrap()
                        .insert("extra_field".into(), serde_json::json!(1));
                }),
            ),
            (
                "unsorted_approval_pcrs",
                Box::new(|v| v["approvals"]["11,12,13"]["pcrs"] = serde_json::json!([13, 11, 12])),
            ),
            (
                "duplicate_approval_pcrs",
                Box::new(|v| v["approvals"]["11,12,13"]["pcrs"] = serde_json::json!([11, 11, 12])),
            ),
            (
                "sel_key_mismatch",
                Box::new(|v| {
                    let entry = v["approvals"].as_object_mut().unwrap().remove("11,12,13").unwrap();
                    v["approvals"]
                        .as_object_mut()
                        .unwrap()
                        .insert("11,12".into(), entry);
                }),
            ),
        ];

        for (label, mutate) in corruptions {
            let mut bad = base_val.clone();
            mutate(&mut bad);
            fs::write(&pcrlock_path, serde_json::to_string(&bad).unwrap()).unwrap();
            assert_eq!(
                PcrlockStore::open(bank, Some(state_dir)).err(),
                Some(Errno::EINVAL),
                "corrupt tpm2-pcrlock.json ({label}) must fail EINVAL"
            );
        }
    }

    // --- Part E: PolicyOR tree boundary counts N = 1, 2, 7, 8, 9, 10, 16, 17, 64, 65 ---
    {
        for &n in &[1usize, 2, 7, 8, 9, 10, 16, 17, 64, 65] {
            let branches: Vec<Vec<u8>> = (0..n)
                .map(|i| hash_for_bank(bank, format!("policy-or-leaf-{n}-{i}").as_bytes()))
                .collect();
            let root = compute_policy_or_tree_root(bank, &branches).unwrap();
            assert_eq!(root.len(), bank.digest_len());

            // Verify every single leaf 0..n reconstructs exact tree root!
            for (idx, leaf) in branches.iter().enumerate() {
                let steps = policy_or_steps_for_leaf(bank, &branches, leaf).unwrap();
                let mut cur = leaf.clone();
                for step in &steps {
                    assert!(
                        (2..=8).contains(&step.len()),
                        "N={n} leaf={idx}: PolicyOR step size {} out of 2..=8",
                        step.len()
                    );
                    assert!(
                        step.iter().any(|d| d == &cur),
                        "N={n} leaf={idx}: current digest missing from PolicyOR step"
                    );
                    cur = wire::compute_policy_or_digest(bank, step).unwrap();
                }
                assert_eq!(cur, root, "N={n} leaf={idx}: root mismatch");
            }

            // Missing leaf fails closed for N == 1 and N > 8.
            let rogue = hash_for_bank(bank, b"absent-leaf");
            if n == 1 || n > 8 {
                assert_eq!(
                    policy_or_steps_for_leaf(bank, &branches, &rogue),
                    Err(Errno::EACCES)
                );
            }
        }

        // Live SimTpm2Transport execution of PolicyOR chains for N in {1, 2, 8, 9, 17, 65}!
        for &n in &[1usize, 2, 8, 9, 17, 65] {
            let mut sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
            wire::decode_startup_response(
                &sim.transact(&wire::encode_startup(TPM_SU_CLEAR).unwrap())
                    .unwrap(),
            )
            .unwrap();
            let sel = PcrSelection::from_bank_and_pcrs(bank, &[PCR_UKI]).unwrap();
            let sess = wire::decode_start_auth_session_response(
                &sim.transact(
                    &wire::encode_start_auth_session(TPM_SE_POLICY, bank, &[0x66u8; 16]).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            wire::decode_policy_pcr_response(
                &sim.transact(&wire::encode_policy_pcr(sess.session_handle, &[], &[sel]).unwrap())
                    .unwrap(),
            )
            .unwrap();
            let live_leaf = wire::decode_policy_get_digest_response(
                &sim.transact(&wire::encode_policy_get_digest(sess.session_handle).unwrap())
                    .unwrap(),
            )
            .unwrap();

            // Place live_leaf at the very last position (n - 1) to stress the trailing chunk (e.g. 7+2 for n=9)!
            let mut branches: Vec<Vec<u8>> = (0..n.saturating_sub(1))
                .map(|i| hash_for_bank(bank, format!("sim-or-{n}-{i}").as_bytes()))
                .collect();
            branches.push(live_leaf.clone());
            let expected_root = compute_policy_or_tree_root(bank, &branches).unwrap();
            let steps = policy_or_steps_for_leaf(bank, &branches, &live_leaf).unwrap();
            for step in &steps {
                wire::decode_policy_or_response(
                    &sim.transact(&wire::encode_policy_or(sess.session_handle, step).unwrap())
                        .unwrap(),
                )
                .unwrap();
            }
            let final_digest = wire::decode_policy_get_digest_response(
                &sim.transact(&wire::encode_policy_get_digest(sess.session_handle).unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(final_digest, expected_root, "live sim PolicyOR mismatch for N={n}");
        }
    }

    // --- Part F: SealedBlobEnvelope tampering matrix ---
    {
        let dir = TempTestDir::new("env-tamper");
        let state_dir = dir.path().join("state");
        let sim_a = dir.path().join("sim-a.json");
        let sim_b = dir.path().join("sim-b.json");
        let mut backend = open_device(&format!("sim:{}", sim_a.display()), Some(&state_dir)).unwrap();
        measure_boot(&mut backend, b"env-v1");

        let sealed_pcrlock = backend
            .seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(b"envelope-secret-data"),
                use_pcrlock: true,
            })
            .unwrap();
        let sealed_direct = backend
            .seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(b"direct-secret-data"),
                use_pcrlock: false,
            })
            .unwrap();

        let base_env: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(&sealed_pcrlock.blob_b64).unwrap()).unwrap();

        type EnvMutator = (&'static str, Box<dyn Fn(&mut serde_json::Value)>);
        let env_mutations: Vec<EnvMutator> = vec![
            ("bank_downgrade", Box::new(|v| v["bank"] = serde_json::json!("sha256"))),
            ("pcrlock_downgrade", Box::new(|v| v["pcrlock"] = serde_json::json!(false))),
            ("purpose_swap", Box::new(|v| v["purpose"] = serde_json::json!("other-purpose"))),
            (
                "authority_name_swap",
                Box::new(|v| v["pcrlock_authority_name_hex"] = serde_json::json!("000c".to_owned() + &"aa".repeat(48))),
            ),
            (
                "authority_name_strip",
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("pcrlock_authority_name_hex");
                }),
            ),
            (
                "truncated_nonce",
                Box::new(|v| v["payload_nonce_b64"] = serde_json::json!(STANDARD.encode([1u8; 8]))),
            ),
            (
                "truncated_ct",
                Box::new(|v| v["payload_ct_b64"] = serde_json::json!(STANDARD.encode([2u8; 15]))),
            ),
        ];

        for (label, mutate) in env_mutations {
            let mut mutated = base_env.clone();
            mutate(&mut mutated);
            let blob_b64 = STANDARD.encode(serde_json::to_vec(&mutated).unwrap());
            assert_eq!(
                backend.unseal_secret(&TpmUnsealReq {
                    blob_b64,
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    bank: None,
                    policy_hash_hex: None,
                    pcrlock: false,
                    purpose: None,
                }),
                Err(Errno::EACCES),
                "tampered envelope ({label}) must fail closed EACCES"
            );
        }

        // req.pcrlock == true against non-pcrlock envelope -> EACCES
        assert_eq!(
            backend.unseal_secret(&TpmUnsealReq {
                blob_b64: sealed_direct.blob_b64.clone(),
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: Some(PcrBank::Sha384),
                policy_hash_hex: Some(sealed_direct.policy_hash_hex.clone()),
                pcrlock: true,
                purpose: Some("luks2-var".into()),
            }),
            Err(Errno::EACCES)
        );

        // Unsealing under a different TPM (different SRK hardware seed!) -> EACCES
        let mut other_tpm =
            open_device(&format!("sim:{}", sim_b.display()), Some(&state_dir)).unwrap();
        measure_boot(&mut other_tpm, b"env-v1");
        assert_eq!(
            other_tpm.unseal_secret(&TpmUnsealReq {
                blob_b64: sealed_pcrlock.blob_b64,
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: Some(PcrBank::Sha384),
                policy_hash_hex: None,
                pcrlock: true,
                purpose: Some("luks2-var".into()),
            }),
            Err(Errno::EACCES)
        );
        assert_eq!(
            other_tpm.unseal_secret(&TpmUnsealReq {
                blob_b64: sealed_direct.blob_b64,
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: Some(PcrBank::Sha384),
                policy_hash_hex: None,
                pcrlock: false,
                purpose: Some("luks2-var".into()),
            }),
            Err(Errno::EACCES)
        );
    }
}

// ============================================================================
// Suite 3: SHA-256 Fallback `pcrlock`, Empty Mask, RC_INITIALIZE, L1 & Faults
// ============================================================================

#[test]
fn tpm2_sha256_fallback_pcrlock_and_fault_injected_transport() {
    // 1. Full SHA-256-only hardware `pcrlock` lifecycle (10 policies -> multi-level PolicyOR,
    //    reboot into slot #9, unseal, prune_others, quote & verify).
    {
        let dir = TempTestDir::new("sha256-pcrlock");
        let state_dir = dir.path().join("state");
        let sim_file = dir.path().join("sim256.json");

        let make_backend = || {
            let sim = SimTpm2Transport::new(SimTpm2Config {
                enable_sha384: false,
                enable_sha256: true,
                state_file: Some(sim_file.clone()),
            })
            .unwrap();
            NativeTpm2Backend::new(sim.into(), Some(&state_dir)).unwrap()
        };

        let secret = b"sha256-only-pcrlock-multi-level-secret";
        let sealed = {
            let mut b = make_backend();
            assert_eq!(b.active_bank(), PcrBank::Sha256);
            assert!(b.fallback_from_sha384());
            measure_boot(&mut b, b"slot-0");

            for i in 0u8..10 {
                let tag = format!("slot-{i}");
                let expected = make_boot_pcrs(PcrBank::Sha256, tag.as_bytes());
                b.update_pcrlock(&TpmPcrlockUpdateReq {
                    policy_id: tag,
                    expected_pcrs: expected,
                    prune_others: false,
                })
                .unwrap();
            }
            assert_eq!(b.pcrlock_store().policy_ids().len(), 10);

            b.seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(secret),
                use_pcrlock: true,
            })
            .unwrap()
        };
        assert_eq!(sealed.bank, PcrBank::Sha256);
        assert!(sealed.pcrlock);

        // Simulated reboot into slot #9 -> unseal succeeds via SHA-256 multi-level PolicyOR!
        {
            let mut b9 = make_backend();
            measure_boot(&mut b9, b"slot-9");
            let unsealed = b9
                .unseal_secret(
                    &Luks2Tpm2Token::from_seal_resp(0, &sealed)
                        .to_unseal_req(Some("luks2-var".into())),
                )
                .unwrap();
            assert_eq!(STANDARD.decode(&unsealed.plaintext_b64).unwrap(), secret);
            assert_eq!(unsealed.bank, PcrBank::Sha256);
            assert!(unsealed.pcrlock_used);

            // Prune others to keep ONLY slot-9.
            let pruned = b9
                .update_pcrlock(&TpmPcrlockUpdateReq {
                    policy_id: "slot-9".into(),
                    expected_pcrs: make_boot_pcrs(PcrBank::Sha256, b"slot-9"),
                    prune_others: true,
                })
                .unwrap();
            assert_eq!(pruned.active_policies, vec!["slot-9"]);
            assert_eq!(pruned.pruned_policies.len(), 9);

            // Quote + verify over SHA-256.
            let nonce = b"sha256-pcrlock-quote-nonce";
            let quote = b9
                .quote_attestation(&TpmQuoteReq {
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    nonce_b64: STANDARD.encode(nonce),
                    bank: None,
                })
                .unwrap();
            assert_eq!(quote.bank, PcrBank::Sha256);
            verify_quote_attestation(&quote, nonce, None).unwrap();
            b9.verify_quote(&quote, nonce, None).unwrap();
        }

        // Reboot back into pruned slot-0 -> EACCES!
        {
            let mut b0 = make_backend();
            measure_boot(&mut b0, b"slot-0");
            assert_eq!(
                b0.unseal_secret(
                    &Luks2Tpm2Token::from_seal_resp(0, &sealed)
                        .to_unseal_req(Some("luks2-var".into())),
                ),
                Err(Errno::EACCES)
            );
        }
    }

    // 2. All-zero SHA-384 PCR selection mask fallback & TPM_RC_INITIALIZE on Startup!
    {
        struct CustomCapAndStartupTransport {
            inner: SimTpm2Transport,
        }
        impl Tpm2Transport for CustomCapAndStartupTransport {
            fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
                let (hdr, _) = wire::parse_packet_header(command).unwrap();
                if hdr.code == TPM2_CC_STARTUP {
                    // Start inner sim, then return TPM_RC_INITIALIZE (already started by firmware).
                    let _ = self.inner.transact(command)?;
                    return WireWriter::with_header_placeholder()
                        .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_INITIALIZE)
                        .map_err(|e| io::Error::other(e.to_string()));
                }
                if hdr.code == TPM2_CC_GET_CAPABILITY {
                    // Advertise SHA-384 with all-zero mask [0, 0, 0] + non-empty SHA-256!
                    let mut w = WireWriter::with_header_placeholder();
                    w.write_u8(0);
                    w.write_u32(TPM_CAP_PCRS);
                    wire::write_pcr_selection_list(
                        &mut w,
                        &[
                            PcrSelection {
                                hash_alg: TPM_ALG_SHA384,
                                pcr_select: vec![0x00, 0x00, 0x00],
                            },
                            PcrSelection {
                                hash_alg: TPM_ALG_SHA256,
                                pcr_select: vec![0xff, 0xff, 0xff],
                            },
                        ],
                    )
                    .unwrap();
                    return w
                        .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
                        .map_err(|e| io::Error::other(e.to_string()));
                }
                self.inner.transact(command)
            }

            fn backend_name(&self) -> &'static str {
                "mock-empty-sha384"
            }
        }

        let inner = SimTpm2Transport::new(SimTpm2Config {
            enable_sha384: false,
            enable_sha256: true,
            state_file: None,
        })
        .unwrap();
        let boxed: BoxedTransport =
            Box::<dyn Tpm2Transport>::from(Box::new(CustomCapAndStartupTransport { inner })).into();
        let backend = NativeTpm2Backend::new(boxed, None).unwrap();
        assert_eq!(backend.active_bank(), PcrBank::Sha256);
        assert!(backend.fallback_from_sha384());
        assert_eq!(backend.supported_banks(), &[PcrBank::Sha256]);
    }

    // 3. L1: read_pcrs_raw MUST reject unrequested PCR returned by malicious TPM without hanging!
    {
        struct AlwaysPcr0Transport {
            inner: SimTpm2Transport,
            read_calls: Arc<AtomicUsize>,
        }
        impl Tpm2Transport for AlwaysPcr0Transport {
            fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
                let (hdr, _) = wire::parse_packet_header(command).unwrap();
                if hdr.code == TPM2_CC_PCR_READ {
                    let count = self.read_calls.fetch_add(1, Ordering::SeqCst);
                    // First call during new() reads PCR 0 legitimately; subsequent reads always
                    // spoof PCR 0 regardless of requested PCR!
                    if count >= 1 {
                        let sel0 = PcrSelection::from_bank_and_pcrs(PcrBank::Sha384, &[0]).unwrap();
                        let spoof = wire::encode_pcr_read(&[sel0]).unwrap();
                        return self.inner.transact(&spoof);
                    }
                }
                self.inner.transact(command)
            }

            fn backend_name(&self) -> &'static str {
                "mock-pcr0-loop"
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let inner = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
        let boxed: BoxedTransport = Box::<dyn Tpm2Transport>::from(Box::new(AlwaysPcr0Transport {
            inner,
            read_calls: Arc::clone(&calls),
        }))
        .into();
        let backend = NativeTpm2Backend::new(boxed, None).unwrap();
        assert_eq!(
            backend.read_pcrs(&TpmReadPcrsReq {
                pcrs: vec![11],
                bank: Some(PcrBank::Sha384),
            }),
            Err(Errno::EIO)
        );
        assert!(calls.load(Ordering::SeqCst) <= 3, "read_pcrs must not loop");
    }

    // 4. Step-by-step fault-injection Tpm2Transport across new, measure, seal, unseal, quote!
    {
        #[derive(Clone, Copy)]
        enum FaultMode {
            Truncated,
            UnexpectedTag,
            TimedOut,
        }

        struct FaultState {
            arm_at: Option<(usize, FaultMode)>,
            counter: usize,
            flushed: BTreeSet<u32>,
            allocated: BTreeSet<u32>,
        }

        struct FaultTransport {
            inner: SimTpm2Transport,
            state: Arc<Mutex<FaultState>>,
        }

        impl Tpm2Transport for FaultTransport {
            fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
                let (hdr, mut r) = wire::parse_packet_header(command).unwrap();
                if hdr.code == TPM2_CC_FLUSH_CONTEXT {
                    if let Ok(h) = r.read_u32() {
                        self.state.lock().unwrap().flushed.insert(h);
                    }
                    // Always allow best-effort FlushContext cleanup to succeed!
                    return self.inner.transact(command);
                }

                let fault = {
                    let mut st = self.state.lock().unwrap();
                    let cur = st.counter;
                    st.counter += 1;
                    match st.arm_at {
                        Some((target, mode)) if target == cur => Some(mode),
                        _ => None,
                    }
                };

                if let Some(mode) = fault {
                    return match mode {
                        FaultMode::Truncated => Ok(vec![0x80, 0x01, 0, 0, 0, 20, 0, 0, 0, 0, 1]),
                        FaultMode::UnexpectedTag => {
                            let mut resp = self.inner.transact(command)?;
                            let tag = u16::from_be_bytes([resp[0], resp[1]]);
                            let swapped = if tag == TPM_ST_NO_SESSIONS {
                                TPM_ST_SESSIONS
                            } else {
                                TPM_ST_NO_SESSIONS
                            };
                            resp[0..2].copy_from_slice(&swapped.to_be_bytes());
                            Ok(resp)
                        }
                        FaultMode::TimedOut => {
                            Err(io::Error::new(io::ErrorKind::TimedOut, "injected timeout"))
                        }
                    };
                }

                let resp = self.inner.transact(command)?;
                // Track transient handles returned by CreatePrimary, Load, StartAuthSession.
                if resp.len() >= TPM_HEADER_LEN + 4 {
                    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
                    if rc == TPM_RC_SUCCESS
                        && matches!(
                            hdr.code,
                            wire::TPM2_CC_CREATE_PRIMARY
                                | wire::TPM2_CC_LOAD
                                | wire::TPM2_CC_START_AUTH_SESSION
                        )
                    {
                        let handle = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);
                        self.state.lock().unwrap().allocated.insert(handle);
                    }
                }
                Ok(resp)
            }

            fn backend_name(&self) -> &'static str {
                "fault-sim"
            }
        }

        for mode in [
            FaultMode::Truncated,
            FaultMode::UnexpectedTag,
            FaultMode::TimedOut,
        ] {
            let expected_err = match mode {
                FaultMode::TimedOut => Errno::ETIMEDOUT,
                FaultMode::Truncated | FaultMode::UnexpectedTag => Errno::EIO,
            };

            // Inject into `new()` at steps 0..20 (verifying failure while step < total_cmds,
            // clean Ok once past total_cmds, and ZERO leaked transient handles in every case).
            let mut new_failed_count = 0usize;
            for k in 0..20 {
                let state = Arc::new(Mutex::new(FaultState {
                    arm_at: Some((k, mode)),
                    counter: 0,
                    flushed: BTreeSet::new(),
                    allocated: BTreeSet::new(),
                }));
                let inner = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
                let boxed: BoxedTransport = Box::<dyn Tpm2Transport>::from(Box::new(FaultTransport {
                    inner,
                    state: Arc::clone(&state),
                }))
                .into();
                let res = NativeTpm2Backend::new(boxed, None);
                if let Err(e) = res {
                    assert_eq!(e, expected_err, "new() fault at step {k}");
                    new_failed_count += 1;
                }
                let st = state.lock().unwrap();
                for h in &st.allocated {
                    assert!(
                        st.flushed.contains(h),
                        "new() fault at step {k} leaked transient handle 0x{h:08x}"
                    );
                }
            }
            assert_eq!(new_failed_count, 5, "new() must execute 5 non-flush commands");

            // Initialize cleanly, then inject step-by-step across measure, seal, unseal (direct + pcrlock), quote!
            let state = Arc::new(Mutex::new(FaultState {
                arm_at: None,
                counter: 0,
                flushed: BTreeSet::new(),
                allocated: BTreeSet::new(),
            }));
            let inner = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
            let boxed: BoxedTransport = Box::<dyn Tpm2Transport>::from(Box::new(FaultTransport {
                inner,
                state: Arc::clone(&state),
            }))
            .into();
            let mut backend = NativeTpm2Backend::new(boxed, None).unwrap();
            let sealed_clean = backend
                .seal_secret(&TpmSealReq {
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    pre_unlock_only: true,
                    purpose: "fault-test".into(),
                    plaintext_b64: STANDARD.encode(b"fault-secret"),
                    use_pcrlock: false,
                })
                .unwrap();
            let sealed_pcrlock = backend
                .seal_secret(&TpmSealReq {
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    pre_unlock_only: true,
                    purpose: "fault-pcrlock".into(),
                    plaintext_b64: STANDARD.encode(b"fault-pcrlock-secret"),
                    use_pcrlock: true,
                })
                .unwrap();

            // Inject faults across seal_secret, unseal_secret (direct + pcrlock), measure_event, quote_attestation.
            let mut seal_fails = 0usize;
            for k in 0..20 {
                {
                    let mut st = state.lock().unwrap();
                    st.counter = 0;
                    st.allocated.clear();
                    st.flushed.clear();
                    st.arm_at = Some((k, mode));
                }
                let res = backend.seal_secret(&TpmSealReq {
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    pre_unlock_only: true,
                    purpose: "fault-seal".into(),
                    plaintext_b64: STANDARD.encode(b"secret"),
                    use_pcrlock: false,
                });
                if let Err(e) = res {
                    assert_eq!(e, expected_err, "seal fault at step {k}");
                    seal_fails += 1;
                }
                let st = state.lock().unwrap();
                for h in &st.allocated {
                    assert!(st.flushed.contains(h), "seal leaked handle 0x{h:08x}");
                }
            }
            assert!(seal_fails >= 3);

            let mut unseal_fails = 0usize;
            for k in 0..20 {
                {
                    let mut st = state.lock().unwrap();
                    st.counter = 0;
                    st.allocated.clear();
                    st.flushed.clear();
                    st.arm_at = Some((k, mode));
                }
                let res = backend.unseal_secret(&TpmUnsealReq {
                    blob_b64: sealed_clean.blob_b64.clone(),
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    bank: Some(PcrBank::Sha384),
                    policy_hash_hex: Some(sealed_clean.policy_hash_hex.clone()),
                    pcrlock: false,
                    purpose: Some("fault-test".into()),
                });
                if let Err(e) = res {
                    assert_eq!(e, expected_err, "unseal fault at step {k}");
                    unseal_fails += 1;
                }
                let st = state.lock().unwrap();
                for h in &st.allocated {
                    assert!(st.flushed.contains(h), "unseal leaked handle 0x{h:08x}");
                }
            }
            assert!(unseal_fails >= 5);

            let mut pcrlock_unseal_fails = 0usize;
            for k in 0..20 {
                {
                    let mut st = state.lock().unwrap();
                    st.counter = 0;
                    st.allocated.clear();
                    st.flushed.clear();
                    st.arm_at = Some((k, mode));
                }
                let res = backend.unseal_secret(&TpmUnsealReq {
                    blob_b64: sealed_pcrlock.blob_b64.clone(),
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    bank: Some(PcrBank::Sha384),
                    policy_hash_hex: Some(sealed_pcrlock.policy_hash_hex.clone()),
                    pcrlock: true,
                    purpose: Some("fault-pcrlock".into()),
                });
                if let Err(e) = res {
                    assert_eq!(e, expected_err, "pcrlock unseal fault at step {k}");
                    pcrlock_unseal_fails += 1;
                }
                let st = state.lock().unwrap();
                for h in &st.allocated {
                    assert!(
                        st.flushed.contains(h),
                        "pcrlock unseal leaked handle 0x{h:08x}"
                    );
                }
            }
            assert!(pcrlock_unseal_fails >= 9);

            for k in 0..2 {
                {
                    let mut st = state.lock().unwrap();
                    st.counter = 0;
                    st.allocated.clear();
                    st.flushed.clear();
                    st.arm_at = Some((k, mode));
                }
                let res = backend.measure_event(&TpmMeasureReq {
                    pcr: PCR_UKI,
                    event_type: "fault".into(),
                    description: "fault".into(),
                    digest_hex: None,
                    data_b64: Some(STANDARD.encode(b"x")),
                });
                assert_eq!(res.err(), Some(expected_err), "measure fault at step {k}");
            }

            let mut quote_fails = 0usize;
            for k in 0..10 {
                {
                    let mut st = state.lock().unwrap();
                    st.counter = 0;
                    st.allocated.clear();
                    st.flushed.clear();
                    st.arm_at = Some((k, mode));
                }
                let res = backend.quote_attestation(&TpmQuoteReq {
                    pcrs: vec![PCR_UKI],
                    nonce_b64: STANDARD.encode(b"nonce-fault-1234"),
                    bank: None,
                });
                if let Err(e) = res {
                    assert_eq!(e, expected_err, "quote fault at step {k}");
                    quote_fails += 1;
                }
                let st = state.lock().unwrap();
                for h in &st.allocated {
                    assert!(st.flushed.contains(h), "quote leaked handle 0x{h:08x}");
                }
            }
            assert!(quote_fails >= 3);
        }
    }
}

// ============================================================================
// Suite 4: SwtpmSocketTransport Raw/MSSIM & verify_quote_attestation Tamper
// ============================================================================

#[cfg(unix)]
#[test]
fn tpm2_swtpm_socketpair_framing_and_verify_quote_tamper() {
    use std::os::unix::net::UnixStream;

    let startup_cmd = wire::encode_startup(TPM_SU_CLEAR).unwrap();
    let valid_startup_resp = WireWriter::with_header_placeholder()
        .finish_packet(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS)
        .unwrap();

    // Helper: spawn a one-shot UnixStream responder and run SwtpmSocketTransport::transact.
    let run_one_shot = |framing: SwtpmFraming, reply_bytes: Vec<u8>| -> io::Result<Vec<u8>> {
        let (client, mut server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            // Drain incoming request frame before writing crafted reply.
            match framing {
                SwtpmFraming::Raw => {
                    let mut hdr = [0u8; TPM_HEADER_LEN];
                    let _ = server.read_exact(&mut hdr);
                    let len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
                    if len > TPM_HEADER_LEN {
                        let mut rest = vec![0u8; len - TPM_HEADER_LEN];
                        let _ = server.read_exact(&mut rest);
                    }
                }
                SwtpmFraming::Mssim => {
                    let mut prefix = [0u8; 9];
                    let _ = server.read_exact(&mut prefix);
                    let len =
                        u32::from_be_bytes([prefix[5], prefix[6], prefix[7], prefix[8]]) as usize;
                    let mut body = vec![0u8; len];
                    let _ = server.read_exact(&mut body);
                }
            }
            let _ = server.write_all(&reply_bytes);
            let _ = server.flush();
        });
        let mut transport = SwtpmSocketTransport::from_unix_stream(client, framing);
        let res = transport.transact(&startup_cmd);
        handle.join().unwrap();
        res
    };

    // 1. Raw framing: valid roundtrip, truncated header, truncated body, bad responseSize.
    assert_eq!(
        run_one_shot(SwtpmFraming::Raw, valid_startup_resp.clone()).unwrap(),
        valid_startup_resp
    );
    assert_eq!(
        run_one_shot(SwtpmFraming::Raw, valid_startup_resp[..5].to_vec())
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    let mut raw_trunc_body = valid_startup_resp.clone();
    raw_trunc_body[2..6].copy_from_slice(&20u32.to_be_bytes());
    raw_trunc_body.extend_from_slice(&[1, 2, 3]); // 13B instead of 20B
    assert_eq!(
        run_one_shot(SwtpmFraming::Raw, raw_trunc_body)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );

    // 2. MSSIM framing: valid roundtrip, resp_len < 10, resp_len > MAX, mismatch responseSize,
    //    truncated body, truncated ACK.
    let mut mssim_valid = Vec::new();
    mssim_valid.extend_from_slice(&(valid_startup_resp.len() as u32).to_be_bytes());
    mssim_valid.extend_from_slice(&valid_startup_resp);
    mssim_valid.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        run_one_shot(SwtpmFraming::Mssim, mssim_valid).unwrap(),
        valid_startup_resp
    );

    // resp_len < 10 -> InvalidData
    assert_eq!(
        run_one_shot(SwtpmFraming::Mssim, 9u32.to_be_bytes().to_vec())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    // resp_len > MAX_TPM_PACKET_BYTES -> InvalidData
    assert_eq!(
        run_one_shot(
            SwtpmFraming::Mssim,
            ((MAX_TPM_PACKET_BYTES as u32) + 1).to_be_bytes().to_vec(),
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::InvalidData
    );
    // resp_len != header.responseSize -> InvalidData
    let mut mssim_mismatch = Vec::new();
    let mut bogus_resp = valid_startup_resp.clone();
    bogus_resp.push(0x00); // 11B frame, header still declares 10B!
    mssim_mismatch.extend_from_slice(&(bogus_resp.len() as u32).to_be_bytes());
    mssim_mismatch.extend_from_slice(&bogus_resp);
    mssim_mismatch.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        run_one_shot(SwtpmFraming::Mssim, mssim_mismatch)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    // Truncated body -> UnexpectedEof
    let mut mssim_trunc_body = Vec::new();
    mssim_trunc_body.extend_from_slice(&10u32.to_be_bytes());
    mssim_trunc_body.extend_from_slice(&valid_startup_resp[..4]);
    assert_eq!(
        run_one_shot(SwtpmFraming::Mssim, mssim_trunc_body)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    // Truncated ACK -> UnexpectedEof
    let mut mssim_trunc_ack = Vec::new();
    mssim_trunc_ack.extend_from_slice(&(valid_startup_resp.len() as u32).to_be_bytes());
    mssim_trunc_ack.extend_from_slice(&valid_startup_resp);
    mssim_trunc_ack.extend_from_slice(&[0u8; 2]); // only 2 of 4 ACK bytes
    assert_eq!(
        run_one_shot(SwtpmFraming::Mssim, mssim_trunc_ack)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );

    // 3. verify_quote_attestation comprehensive tamper matrix!
    let sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();
    measure_boot(&mut backend, b"quote-matrix-v1");
    let nonce = b"quote-tamper-matrix-nonce-123456";
    let valid_quote = backend
        .quote_attestation(&TpmQuoteReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            nonce_b64: STANDARD.encode(nonce),
            bank: None,
        })
        .unwrap();
    let expected_pcrs = valid_quote.pcrs.clone();
    let base_attest = verify_quote_attestation(&valid_quote, nonce, Some(&expected_pcrs)).unwrap();

    // Empty expected_nonce -> EINVAL
    assert_eq!(
        verify_quote_attestation(&valid_quote, b"", Some(&expected_pcrs)),
        Err(Errno::EINVAL)
    );

    // Wrong nonce in nonce_b64 -> EACCES
    let mut q = valid_quote.clone();
    q.nonce_b64 = STANDARD.encode(b"different-nonce");
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // Wrong nonce in attest.extra_data (while resp.nonce_b64 matches expected_nonce) -> EACCES
    let mut a_bad_extra = base_attest.clone();
    a_bad_extra.extra_data = b"other-extra".to_vec();
    let mut q = valid_quote.clone();
    q.quote_b64 = STANDARD.encode(a_bad_extra.marshal().unwrap());
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // Invalid base64 in nonce_b64 / quote_b64 / signature_b64 / ak_pub_b64 -> EACCES
    for field in 0..4 {
        let mut q = valid_quote.clone();
        match field {
            0 => q.nonce_b64 = "!!!not-b64!!!".into(),
            1 => q.quote_b64 = "!!!not-b64!!!".into(),
            2 => q.signature_b64 = "!!!not-b64!!!".into(),
            _ => q.ak_pub_b64 = "!!!not-b64!!!".into(),
        }
        assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));
    }

    // Mismatched AK qualified_signer -> EACCES
    let mut a_bad_signer = base_attest.clone();
    a_bad_signer.qualified_signer[2] ^= 0x01;
    let mut q = valid_quote.clone();
    q.quote_b64 = STANDARD.encode(a_bad_signer.marshal().unwrap());
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // Mismatched signature_alg -> EACCES
    let mut q = valid_quote.clone();
    q.signature_alg = "hmac-sha256".into();
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // Wrong pcr_select hash alg -> EACCES
    let mut a_bad_alg = base_attest.clone();
    a_bad_alg.pcr_select[0].hash_alg = TPM_ALG_SHA1;
    let mut q = valid_quote.clone();
    q.quote_b64 = STANDARD.encode(a_bad_alg.marshal().unwrap());
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // Missing PCR index in resp.pcrs -> EACCES
    let mut q = valid_quote.clone();
    q.pcrs.remove(&PCR_EXTRA_SIDECARS);
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // Extra PCR index in resp.pcrs -> EACCES
    let mut q = valid_quote.clone();
    q.pcrs.insert(14, "00".repeat(48));
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // Composite PCR digest mismatch -> EACCES
    let mut a_bad_dig = base_attest;
    a_bad_dig.pcr_digest[0] ^= 0xff;
    let mut q = valid_quote.clone();
    q.quote_b64 = STANDARD.encode(a_bad_dig.marshal().unwrap());
    assert_eq!(verify_quote_attestation(&q, nonce, None), Err(Errno::EACCES));

    // expected_pcrs length mismatch & value mismatch -> EACCES
    let mut exp_short = expected_pcrs.clone();
    exp_short.remove(&PCR_UKI);
    assert_eq!(
        verify_quote_attestation(&valid_quote, nonce, Some(&exp_short)),
        Err(Errno::EACCES)
    );
    let mut exp_wrong = expected_pcrs;
    exp_wrong.insert(PCR_UKI, "ee".repeat(48));
    assert_eq!(
        verify_quote_attestation(&valid_quote, nonce, Some(&exp_wrong)),
        Err(Errno::EACCES)
    );
}
