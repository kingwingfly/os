use super::*;
use os_abi::tpm_ctl::{
    Luks2Tpm2Token, PCR_CMDLINE_TRUST, PCR_EXTRA_SIDECARS, PCR_UKI, PRE_UNLOCK_PCRS,
    STAGE2_EXT_PCR,
};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::thread;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).expect("CSPRNG available");
        let dir = std::env::temp_dir().join(format!(
            "os-tpm2-test-{label}-{}-{}",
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

fn measure_data(backend: &mut NativeTpm2Backend, pcr: u8, event_type: &str, desc: &str, data: &[u8]) -> TpmMeasureResp {
    backend
        .measure_event(&TpmMeasureReq {
            pcr,
            event_type: event_type.to_owned(),
            description: desc.to_owned(),
            digest_hex: None,
            data_b64: Some(STANDARD.encode(data)),
        })
        .expect("measure_event succeeds")
}

#[test]
fn wire_codec_bounds_and_malformed_responses_never_panic() {
    // Empty & truncated headers.
    assert_eq!(wire::parse_packet_header(&[]), Err(WireError::Truncated));
    assert_eq!(wire::parse_packet_header(&[0x80, 0x01, 0, 0]), Err(WireError::Truncated));

    // Invalid tag.
    let bad_tag = [0x12, 0x34, 0, 0, 0, 10, 0, 0, 0, 0];
    assert_eq!(wire::parse_packet_header(&bad_tag), Err(WireError::InvalidHeader));

    // Oversized declared length.
    let oversized = [0x80, 0x01, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0];
    assert_eq!(wire::parse_packet_header(&oversized), Err(WireError::InvalidHeader));

    // Declared length < 10.
    let tiny = [0x80, 0x01, 0, 0, 0, 9, 0, 0, 0, 0];
    assert_eq!(wire::parse_packet_header(&tiny), Err(WireError::InvalidHeader));

    // Declared length larger than buffer.
    let truncated_body = [0x80, 0x01, 0, 0, 0, 14, 0, 0, 0, 0, 1, 2];
    assert_eq!(
        wire::parse_packet_header(&truncated_body),
        Err(WireError::Truncated)
    );

    // Trailing garbage past declared length.
    let trailing = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0, 0xaa];
    assert_eq!(
        wire::parse_packet_header(&trailing),
        Err(WireError::TrailingBytes(1))
    );

    // TPM error response (TPM_ST_NO_SESSIONS + TPM_RC_POLICY_FAIL) decodes cleanly on session cmds.
    let err_pkt = wire::WireWriter::with_header_placeholder()
        .finish_packet(wire::TPM_ST_NO_SESSIONS, wire::TPM_RC_POLICY_FAIL)
        .unwrap();
    assert_eq!(
        wire::decode_unseal_response(&err_pkt),
        Err(WireError::TpmError(wire::TPM_RC_POLICY_FAIL))
    );
    assert!(wire::is_policy_or_auth_failure(wire::TPM_RC_POLICY_FAIL));
    assert!(wire::is_policy_or_auth_failure(0x0000_099d)); // FMT1 session-1 POLICY_FAIL
    assert!(wire::is_policy_or_auth_failure(wire::TPM_RC_INTEGRITY));
    assert!(!wire::is_policy_or_auth_failure(wire::TPM_RC_SUCCESS));

    // Malformed PCR_Read response with truncated TPM2B digest never panics.
    let mut w = wire::WireWriter::with_header_placeholder();
    w.write_u32(1); // pcr_update_counter
    w.write_u32(1); // 1 selection
    w.write_u16(wire::TPM_ALG_SHA384);
    w.write_u8(3);
    w.write_bytes(&[0x01, 0x00, 0x00]); // PCR 0
    w.write_u32(1); // 1 digest
    w.write_u16(48); // claims 48 bytes, provides only 4!
    w.write_bytes(&[1, 2, 3, 4]);
    let malformed = w
        .finish_packet(wire::TPM_ST_NO_SESSIONS, wire::TPM_RC_SUCCESS)
        .unwrap();
    assert_eq!(
        wire::decode_pcr_read_response(&malformed),
        Err(WireError::Truncated)
    );

    // Mismatched PCR_Read selection bit count vs TPML_DIGEST count.
    let mut w2 = wire::WireWriter::with_header_placeholder();
    w2.write_u32(1);
    w2.write_u32(1);
    w2.write_u16(wire::TPM_ALG_SHA256);
    w2.write_u8(3);
    w2.write_bytes(&[0x03, 0x00, 0x00]); // 2 PCRs selected (0, 1)
    w2.write_u32(1); // only 1 digest provided
    w2.write_tpm2b(&[0u8; 32]).unwrap();
    let mismatch = w2
        .finish_packet(wire::TPM_ST_NO_SESSIONS, wire::TPM_RC_SUCCESS)
        .unwrap();
    assert!(matches!(
        wire::decode_pcr_read_response(&mismatch),
        Err(WireError::MalformedField(_))
    ));
}

#[test]
fn trial_policy_session_matches_offline_policy_pcr_and_policy_or_digests() {
    for bank in [PcrBank::Sha384, PcrBank::Sha256] {
        let mut sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
        let startup = wire::encode_startup(wire::TPM_SU_CLEAR).unwrap();
        wire::decode_startup_response(&sim.transact(&startup).unwrap()).unwrap();

        let d1 = wire::hash_for_bank(bank, b"boot-a-uki");
        let d2 = wire::hash_for_bank(bank, b"boot-b-uki");
        let pcr_a = wire::hash_chunks(bank, &[&vec![0u8; bank.digest_len()], &d1]);
        let pcr_b = wire::hash_chunks(bank, &[&vec![0u8; bank.digest_len()], &d2]);

        let mut map_a = BTreeMap::new();
        map_a.insert(PCR_UKI, pcr_a);
        let mut map_b = BTreeMap::new();
        map_b.insert(PCR_UKI, pcr_b);

        let comp_a = wire::compute_pcr_composite_digest(bank, &map_a).unwrap();
        let comp_b = wire::compute_pcr_composite_digest(bank, &map_b).unwrap();
        let offline_a = wire::compute_policy_pcr_digest(bank, &[PCR_UKI], &comp_a).unwrap();
        let offline_b = wire::compute_policy_pcr_digest(bank, &[PCR_UKI], &comp_b).unwrap();
        let offline_or =
            wire::compute_policy_or_digest(bank, &[offline_a.clone(), offline_b.clone()]).unwrap();

        // Execute real TPM2_StartAuthSession(TRIAL) -> TPM2_PolicyPCR -> TPM2_PolicyGetDigest
        // -> TPM2_PolicyOR -> TPM2_PolicyGetDigest over wire.rs!
        let nonce = [0x42u8; 16];
        let start_cmd = wire::encode_start_auth_session(wire::TPM_SE_TRIAL, bank, &nonce).unwrap();
        let sess =
            wire::decode_start_auth_session_response(&sim.transact(&start_cmd).unwrap()).unwrap();

        let sel = wire::PcrSelection::from_bank_and_pcrs(bank, &[PCR_UKI]).unwrap();
        let pcr_cmd = wire::encode_policy_pcr(sess.session_handle, &comp_a, &[sel]).unwrap();
        wire::decode_policy_pcr_response(&sim.transact(&pcr_cmd).unwrap()).unwrap();

        let get_cmd = wire::encode_policy_get_digest(sess.session_handle).unwrap();
        let trial_pcr_digest =
            wire::decode_policy_get_digest_response(&sim.transact(&get_cmd).unwrap()).unwrap();
        assert_eq!(trial_pcr_digest, offline_a);

        let or_cmd =
            wire::encode_policy_or(sess.session_handle, &[offline_a, offline_b]).unwrap();
        wire::decode_policy_or_response(&sim.transact(&or_cmd).unwrap()).unwrap();

        let trial_or_digest =
            wire::decode_policy_get_digest_response(&sim.transact(&get_cmd).unwrap()).unwrap();
        assert_eq!(trial_or_digest, offline_or);

        let flush = wire::encode_flush_context(sess.session_handle).unwrap();
        wire::decode_flush_context_response(&sim.transact(&flush).unwrap()).unwrap();
    }
}

#[test]
fn sha384_measure_extend_read_and_ndjson_event_log() {
    let sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();

    assert!(backend.has_tpm2());
    let status = backend.status().unwrap();
    assert!(status.has_tpm2);
    assert_eq!(status.backend, "tpm2-sim");
    assert_eq!(status.active_bank, Some(PcrBank::Sha384));
    assert!(!status.fallback_from_sha384);
    assert_eq!(status.pre_unlock_pcrs, vec![11, 12, 13]);
    assert_eq!(status.stage2_ext_pcr, 14);
    // Initial bank-selection event is recorded without mutating PCR 0.
    assert_eq!(status.event_count, 1);

    let initial_pcrs = backend.read_pcrs(&TpmReadPcrsReq::default()).unwrap();
    assert_eq!(initial_pcrs.bank, PcrBank::Sha384);
    assert_eq!(initial_pcrs.pcrs.len(), 24);
    assert_eq!(initial_pcrs.pcrs[&0], "0".repeat(96));

    // Measure UKI (PCR 11), cmdline (PCR 12), sidecar (PCR 13), and second UKI component (PCR 11).
    let m1 = measure_data(&mut backend, PCR_UKI, "uki-kernel", "vmlinuz-6.12", b"kernel-image-v1");
    assert_eq!(m1.bank, PcrBank::Sha384);
    assert_eq!(m1.sequence, 2);
    let d1 = hash_for_bank(PcrBank::Sha384, b"kernel-image-v1");
    let expected_pcr11_step1 = predict_pcr_extend(PcrBank::Sha384, None, &[&d1]).unwrap();
    assert_eq!(m1.event_digest_hex, encode_hex(&d1));
    assert_eq!(m1.new_pcr_value_hex, expected_pcr11_step1);

    // Pre-computed digest_hex extend on PCR 11.
    let d1b = hash_for_bank(PcrBank::Sha384, b"initramfs-v1");
    let m1b = backend
        .measure_event(&TpmMeasureReq {
            pcr: PCR_UKI,
            event_type: "uki-initrd".into(),
            description: "initrd.img".into(),
            digest_hex: Some(encode_hex(&d1b)),
            data_b64: None,
        })
        .unwrap();
    let expected_pcr11_step2 = predict_pcr_extend(PcrBank::Sha384, None, &[&d1, &d1b]).unwrap();
    assert_eq!(m1b.new_pcr_value_hex, expected_pcr11_step2);

    let m2 = measure_data(
        &mut backend,
        PCR_CMDLINE_TRUST,
        "cmdline",
        "ro root=LABEL=sysroot",
        b"ro root=LABEL=sysroot",
    );
    let m3 = measure_data(
        &mut backend,
        PCR_EXTRA_SIDECARS,
        "sidecar",
        "10-hardening.conf",
        b"sidecar-payload",
    );

    let read = backend
        .read_pcrs(&TpmReadPcrsReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha384),
        })
        .unwrap();
    assert_eq!(read.pcrs[&PCR_UKI], expected_pcr11_step2);
    assert_eq!(read.pcrs[&PCR_CMDLINE_TRUST], m2.new_pcr_value_hex);
    assert_eq!(read.pcrs[&PCR_EXTRA_SIDECARS], m3.new_pcr_value_hex);

    // Verify NDJSON event log formatting and parsing.
    let ndjson = backend.render_event_log_ndjson();
    let lines: Vec<&str> = ndjson.lines().collect();
    assert_eq!(lines.len(), 5); // 1 bank-select + 4 measurements
    let parsed: Vec<TpmEventLogEntry> = lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("valid NDJSON entry"))
        .collect();
    assert_eq!(parsed[0].event_type, "tpm2-bank-select");
    assert_eq!(parsed[0].bank, PcrBank::Sha384);
    assert_eq!(parsed[1].pcr, PCR_UKI);
    assert_eq!(parsed[2].pcr_after_hex, expected_pcr11_step2);
    assert_eq!(parsed[3].pcr, PCR_CMDLINE_TRUST);
    assert_eq!(parsed[4].pcr, PCR_EXTRA_SIDECARS);
    for (idx, entry) in parsed.iter().enumerate() {
        assert_eq!(entry.sequence, (idx + 1) as u64);
    }
}

#[test]
fn sha384_absent_hardware_fallback_to_sha256() {
    // Hardware with NO supported PCR banks fails closed with ENODEV.
    let no_banks = SimTpm2Transport::new(SimTpm2Config {
        enable_sha384: false,
        enable_sha256: false,
        state_file: None,
    })
    .unwrap();
    assert_eq!(
        NativeTpm2Backend::new(no_banks.into(), None).err(),
        Some(Errno::ENODEV)
    );

    // Hardware with SHA-384 absent and SHA-256 present explicitly falls back to SHA-256.
    let sha256_only = SimTpm2Transport::new(SimTpm2Config {
        enable_sha384: false,
        enable_sha256: true,
        state_file: None,
    })
    .unwrap();
    let mut backend = NativeTpm2Backend::new(sha256_only.into(), None).unwrap();

    let status = backend.status().unwrap();
    assert!(status.has_tpm2);
    assert_eq!(status.active_bank, Some(PcrBank::Sha256));
    assert!(status.fallback_from_sha384);
    assert!(backend.fallback_from_sha384());

    let log = backend.event_log().unwrap();
    assert_eq!(log.active_bank, Some(PcrBank::Sha256));
    assert!(log.fallback_from_sha384);
    assert_eq!(log.events.len(), 1);
    assert_eq!(log.events[0].event_type, "tpm2-bank-select");
    assert!(log.events[0].description.contains("SHA-256"));

    // Requesting unavailable SHA-384 bank explicitly returns EOPNOTSUPP.
    assert_eq!(
        backend.read_pcrs(&TpmReadPcrsReq {
            pcrs: vec![11],
            bank: Some(PcrBank::Sha384),
        }),
        Err(Errno::EOPNOTSUPP)
    );

    // Full SHA-256 measure + seal + unseal + quote roundtrip succeeds.
    measure_data(&mut backend, PCR_UKI, "uki", "vmlinuz", b"sha256-kernel");
    measure_data(&mut backend, PCR_CMDLINE_TRUST, "cmdline", "ro", b"ro");
    measure_data(&mut backend, PCR_EXTRA_SIDECARS, "sidecar", "none", b"none");

    let secret = b"sha256-fallback-luks-key-0123456789";
    let sealed = backend
        .seal_secret(&TpmSealReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(secret),
            use_pcrlock: false,
        })
        .unwrap();
    assert_eq!(sealed.bank, PcrBank::Sha256);
    assert_eq!(sealed.policy_hash_hex.len(), 64);

    let unsealed = backend
        .unseal_secret(&TpmUnsealReq {
            blob_b64: sealed.blob_b64,
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha256),
            policy_hash_hex: Some(sealed.policy_hash_hex),
            pcrlock: false,
            purpose: Some("luks2-var".into()),
        })
        .unwrap();
    assert_eq!(STANDARD.decode(&unsealed.plaintext_b64).unwrap(), secret);

    let nonce = b"sha256-quote-nonce-1234";
    let quote = backend
        .quote_attestation(&TpmQuoteReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            nonce_b64: STANDARD.encode(nonce),
            bank: None,
        })
        .unwrap();
    assert_eq!(quote.bank, PcrBank::Sha256);
    assert_eq!(quote.signature_alg, "hmac-sha256");
    backend.verify_quote(&quote, nonce, None).unwrap();
}

#[test]
fn pre_unlock_pcr_11_12_13_seal_unseal_roundtrip_and_luks2_token() {
    let sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();

    measure_data(&mut backend, PCR_UKI, "uki", "os-v1.efi", b"uki-v1");
    measure_data(&mut backend, PCR_CMDLINE_TRUST, "cmdline", "ro quiet", b"ro quiet");
    measure_data(&mut backend, PCR_EXTRA_SIDECARS, "sidecar", "confext-a", b"confext-a");

    // 1. Seal 32-byte LUKS2 master key and wrap in Luks2Tpm2Token.
    let luks_key = [0xab_u8; 32];
    let seal_resp = backend
        .seal_secret(&TpmSealReq {
            pcrs: vec![13, 11, 12], // unsorted input is canonicalized to [11, 12, 13]
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(luks_key),
            use_pcrlock: false,
        })
        .unwrap();
    assert_eq!(seal_resp.bank, PcrBank::Sha384);
    assert_eq!(seal_resp.pcrs, vec![11, 12, 13]);
    assert!(!seal_resp.pcrlock);

    let token = Luks2Tpm2Token::from_seal_resp(0, &seal_resp);
    token.validate(true).unwrap();

    // Extending Stage 2 PCR 14 MUST NOT break pre-unlock PCR 11-13 unsealing!
    measure_data(&mut backend, STAGE2_EXT_PCR, "sysext", "devtools.raw", b"devtools-v1");

    let unseal_req = token.to_unseal_req(Some("luks2-var".into()));
    let unsealed = backend.unseal_secret(&unseal_req).unwrap();
    assert_eq!(STANDARD.decode(&unsealed.plaintext_b64).unwrap(), luks_key);
    assert_eq!(unsealed.pcrs, vec![11, 12, 13]);
    assert!(!unsealed.pcrlock_used);

    // Wrong purpose MUST fail closed with EACCES (prevents cross-purpose replay).
    let wrong_purpose = token.to_unseal_req(Some("systemd-creds".into()));
    assert_eq!(backend.unseal_secret(&wrong_purpose), Err(Errno::EACCES));

    // 2. Seal a large 8 KiB credential payload (exceeds hardware 128B MAX_SYM_DATA).
    let big_secret: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    let big_sealed = backend
        .seal_secret(&TpmSealReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            pre_unlock_only: true,
            purpose: "systemd-creds".into(),
            plaintext_b64: STANDARD.encode(&big_secret),
            use_pcrlock: false,
        })
        .unwrap();
    let big_unsealed = backend
        .unseal_secret(&TpmUnsealReq {
            blob_b64: big_sealed.blob_b64,
            pcrs: Vec::new(),
            bank: None,
            policy_hash_hex: None,
            pcrlock: false,
            purpose: Some("systemd-creds".into()),
        })
        .unwrap();
    assert_eq!(STANDARD.decode(&big_unsealed.plaintext_b64).unwrap(), big_secret);
}

#[test]
fn wrong_pcr_unseal_and_blob_tamper_fail_closed_eacces() {
    let sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();

    measure_data(&mut backend, PCR_UKI, "uki", "os-v1.efi", b"uki-v1");
    measure_data(&mut backend, PCR_CMDLINE_TRUST, "cmdline", "ro", b"ro");
    measure_data(&mut backend, PCR_EXTRA_SIDECARS, "sidecar", "s1", b"s1");

    let secret = b"top-secret-var-volume-key";
    let sealed = backend
        .seal_secret(&TpmSealReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(secret),
            use_pcrlock: false,
        })
        .unwrap();

    // Tamper 1: invalid blob bytes.
    assert_eq!(
        backend.unseal_secret(&TpmUnsealReq {
            blob_b64: STANDARD.encode(b"not-valid-envelope"),
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha384),
            policy_hash_hex: None,
            pcrlock: false,
            purpose: None,
        }),
        Err(Errno::EACCES)
    );

    // Tamper 2: flip a bit inside tpm_private_b64.
    let raw_env = STANDARD.decode(&sealed.blob_b64).unwrap();
    let mut env_json: serde_json::Value = serde_json::from_slice(&raw_env).unwrap();
    {
        let mut priv_bytes = STANDARD
            .decode(env_json["tpm_private_b64"].as_str().unwrap())
            .unwrap();
        let last = priv_bytes.len() - 1;
        priv_bytes[last] ^= 0x01;
        env_json["tpm_private_b64"] = serde_json::Value::String(STANDARD.encode(&priv_bytes));
    }
    let tampered_priv_blob = STANDARD.encode(serde_json::to_vec(&env_json).unwrap());
    assert_eq!(
        backend.unseal_secret(&TpmUnsealReq {
            blob_b64: tampered_priv_blob,
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha384),
            policy_hash_hex: Some(sealed.policy_hash_hex.clone()),
            pcrlock: false,
            purpose: Some("luks2-var".into()),
        }),
        Err(Errno::EACCES)
    );

    // Tamper 3: flip a bit inside payload_ct_b64.
    let mut env_json2: serde_json::Value = serde_json::from_slice(&raw_env).unwrap();
    {
        let mut ct_bytes = STANDARD
            .decode(env_json2["payload_ct_b64"].as_str().unwrap())
            .unwrap();
        ct_bytes[0] ^= 0x80;
        env_json2["payload_ct_b64"] = serde_json::Value::String(STANDARD.encode(&ct_bytes));
    }
    let tampered_ct_blob = STANDARD.encode(serde_json::to_vec(&env_json2).unwrap());
    assert_eq!(
        backend.unseal_secret(&TpmUnsealReq {
            blob_b64: tampered_ct_blob,
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha384),
            policy_hash_hex: Some(sealed.policy_hash_hex.clone()),
            pcrlock: false,
            purpose: Some("luks2-var".into()),
        }),
        Err(Errno::EACCES)
    );

    // Tamper 4: direct password-auth bypass attempt against SimTpm2Transport::TPM2_Unseal fails!
    {
        let priv_bytes = STANDARD
            .decode(env_json2["tpm_private_b64"].as_str().unwrap())
            .unwrap();
        let pub_bytes = STANDARD
            .decode(env_json2["tpm_public_b64"].as_str().unwrap())
            .unwrap();
        let mut guard = backend.transport.lock().unwrap();
        let srk = create_srk_primary(&mut guard, wire::TPM_ALG_SHA256).unwrap();
        let load_cmd = wire::encode_load(srk.object_handle, &priv_bytes, &pub_bytes).unwrap();
        let loaded = wire::decode_load_response(&guard.transact(&load_cmd).unwrap()).unwrap();
        let pw_unseal =
            wire::encode_unseal(loaded.object_handle, &wire::AuthCommand::password_empty())
                .unwrap();
        let pw_resp = wire::decode_unseal_response(&guard.transact(&pw_unseal).unwrap());
        assert_eq!(pw_resp, Err(WireError::TpmError(wire::TPM_RC_POLICY_FAIL)));
        flush_handle_best_effort(&mut guard, loaded.object_handle);
        flush_handle_best_effort(&mut guard, srk.object_handle);
    }

    // Wrong-PCR rejection: extend PCR 11 -> unseal MUST fail closed with EACCES!
    measure_data(&mut backend, PCR_UKI, "tamper", "evil-kernel-patch", b"evil");
    assert_eq!(
        backend.unseal_secret(&TpmUnsealReq {
            blob_b64: sealed.blob_b64,
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha384),
            policy_hash_hex: Some(sealed.policy_hash_hex),
            pcrlock: false,
            purpose: Some("luks2-var".into()),
        }),
        Err(Errno::EACCES)
    );
}

#[test]
fn pre_unlock_structural_guard_rejects_pcr_14_with_einval() {
    let sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();

    // pre_unlock_only: true with PCR 14 MUST be rejected with EINVAL.
    assert_eq!(
        backend.seal_secret(&TpmSealReq {
            pcrs: vec![11, 12, 13, STAGE2_EXT_PCR],
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(b"key"),
            use_pcrlock: false,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        backend.seal_secret(&TpmSealReq {
            pcrs: vec![STAGE2_EXT_PCR],
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(b"key"),
            use_pcrlock: false,
        }),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        backend.seal_secret(&TpmSealReq {
            pcrs: vec![0, 7],
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(b"key"),
            use_pcrlock: false,
        }),
        Err(Errno::EINVAL)
    );

    // Explicit non-pre-unlock seal allows PCR 14 (e.g. post-boot workload credential).
    let post_boot = backend
        .seal_secret(&TpmSealReq {
            pcrs: vec![11, 12, 13, STAGE2_EXT_PCR],
            pre_unlock_only: false,
            purpose: "post-boot-cred".into(),
            plaintext_b64: STANDARD.encode(b"post-boot-secret"),
            use_pcrlock: false,
        })
        .unwrap();
    assert_eq!(post_boot.pcrs, vec![11, 12, 13, 14]);
    let unsealed = backend
        .unseal_secret(&TpmUnsealReq {
            blob_b64: post_boot.blob_b64,
            pcrs: vec![11, 12, 13, 14],
            bank: Some(PcrBank::Sha384),
            policy_hash_hex: Some(post_boot.policy_hash_hex),
            pcrlock: false,
            purpose: Some("post-boot-cred".into()),
        })
        .unwrap();
    assert_eq!(
        STANDARD.decode(&unsealed.plaintext_b64).unwrap(),
        b"post-boot-secret"
    );

    // update_pcrlock MUST reject PCR 14 and wrong-bank digest lengths with EINVAL.
    let mut bad_pcrs = BTreeMap::new();
    bad_pcrs.insert(PCR_UKI, "a".repeat(96));
    bad_pcrs.insert(STAGE2_EXT_PCR, "b".repeat(96));
    assert_eq!(
        backend.update_pcrlock(&TpmPcrlockUpdateReq {
            policy_id: "bad-slot".into(),
            expected_pcrs: bad_pcrs,
            prune_others: false,
        }),
        Err(Errno::EINVAL)
    );

    let mut sha256_len_on_sha384 = BTreeMap::new();
    sha256_len_on_sha384.insert(PCR_UKI, "a".repeat(64));
    assert_eq!(
        backend.update_pcrlock(&TpmPcrlockUpdateReq {
            policy_id: "wrong-bank".into(),
            expected_pcrs: sha256_len_on_sha384,
            prune_others: false,
        }),
        Err(Errno::EINVAL)
    );
}

#[test]
fn pcrlock_policy_or_upgrade_roundtrip_across_simulated_reboot_and_prune() {
    let dir = TempTestDir::new("pcrlock-reboot");
    let state_dir = dir.path().join("state");
    let sim_state_file = dir.path().join("tpm2-hw-seed.json");
    let spec = format!("sim:{}", sim_state_file.display());

    // Predict pre-unlock PCR values for Boot A, Boot B (staged upgrade), and Boot C (unpredicted).
    let make_boot_pcrs = |tag: &[u8]| -> BTreeMap<u8, String> {
        let mut m = BTreeMap::new();
        let d11 = hash_for_bank(PcrBank::Sha384, &[b"uki:", tag].concat());
        let d12 = hash_for_bank(PcrBank::Sha384, &[b"cmd:", tag].concat());
        let d13 = hash_for_bank(PcrBank::Sha384, &[b"ext:", tag].concat());
        m.insert(PCR_UKI, predict_pcr_extend(PcrBank::Sha384, None, &[&d11]).unwrap());
        m.insert(
            PCR_CMDLINE_TRUST,
            predict_pcr_extend(PcrBank::Sha384, None, &[&d12]).unwrap(),
        );
        m.insert(
            PCR_EXTRA_SIDECARS,
            predict_pcr_extend(PcrBank::Sha384, None, &[&d13]).unwrap(),
        );
        m
    };

    let measure_boot = |backend: &mut NativeTpm2Backend, tag: &[u8]| {
        measure_data(backend, PCR_UKI, "uki", "kernel", &[b"uki:", tag].concat());
        measure_data(
            backend,
            PCR_CMDLINE_TRUST,
            "cmdline",
            "cmdline",
            &[b"cmd:", tag].concat(),
        );
        measure_data(
            backend,
            PCR_EXTRA_SIDECARS,
            "sidecar",
            "sidecars",
            &[b"ext:", tag].concat(),
        );
    };

    let pcrs_a = make_boot_pcrs(b"boot-a-v1");
    let pcrs_b = make_boot_pcrs(b"boot-b-v2");
    let secret = b"luks2-var-master-key-pcrlock-upgrade";

    // === Boot A: measure Boot A, register {boot-a, boot-b}, seal under PolicyAuthorize ===
    let (blob_ab, upd_ab_root_check) = {
        let mut boot_a = open_device(&spec, Some(&state_dir)).unwrap();
        measure_boot(&mut boot_a, b"boot-a-v1");
        let live_a = boot_a
            .read_pcrs(&TpmReadPcrsReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: None,
            })
            .unwrap()
            .pcrs;
        assert_eq!(live_a, pcrs_a);

        let upd_a = boot_a
            .update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: "boot-a".into(),
                expected_pcrs: pcrs_a.clone(),
                prune_others: false,
            })
            .unwrap();
        assert_eq!(upd_a.active_policies, vec!["boot-a"]);
        assert!(upd_a.pruned_policies.is_empty());

        let upd_ab = boot_a
            .update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: "boot-b".into(),
                expected_pcrs: pcrs_b.clone(),
                prune_others: false,
            })
            .unwrap();
        assert_eq!(upd_ab.active_policies, vec!["boot-a", "boot-b"]);
        assert_ne!(upd_ab.policy_hash_hex, upd_a.policy_hash_hex);
        assert!(state_dir.join(PCRLOCK_STATE_FILENAME).exists());

        let sealed = boot_a
            .seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(secret),
                use_pcrlock: true,
            })
            .unwrap();
        assert!(sealed.pcrlock);
        assert_eq!(sealed.policy_hash_hex, boot_a.pcrlock_authorize_policy_hex());

        // Unseal works immediately under Boot A.
        let out_a = boot_a
            .unseal_secret(&Luks2Tpm2Token::from_seal_resp(0, &sealed).to_unseal_req(Some("luks2-var".into())))
            .unwrap();
        assert_eq!(STANDARD.decode(&out_a.plaintext_b64).unwrap(), secret);
        assert!(out_a.pcrlock_used);
        (sealed, upd_ab.policy_hash_hex)
    };

    // === Simulated Reboot #1 into predicted Boot B (reopen persistent state_file + state_dir) ===
    {
        let mut boot_b = open_device(&spec, Some(&state_dir)).unwrap();
        // Verify volatile PCRs were reset to all-zeros on fresh boot!
        let fresh_pcrs = boot_b
            .read_pcrs(&TpmReadPcrsReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: None,
            })
            .unwrap()
            .pcrs;
        assert_eq!(fresh_pcrs[&PCR_UKI], "0".repeat(96));

        measure_boot(&mut boot_b, b"boot-b-v2");
        let unseal_req =
            Luks2Tpm2Token::from_seal_resp(0, &blob_ab).to_unseal_req(Some("luks2-var".into()));
        let out_b = boot_b.unseal_secret(&unseal_req).unwrap();
        assert_eq!(STANDARD.decode(&out_b.plaintext_b64).unwrap(), secret);
        assert!(out_b.pcrlock_used);
    }

    // === Simulated Reboot #2 into unpredicted Boot C -> MUST fail EACCES ===
    {
        let mut boot_c = open_device(&spec, Some(&state_dir)).unwrap();
        measure_boot(&mut boot_c, b"boot-c-evil");
        let unseal_req =
            Luks2Tpm2Token::from_seal_resp(0, &blob_ab).to_unseal_req(Some("luks2-var".into()));
        assert_eq!(boot_c.unseal_secret(&unseal_req), Err(Errno::EACCES));
    }

    // === Simulated Reboot #3 into Boot B: bless-boot prunes Boot A (`prune_others: true`) ===
    let blob_b_only = {
        let mut boot_b = open_device(&spec, Some(&state_dir)).unwrap();
        measure_boot(&mut boot_b, b"boot-b-v2");
        let pruned = boot_b
            .update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: "boot-b".into(),
                expected_pcrs: pcrs_b.clone(),
                prune_others: true,
            })
            .unwrap();
        assert_eq!(pruned.active_policies, vec!["boot-b"]);
        assert_eq!(pruned.pruned_policies, vec!["boot-a"]);
        assert_ne!(pruned.policy_hash_hex, upd_ab_root_check);

        // Pre-prune blob still unseals on blessed Boot B (zero lockout without re-seal).
        let still_ok = boot_b
            .unseal_secret(
                &Luks2Tpm2Token::from_seal_resp(0, &blob_ab)
                    .to_unseal_req(Some("luks2-var".into())),
            )
            .unwrap();
        assert_eq!(STANDARD.decode(&still_ok.plaintext_b64).unwrap(), secret);

        // Newly sealed blob carries the exact same stable PolicyAuthorize digest.
        let resealed = boot_b
            .seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(secret),
                use_pcrlock: true,
            })
            .unwrap();
        assert_eq!(resealed.policy_hash_hex, boot_b.pcrlock_authorize_policy_hex());
        assert_eq!(resealed.policy_hash_hex, blob_ab.policy_hash_hex);
        resealed
    };

    // === Simulated Reboot #4 back into pruned Boot A -> BOTH blobs MUST be rejected EACCES ===
    {
        let mut boot_a_rollback = open_device(&spec, Some(&state_dir)).unwrap();
        measure_boot(&mut boot_a_rollback, b"boot-a-v1");

        assert_eq!(
            boot_a_rollback.unseal_secret(
                &Luks2Tpm2Token::from_seal_resp(0, &blob_ab)
                    .to_unseal_req(Some("luks2-var".into())),
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            boot_a_rollback.unseal_secret(
                &Luks2Tpm2Token::from_seal_resp(0, &blob_b_only)
                    .to_unseal_req(Some("luks2-var".into())),
            ),
            Err(Errno::EACCES)
        );

        // Also test in-process `reset_sim_for_reboot` transitioning back to Boot B -> succeeds!
        boot_a_rollback.reset_sim_for_reboot().unwrap();
        measure_boot(&mut boot_a_rollback, b"boot-b-v2");
        let recovered = boot_a_rollback
            .unseal_secret(
                &Luks2Tpm2Token::from_seal_resp(0, &blob_b_only)
                    .to_unseal_req(Some("luks2-var".into())),
            )
            .unwrap();
        assert_eq!(STANDARD.decode(&recovered.plaintext_b64).unwrap(), secret);
    }
}

#[test]
fn pcrlock_multi_level_policy_or_tree_handles_more_than_8_policies() {
    let sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();

    // Register 10 distinct policies (> TCG 8-digest-per-PolicyOR limit).
    for i in 0u8..10 {
        let d = hash_for_bank(PcrBank::Sha384, &[b'v', i]);
        let mut m = BTreeMap::new();
        m.insert(PCR_UKI, predict_pcr_extend(PcrBank::Sha384, None, &[&d]).unwrap());
        backend
            .update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: format!("slot-{i:02}"),
                expected_pcrs: m,
                prune_others: false,
            })
            .unwrap();
    }

    let secret = b"multi-level-policy-or-secret";
    let sealed = backend
        .seal_secret(&TpmSealReq {
            pcrs: vec![PCR_UKI],
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(secret),
            use_pcrlock: true,
        })
        .unwrap();

    // Reboot into slot 8 and slot 9 (in the second leaf chunk of the 7+3 tree) -> both unseal!
    for slot in [0u8, 8u8, 9u8] {
        backend.reset_sim_for_reboot().unwrap();
        measure_data(&mut backend, PCR_UKI, "uki", "slot", &[b'v', slot]);
        let res = backend
            .unseal_secret(&TpmUnsealReq {
                blob_b64: sealed.blob_b64.clone(),
                pcrs: vec![PCR_UKI],
                bank: Some(PcrBank::Sha384),
                policy_hash_hex: Some(sealed.policy_hash_hex.clone()),
                pcrlock: true,
                purpose: Some("luks2-var".into()),
            })
            .unwrap();
        assert_eq!(STANDARD.decode(&res.plaintext_b64).unwrap(), secret);
    }

    // Reboot into unpredicted slot 10 -> fails closed EACCES!
    backend.reset_sim_for_reboot().unwrap();
    measure_data(&mut backend, PCR_UKI, "uki", "unpredicted", &[b'v', 10]);
    assert_eq!(
        backend.unseal_secret(&TpmUnsealReq {
            blob_b64: sealed.blob_b64,
            pcrs: vec![PCR_UKI],
            bank: Some(PcrBank::Sha384),
            policy_hash_hex: Some(sealed.policy_hash_hex),
            pcrlock: true,
            purpose: Some("luks2-var".into()),
        }),
        Err(Errno::EACCES)
    );
}

#[test]
fn tpm2_quote_positive_and_tampered_nonce_signature_pcr_rejection() {
    let sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
    let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();

    measure_data(&mut backend, PCR_UKI, "uki", "kernel", b"vmlinuz");
    measure_data(&mut backend, PCR_CMDLINE_TRUST, "cmdline", "ro", b"ro");
    measure_data(&mut backend, PCR_EXTRA_SIDECARS, "sidecar", "conf", b"conf");
    measure_data(&mut backend, STAGE2_EXT_PCR, "sysext", "ext", b"ext");

    let nonce = b"remote-verifier-challenge-nonce!";
    let quote_resp = backend
        .quote_attestation(&TpmQuoteReq {
            pcrs: vec![11, 12, 13, 14],
            nonce_b64: STANDARD.encode(nonce),
            bank: None,
        })
        .unwrap();

    assert_eq!(quote_resp.bank, PcrBank::Sha384);
    assert_eq!(quote_resp.signature_alg, "hmac-sha384");
    assert_eq!(quote_resp.pcrs.len(), 4);

    // Positive verification (both offline structural/digest and live TPM signature verification).
    let expected_pcrs = backend
        .read_pcrs(&TpmReadPcrsReq {
            pcrs: vec![11, 12, 13, 14],
            bank: Some(PcrBank::Sha384),
        })
        .unwrap()
        .pcrs;
    let attest = verify_quote_attestation(&quote_resp, nonce, Some(&expected_pcrs)).unwrap();
    assert_eq!(attest.magic, wire::TPM_GENERATED_VALUE);
    assert_eq!(attest.attest_type, wire::TPM_ST_ATTEST_QUOTE);
    assert_eq!(attest.extra_data, nonce);
    backend
        .verify_quote(&quote_resp, nonce, Some(&expected_pcrs))
        .unwrap();

    // Negative 1: wrong / tampered expected nonce -> EACCES.
    let wrong_nonce = b"remote-verifier-challenge-nonce?";
    assert_eq!(
        verify_quote_attestation(&quote_resp, wrong_nonce, Some(&expected_pcrs)),
        Err(Errno::EACCES)
    );
    assert_eq!(
        backend.verify_quote(&quote_resp, wrong_nonce, Some(&expected_pcrs)),
        Err(Errno::EACCES)
    );

    // Negative 2: tampered resp.nonce_b64 -> EACCES.
    let mut bad_nonce_resp = quote_resp.clone();
    bad_nonce_resp.nonce_b64 = STANDARD.encode(wrong_nonce);
    assert_eq!(
        verify_quote_attestation(&bad_nonce_resp, nonce, None),
        Err(Errno::EACCES)
    );

    // Negative 3: tampered quote_b64 extra_data matching wrong_nonce (forged quote without TPM sig) ->
    // fails live TPM2_VerifySignature with EACCES!
    let mut forged_attest = attest;
    forged_attest.extra_data = wrong_nonce.to_vec();
    let mut forged_resp = quote_resp.clone();
    forged_resp.nonce_b64 = STANDARD.encode(wrong_nonce);
    forged_resp.quote_b64 = STANDARD.encode(forged_attest.marshal().unwrap());
    assert_eq!(
        backend.verify_quote(&forged_resp, wrong_nonce, Some(&expected_pcrs)),
        Err(Errno::EACCES)
    );

    // Negative 4: flipped single bit in signature_b64 -> fails live TPM2_VerifySignature with EACCES!
    let mut bad_sig_resp = quote_resp.clone();
    let mut sig_bytes = STANDARD.decode(&bad_sig_resp.signature_b64).unwrap();
    let sig_last = sig_bytes.len() - 1;
    sig_bytes[sig_last] ^= 0x01;
    bad_sig_resp.signature_b64 = STANDARD.encode(&sig_bytes);
    assert_eq!(
        backend.verify_quote(&bad_sig_resp, nonce, Some(&expected_pcrs)),
        Err(Errno::EACCES)
    );

    // Negative 5: tampered PCR value in resp.pcrs -> fails PCR digest check with EACCES!
    let mut bad_pcr_resp = quote_resp;
    bad_pcr_resp.pcrs.insert(PCR_UKI, "f".repeat(96));
    assert_eq!(
        verify_quote_attestation(&bad_pcr_resp, nonce, None),
        Err(Errno::EACCES)
    );
}

#[cfg(unix)]
#[test]
fn swtpm_socket_transport_raw_and_mssim_roundtrip() {
    use std::os::unix::net::UnixStream;

    for framing in [SwtpmFraming::Raw, SwtpmFraming::Mssim] {
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();

        let server = thread::spawn(move || {
            let mut sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
            loop {
                match framing {
                    SwtpmFraming::Raw => {
                        let mut hdr = [0u8; wire::TPM_HEADER_LEN];
                        if server_sock.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
                        let mut cmd = vec![0u8; len];
                        cmd[..wire::TPM_HEADER_LEN].copy_from_slice(&hdr);
                        if len > wire::TPM_HEADER_LEN
                            && server_sock.read_exact(&mut cmd[wire::TPM_HEADER_LEN..]).is_err()
                        {
                            break;
                        }
                        let resp = sim.transact(&cmd).unwrap();
                        if server_sock.write_all(&resp).is_err() {
                            break;
                        }
                    }
                    SwtpmFraming::Mssim => {
                        let mut prefix = [0u8; 9];
                        if server_sock.read_exact(&mut prefix).is_err() {
                            break;
                        }
                        assert_eq!(u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]), 8);
                        assert_eq!(prefix[4], 0);
                        let len = u32::from_be_bytes([prefix[5], prefix[6], prefix[7], prefix[8]]) as usize;
                        let mut cmd = vec![0u8; len];
                        if server_sock.read_exact(&mut cmd).is_err() {
                            break;
                        }
                        let resp = sim.transact(&cmd).unwrap();
                        if server_sock
                            .write_all(&(resp.len() as u32).to_be_bytes())
                            .is_err()
                            || server_sock.write_all(&resp).is_err()
                            || server_sock.write_all(&0u32.to_be_bytes()).is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        let transport = SwtpmSocketTransport::from_unix_stream(client_sock, framing);
        assert_eq!(transport.framing(), framing);
        let mut backend = NativeTpm2Backend::new(transport.into(), None).unwrap();
        assert_eq!(backend.status().unwrap().backend, "swtpm");

        measure_data(&mut backend, PCR_UKI, "uki", "swtpm-test", b"swtpm-uki");
        let sealed = backend
            .seal_secret(&TpmSealReq {
                pcrs: vec![PCR_UKI],
                pre_unlock_only: true,
                purpose: "swtpm-check".into(),
                plaintext_b64: STANDARD.encode(b"swtpm-secret"),
                use_pcrlock: false,
            })
            .unwrap();
        let unsealed = backend
            .unseal_secret(&TpmUnsealReq {
                blob_b64: sealed.blob_b64,
                pcrs: vec![PCR_UKI],
                bank: Some(PcrBank::Sha384),
                policy_hash_hex: Some(sealed.policy_hash_hex),
                pcrlock: false,
                purpose: Some("swtpm-check".into()),
            })
            .unwrap();
        assert_eq!(
            STANDARD.decode(&unsealed.plaintext_b64).unwrap(),
            b"swtpm-secret"
        );

        drop(backend);
        server.join().unwrap();
    }
}

#[test]
fn open_device_spec_parsing_and_honest_auto_fail_closed() {
    let sim_backend = open_device("sim", None).unwrap();
    assert_eq!(sim_backend.status().unwrap().backend, "tpm2-sim");
    assert_eq!(sim_backend.active_bank(), PcrBank::Sha384);

    assert_eq!(open_device("", None).err(), Some(Errno::EINVAL));
    assert_eq!(open_device("unknown-backend", None).err(), Some(Errno::EINVAL));
    assert_eq!(open_device("sim:", None).err(), Some(Errno::EINVAL));
    assert_eq!(open_device("swtpm:", None).err(), Some(Errno::EINVAL));
    assert_eq!(
        open_device("/dev/nonexistent-tpmrm99", None).err(),
        Some(Errno::ENODEV)
    );

    // If /dev/tpmrm0 is not present on this host, "auto" MUST fail closed with ENODEV
    // (never silently substituting the simulator!).
    if !Path::new(DEFAULT_TPM_RM_DEVICE).exists() {
        assert_eq!(open_device("auto", None).err(), Some(Errno::ENODEV));
    }
}

#[test]
fn pcrlock_auto_seed_and_dynamic_policy_authorize_upgrade_without_reseal() {
    use os_abi::tpm_ctl::{PreUnlockExtraSidecar, PreUnlockMeasurementInput};

    let dir = TempTestDir::new("pcrlock-policy-authorize");
    let state_dir = dir.path().join("state");
    let sim_state_file = dir.path().join("tpm2-hw-seed.json");
    let spec = format!("sim:{}", sim_state_file.display());

    let make_input = |tag: &str| PreUnlockMeasurementInput {
        uki_sha384: wire::encode_hex(&hash_for_bank(PcrBank::Sha384, format!("uki-{tag}").as_bytes())),
        release_id: format!("rel-{tag}"),
        initramfs_sha384: wire::encode_hex(&hash_for_bank(
            PcrBank::Sha384,
            format!("initrd-{tag}").as_bytes(),
        )),
        effective_cmdline: format!("ro root=cowfs:var-vol slot={tag}"),
        committed_trust_sha384: Some("aa".repeat(48)),
        extra_sidecars: vec![PreUnlockExtraSidecar {
            kind: "confext".into(),
            name: "10-base.raw".into(),
            sha384: "11".repeat(48),
        }],
        stage1_early_confexts: Vec::new(),
    };

    let measure_canonical_boot =
        |backend: &mut NativeTpm2Backend, input: &PreUnlockMeasurementInput| {
            for ev in os_abi::tpm_ctl::build_pre_unlock_measurement_events(input) {
                backend
                    .measure_event(&ev.to_measure_req())
                    .expect("canonical measure_event succeeds");
            }
        };

    let input_v1 = make_input("v1");
    let input_v2 = make_input("v2");
    let input_v3 = make_input("v3-evil");

    let pcrs_v1 = predict_pre_unlock_pcrs(PcrBank::Sha384, &input_v1).unwrap();
    let pcrs_v2 = predict_pre_unlock_pcrs(PcrBank::Sha384, &input_v2).unwrap();
    assert_ne!(pcrs_v1, pcrs_v2);

    let luks_secret = b"var-luks2-master-key-dynamic-policy-authorize";

    // (a) Fresh empty NativeTpm2Backend + seal_secret(use_pcrlock=true) auto-seeds "boot-current"
    //     and succeeds with ZERO ENOENT!
    let original_v1_token = {
        let mut boot_v1 = open_device(&spec, Some(&state_dir)).unwrap();
        assert!(boot_v1.pcrlock_store().is_empty());
        assert!(!state_dir.join(PCRLOCK_STATE_FILENAME).exists());

        measure_canonical_boot(&mut boot_v1, &input_v1);
        let live_v1 = boot_v1
            .read_pcrs(&TpmReadPcrsReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: Some(PcrBank::Sha384),
            })
            .unwrap()
            .pcrs;
        assert_eq!(live_v1, pcrs_v1);

        let sealed_v1 = boot_v1
            .seal_secret(&TpmSealReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                pre_unlock_only: true,
                purpose: "luks2-var".into(),
                plaintext_b64: STANDARD.encode(luks_secret),
                use_pcrlock: true,
            })
            .expect("fresh empty pcrlock store MUST auto-seed on seal_secret(use_pcrlock=true)");
        assert!(sealed_v1.pcrlock);
        assert_eq!(
            boot_v1.pcrlock_store().policy_ids(),
            vec!["boot-current".to_owned()]
        );
        assert!(state_dir.join(PCRLOCK_STATE_FILENAME).is_file());

        let token = Luks2Tpm2Token::from_seal_resp(0, &sealed_v1);
        token.validate(true).unwrap();

        // Unseals cleanly on v1 right after auto-seed.
        let out_v1 = boot_v1
            .unseal_secret(&token.to_unseal_req(Some("luks2-var".into())))
            .unwrap();
        assert_eq!(STANDARD.decode(&out_v1.plaintext_b64).unwrap(), luks_secret);

        // (b) Stage upgrade v2 via update_pcrlock WITHOUT re-sealing the v1 token!
        let upd = boot_v1
            .update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: "staged:os-v2.conf".into(),
                expected_pcrs: pcrs_v2.clone(),
                prune_others: false,
            })
            .unwrap();
        assert_eq!(upd.active_policies, vec!["boot-current", "staged:os-v2.conf"]);

        // Original v1 token STILL unseals on v1 after adding v2!
        let still_v1 = boot_v1
            .unseal_secret(&token.to_unseal_req(Some("luks2-var".into())))
            .unwrap();
        assert_eq!(STANDARD.decode(&still_v1.plaintext_b64).unwrap(), luks_secret);

        token
    };

    // (b cont.) Simulated reboot into v2 -> unseals the ORIGINAL v1 blob cleanly WITHOUT re-sealing!
    {
        let mut boot_v2 = open_device(&spec, Some(&state_dir)).unwrap();
        measure_canonical_boot(&mut boot_v2, &input_v2);
        let out_v2 = boot_v2
            .unseal_secret(&original_v1_token.to_unseal_req(Some("luks2-var".into())))
            .expect("ORIGINAL v1 blob MUST unseal under staged v2 via PolicyAuthorize");
        assert_eq!(STANDARD.decode(&out_v2.plaintext_b64).unwrap(), luks_secret);
        assert!(out_v2.pcrlock_used);
    }

    // (c) Simulated reboot into unpredicted v3 -> fails closed with EACCES!
    {
        let mut boot_v3 = open_device(&spec, Some(&state_dir)).unwrap();
        measure_canonical_boot(&mut boot_v3, &input_v3);
        assert_eq!(
            boot_v3.unseal_secret(&original_v1_token.to_unseal_req(Some("luks2-var".into()))),
            Err(Errno::EACCES)
        );
    }

    // (d) Bless boot v2 (`prune_others: true`) -> original v1 blob STILL unseals on v2,
    //     then simulated reboot back into v1 -> fails closed with EACCES!
    {
        let mut boot_v2 = open_device(&spec, Some(&state_dir)).unwrap();
        measure_canonical_boot(&mut boot_v2, &input_v2);
        let pruned = boot_v2
            .update_pcrlock(&TpmPcrlockUpdateReq {
                policy_id: "staged:os-v2.conf".into(),
                expected_pcrs: pcrs_v2,
                prune_others: true,
            })
            .unwrap();
        assert_eq!(pruned.active_policies, vec!["staged:os-v2.conf"]);
        assert_eq!(pruned.pruned_policies, vec!["boot-current"]);

        // Original v1 blob STILL unseals on blessed v2 (zero re-sealing required!).
        let blessed_out = boot_v2
            .unseal_secret(&original_v1_token.to_unseal_req(Some("luks2-var".into())))
            .unwrap();
        assert_eq!(
            STANDARD.decode(&blessed_out.plaintext_b64).unwrap(),
            luks_secret
        );

        // Simulated reboot back into pruned v1 -> EACCES!
        boot_v2.reset_sim_for_reboot().unwrap();
        measure_canonical_boot(&mut boot_v2, &input_v1);
        assert_eq!(
            boot_v2.unseal_secret(&original_v1_token.to_unseal_req(Some("luks2-var".into()))),
            Err(Errno::EACCES)
        );
    }
}

#[test]
fn policy_authorize_wire_trial_session_ticket_verification_and_pcrlock_file_tamper_rejection() {
    // 1. Trial session TPM2_PolicyAuthorize matches offline compute_policy_authorize_digest
    //    on BOTH SHA-384 and SHA-256, and forged TPMT_TK_VERIFIED fails closed!
    for bank in [PcrBank::Sha384, PcrBank::Sha256] {
        let mut sim = SimTpm2Transport::new(SimTpm2Config::default()).unwrap();
        wire::decode_startup_response(
            &sim.transact(&wire::encode_startup(wire::TPM_SU_CLEAR).unwrap())
                .unwrap(),
        )
        .unwrap();

        let auth_pub = wire::build_pcrlock_authority_public(bank);
        let auth_key = wire::decode_create_primary_response(
            &sim.transact(&wire::encode_create_primary(wire::TPM_RH_OWNER, &auth_pub).unwrap())
                .unwrap(),
        )
        .unwrap();

        let approved_policy = hash_for_bank(bank, b"approved-policy-root");
        let a_hash =
            wire::compute_policy_authorize_a_hash(bank, &approved_policy, wire::PCRLOCK_POLICY_REF)
                .unwrap();
        let sig = wire::decode_sign_response(
            &sim.transact(&wire::encode_sign(auth_key.object_handle, &a_hash).unwrap())
                .unwrap(),
        )
        .unwrap();
        let valid_ticket = wire::decode_verify_signature_response(
            &sim.transact(
                &wire::encode_verify_signature(auth_key.object_handle, &a_hash, &sig).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(valid_ticket.tag, wire::TPM_ST_VERIFIED);
        assert_eq!(valid_ticket.hierarchy, wire::TPM_RH_OWNER);
        assert!(!valid_ticket.digest.is_empty());

        // Trial session verifies exact PolicyAuthorize digest formula.
        let sess = wire::decode_start_auth_session_response(
            &sim.transact(
                &wire::encode_start_auth_session(wire::TPM_SE_TRIAL, bank, &[0x55u8; 16]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        wire::decode_policy_authorize_response(
            &sim.transact(
                &wire::encode_policy_authorize(
                    sess.session_handle,
                    &approved_policy,
                    wire::PCRLOCK_POLICY_REF,
                    &auth_key.name,
                    &valid_ticket,
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let trial_digest = wire::decode_policy_get_digest_response(
            &sim.transact(&wire::encode_policy_get_digest(sess.session_handle).unwrap())
                .unwrap(),
        )
        .unwrap();
        let offline_digest =
            wire::compute_policy_authorize_digest(bank, &auth_key.name, wire::PCRLOCK_POLICY_REF)
                .unwrap();
        assert_eq!(trial_digest, offline_digest);

        // Live POLICY session MUST reject a forged TPMT_TK_VERIFIED ticket with TPM_RC_TICKET.
        let sel = wire::PcrSelection::from_bank_and_pcrs(bank, &[PCR_UKI]).unwrap();
        let live_sess = wire::decode_start_auth_session_response(
            &sim.transact(
                &wire::encode_start_auth_session(wire::TPM_SE_POLICY, bank, &[0x77u8; 16]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        wire::decode_policy_pcr_response(
            &sim.transact(&wire::encode_policy_pcr(live_sess.session_handle, &[], &[sel]).unwrap())
                .unwrap(),
        )
        .unwrap();
        let live_pcr_policy = wire::decode_policy_get_digest_response(
            &sim.transact(&wire::encode_policy_get_digest(live_sess.session_handle).unwrap())
                .unwrap(),
        )
        .unwrap();
        let mut forged_ticket = valid_ticket;
        forged_ticket.digest[0] ^= 0xff;
        let err = wire::decode_policy_authorize_response(
            &sim.transact(
                &wire::encode_policy_authorize(
                    live_sess.session_handle,
                    &live_pcr_policy,
                    wire::PCRLOCK_POLICY_REF,
                    &auth_key.name,
                    &forged_ticket,
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err, WireError::TpmError(wire::TPM_RC_TICKET));
        assert!(wire::is_policy_or_auth_failure(wire::TPM_RC_TICKET));
    }

    // 2. Offline tampering with `$STATE/tpm2-pcrlock.json` (adding an unauthorized boot PCR or
    //    mutating signature_b64) MUST fail closed with EACCES!
    let dir = TempTestDir::new("pcrlock-tamper");
    let state_dir = dir.path().join("state");
    let sim_state = dir.path().join("sim-seed.json");
    let spec = format!("sim:{}", sim_state.display());

    let sealed = {
        let mut b = open_device(&spec, Some(&state_dir)).unwrap();
        measure_data(&mut b, PCR_UKI, "uki", "v1", b"v1");
        measure_data(&mut b, PCR_CMDLINE_TRUST, "cmd", "ro", b"ro");
        measure_data(&mut b, PCR_EXTRA_SIDECARS, "ext", "none", b"none");
        b.seal_secret(&TpmSealReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(b"tamper-proof-secret"),
            use_pcrlock: true,
        })
        .unwrap()
    };

    // Flip a bit in signature_b64 inside `$STATE/tpm2-pcrlock.json`.
    let pcrlock_path = state_dir.join(PCRLOCK_STATE_FILENAME);
    let mut file_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&pcrlock_path).unwrap()).unwrap();
    {
        let sig_str = file_json["approvals"]["11,12,13"]["signature_b64"]
            .as_str()
            .unwrap();
        let mut sig_bytes = STANDARD.decode(sig_str).unwrap();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0x01;
        file_json["approvals"]["11,12,13"]["signature_b64"] =
            serde_json::Value::String(STANDARD.encode(&sig_bytes));
    }
    fs::write(
        &pcrlock_path,
        serde_json::to_string_pretty(&file_json).unwrap(),
    )
    .unwrap();

    let mut rebooted = open_device(&spec, Some(&state_dir)).unwrap();
    measure_data(&mut rebooted, PCR_UKI, "uki", "v1", b"v1");
    measure_data(&mut rebooted, PCR_CMDLINE_TRUST, "cmd", "ro", b"ro");
    measure_data(&mut rebooted, PCR_EXTRA_SIDECARS, "ext", "none", b"none");
    assert_eq!(
        rebooted.unseal_secret(
            &Luks2Tpm2Token::from_seal_resp(0, &sealed).to_unseal_req(Some("luks2-var".into())),
        ),
        Err(Errno::EACCES)
    );
}

#[test]
fn tpm_st_verified_matches_tcg_spec_0x8022_and_rejects_legacy_0x8014() {
    assert_eq!(wire::TPM_ST_VERIFIED, 0x8022);

    let ticket = wire::VerifiedTicket {
        tag: wire::TPM_ST_VERIFIED,
        hierarchy: wire::TPM_RH_OWNER,
        digest: vec![0xab; 32],
    };
    let mut w = wire::WireWriter::new();
    ticket.write_to(&mut w).unwrap();
    let encoded = w.finish_raw();
    assert_eq!(&encoded[..2], &[0x80, 0x22]);

    let mut r = wire::WireReader::new(&encoded);
    assert_eq!(wire::VerifiedTicket::read_from(&mut r).unwrap(), ticket);

    // A ticket tagged with 0x8014 (TPM2_ST_ATTEST_NV, old bug) MUST be rejected.
    let mut bogus = encoded;
    bogus[0] = 0x80;
    bogus[1] = 0x14;
    let mut br = wire::WireReader::new(&bogus);
    assert!(wire::VerifiedTicket::read_from(&mut br).is_err());
}

#[test]
fn quote_qualified_signer_matches_tcg_endorsement_primary_qualified_name_not_raw_ak_name() {
    for (bank, enable_sha384) in [(PcrBank::Sha384, true), (PcrBank::Sha256, false)] {
        let sim = SimTpm2Transport::new(SimTpm2Config {
            enable_sha384,
            enable_sha256: true,
            state_file: None,
        })
        .unwrap();
        let mut backend = NativeTpm2Backend::new(sim.into(), None).unwrap();
        assert_eq!(backend.active_bank(), bank);
        measure_data(&mut backend, PCR_UKI, "uki", "kernel", b"vmlinuz");

        let nonce = b"qualified-name-hardware-parity-nonce";
        let quote_resp = backend
            .quote_attestation(&TpmQuoteReq {
                pcrs: vec![PCR_UKI],
                nonce_b64: STANDARD.encode(nonce),
                bank: Some(bank),
            })
            .unwrap();

        let attest = verify_quote_attestation(&quote_resp, nonce, None).unwrap();
        backend.verify_quote(&quote_resp, nonce, None).unwrap();

        let ak_pub_bytes = STANDARD.decode(&quote_resp.ak_pub_b64).unwrap();
        let ak_parsed = wire::parse_public_area(&ak_pub_bytes).unwrap();
        let raw_ak_name = wire::compute_object_name(ak_parsed.name_alg, &ak_pub_bytes).unwrap();
        let expected_ak_qualified_name = wire::compute_qualified_name(
            ak_parsed.name_alg,
            &wire::TPM_RH_ENDORSEMENT.to_be_bytes(),
            &raw_ak_name,
        )
        .unwrap();

        assert_eq!(attest.qualified_signer, expected_ak_qualified_name);
        assert_ne!(attest.qualified_signer, raw_ak_name);
        assert_eq!(
            &expected_ak_qualified_name[..2],
            &ak_parsed.name_alg.to_be_bytes()
        );
        assert_eq!(expected_ak_qualified_name.len(), 2 + bank.digest_len());

        // Verifier MUST reject a quote whose qualifiedSigner is only the raw ordinary AK Name.
        let mut raw_name_attest = attest;
        raw_name_attest.qualified_signer = raw_ak_name;
        let mut bad_signer_resp = quote_resp;
        bad_signer_resp.quote_b64 = STANDARD.encode(raw_name_attest.marshal().unwrap());
        assert_eq!(
            verify_quote_attestation(&bad_signer_resp, nonce, None),
            Err(Errno::EACCES)
        );
    }
}
