use super::*;
use zeroize::Zeroizing;

fn sample_prologue() -> Vec<u8> {
    build_prologue(
        "overlay",
        "tenant-42/net-1",
        b"relay-nonce-0123456789abcdef",
        "ep-alpha",
        "ep-bravo",
    )
}

fn establish_pair(
    mode: FramingMode,
    psk_i: Option<Vec<u8>>,
    psk_r: Option<Vec<u8>>,
    piggyback_first: Option<&[u8]>,
) -> (TunnelSession, TunnelSession, Option<Vec<u8>>) {
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = sample_prologue();

    let cfg_i = TunnelConfig {
        prologue: prologue.clone(),
        mode,
        peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
        include_local_pk: false,
        psk: psk_i.map(Zeroizing::new),
    };
    let cfg_r = TunnelConfig {
        prologue,
        mode,
        peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
        include_local_pk: false,
        psk: psk_r.map(Zeroizing::new),
    };

    let mut cache = NonceReplayCache::with_default_capacity();
    let (init, msg1) = TunnelInitiator::start(&id_i, cfg_i).unwrap();
    assert_eq!(msg1.len(), CLIENT_HELLO_MIN_LEN);

    let (mut resp, msg2) = TunnelResponder::accept(&id_r, cfg_r, &msg1, &mut cache).unwrap();
    assert_eq!(msg2.len(), SERVER_HELLO_MIN_LEN);
    assert!(!resp.is_established());

    let (mut sess_i, msg3) = init.finish(&msg2).unwrap();
    assert_eq!(msg3.len(), CLIENT_FINISHED_LEN);
    assert!(sess_i.is_established());

    if let Some(first_pt) = piggyback_first {
        let piggybacked = sess_i.seal_with_client_finished(first_pt).unwrap();
        assert_eq!(
            piggybacked.len(),
            CLIENT_FINISHED_LEN + FRAME_OVERHEAD + first_pt.len()
        );
        let (sess_r, delivered) = resp.open_after_client_finished(&piggybacked).unwrap();
        assert!(sess_r.is_established());
        (sess_i, sess_r, Some(delivered))
    } else {
        let sess_r = resp.finish(&msg3).unwrap();
        assert!(sess_r.is_established());
        (sess_i, sess_r, None)
    }
}

#[test]
fn handshake_pinned_standalone_and_piggybacked_with_sas() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Stream, None, None, None);
    let sas_i = sess_i.sas_fingerprint();
    let sas_r = sess_r.sas_fingerprint();
    assert_eq!(sas_i, sas_r);
    assert_eq!(sas_i.len(), 29); // 6 groups of 4 uppercase hex + 5 hyphens
    assert_eq!(sas_i.split('-').count(), 6);
    assert!(sas_i
        .split('-')
        .all(|g| g.len() == 4 && g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))));

    // Empty plaintext overhead check = exact 29 bytes.
    let f_empty = sess_i.seal(b"").unwrap();
    assert_eq!(f_empty.len(), FRAME_OVERHEAD);
    assert_eq!(sess_r.open(&f_empty).unwrap(), ReceivedFrame::Data(vec![]));

    // Bidirectional stream traffic.
    let f1 = sess_i.seal(b"hello responder").unwrap();
    assert_eq!(f1.len(), b"hello responder".len() + FRAME_OVERHEAD);
    assert_eq!(
        sess_r.open(&f1).unwrap(),
        ReceivedFrame::Data(b"hello responder".to_vec())
    );

    let f2 = sess_r.seal(b"hello initiator").unwrap();
    assert_eq!(
        sess_i.open(&f2).unwrap(),
        ReceivedFrame::Data(b"hello initiator".to_vec())
    );

    // Cross-direction reflection attack (f1 has seq=1 matching sess_i's expected recv seq=1)
    // MUST fail AEAD authentication because directional keys and AAD `dir_u8` differ!
    assert_eq!(sess_i.open(&f1), Err(TunnelError::AuthenticationFailed));

    // Piggybacked ClientFinished zero-extra-RTT path.
    let (mut p_i, mut p_r, first) =
        establish_pair(FramingMode::Stream, None, None, Some(b"first-mount-op"));
    assert_eq!(first.as_deref(), Some(b"first-mount-op".as_slice()));
    assert_eq!(p_i.sas_fingerprint(), p_r.sas_fingerprint());
    // Calling seal_with_client_finished a second time fails cleanly.
    assert!(p_i.seal_with_client_finished(b"again").is_err());

    let f_next = p_i.seal(b"second-mount-op").unwrap();
    assert_eq!(
        p_r.open(&f_next).unwrap(),
        ReceivedFrame::Data(b"second-mount-op".to_vec())
    );
}

#[test]
fn handshake_tofu_and_pinned_key_id_modes() {
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = sample_prologue();
    let mut cache = NonceReplayCache::with_default_capacity();

    // 1. TOFU on both sides.
    let (init, msg1) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::Tofu,
            include_local_pk: true,
            psk: None,
        },
    )
    .unwrap();
    assert_eq!(msg1.len(), CLIENT_HELLO_MAX_LEN);
    // expected_id_kid_r is all-zeros in TOFU mode (bytes 83..131).
    assert_eq!(&msg1[83..131], &[0u8; KEY_ID_LEN]);

    let (mut resp, msg2) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::Tofu,
            include_local_pk: false, // Responder auto-includes PK because Initiator is TOFU!
            psk: None,
        },
        &msg1,
        &mut cache,
    )
    .unwrap();
    assert_eq!(msg2.len(), SERVER_HELLO_MAX_LEN);

    let (mut sess_i, msg3) = init.finish(&msg2).unwrap();
    let mut sess_r = resp.finish(&msg3).unwrap();
    assert_eq!(sess_i.peer_public_key(), id_r.public_key());
    assert_eq!(sess_i.peer_key_id(), id_r.key_id());
    assert_eq!(sess_r.peer_public_key(), id_i.public_key());
    assert_eq!(sess_r.peer_key_id(), id_i.key_id());
    assert_eq!(sess_i.sas_fingerprint(), sess_r.sas_fingerprint());

    let f = sess_i.seal(b"tofu ok").unwrap();
    assert_eq!(sess_r.open_data(&f).unwrap(), b"tofu ok");

    // 2. PinnedKeyId on both sides (48B fingerprint pinned out-of-band).
    let (init2, msg1_kid) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedKeyId(id_r.key_id()),
            include_local_pk: true,
            psk: None,
        },
    )
    .unwrap();
    let (mut resp2, msg2_kid) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedKeyId(id_i.key_id()),
            include_local_pk: false, // Auto-included because Initiator set FLAG_REQUEST_PEER_PK!
            psk: None,
        },
        &msg1_kid,
        &mut cache,
    )
    .unwrap();
    assert_eq!(msg2_kid.len(), SERVER_HELLO_MAX_LEN);
    let (mut si2, cf2) = init2.finish(&msg2_kid).unwrap();
    let mut sr2 = resp2.finish(&cf2).unwrap();
    let f2 = si2.seal(b"kid pin ok").unwrap();
    assert_eq!(sr2.open_data(&f2).unwrap(), b"kid pin ok");

    // 3. Wrong pinned key_id fails with IdentityMismatch.
    let id_other = IdentityKeypair::generate().unwrap();
    let (_, msg1_wrong_r) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedKeyId(id_other.key_id()),
            include_local_pk: true,
            psk: None,
        },
    )
    .unwrap();
    assert_eq!(
        TunnelResponder::accept(
            &id_r,
            TunnelConfig {
                prologue: prologue.clone(),
                mode: FramingMode::Stream,
                peer_auth: PeerAuth::Tofu,
                include_local_pk: true,
                psk: None,
            },
            &msg1_wrong_r,
            &mut cache,
        )
        .unwrap_err(),
        TunnelError::IdentityMismatch
    );

    // 4. Omitting local PK when Responder is in TOFU mode fails with MissingPeerPublicKey.
    let (_, msg1_no_pk) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::Tofu,
            include_local_pk: false,
            psk: None,
        },
    )
    .unwrap();
    assert_eq!(
        TunnelResponder::accept(
            &id_r,
            TunnelConfig {
                prologue,
                mode: FramingMode::Stream,
                peer_auth: PeerAuth::Tofu,
                include_local_pk: true,
                psk: None,
            },
            &msg1_no_pk,
            &mut cache,
        )
        .unwrap_err(),
        TunnelError::MissingPeerPublicKey
    );
}

#[test]
fn handshake_psk_success_and_wrong_psk_failure() {
    // Test real production Argon2id derive_export_psk (m=65536 KiB, t=3, p=1, out=48).
    let salt = b"export-salt-0123456789abcdef";
    let psk_a = derive_export_psk("correct-horse-battery-staple", salt).unwrap();
    let psk_a2 = derive_export_psk("correct-horse-battery-staple", salt).unwrap();
    assert_eq!(&*psk_a, &*psk_a2);

    // Parameter validation on derive_export_psk.
    assert!(derive_export_psk("", salt).is_err());
    assert!(derive_export_psk("pw", b"too-short").is_err());
    assert!(derive_export_psk("pw", &[0u8; 129]).is_err());

    // Matching PSK establishes cleanly.
    let (mut sess_i, mut sess_r, _) = establish_pair(
        FramingMode::Stream,
        Some(psk_a.to_vec()),
        Some(psk_a2.to_vec()),
        None,
    );
    let ct = sess_i.seal(b"secret mount payload").unwrap();
    assert_eq!(sess_r.open_data(&ct).unwrap(), b"secret mount payload");

    // Wrong PSK fails key confirmation at ServerHello (confirm_r mismatch).
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = sample_prologue();
    let mut cache = NonceReplayCache::with_default_capacity();
    let wrong_psk = derive_export_psk_fast_for_test("wrong-password", salt).unwrap();

    let (init, msg1) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
            include_local_pk: false,
            psk: Some(Zeroizing::new(psk_a.to_vec())),
        },
    )
    .unwrap();
    let (_resp, msg2) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue,
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
            include_local_pk: false,
            psk: Some(Zeroizing::new(wrong_psk.to_vec())),
        },
        &msg1,
        &mut cache,
    )
    .unwrap();
    assert_eq!(
        init.finish(&msg2).unwrap_err(),
        TunnelError::KeyConfirmationFailed
    );
}

#[test]
fn tampered_messages_and_mismatched_prologue_rejected() {
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = sample_prologue();
    let mut cache = NonceReplayCache::with_default_capacity();

    let (init, msg1) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
    )
    .unwrap();

    // Tampered version.
    let mut bad_ver = msg1.clone();
    bad_ver[1] = 1;
    assert_eq!(
        TunnelResponder::accept(
            &id_r,
            TunnelConfig {
                prologue: prologue.clone(),
                mode: FramingMode::Stream,
                peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
                include_local_pk: false,
                psk: None,
            },
            &bad_ver,
            &mut cache,
        )
        .unwrap_err(),
        TunnelError::UnsupportedVersion(1)
    );

    // Tampered trailing byte.
    let mut trailing = msg1.clone();
    trailing.push(0x00);
    assert!(matches!(
        TunnelResponder::accept(
            &id_r,
            TunnelConfig {
                prologue: prologue.clone(),
                mode: FramingMode::Stream,
                peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
                include_local_pk: false,
                psk: None,
            },
            &trailing,
            &mut cache,
        ),
        Err(TunnelError::InvalidWireFormat(_))
    ));

    // Tampered sig_i.
    let mut bad_sig1 = msg1.clone();
    let last = bad_sig1.len() - 1;
    bad_sig1[last] ^= 0x01;
    assert_eq!(
        TunnelResponder::accept(
            &id_r,
            TunnelConfig {
                prologue: prologue.clone(),
                mode: FramingMode::Stream,
                peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
                include_local_pk: false,
                psk: None,
            },
            &bad_sig1,
            &mut cache,
        )
        .unwrap_err(),
        TunnelError::SignatureVerificationFailed
    );

    // Mismatched prologue fails sig_i verification.
    let other_prologue = build_prologue(
        "mount",
        "tenant-42/net-1",
        b"relay-nonce-0123456789abcdef",
        "ep-alpha",
        "ep-bravo",
    );
    assert_eq!(
        TunnelResponder::accept(
            &id_r,
            TunnelConfig {
                prologue: other_prologue,
                mode: FramingMode::Stream,
                peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
                include_local_pk: false,
                psk: None,
            },
            &msg1,
            &mut cache,
        )
        .unwrap_err(),
        TunnelError::SignatureVerificationFailed
    );

    // Valid Msg 1 -> Msg 2.
    let (mut resp, msg2) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
        &msg1,
        &mut cache,
    )
    .unwrap();

    // Tampered confirm_r in Msg 2 fails key confirmation.
    let mut bad_confirm_r = msg2.clone();
    let confirm_r_idx = msg2.len() - ML_DSA_87_SIGNATURE_LEN - 1;
    bad_confirm_r[confirm_r_idx] ^= 0x80;
    assert_eq!(
        init.finish(&bad_confirm_r).unwrap_err(),
        TunnelError::KeyConfirmationFailed
    );

    // Tampered sig_r in Msg 2 fails signature verification.
    let (init2, msg1_2) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
    )
    .unwrap();
    let (_, mut msg2_2) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue,
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
        &msg1_2,
        &mut cache,
    )
    .unwrap();
    let last2 = msg2_2.len() - 1;
    msg2_2[last2] ^= 0x04;
    assert_eq!(
        init2.finish(&msg2_2).unwrap_err(),
        TunnelError::SignatureVerificationFailed
    );

    // Tampered ClientFinished fails KeyConfirmationFailed on responder.
    let bad_cf = [MSG_CLIENT_FINISHED; CLIENT_FINISHED_LEN];
    assert_eq!(
        resp.finish(&bad_cf).unwrap_err(),
        TunnelError::KeyConfirmationFailed
    );
    assert!(!resp.is_established());
}

#[test]
fn responder_rejects_app_data_before_client_finished() {
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = sample_prologue();
    let mut cache = NonceReplayCache::with_default_capacity();

    let (init, msg1) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
    )
    .unwrap();
    let (mut resp, msg2) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue,
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
        &msg1,
        &mut cache,
    )
    .unwrap();

    let (mut sess_i, msg3) = init.finish(&msg2).unwrap();
    let early_app_frame = sess_i.seal(b"premature app data").unwrap();

    // Responder MUST NOT be established or accept/decrypt app data before ClientFinished!
    assert!(!resp.is_established());
    assert_eq!(resp.open(&early_app_frame), Err(TunnelError::NotEstablished));
    assert_eq!(resp.seal(b"premature reply"), Err(TunnelError::NotEstablished));
    assert_eq!(
        resp.finish(&early_app_frame).unwrap_err(),
        TunnelError::NotEstablished
    );
    assert_eq!(
        resp.open_after_client_finished(&early_app_frame).unwrap_err(),
        TunnelError::NotEstablished
    );

    // Wrong ClientFinished leaves responder unestablished.
    let mut wrong_msg3 = msg3;
    wrong_msg3[10] ^= 0xff;
    assert_eq!(
        resp.finish(&wrong_msg3).unwrap_err(),
        TunnelError::KeyConfirmationFailed
    );
    assert!(!resp.is_established());

    // Valid ClientFinished establishes responder and unlocks the early frame!
    let mut sess_r = resp.finish(&msg3).unwrap();
    assert!(sess_r.is_established());
    assert_eq!(
        sess_r.open_data(&early_app_frame).unwrap(),
        b"premature app data"
    );
}

#[test]
fn nonce_replay_cache_checked_before_signature_verification() {
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = sample_prologue();
    let mut cache = NonceReplayCache::new(2);

    let cfg_r = || TunnelConfig {
        prologue: prologue.clone(),
        mode: FramingMode::Datagram,
        peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
        include_local_pk: false,
        psk: None,
    };

    let (_init1, msg1) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Datagram,
            peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
    )
    .unwrap();

    // First acceptance succeeds and inserts nonce_i into cache.
    let _ = TunnelResponder::accept(&id_r, cfg_r(), &msg1, &mut cache).unwrap();
    assert_eq!(cache.len(), 1);

    // Replaying exact msg1 -> ReplayDetected.
    assert_eq!(
        TunnelResponder::accept(&id_r, cfg_r(), &msg1, &mut cache).unwrap_err(),
        TunnelError::ReplayDetected
    );

    // Replaying msg1 with SAME nonce_i AND corrupted sig_i MUST STILL return ReplayDetected
    // (NOT SignatureVerificationFailed), proving replay cache runs BEFORE ML-DSA-87 verify!
    let mut replayed_corrupt_sig = msg1.clone();
    let last = replayed_corrupt_sig.len() - 1;
    replayed_corrupt_sig[last] ^= 0xff;
    assert_eq!(
        TunnelResponder::accept(&id_r, cfg_r(), &replayed_corrupt_sig, &mut cache).unwrap_err(),
        TunnelError::ReplayDetected
    );

    // Unauthenticated garbage ClientHello with a fresh nonce & bad sig_i MUST NOT evict cached nonces.
    for byte in 1u8..=5u8 {
        let mut garbage = msg1.clone();
        garbage[3] ^= byte; // fresh nonce_i
        let l = garbage.len() - 1;
        garbage[l] ^= 0xaa; // invalid sig_i
        assert_eq!(
            TunnelResponder::accept(&id_r, cfg_r(), &garbage, &mut cache).unwrap_err(),
            TunnelError::SignatureVerificationFailed
        );
    }
    assert_eq!(cache.len(), 1);
    assert_eq!(
        TunnelResponder::accept(&id_r, cfg_r(), &msg1, &mut cache).unwrap_err(),
        TunnelError::ReplayDetected
    );

    // Capacity=2 FIFO eviction: two more valid handshakes evict msg1's nonce.
    for _ in 0..2 {
        let (_, fresh_msg1) = TunnelInitiator::start(
            &id_i,
            TunnelConfig {
                prologue: prologue.clone(),
                mode: FramingMode::Datagram,
                peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
                include_local_pk: false,
                psk: None,
            },
        )
        .unwrap();
        let _ = TunnelResponder::accept(&id_r, cfg_r(), &fresh_msg1, &mut cache).unwrap();
    }
    assert_eq!(cache.len(), 2);
}

#[test]
fn stream_mode_ordering_replay_and_failed_auth() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Stream, None, None, None);
    let f0 = sess_i.seal(b"msg-0").unwrap();
    let f1 = sess_i.seal(b"msg-1").unwrap();
    let f2 = sess_i.seal(b"msg-2").unwrap();

    // Out-of-order rejected without advancing expected_stream_seq.
    assert_eq!(
        sess_r.open(&f1),
        Err(TunnelError::OutOfOrder {
            expected: 0,
            got: 1
        })
    );

    // Tampered f0 fails auth without advancing expected_stream_seq.
    let mut bad_f0 = f0.clone();
    let last = bad_f0.len() - 1;
    bad_f0[last] ^= 0x01;
    assert_eq!(sess_r.open(&bad_f0), Err(TunnelError::AuthenticationFailed));

    // Legitimate f0, f1, f2 succeed in strict order.
    assert_eq!(sess_r.open_data(&f0).unwrap(), b"msg-0");
    assert_eq!(sess_r.open(&f0), Err(TunnelError::ReplayDetected));
    assert_eq!(sess_r.open(&f2), Err(TunnelError::OutOfOrder { expected: 1, got: 2 }));
    assert_eq!(sess_r.open_data(&f1).unwrap(), b"msg-1");
    assert_eq!(sess_r.open_data(&f2).unwrap(), b"msg-2");
    assert_eq!(sess_r.open(&f1), Err(TunnelError::ReplayDetected));
}

#[test]
fn datagram_mode_256_window_replay_and_failed_auth_limit() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Datagram, None, None, None);

    // Produce 260 datagrams (seq 0..260).
    let frames: Vec<Vec<u8>> = (0u64..260)
        .map(|i| sess_i.seal(format!("pkt-{i}").as_bytes()).unwrap())
        .collect();

    // Deliver out-of-order: seq 5, 3, 1, 4, 2.
    for idx in [5usize, 3, 1, 4, 2] {
        assert_eq!(
            sess_r.open_data(&frames[idx]).unwrap(),
            format!("pkt-{idx}").into_bytes()
        );
    }
    // Duplicate seq 3 rejected.
    assert_eq!(sess_r.open(&frames[3]), Err(TunnelError::ReplayDetected));

    // Forged packet with huge seq=999_999 MUST fail AEAD and MUST NOT advance replay window!
    let mut forged_future = frames[0].clone();
    forged_future[5..13].copy_from_slice(&999_999u64.to_be_bytes());
    assert_eq!(
        sess_r.open(&forged_future),
        Err(TunnelError::AuthenticationFailed)
    );
    assert_eq!(sess_r.failed_auth_in_epoch(), 1);

    // seq 0 is STILL accepted because the forged future packet did NOT shift the window!
    assert_eq!(sess_r.open_data(&frames[0]).unwrap(), b"pkt-0");
    assert_eq!(sess_r.open(&frames[0]), Err(TunnelError::ReplayDetected));

    // Jump to seq 256 (window now covers [1..=256]; seq 0 has delta=256 -> too old).
    assert_eq!(sess_r.open_data(&frames[256]).unwrap(), b"pkt-256");
    // Unseen seq 6 (delta = 250 < 256) is STILL accepted!
    assert_eq!(sess_r.open_data(&frames[6]).unwrap(), b"pkt-6");
    assert_eq!(sess_r.open(&frames[6]), Err(TunnelError::ReplayDetected));

    // Jump to seq 259 (window covers [4..=259]; unseen seq 7 has delta=252, seq 3 has delta=256).
    assert_eq!(sess_r.open_data(&frames[259]).unwrap(), b"pkt-259");
    assert_eq!(sess_r.open_data(&frames[7]).unwrap(), b"pkt-7");
    // Unseen seq 0 (and seen seq 3) are outside 256-packet window.
    assert_eq!(sess_r.open(&frames[0]), Err(TunnelError::ReplayDetected));
    assert_eq!(sess_r.open(&frames[3]), Err(TunnelError::ReplayDetected));

    // Verify exact 64 failed-auth fail-closed enforcement (we already recorded 1 above).
    let mut bad = frames[10].clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    for _ in 1..(MAX_FAILED_AUTH_PER_EPOCH - 1) {
        assert_eq!(sess_r.open(&bad), Err(TunnelError::AuthenticationFailed));
        assert!(sess_r.is_established());
    }
    // 64th failed authentication fails closed and zeroizes session keys!
    assert_eq!(
        sess_r.open(&bad),
        Err(TunnelError::FailedAuthLimitExceeded)
    );
    assert!(!sess_r.is_established());
    // Subsequent valid packets and sends are permanently rejected.
    assert_eq!(
        sess_r.open(&frames[11]),
        Err(TunnelError::FailedAuthLimitExceeded)
    );
    assert_eq!(
        sess_r.seal(b"after fail-closed"),
        Err(TunnelError::FailedAuthLimitExceeded)
    );
}

#[test]
fn pcs_rekey_epochs_0_1_2_and_two_epoch_datagram_window() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Datagram, None, None, None);

    // Send 3 epoch-0 datagrams; hold e0_p1 and e0_p2 in flight.
    let e0_p0 = sess_i.seal(b"epoch0-pkt0").unwrap();
    let e0_p1 = sess_i.seal(b"epoch0-pkt1-inflight").unwrap();
    let e0_p2 = sess_i.seal(b"epoch0-pkt2-too-late").unwrap();
    assert_eq!(sess_r.open_data(&e0_p0).unwrap(), b"epoch0-pkt0");

    // Rekey 0 -> 1 initiated by Initiator.
    let rk1_init = sess_i.initiate_rekey().unwrap();
    assert!(sess_i.has_pending_rekey());
    assert_eq!(sess_i.initiate_rekey(), Err(TunnelError::RekeyInProgress));

    let rk1_resp = match sess_r.open(&rk1_init).unwrap() {
        ReceivedFrame::RekeyResponse {
            new_epoch,
            response_frame,
        } => {
            assert_eq!(new_epoch, 1);
            response_frame
        }
        other => panic!("expected RekeyResponse, got {other:?}"),
    };
    assert_eq!(sess_r.send_epoch(), 1);
    assert_eq!(sess_r.recv_epoch(), 1);

    assert_eq!(
        sess_i.open(&rk1_resp).unwrap(),
        ReceivedFrame::RekeyCompleted { new_epoch: 1 }
    );
    assert_eq!(sess_i.send_epoch(), 1);
    assert_eq!(sess_i.recv_epoch(), 1);
    assert!(!sess_i.has_pending_rekey());

    // In-flight epoch 0 datagram `e0_p1` STILL accepted in the 2-epoch receive window `{0, 1}`!
    assert_eq!(sess_r.open_data(&e0_p1).unwrap(), b"epoch0-pkt1-inflight");
    // Replaying `e0_p1` is STILL rejected by epoch 0's preserved replay window!
    assert_eq!(sess_r.open(&e0_p1), Err(TunnelError::ReplayDetected));

    // Exchange epoch 1 data; hold e1_p1 in flight.
    let e1_p0 = sess_i.seal(b"epoch1-pkt0").unwrap();
    let e1_p1 = sess_i.seal(b"epoch1-pkt1-inflight").unwrap();
    assert_eq!(sess_r.open_data(&e1_p0).unwrap(), b"epoch1-pkt0");

    let e1_r0 = sess_r.seal(b"epoch1-from-resp").unwrap();
    assert_eq!(sess_i.open_data(&e1_r0).unwrap(), b"epoch1-from-resp");

    // Rekey 1 -> 2 initiated by Responder!
    let rk2_init = sess_r.initiate_rekey().unwrap();
    let rk2_resp = match sess_i.open(&rk2_init).unwrap() {
        ReceivedFrame::RekeyResponse {
            new_epoch,
            response_frame,
        } => {
            assert_eq!(new_epoch, 2);
            response_frame
        }
        other => panic!("expected RekeyResponse, got {other:?}"),
    };
    assert_eq!(
        sess_r.open(&rk2_resp).unwrap(),
        ReceivedFrame::RekeyCompleted { new_epoch: 2 }
    );
    assert_eq!(sess_i.send_epoch(), 2);
    assert_eq!(sess_r.send_epoch(), 2);

    // In-flight epoch 1 datagram `e1_p1` STILL accepted in `{1, 2}` window!
    assert_eq!(sess_r.open_data(&e1_p1).unwrap(), b"epoch1-pkt1-inflight");
    // Epoch 0 was zeroized & evicted -> `e0_p2` MUST NOW be rejected with EpochUnknown(0)!
    assert_eq!(sess_r.open(&e0_p2), Err(TunnelError::EpochUnknown(0)));

    // Epoch 2 bidirectional data succeeds.
    let e2_i = sess_i.seal(b"epoch2-i2r").unwrap();
    let e2_r = sess_r.seal(b"epoch2-r2i").unwrap();
    assert_eq!(sess_r.open_data(&e2_i).unwrap(), b"epoch2-i2r");
    assert_eq!(sess_i.open_data(&e2_r).unwrap(), b"epoch2-r2i");
}

#[test]
fn simultaneous_pcs_rekey_glare_converges_cleanly() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Datagram, None, None, None);

    // Both peers call initiate_rekey() concurrently in epoch 0.
    let init_from_i = sess_i.initiate_rekey().unwrap();
    let init_from_r = sess_r.initiate_rekey().unwrap();

    // Initiator wins glare and ignores Responder's RekeyInit.
    assert_eq!(
        sess_i.open(&init_from_r).unwrap(),
        ReceivedFrame::RekeyIgnored
    );
    assert!(sess_i.has_pending_rekey());

    // Responder aborts its pending rekey and honors Initiator's RekeyInit.
    let resp_from_r = match sess_r.open(&init_from_i).unwrap() {
        ReceivedFrame::RekeyResponse {
            new_epoch,
            response_frame,
        } => {
            assert_eq!(new_epoch, 1);
            response_frame
        }
        other => panic!("expected RekeyResponse, got {other:?}"),
    };
    assert!(!sess_r.has_pending_rekey());

    // Initiator processes Responder's RekeyResp -> both converge on epoch 1!
    assert_eq!(
        sess_i.open(&resp_from_r).unwrap(),
        ReceivedFrame::RekeyCompleted { new_epoch: 1 }
    );
    assert_eq!(sess_i.send_epoch(), 1);
    assert_eq!(sess_r.send_epoch(), 1);

    let msg = sess_i.seal(b"post-glare-epoch-1").unwrap();
    assert_eq!(sess_r.open_data(&msg).unwrap(), b"post-glare-epoch-1");
}

#[test]
fn epoch_record_and_byte_limits_enforce_rekey_while_allowing_rekey_control_frame() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Stream, None, None, None);

    // At MAX_RECORDS_PER_EPOCH, data seal is rejected, but initiate_rekey() succeeds!
    sess_i.set_send_counters_for_test(MAX_RECORDS_PER_EPOCH, 1024);
    assert!(sess_i.needs_rekey());
    assert!(matches!(
        sess_i.seal(b"over-limit"),
        Err(TunnelError::EpochLimitReached(_))
    ));
    let rk_init = sess_i.initiate_rekey().unwrap();
    let rk_resp = match sess_r.open(&rk_init).unwrap() {
        ReceivedFrame::RekeyResponse { response_frame, .. } => response_frame,
        other => panic!("expected RekeyResponse, got {other:?}"),
    };
    assert_eq!(
        sess_i.open(&rk_resp).unwrap(),
        ReceivedFrame::RekeyCompleted { new_epoch: 1 }
    );
    assert!(!sess_i.needs_rekey());

    // Byte limit check on epoch 1.
    sess_i.set_send_counters_for_test(1, MAX_BYTES_PER_EPOCH - 4);
    assert!(matches!(
        sess_i.seal(b"12345"),
        Err(TunnelError::EpochLimitReached(_))
    ));
    let exact = sess_i.seal(b"1234").unwrap();
    assert!(sess_i.needs_rekey());
    assert_eq!(sess_r.open_data(&exact).unwrap(), b"1234");
}

#[test]
fn glare_tie_break_base64url_and_sframe_helpers() {
    assert_eq!(is_initiator("ep-a", "ep-b"), Ok(true));
    assert_eq!(is_initiator("ep-b", "ep-a"), Ok(false));
    assert_eq!(is_initiator("ep-same", "ep-same"), Err(TunnelError::EqualEndpointIds));
    assert!(is_initiator("", "ep-b").is_err());
    assert!(is_initiator("ep-a", "").is_err());

    let raw = b"\x00\x01\x02hello-pqc-tunnel\xff\xfe";
    let b64 = encode_base64url(raw);
    assert!(!b64.contains('='));
    assert_eq!(decode_base64url(&b64).unwrap(), raw);
    assert_eq!(decode_base64url_bounded(&b64, raw.len()).unwrap(), raw);
    assert!(decode_base64url_bounded(&b64, raw.len() - 1).is_err());
    assert_eq!(decode_base64url("not=padded=="), Err(TunnelError::InvalidBase64Url));

    // Standalone ML-KEM-1024 helpers (for SFrame key distribution).
    let (dk_seed, ek) = ml_kem_1024_generate_keypair().unwrap();
    assert_eq!(dk_seed.len(), ML_KEM_1024_SEED_LEN);
    assert_eq!(ek.len(), ML_KEM_1024_PUBLIC_KEY_LEN);
    assert_eq!(ml_kem_1024_public_from_seed(dk_seed.as_slice()).unwrap(), ek);
    let (ct, ss_enc) = ml_kem_1024_encaps(&ek).unwrap();
    assert_eq!(ct.len(), ML_KEM_1024_CIPHERTEXT_LEN);
    let ss_dec = ml_kem_1024_decaps(dk_seed.as_slice(), &ct).unwrap();
    assert_eq!(&*ss_enc, &*ss_dec);
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    let ss_bad = ml_kem_1024_decaps(dk_seed.as_slice(), &bad_ct).unwrap();
    assert_ne!(&*ss_enc, &*ss_bad);
    assert_eq!(ml_kem_1024_encaps(&[0u8; 10]).unwrap_err(), TunnelError::InvalidKemKey);

    // Standalone ML-DSA-87 helpers (for SFrame publisher key grant signatures).
    let (dsa_seed, dsa_pk) = ml_dsa_87_generate_keypair().unwrap();
    assert_eq!(dsa_seed.len(), ML_DSA_87_SEED_LEN);
    assert_eq!(dsa_pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
    assert_eq!(ml_dsa_87_public_from_seed(dsa_seed.as_slice()).unwrap(), dsa_pk);
    let sig = ml_dsa_87_sign(dsa_seed.as_slice(), b"sframe-grant-payload", b"os.sframe.grant.v1").unwrap();
    assert_eq!(sig.len(), ML_DSA_87_SIGNATURE_LEN);
    assert!(ml_dsa_87_verify(&dsa_pk, b"sframe-grant-payload", b"os.sframe.grant.v1", &sig));
    assert!(!ml_dsa_87_verify(&dsa_pk, b"sframe-grant-payload", b"wrong-ctx", &sig));
    assert!(!ml_dsa_87_verify(&dsa_pk, b"tampered", b"os.sframe.grant.v1", &sig));
    assert!(ml_dsa_87_sign(dsa_seed.as_slice(), b"msg", &[0u8; 256]).is_err());

    // Key ID hex round-trip.
    let kid = key_id(&dsa_pk);
    let hex = format_key_id_hex(&kid);
    assert_eq!(hex.len(), 96);
    assert_eq!(parse_key_id_hex(&hex).unwrap(), kid);
    assert!(parse_key_id_hex("too-short").is_err());
}

#[test]
fn needs_rekey_soft_threshold_and_would_exceed_epoch() {
    let (mut sess_i, _sess_r, _) = establish_pair(FramingMode::Stream, None, None, None);

    // Just below 75% soft record threshold -> no rekey yet.
    sess_i.set_send_counters_for_test(REKEY_SOFT_RECORDS_THRESHOLD - 1, 0);
    assert!(!sess_i.needs_rekey());
    assert!(!sess_i.would_exceed_epoch(1024));

    // At 75% soft record threshold -> needs_rekey() is true well before MAX_RECORDS_PER_EPOCH!
    sess_i.set_send_counters_for_test(REKEY_SOFT_RECORDS_THRESHOLD, 0);
    assert!(sess_i.needs_rekey());
    assert!(!sess_i.would_exceed_epoch(1024));
    assert!(sess_i.seal(b"still-fits-before-hard-cap").is_ok());

    // At hard record cap -> would_exceed_epoch is true even for empty plaintext.
    sess_i.set_send_counters_for_test(MAX_RECORDS_PER_EPOCH, 0);
    assert!(sess_i.needs_rekey());
    assert!(sess_i.would_exceed_epoch(0));
    assert!(matches!(
        sess_i.seal(b""),
        Err(TunnelError::EpochLimitReached(_))
    ));

    // Byte soft threshold (75% = 3 GiB) and hard byte boundary.
    let (mut sess_b, _r2, _) = establish_pair(FramingMode::Datagram, None, None, None);
    sess_b.set_send_counters_for_test(0, REKEY_SOFT_BYTES_THRESHOLD - 1);
    assert!(!sess_b.needs_rekey());
    sess_b.set_send_counters_for_test(0, REKEY_SOFT_BYTES_THRESHOLD);
    assert!(sess_b.needs_rekey());
    assert!(!sess_b.would_exceed_epoch(4096));

    sess_b.set_send_counters_for_test(1, MAX_BYTES_PER_EPOCH - 10);
    assert!(!sess_b.would_exceed_epoch(10));
    assert!(sess_b.would_exceed_epoch(11));
    assert!(sess_b.would_exceed_epoch(usize::MAX));
}

#[test]
fn datagram_rekey_response_loss_recovery_caches_ct_and_erases_on_new_epoch() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Datagram, None, None, None);

    // No pending rekey -> Ok(None).
    assert_eq!(sess_i.retransmit_rekey().unwrap(), None);

    // Initiator sends RekeyInit #1 (epoch 0, seq 0).
    let rk_init_1 = sess_i.initiate_rekey().unwrap();
    assert_eq!(rk_init_1.len(), REKEY_CONTROL_FRAME_LEN);
    let init_seq_1 = u64::from_be_bytes(rk_init_1[5..13].try_into().unwrap());

    // Responder accepts and rotates to epoch 1, but its first RekeyResp is LOST!
    let lost_resp_1 = match sess_r.open(&rk_init_1).unwrap() {
        ReceivedFrame::RekeyResponse {
            new_epoch: 1,
            response_frame,
        } => response_frame,
        other => panic!("expected RekeyResponse(1), got {other:?}"),
    };
    let resp_seq_1 = u64::from_be_bytes(lost_resp_1[5..13].try_into().unwrap());
    assert_eq!(sess_r.send_epoch(), 1);
    assert_eq!(sess_i.send_epoch(), 0);
    assert!(sess_r.has_cached_rekey_response_for_test());

    // Initiator retransmits RekeyInit carrying the SAME ek_new under a FRESH monotonic seq!
    let rk_init_2 = sess_i.retransmit_rekey().unwrap().expect("pending rekey");
    let init_seq_2 = u64::from_be_bytes(rk_init_2[5..13].try_into().unwrap());
    assert_eq!(init_seq_2, init_seq_1 + 1, "must never reuse AEAD nonce");
    assert_eq!(sess_i.control_records_sent_in_epoch(), 2);

    // Responder receives retransmitted RekeyInit on old epoch 0 -> re-seals cached ct_new
    // with a fresh monotonic seq WITHOUT re-rotating!
    let resp_2 = match sess_r.open(&rk_init_2).unwrap() {
        ReceivedFrame::RekeyResponse {
            new_epoch: 1,
            response_frame,
        } => response_frame,
        other => panic!("expected cached RekeyResponse(1), got {other:?}"),
    };
    let resp_seq_2 = u64::from_be_bytes(resp_2[5..13].try_into().unwrap());
    assert_eq!(resp_seq_2, resp_seq_1 + 1, "responder must never reuse AEAD nonce");
    assert_eq!(sess_r.send_epoch(), 1, "must NOT re-rotate on cached retransmit");
    assert_eq!(sess_r.recv_epoch(), 1);

    // Initiator completes rotation with retransmitted RekeyResp #2!
    assert_eq!(
        sess_i.open(&resp_2).unwrap(),
        ReceivedFrame::RekeyCompleted { new_epoch: 1 }
    );
    assert_eq!(sess_i.send_epoch(), 1);
    assert_eq!(sess_i.retransmit_rekey().unwrap(), None);

    // If the delayed original RekeyResp #1 eventually arrives, it is cleanly ignored!
    assert_eq!(sess_i.open(&lost_resp_1).unwrap(), ReceivedFrame::RekeyIgnored);

    // Once Initiator sends any authenticated epoch-1 frame, Responder immediately erases
    // the cached previous-epoch send key for PCS forward secrecy!
    let e1_msg = sess_i.seal(b"epoch-1-confirmed").unwrap();
    assert_eq!(sess_r.open_data(&e1_msg).unwrap(), b"epoch-1-confirmed");
    assert!(!sess_r.has_cached_rekey_response_for_test());

    // Stream mode rejects retransmit_rekey() when pending.
    let (mut st_i, _st_r, _) = establish_pair(FramingMode::Stream, None, None, None);
    let _ = st_i.initiate_rekey().unwrap();
    assert!(matches!(
        st_i.retransmit_rekey(),
        Err(TunnelError::InvalidArgument(_))
    ));
}

#[test]
fn datagram_rekey_rejects_different_ek_new_retransmit_under_old_epoch() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Datagram, None, None, None);
    let rk_init_1 = sess_i.initiate_rekey().unwrap();
    let _ = sess_r.open(&rk_init_1).unwrap();
    assert_eq!(sess_r.send_epoch(), 1);

    // Initiator cancels and mints a DIFFERENT ek_new on epoch 0 -> Responder MUST reject!
    sess_i.cancel_pending_rekey();
    let rk_init_different = sess_i.initiate_rekey().unwrap();
    assert_eq!(sess_r.open(&rk_init_different), Err(TunnelError::EpochUnknown(0)));
    assert_eq!(sess_r.send_epoch(), 1);
}

#[test]
fn control_frame_exact_length_checked_before_aead_and_reserve_bounded() {
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Datagram, None, None, None);

    // Oversized (4 MiB) and undersized control frames (0x11 and 0x12) MUST be rejected BEFORE
    // AEAD decryption (so failed_auth_in_epoch remains 0).
    for ft in [FRAME_REKEY_INIT, FRAME_REKEY_RESP] {
        for bad_len in [
            FRAME_OVERHEAD,
            REKEY_CONTROL_FRAME_LEN - 1,
            REKEY_CONTROL_FRAME_LEN + 1,
            FRAME_OVERHEAD + MAX_FRAME_PLAINTEXT_LEN,
        ] {
            let mut bogus = vec![0u8; bad_len];
            bogus[0] = ft;
            assert!(
                matches!(sess_r.open(&bogus), Err(TunnelError::InvalidWireFormat(_))),
                "expected InvalidWireFormat for frame_type=0x{ft:02x} len={bad_len}"
            );
        }
    }
    assert_eq!(
        sess_r.failed_auth_in_epoch(),
        0,
        "invalid control frame lengths must fail BEFORE AEAD decrypt"
    );

    // Dedicated control reserve caps outbound control frames at MAX_CONTROL_RECORDS_PER_EPOCH (64)
    // even while data counters remain 0.
    let first = sess_i.initiate_rekey().unwrap();
    let mut sent_controls = vec![first];
    for _ in 1..MAX_CONTROL_RECORDS_PER_EPOCH {
        sent_controls.push(sess_i.retransmit_rekey().unwrap().unwrap());
    }
    assert_eq!(sess_i.control_records_sent_in_epoch(), MAX_CONTROL_RECORDS_PER_EPOCH);
    assert_eq!(sess_i.control_bytes_sent_in_epoch(), MAX_CONTROL_BYTES_PER_EPOCH);
    assert_eq!(sess_i.records_sent_in_epoch(), 0);
    assert_eq!(sess_i.bytes_sent_in_epoch(), 0);
    assert!(matches!(
        sess_i.retransmit_rekey(),
        Err(TunnelError::EpochLimitReached(_))
    ));

    // Responder accepts up to MAX_CONTROL_RECORDS_PER_EPOCH retransmits on old epoch 0
    // (64 total: 1 initial + 63 cached), and a fresh session's data limit is independent.
    let mut last_resp = Vec::new();
    for frame in &sent_controls {
        match sess_r.open(frame).unwrap() {
            ReceivedFrame::RekeyResponse {
                new_epoch: 1,
                response_frame,
            } => last_resp = response_frame,
            other => panic!("expected RekeyResponse(1), got {other:?}"),
        }
    }
    assert_eq!(
        sess_i.open(&last_resp).unwrap(),
        ReceivedFrame::RekeyCompleted { new_epoch: 1 }
    );
    assert_eq!(sess_i.control_records_sent_in_epoch(), 0);
}

#[test]
fn open_data_and_piggybacked_client_finished_reject_rekey_init_without_mutating_state() {
    // 1. Established session `open_data()` rejects authenticated RekeyInit BEFORE dispatch.
    let (mut sess_i, mut sess_r, _) = establish_pair(FramingMode::Stream, None, None, None);
    let rk_init = sess_i.initiate_rekey().unwrap();
    assert_eq!(
        sess_r.open_data(&rk_init),
        Err(TunnelError::UnexpectedFrameType(FRAME_REKEY_INIT))
    );
    assert_eq!(sess_r.send_epoch(), 0, "open_data must NOT rotate send epoch");
    assert_eq!(sess_r.recv_epoch(), 0, "open_data must NOT rotate recv epoch");
    assert_eq!(sess_r.failed_auth_in_epoch(), 0);
    // Stream sequence was NOT consumed either: calling open() with the same rk_init succeeds!
    assert!(matches!(
        sess_r.open(&rk_init).unwrap(),
        ReceivedFrame::RekeyResponse { new_epoch: 1, .. }
    ));

    // 2. Responder `open_after_client_finished()` rejects `[0x03][confirm_i][0x11 RekeyInit]`
    //    without mutating or rotating `pending_session`, so a subsequent valid finish works!
    let id_i = IdentityKeypair::generate().unwrap();
    let id_r = IdentityKeypair::generate().unwrap();
    let prologue = sample_prologue();
    let mut cache = NonceReplayCache::with_default_capacity();
    let (init, msg1) = TunnelInitiator::start(
        &id_i,
        TunnelConfig {
            prologue: prologue.clone(),
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_r.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
    )
    .unwrap();
    let (mut resp, msg2) = TunnelResponder::accept(
        &id_r,
        TunnelConfig {
            prologue,
            mode: FramingMode::Stream,
            peer_auth: PeerAuth::PinnedPublicKey(id_i.public_key().to_vec()),
            include_local_pk: false,
            psk: None,
        },
        &msg1,
        &mut cache,
    )
    .unwrap();
    let (mut si, cf) = init.finish(&msg2).unwrap();
    let rk_piggy = si.initiate_rekey().unwrap();
    let mut combined = Vec::with_capacity(cf.len() + rk_piggy.len());
    combined.extend_from_slice(&cf);
    combined.extend_from_slice(&rk_piggy);

    assert_eq!(
        resp.open_after_client_finished(&combined).unwrap_err(),
        TunnelError::UnexpectedFrameType(FRAME_REKEY_INIT)
    );
    assert!(!resp.is_established());

    // Standalone finish still succeeds with untouched epoch 0 session!
    let mut sr = resp.finish(&cf).unwrap();
    assert_eq!(sr.send_epoch(), 0);
    assert_eq!(sr.recv_epoch(), 0);
    assert!(matches!(
        sr.open(&rk_piggy).unwrap(),
        ReceivedFrame::RekeyResponse { new_epoch: 1, .. }
    ));
}

#[test]
fn h5_abandoned_rekey_response_rejected_by_ek_sha384_aad_binding() {
    // Establish two identical Datagram pairs? Better: use a single pair where initiator starts
    // rekey #1 (ek1), responder answers with resp1 (exact 1597 B), initiator cancels rekey #1
    // after retry exhaustion, starts rekey #2 (ek2) in the SAME epoch 0, and then delayed resp1
    // arrives. AEAD AAD binds `SHA-384(ek_new)` so resp1 MUST fail with AuthenticationFailed
    // without touching pending_rekey (ek2) or rotating to a wrong shared secret!
    let (mut si, mut sr, _) = establish_pair(FramingMode::Datagram, None, None, None);
    let rk_init_1 = si.initiate_rekey().unwrap();
    assert_eq!(rk_init_1.len(), REKEY_CONTROL_FRAME_LEN);
    let resp_1 = match sr.open(&rk_init_1).unwrap() {
        ReceivedFrame::RekeyResponse {
            new_epoch: 1,
            response_frame,
        } => response_frame,
        other => panic!("expected RekeyResponse for ek1, got {other:?}"),
    };
    assert_eq!(resp_1.len(), REKEY_CONTROL_FRAME_LEN);

    // Initiator times out waiting for resp_1, cancels ek1, and starts fresh ek2 in epoch 0.
    si.cancel_pending_rekey();
    assert!(!si.has_pending_rekey());
    // Delayed resp_1 while no rekey is pending is rejected with NoRekeyInProgress.
    assert_eq!(si.open(&resp_1).unwrap_err(), TunnelError::NoRekeyInProgress);

    let _rk_init_2 = si.initiate_rekey().unwrap();
    assert!(si.has_pending_rekey());
    assert_eq!(si.send_epoch(), 0);
    // Delayed resp_1 from abandoned ek1 MUST fail AEAD verification against ek2's SHA-384 AAD!
    assert_eq!(
        si.open(&resp_1).unwrap_err(),
        TunnelError::AuthenticationFailed
    );
    assert!(
        si.has_pending_rekey(),
        "abandoned RekeyResp must not consume or corrupt active ek2 pending_rekey"
    );
    assert_eq!(si.send_epoch(), 0, "must not rotate to wrong shared secret");

    // And a normal same-epoch cancel -> fresh rekey #2 where responder actually receives ek2
    // completes cleanly on both peers and keeps traffic keys synchronized!
    let (mut si2, mut sr2, _) = establish_pair(FramingMode::Datagram, None, None, None);
    let _lost_init_1 = si2.initiate_rekey().unwrap();
    si2.cancel_pending_rekey();
    let init_2 = si2.initiate_rekey().unwrap();
    let resp_2 = match sr2.open(&init_2).unwrap() {
        ReceivedFrame::RekeyResponse {
            new_epoch: 1,
            response_frame,
        } => response_frame,
        other => panic!("expected RekeyResponse for ek2, got {other:?}"),
    };
    assert_eq!(resp_2.len(), REKEY_CONTROL_FRAME_LEN);
    assert_eq!(
        si2.open(&resp_2).unwrap(),
        ReceivedFrame::RekeyCompleted { new_epoch: 1 }
    );
    // Replaying init_2 is rejected as a replay, and epoch 1 traffic keys match on both sides!
    assert_eq!(sr2.open(&init_2).unwrap_err(), TunnelError::ReplayDetected);
    let ct = si2.seal(b"epoch-1-sync-ok").unwrap();
    assert_eq!(
        sr2.open(&ct).unwrap(),
        ReceivedFrame::Data(b"epoch-1-sync-ok".to_vec())
    );
    let ct_back = sr2.seal(b"epoch-1-reply-ok").unwrap();
    assert_eq!(
        si2.open(&ct_back).unwrap(),
        ReceivedFrame::Data(b"epoch-1-reply-ok".to_vec())
    );
}
