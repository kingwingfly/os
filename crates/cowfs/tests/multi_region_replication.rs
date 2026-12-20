//! Comprehensive Signed Multi-Region Snapshot Replication tests preserving Zero-Knowledge E2EE.
//!
//! Verifies:
//! 1. Real Wave E encrypted `os-cowfs` volumes replicate ONLY ciphertext `COWE` v2 node envelopes,
//!    ciphertext `COWP` v2 data blocks, and `WrappedDekMetadata` (zero raw DEKs, zero plaintext leakage).
//! 2. Mandatory dual-PQC (`ML-DSA-87 + SLH-DSA-SHA2-256s`, SHA-384) manifest verification.
//! 3. Incremental delta pull transferring ONLY missing chunks across generations.
//! 4. Tampered chunk rejection, tampered/single/revoked signature rejection, anti-rollback
//!    generation rejection, plaintext-downgrade rejection, and cross-tenant isolation.
//! 5. Fenced regional failover promotion blocking stale primaries fail-closed (`Errno::ESTALE`)
//!    and full client-side E2EE decryption verification on the promoted replica.

use abi::Errno;
use abi::fs::Timespec;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
use cowtree::{
    HeadStore, KEY_EPOCH_INITIAL, LineageKeyring, PACK_FLAG_ENC_AES256GCM, PackEncryptionCtx,
    StoredDekWrap, VolumeCryptoContext, VolumeDek, VolumeEncryptionMode, VolumeId, WriterMode,
    generate_lineage_id, open_encrypted_pack_block_verified,
};
use os_cowfs::{
    CowFs, CowFsClock, CowFsConfig, CowFsOpenMode, FAILOVER_PROMOTION_VERSION,
    FailoverPromotionPayload, MemoryRegionReplicaStore, RegionChunkStore, RegionRole,
    ReplicationTrustAnchor, SignedFailoverPromotion, SnapshotReplicationManifest,
    SnapshotReplicationPayload, WrappedDekMetadata, apply_replicated_snapshot,
    build_replication_payload_from_cowfs, failover_promotion_transcript, promote_replica_to_primary,
    replication_manifest_transcript, verify_replication_manifest,
};
use os_image::{
    ML_DSA_87_SEED_LEN, SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
    SLH_DSA_SHA2_256S_SECRET_KEY_LEN, mldsa87_public_key_from_seed, sign_dual_v4,
    slh_dsa_public_key_from_secret,
};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use vfs::{Cred, Filesystem, OpenOptions, WriteAt};

fn block_on<F: Future>(fut: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);
    loop {
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => panic!("in-memory cowfs future must complete synchronously"),
        }
    }
}

fn sign_manifest(
    payload: SnapshotReplicationPayload,
    mldsa_seed: &[u8; ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> SnapshotReplicationManifest {
    let transcript = replication_manifest_transcript(&payload).unwrap();
    let signature = sign_dual_v4(
        SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
        &transcript,
        mldsa_seed,
        slh_sk,
    )
    .unwrap();
    SnapshotReplicationManifest { payload, signature }
}

fn sign_promo(
    payload: FailoverPromotionPayload,
    mldsa_seed: &[u8; ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> SignedFailoverPromotion {
    let transcript = failover_promotion_transcript(&payload).unwrap();
    let signature = sign_dual_v4(
        SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
        &transcript,
        mldsa_seed,
        slh_sk,
    )
    .unwrap();
    SignedFailoverPromotion { payload, signature }
}

fn test_dual_keys() -> (
    [u8; ML_DSA_87_SEED_LEN],
    [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
    ReplicationTrustAnchor,
    String,
    String,
) {
    let mldsa_seed = [0x42u8; ML_DSA_87_SEED_LEN];
    let sk_slh = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x33u8; 32],
    );
    let slh_bytes = sk_slh.to_bytes();
    let mut slh_sk = [0u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN];
    slh_sk.copy_from_slice(slh_bytes.as_slice());

    let ml_pk = mldsa87_public_key_from_seed(&mldsa_seed);
    let slh_pk = slh_dsa_public_key_from_secret(&slh_sk).unwrap();
    let mut trust = ReplicationTrustAnchor::default();
    let (ml_id, slh_id) = trust.add_keypair(ml_pk, slh_pk).unwrap();
    (mldsa_seed, slh_sk, trust, ml_id, slh_id)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn make_dek_wrap_v2_json(
    lineage_id: cowtree::LineageId,
    key_epoch: u32,
    recipient_kid: &str,
    granter_kid: &str,
) -> String {
    serde_json::json!({
        "version": 2,
        "origin_lineage_id_hex": hex_lower(lineage_id.as_slice()),
        "key_epoch": key_epoch,
        "recipient_kid_hex": recipient_kid,
        "granter_kid_hex": granter_kid,
        "kem_ct_b64": URL_SAFE_NO_PAD.encode([0x11u8; 1568]),
        "nonce_b64": URL_SAFE_NO_PAD.encode([0x22u8; 12]),
        "dek_commit_b64": URL_SAFE_NO_PAD.encode([0x33u8; 48]),
        "wrapped_dek_b64": URL_SAFE_NO_PAD.encode([0x44u8; 48]),
        "granter_sig_b64": URL_SAFE_NO_PAD.encode([0x55u8; 4627]),
    })
    .to_string()
}

fn make_wrapped_dek_meta_at_epoch(
    lineage_id: cowtree::LineageId,
    key_epoch: u32,
    dek: &VolumeDek,
) -> WrappedDekMetadata {
    let recipient_kid = "a".repeat(96);
    let granter_kid = "b".repeat(96);
    // Sealed COWK v2 keyring ciphertext (encrypted under DEK, never raw plaintext DEK).
    let mut kr = LineageKeyring::new();
    kr.insert(lineage_id, key_epoch, dek.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(lineage_id, key_epoch, dek).unwrap();

    WrappedDekMetadata {
        encryption_mode: VolumeEncryptionMode::Encrypted,
        origin_lineage_id: lineage_id,
        key_epoch,
        min_write_epoch: KEY_EPOCH_INITIAL,
        ancestor_lineages: Vec::new(),
        dek_wraps: vec![StoredDekWrap {
            origin_lineage_id: lineage_id,
            key_epoch,
            recipient_kid_hex: recipient_kid.clone(),
            granter_kid_hex: granter_kid.clone(),
            wrap_json: make_dek_wrap_v2_json(lineage_id, key_epoch, &recipient_kid, &granter_kid),
        }],
        sealed_keyring_b64: Some(STANDARD.encode(&sealed_kr)),
    }
}

fn make_wrapped_dek_meta(
    lineage_id: cowtree::LineageId,
    dek: &VolumeDek,
) -> WrappedDekMetadata {
    make_wrapped_dek_meta_at_epoch(lineage_id, KEY_EPOCH_INITIAL, dek)
}

fn write_file(fs: &CowFs<MemoryHeadStore, MemoryPackStore>, name: &str, data: &[u8]) {
    let admin = Cred::root();
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let (_, h) = block_on(fs.create(&admin, &fs.root(), name, 0o600, &opts)).unwrap();
    block_on(fs.write_at(&h, data, WriteAt::Offset(0))).unwrap();
    block_on(fs.release(&h)).unwrap();
    block_on(fs.sync_fs(&admin)).unwrap();
}

#[test]
fn encrypted_multi_region_incremental_replication_tamper_rollback_and_failover() {
    let (mldsa_seed, slh_sk, trust, ml_id, _slh_id) = test_dual_keys();

    // 1. Create a REAL Wave E client-side ZK encrypted os-cowfs volume in `us-east-1`.
    let head_store = Rc::new(MemoryHeadStore::new());
    let pack_store = Rc::new(MemoryPackStore::new());
    let volume_id = VolumeId("vol-prod-1".into());
    let lineage_id = generate_lineage_id().unwrap();
    let dek = VolumeDek::generate().unwrap();
    let mut kr = LineageKeyring::new();
    kr.insert(lineage_id, KEY_EPOCH_INITIAL, dek.clone()).unwrap();
    let crypto =
        VolumeCryptoContext::encrypted_rw(lineage_id, KEY_EPOCH_INITIAL, Arc::new(kr)).unwrap();
    let pack_ctx = PackEncryptionCtx::new(lineage_id, KEY_EPOCH_INITIAL, dek.clone()).unwrap();

    let clock: CowFsClock = Rc::new(|| Timespec { sec: 1000, nsec: 0 });
    block_on(CowFs::format_volume_with_crypto(
        &*head_store,
        &*pack_store,
        volume_id.clone(),
        0,
        0,
        0o755,
        Timespec { sec: 1000, nsec: 0 },
        None,
        Some(&crypto),
    ))
    .unwrap();
    let cfg = CowFsConfig::local_native(clock).with_crypto(crypto);
    let fs = block_on(CowFs::open(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        volume_id.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        cfg,
    ))
    .unwrap();

    // Write confidential secret file #1 (large enough to spill into an encrypted COWP v2 outline block!).
    let secret_marker_1 = b"TOP-SECRET-CUSTOMER-LEDGER-ALPHA-9999";
    let mut payload_1 = Vec::with_capacity(8192);
    while payload_1.len() < 8192 {
        payload_1.extend_from_slice(secret_marker_1);
    }
    write_file(&fs, "ledger.bin", &payload_1);

    let head_gen1 = block_on(head_store.read_head(&volume_id)).unwrap();
    let wrapped_meta = make_wrapped_dek_meta(lineage_id, &dek);

    let region_primary = MemoryRegionReplicaStore::new("us-east-1");
    let region_replica = MemoryRegionReplicaStore::new("eu-west-1");

    // 2. Build replication payload for Generation 1 WITHOUT passing `dek` or `crypto`!
    let payload_g1 = block_on(build_replication_payload_from_cowfs(
        head_store.as_ref(),
        pack_store.as_ref(),
        &region_primary,
        "u1",
        &volume_id,
        head_gen1.root,
        "eu-west-1",
        "snap-1",
        1,
        1,
        None,
        None,
        wrapped_meta.clone(),
        1000,
    ))
    .unwrap();

    // Verify strict Zero-Knowledge E2EE: plaintext secret NEVER appears in any replicated chunk or manifest JSON!
    let manifest_g1 = sign_manifest(payload_g1, &mldsa_seed, &slh_sk);
    let manifest_json = serde_json::to_vec(&manifest_g1).unwrap();
    assert!(
        !manifest_json
            .windows(secret_marker_1.len())
            .any(|w| w == secret_marker_1),
        "plaintext leaked into replication manifest"
    );
    for c in &manifest_g1.payload.chunks {
        assert!(c.encrypted, "every chunk must be encrypted ciphertext");
        let raw = region_primary.get_chunk(&c.digest).unwrap();
        assert!(
            !raw.windows(secret_marker_1.len())
                .any(|w| w == secret_marker_1),
            "plaintext leaked into replicated chunk"
        );
    }
    region_primary.reset_fetch_count();

    // 3. Apply Generation 1 to `eu-west-1` -> all chunks transferred and verified.
    let report_g1 = apply_replicated_snapshot(
        &manifest_g1,
        &trust,
        &region_primary,
        &region_replica,
        "u1",
        1005,
    )
    .unwrap();
    assert_eq!(report_g1.generation, 1);
    assert_eq!(report_g1.failover_epoch, 1);
    assert!(report_g1.encrypted_e2ee);
    assert_eq!(report_g1.transferred_chunks, report_g1.total_chunks);
    assert_eq!(report_g1.reused_chunks, 0);
    assert_eq!(
        region_primary.chunk_fetch_count(),
        report_g1.transferred_chunks
    );

    // Verify client holding the real VolumeDek can decrypt a replicated COWP v2 ciphertext block from eu-west-1!
    let enc_blk_entry = manifest_g1
        .payload
        .chunks
        .iter()
        .find(|c| c.kind == os_cowfs::ReplicationChunkKind::Block)
        .expect("at least one outline encrypted data block");
    let replicated_ct = region_replica.get_chunk(&enc_blk_entry.digest).unwrap();
    let decrypted_pt = open_encrypted_pack_block_verified(
        &pack_ctx,
        &enc_blk_entry.digest,
        None,
        PACK_FLAG_ENC_AES256GCM,
        0,
        &replicated_ct,
    )
    .unwrap();
    assert!(
        decrypted_pt
            .windows(secret_marker_1.len())
            .any(|w| w == secret_marker_1),
        "client-side E2EE decryption of replicated block must recover original plaintext"
    );

    // 4. Write a second encrypted file in primary -> Generation 2 incremental delta replication!
    let secret_marker_2 = b"TOP-SECRET-AUDIT-LOG-BETA-7777";
    let mut payload_2 = Vec::with_capacity(8192);
    while payload_2.len() < 8192 {
        payload_2.extend_from_slice(secret_marker_2);
    }
    write_file(&fs, "audit.bin", &payload_2);
    let head_gen2 = block_on(head_store.read_head(&volume_id)).unwrap();

    let payload_g2 = block_on(build_replication_payload_from_cowfs(
        head_store.as_ref(),
        pack_store.as_ref(),
        &region_primary,
        "u1",
        &volume_id,
        head_gen2.root,
        "eu-west-1",
        "snap-2",
        2,
        1,
        Some(1),
        Some(head_gen1.root),
        wrapped_meta.clone(),
        1010,
    ))
    .unwrap();
    let manifest_g2 = sign_manifest(payload_g2, &mldsa_seed, &slh_sk);

    // 5. Adversarial test BEFORE applying Gen 2: tamper with one new block in source -> MUST fail with EIO
    // and leave eu-west-1 untouched at generation 1!
    let new_blk = manifest_g2
        .payload
        .chunks
        .iter()
        .find(|c| {
            c.kind == os_cowfs::ReplicationChunkKind::Block
                && !region_replica.has_chunk(&c.digest)
        })
        .expect("new block in generation 2");
    assert!(region_primary.tamper_chunk_bytes(&new_blk.digest, 10));
    let tamper_err = apply_replicated_snapshot(
        &manifest_g2,
        &trust,
        &region_primary,
        &region_replica,
        "u1",
        1011,
    )
    .unwrap_err();
    assert_eq!(tamper_err, Errno::EIO);
    let state_after_tamper = region_replica.load_state("u1", &volume_id).unwrap().unwrap();
    assert_eq!(state_after_tamper.last_applied_generation, 1);
    assert_eq!(state_after_tamper.active_root, Some(head_gen1.root));
    assert!(!region_replica.has_chunk(&new_blk.digest));

    // Restore tampered bit and apply Generation 2 -> verify INCREMENTAL delta sync!
    assert!(region_primary.tamper_chunk_bytes(&new_blk.digest, 10));
    region_primary.reset_fetch_count();
    let report_g2 = apply_replicated_snapshot(
        &manifest_g2,
        &trust,
        &region_primary,
        &region_replica,
        "u1",
        1012,
    )
    .unwrap();
    assert_eq!(report_g2.generation, 2);
    assert!(
        report_g2.reused_chunks >= 1,
        "unchanged chunks must be reused"
    );
    assert!(report_g2.transferred_chunks < report_g2.total_chunks);
    assert_eq!(
        region_primary.chunk_fetch_count(),
        report_g2.transferred_chunks
    );

    // 6. Anti-rollback / replay rejection: re-applying Generation 1 or 2 fails closed with ESTALE!
    assert_eq!(
        apply_replicated_snapshot(
            &manifest_g1,
            &trust,
            &region_primary,
            &region_replica,
            "u1",
            1013
        )
        .unwrap_err(),
        Errno::ESTALE
    );
    assert_eq!(
        apply_replicated_snapshot(
            &manifest_g2,
            &trust,
            &region_primary,
            &region_replica,
            "u1",
            1013
        )
        .unwrap_err(),
        Errno::ESTALE
    );

    // 7. Cross-tenant isolation & signature tampering / revoked-key rejection!
    assert_eq!(
        apply_replicated_snapshot(
            &manifest_g2,
            &trust,
            &region_primary,
            &region_replica,
            "u2",
            1013
        )
        .unwrap_err(),
        Errno::EACCES
    );

    let mut bad_sig_manifest = manifest_g2.clone();
    bad_sig_manifest.signature.slh.signature =
        "A".repeat(bad_sig_manifest.signature.slh.signature.len());
    assert_eq!(
        verify_replication_manifest(&bad_sig_manifest, &trust).unwrap_err(),
        Errno::EACCES
    );

    let mut revoked_trust = trust.clone();
    revoked_trust.revoked_key_ids.insert(ml_id);
    assert_eq!(
        verify_replication_manifest(&manifest_g2, &revoked_trust).unwrap_err(),
        Errno::EACCES
    );

    // 8. Regional Failover Promotion (`eu-west-1` promoted to Primary at failover_epoch = 2).
    // Non-increasing epoch fails closed with ESTALE.
    let bad_promo = sign_promo(
        FailoverPromotionPayload {
            version: FAILOVER_PROMOTION_VERSION,
            tenant: "u1".into(),
            volume_id: volume_id.clone(),
            promoted_region: "eu-west-1".into(),
            previous_primary_region: "us-east-1".into(),
            new_failover_epoch: 1, // NOT > current epoch 1!
            verified_generation: 2,
            verified_root_digest: head_gen2.root,
            promoted_at: 1020,
        },
        &mldsa_seed,
        &slh_sk,
    );
    assert_eq!(
        promote_replica_to_primary(&bad_promo, &trust, &region_replica, "u1").unwrap_err(),
        Errno::ESTALE
    );

    let good_promo = sign_promo(
        FailoverPromotionPayload {
            version: FAILOVER_PROMOTION_VERSION,
            tenant: "u1".into(),
            volume_id: volume_id.clone(),
            promoted_region: "eu-west-1".into(),
            previous_primary_region: "us-east-1".into(),
            new_failover_epoch: 2,
            verified_generation: 2,
            verified_root_digest: head_gen2.root,
            promoted_at: 1020,
        },
        &mldsa_seed,
        &slh_sk,
    );
    let promoted_state =
        promote_replica_to_primary(&good_promo, &trust, &region_replica, "u1").unwrap();
    assert_eq!(promoted_state.role, RegionRole::Primary);
    assert_eq!(promoted_state.failover_epoch, 2);
    assert_eq!(promoted_state.last_applied_generation, 2);

    // 9. Stale old primary (`us-east-1`) attempts to push generation 3 at stale failover_epoch = 1 ->
    // MUST be rejected fail-closed with ESTALE so stale primaries can NEVER overwrite promoted state!
    let mut stale_payload_g3 = manifest_g2.payload.clone();
    stale_payload_g3.snapshot_name = "snap-3-stale".into();
    stale_payload_g3.generation = 3;
    stale_payload_g3.failover_epoch = 1;
    stale_payload_g3.parent_generation = Some(2);
    let stale_manifest_g3 = sign_manifest(stale_payload_g3, &mldsa_seed, &slh_sk);
    assert_eq!(
        apply_replicated_snapshot(
            &stale_manifest_g3,
            &trust,
            &region_primary,
            &region_replica,
            "u1",
            1025,
        )
        .unwrap_err(),
        Errno::ESTALE
    );

    // 10. Strict deny_unknown_fields & raw-DEK smuggling rejection on replication manifests.
    let mut bad_wrap_meta = wrapped_meta.clone();
    bad_wrap_meta.dek_wraps[0].wrap_json = r#"{"raw_dek":"deadbeef"}"#.into();
    assert_eq!(bad_wrap_meta.validate().unwrap_err(), Errno::EACCES);

    let json_with_extra = serde_json::to_string(&manifest_g1)
        .unwrap()
        .replacen('{', r#"{"rogue_field":1,"#, 1);
    assert!(serde_json::from_str::<SnapshotReplicationManifest>(&json_with_extra).is_err());
    assert!(
        serde_json::from_str::<SnapshotReplicationPayload>(r#"{"version":1,"rogue":true}"#)
            .is_err()
    );

    // 11. Codex regression assertions:
    // (a) Mismatched wrap lineage/epoch rejected; malformed COWK keyring trailing bytes rejected.
    let mut bad_wrap_epoch = wrapped_meta.clone();
    bad_wrap_epoch.dek_wraps[0].key_epoch = 99;
    assert_eq!(bad_wrap_epoch.validate().unwrap_err(), Errno::EINVAL);

    let mut bad_kr_meta = wrapped_meta.clone();
    let mut kr_bytes = STANDARD
        .decode(bad_kr_meta.sealed_keyring_b64.as_ref().unwrap())
        .unwrap();
    kr_bytes.push(0xFF); // Trailing garbage breaks exact header+enc_len framing!
    bad_kr_meta.sealed_keyring_b64 = Some(STANDARD.encode(&kr_bytes));
    assert_eq!(bad_kr_meta.validate().unwrap_err(), Errno::EINVAL);

    // (b) Even at a higher failover_epoch, ordinary `apply_replicated_snapshot` MUST NEVER demote
    // an already-promoted `Primary` region (`eu-west-1` is currently Primary at epoch 2).
    let mut demote_attempt = manifest_g2.payload.clone();
    demote_attempt.snapshot_name = "snap-3-demote".into();
    demote_attempt.generation = 3;
    demote_attempt.failover_epoch = 3;
    demote_attempt.parent_generation = Some(2);
    let demote_manifest = sign_manifest(demote_attempt, &mldsa_seed, &slh_sk);
    assert_eq!(
        apply_replicated_snapshot(
            &demote_manifest,
            &trust,
            &region_primary,
            &region_replica,
            "u1",
            1026,
        )
        .unwrap_err(),
        Errno::ESTALE
    );

    // (c) Rogue second primary at the same failover_epoch and mismatched previous_primary_region
    // in failover promotion both fail closed with ESTALE.
    let region_replica2 = MemoryRegionReplicaStore::new("ap-northeast-1");
    let mut g1_to_ap = manifest_g1.payload.clone();
    g1_to_ap.target_region = "ap-northeast-1".into();
    let g1_to_ap_manifest = sign_manifest(g1_to_ap, &mldsa_seed, &slh_sk);
    apply_replicated_snapshot(
        &g1_to_ap_manifest,
        &trust,
        &region_primary,
        &region_replica2,
        "u1",
        1030,
    )
    .unwrap();

    // Rogue region `ap-south-1` claims failover_epoch=1, generation=2 -> ESTALE (authoritative is us-east-1).
    let rogue_src = MemoryRegionReplicaStore::new("ap-south-1");
    let mut rogue_p = manifest_g2.payload.clone();
    rogue_p.source_region = "ap-south-1".into();
    rogue_p.target_region = "ap-northeast-1".into();
    let rogue_m = sign_manifest(rogue_p, &mldsa_seed, &slh_sk);
    assert_eq!(
        apply_replicated_snapshot(
            &rogue_m,
            &trust,
            &rogue_src,
            &region_replica2,
            "u1",
            1031,
        )
        .unwrap_err(),
        Errno::ESTALE
    );

    // Promotion naming wrong previous_primary_region fails closed with ESTALE.
    let wrong_prev_promo = sign_promo(
        FailoverPromotionPayload {
            version: FAILOVER_PROMOTION_VERSION,
            tenant: "u1".into(),
            volume_id: volume_id.clone(),
            promoted_region: "ap-northeast-1".into(),
            previous_primary_region: "ap-south-1".into(),
            new_failover_epoch: 2,
            verified_generation: 1,
            verified_root_digest: head_gen1.root,
            promoted_at: 1032,
        },
        &mldsa_seed,
        &slh_sk,
    );
    assert_eq!(
        promote_replica_to_primary(&wrong_prev_promo, &trust, &region_replica2, "u1").unwrap_err(),
        Errno::ESTALE
    );
}

#[test]
fn rotated_epoch_volume_preserves_actual_per_pack_block_epoch_and_rejects_root_lineage_mismatch() {
    let (mldsa_seed, slh_sk, trust, _, _) = test_dual_keys();
    let head_store = Rc::new(MemoryHeadStore::new());
    let pack_store = Rc::new(MemoryPackStore::new());
    let volume_id = VolumeId("vol-rot-1".into());
    let lineage_id = generate_lineage_id().unwrap();
    let dek1 = VolumeDek::generate().unwrap();
    let dek2 = VolumeDek::generate().unwrap();

    let mut kr1 = LineageKeyring::new();
    kr1.insert(lineage_id, 1, dek1.clone()).unwrap();
    let crypto1 = VolumeCryptoContext::encrypted_rw(lineage_id, 1, Arc::new(kr1)).unwrap();
    let clock: CowFsClock = Rc::new(|| Timespec { sec: 2000, nsec: 0 });
    block_on(CowFs::format_volume_with_crypto(
        &*head_store,
        &*pack_store,
        volume_id.clone(),
        0,
        0,
        0o755,
        Timespec { sec: 2000, nsec: 0 },
        None,
        Some(&crypto1),
    ))
    .unwrap();
    let cfg1 = CowFsConfig::local_native(Rc::clone(&clock)).with_crypto(crypto1);
    let fs1 = block_on(CowFs::open(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        volume_id.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        cfg1,
    ))
    .unwrap();
    write_file(&fs1, "epoch1.bin", &vec![0x11u8; 8192]);
    drop(fs1);

    // Rotate volume to key_epoch = 2 (keeping epoch-1 pack intact, writing a new file under epoch 2).
    let mut kr2 = LineageKeyring::new();
    kr2.insert(lineage_id, 1, dek1.clone()).unwrap();
    kr2.insert(lineage_id, 2, dek2.clone()).unwrap();
    let crypto2 = VolumeCryptoContext::encrypted_rw(lineage_id, 2, Arc::new(kr2)).unwrap();
    let cfg2 = CowFsConfig::local_native(clock).with_crypto(crypto2);
    let fs2 = block_on(CowFs::open(
        Rc::clone(&head_store),
        Rc::clone(&pack_store),
        volume_id.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        cfg2,
    ))
    .unwrap();
    write_file(&fs2, "epoch2.bin", &vec![0x22u8; 8192]);
    let head2 = block_on(head_store.read_head(&volume_id)).unwrap();
    drop(fs2);

    let src = MemoryRegionReplicaStore::new("us-east-1");
    let dst = MemoryRegionReplicaStore::new("eu-west-1");
    let meta_ep2 = make_wrapped_dek_meta_at_epoch(lineage_id, 2, &dek2);
    let payload = block_on(build_replication_payload_from_cowfs(
        head_store.as_ref(),
        pack_store.as_ref(),
        &src,
        "u1",
        &volume_id,
        head2.root,
        "eu-west-1",
        "snap-rot",
        1,
        1,
        None,
        None,
        meta_ep2,
        2005,
    ))
    .unwrap();

    // Verify exported block entries carry BOTH epoch-1 and epoch-2 from their actual pack trailers!
    let block_epochs: std::collections::BTreeSet<u32> = payload
        .chunks
        .iter()
        .filter(|c| c.kind == os_cowfs::ReplicationChunkKind::Block)
        .filter_map(|c| c.key_epoch)
        .collect();
    assert!(
        block_epochs.contains(&1) && block_epochs.contains(&2),
        "expected both epoch 1 and epoch 2 blocks preserved from actual pack trailers, got {block_epochs:?}"
    );

    let manifest = sign_manifest(payload.clone(), &mldsa_seed, &slh_sk);
    let report =
        apply_replicated_snapshot(&manifest, &trust, &src, &dst, "u1", 2006).unwrap();
    assert!(report.encrypted_e2ee);

    // Mismatched encryption metadata lineage vs root envelope MUST be rejected fail-closed.
    let other_lineage = generate_lineage_id().unwrap();
    let mut bad_lineage_payload = payload;
    bad_lineage_payload.encryption = make_wrapped_dek_meta_at_epoch(other_lineage, 2, &dek2);
    let bad_lineage_manifest = sign_manifest(bad_lineage_payload, &mldsa_seed, &slh_sk);
    let dst2 = MemoryRegionReplicaStore::new("eu-west-1");
    assert_eq!(
        apply_replicated_snapshot(&bad_lineage_manifest, &trust, &src, &dst2, "u1", 2007)
            .unwrap_err(),
        Errno::EIO
    );
}
