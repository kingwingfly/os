use super::gc::*;
use super::leases::*;
use super::objects::*;
use super::oci_claims::*;
use super::oci_reconcile::*;
use super::reset::*;
use super::rotation::*;
use super::rpc::*;
use super::schema::*;
use super::wraps::*;
use super::*;
use crate::{
    auth,
    db::{Db, int, text},
};
use abi::{
    Errno,
    auth_v2::RemoteScope,
    remote_volume::{self as w, Operation as Op, Response as Reply},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use cowtree::{
    BlockLoc, CasDigest, Digest, KeyEpoch, LineageId, Node, OciSha256, PACK_FLAG_ENC_AES256GCM,
    PackId, PackIndexEntry, RootObject, VolumeEncryptionMeta, VolumeEncryptionMode, VolumeId,
    WriterMode, digest_to_hex as hex, generate_lineage_id, is_encrypted_envelope,
    lineage_id_to_hex, sha384,
};
use serde::Deserialize;
use std::collections::HashSet;

#[test]
fn catalog_delete_retires_volume_and_removes_all_private_references() {
    let mut db = Db::testing(&[SCHEMA]);
    db.run("INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq) VALUES(4,'org-a',1,1,'start',1)",vec![]);
    let v = VolumeId("sr_a_b_c".into());
    let old = "1".repeat(32);
    let new = "2".repeat(32);
    fence_volume_generation(&mut db, &v, Some(&old), false).unwrap();
    let original = fresh(&mut db, &v, CasDigest::ZERO).unwrap();
    save(&mut db, &original);
    db.run(
        "INSERT INTO snapshots VALUES(?,'old','digest',1,0)",
        vec![text(&v.0)],
    );
    db.run(
        "INSERT INTO receipts(volume,op_id,payload_hash,status) VALUES(?,'op','hash','done')",
        vec![text(&v.0)],
    );
    db.run(
        "INSERT INTO catalog_forks VALUES('op','src',?,'null')",
        vec![text(&v.0)],
    );
    db.run(
        "INSERT INTO staging_pins VALUES('pin',?,1,1,'pack',300,1)",
        vec![text(&v.0)],
    );
    db.run("INSERT INTO staged_blocks VALUES('pin','digest',0)", vec![]);
    fence_volume_generation(&mut db, &v, Some(&old), true).unwrap();
    for table in [
        "volumes",
        "snapshots",
        "receipts",
        "volume_roots",
        "staging_pins",
        "staged_blocks",
        "catalog_forks",
    ] {
        assert_eq!(
            number(&db, &format!("SELECT COUNT(*) n FROM {table}"), vec![]),
            Some(0)
        );
    }
    fence_volume_generation(&mut db, &v, Some(&new), false).unwrap();
    assert_eq!(head(&db, &v), Err(Errno::ENOENT));
    let h = fresh(&mut db, &v, CasDigest::ZERO).unwrap();
    assert_ne!(h.incarnation, original.incarnation);
    save(&mut db, &h);
    assert_eq!(
        fence_volume_generation(&mut db, &v, Some(&old), true),
        Ok(false)
    );
    assert_eq!(
        fence_volume_generation(&mut db, &v, Some(&old), false),
        Err(Errno::ESTALE)
    );
    assert_eq!(
        fence_volume_generation(&mut db, &v, None, false),
        Err(Errno::ESTALE)
    );
    assert_eq!(head(&db, &v), Ok(h));
    let successor = "3".repeat(32);
    assert_eq!(
        fence_action_generation(&mut db, &v, Some(&successor), true),
        Err(Errno::ESTALE)
    );
    fence_volume_generation(&mut db, &v, Some(&successor), false).unwrap();
    assert!(matches!(head(&db, &v), Err(Errno::ENOENT)));
    assert_eq!(
        fence_volume_generation(&mut db, &v, Some(&new), false),
        Err(Errno::ESTALE)
    );
}

#[test]
fn write_only_grants_cannot_read_pack_metadata_heads_or_snapshots() {
    let mut db = Db::testing(&[SCHEMA]);
    for (id, generation) in [("ordinary", None), ("sr_a_b_c", Some("a".repeat(32)))] {
        let v = VolumeId(id.into());
        let grant = Grant {
            tenant: "org-a".into(),
            ns: "session.a".into(),
            owner: "writer".into(),
            scope: RemoteScope::full(),
            admin: false,
            tenant_admin: false,
            can_read: false,
            can_write: true,
            volume_generation: generation,
            fork_destination: None,
            fork_generation: None,
            kem_kid_hex: None,
            dsa_kid_hex: None,
            ml_dsa_87_pk_b64: None,
            caller_keys: Vec::new(),
            allow_public_unencrypted: false,
            expected_public_root_sha384: None,
            public_staging_revision: None,
        };
        let actions = [
            Action::Rpc(Op::ReadHead {}),
            Action::Rpc(Op::ListVolumes {}),
            Action::Rpc(Op::ListSnapshots {}),
            Action::Rpc(Op::ListPacks {}),
            Action::Rpc(Op::Fork {
                request: w::ForkRequest {
                    source_volume: v.clone(),
                    source_snapshot: None,
                    source_root: CasDigest::ZERO,
                    new_volume: VolumeId("other".into()),
                    ephemeral_if_unmodified: false,
                    created_at: now(),
                },
            }),
            Action::Stat {
                pack_id: PackId("x".into()),
                read: false,
                range: None,
            },
        ];
        for action in actions {
            assert_eq!(
                dispatch(
                    &mut db,
                    Command {
                        grant: grant.clone(),
                        volume: v.clone(),
                        action
                    },
                    100,
                    0
                ),
                Err(VolErr::new(Errno::EACCES))
            );
        }
        assert!(grant.permits(&v, &Action::Rpc(Op::BeginReceive {})));
        let mut read_only = grant;
        read_only.can_write = false;
        read_only.can_read = true;
        assert!(!read_only.permits(&v, &Action::Rpc(Op::BeginReceive {})));
    }
}

#[test]
fn catalog_fork_checks_revision_and_records_empty_and_materialized_retries() {
    let mut db = Db::testing(&[SCHEMA]);
    db.run("INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq) VALUES(4,'org-a',1,1,'start',1)",vec![]);
    let source = VolumeId("src".into());
    let cmd = |op: &str, target: &str, source_head| CatalogFork {
        tenant: "org-a".into(),
        source: source.clone(),
        source_generation: "1".repeat(32),
        commit: Some(ForkReservation {
            op: op.into(),
            target: VolumeId(target.into()),
            target_generation: "2".repeat(32),
            source_head,
        }),
    };
    assert_eq!(
        apply_catalog_fork(&mut db, cmd("empty", "empty-target", None)).unwrap(),
        None
    );
    let original = fresh(&mut db, &source, CasDigest::ZERO).unwrap();
    save(&mut db, &original);
    assert_eq!(
        apply_catalog_fork(&mut db, cmd("empty", "empty-target", None)).unwrap(),
        None
    );
    assert_eq!(
        apply_catalog_fork(&mut db, cmd("changed", "new", None)).unwrap_err(),
        Errno::ESTALE
    );
    assert_eq!(
        head(&db, &VolumeId("new".into())).unwrap_err(),
        Errno::ENOENT
    );
    for _ in 0..2 {
        assert_eq!(
            apply_catalog_fork(&mut db, cmd("copy", "new", Some(original.clone()))).unwrap(),
            Some(original.clone())
        );
    }
    assert_eq!(
        head(&db, &VolumeId("new".into())).unwrap().parent_volume,
        Some(source)
    );
}

#[test]
fn inventory_cursors_advance_and_wrap_independently() {
    let mut db = Db::testing(&[SCHEMA]);
    save_inventory_cursor(&mut db, "cas", Some("r2-cas-1"));
    save_inventory_cursor(&mut db, "oci_blobs", Some("r2-oci-2"));
    save_inventory_cursor(&mut db, "uploads", Some("r2-page-100"));
    save_inventory_cursor(&mut db, "manifests", Some("r2-page-200"));
    assert_eq!(inventory_cursor(&db, "cas").as_deref(), Some("r2-cas-1"));
    assert_eq!(
        inventory_cursor(&db, "oci_blobs").as_deref(),
        Some("r2-oci-2")
    );
    assert_eq!(
        inventory_cursor(&db, "uploads").as_deref(),
        Some("r2-page-100")
    );
    save_inventory_cursor(&mut db, "uploads", None);
    assert_eq!(inventory_cursor(&db, "uploads"), None);
    assert_eq!(
        inventory_cursor(&db, "manifests").as_deref(),
        Some("r2-page-200")
    );
}

#[test]
fn separate_r2_namespaces_quota_gc_and_abandon_safety() {
    let cas_id = PackId("aa".repeat(48));
    let oci_dig = OciSha256([0xbb; 32]);
    assert_eq!(
        pack_key("t1", &cas_id),
        format!("t/t1/cas/{}", "aa".repeat(48))
    );
    assert_eq!(
        oci_blob_key("t1", &oci_dig),
        format!("t/t1/oci/sha256/{}", "bb".repeat(32))
    );
    assert_eq!(
        oci_blob_key_hex("t1", &oci_dig.to_hex()),
        oci_blob_key("t1", &oci_dig)
    );

    let mut db = Db::testing(&[SCHEMA]);
    db.run(
        "INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq) VALUES(4,'t1',1,1,'start',1)",
        vec![],
    );

    // Insert a dead CAS pack (96-hex) and a dead OCI blob (64-hex) + an active upload chunk.
    db.run(
        "INSERT INTO packs(pack_id,size,entry_count,status,etag,created_at,retain_until) VALUES(?,1000,1,'sealed','e-cas',0,0)",
        vec![text(&cas_id.0)],
    );
    db.run(
        "INSERT INTO registry_blobs(digest,size,etag,status,created_at,retain_until) VALUES(?,500,'e-oci','sealed',0,0)",
        vec![text(&oci_dig.to_hex())],
    );
    db.run(
        "INSERT INTO registry_upload_chunks(upload_id,part_idx,offset,len,r2_key) VALUES('u1',0,0,250,'t/t1/uploads/u1/a/000000')",
        vec![],
    );
    assert_eq!(used_quota_bytes(&db).unwrap(), 1750);

    // Sweeping marks both into separate ('cas', cas_id) and ('oci', oci_dig) GC pending rows.
    let gc = collect(&mut db, 60).unwrap();
    assert!(gc.swept_packs.contains(&cas_id.0));
    assert!(gc.swept_packs.contains(&oci_dig.to_hex()));
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=?",
            vec![text(&cas_id.0)]
        ),
        Some(1)
    );
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
            vec![text(&oci_dig.to_hex())]
        ),
        Some(1)
    );
    // Deleting rows no longer count toward quota.
    assert_eq!(used_quota_bytes(&db).unwrap(), 250);

    // Concurrent upload abandon safety: if two writers pin the same CAS pack and one abandons,
    // the canonical pack MUST NOT be queued for deletion while the other pin remains!
    let shared_pack = PackId("cc".repeat(48));
    db.run(
        "INSERT INTO packs(pack_id,size,entry_count,status,etag,created_at,retain_until) VALUES(?,4096,1,'staged',NULL,9999999999,0)",
        vec![text(&shared_pack.0)],
    );
    db.run(
        "INSERT INTO staging_pins VALUES('pin-1','vol-a',1,1,?,9999999999,0)",
        vec![text(&shared_pack.0)],
    );
    db.run(
        "INSERT INTO staging_pins VALUES('pin-2','vol-b',1,1,?,9999999999,0)",
        vec![text(&shared_pack.0)],
    );
    abandon(&mut db, &VolumeId("vol-a".into()), &shared_pack, "pin-1");
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=?",
            vec![text(&shared_pack.0)]
        ),
        Some(0)
    );
    // Once the last writer also abandons, DO-owned GC queues ('cas', shared_pack) cleanly.
    abandon(&mut db, &VolumeId("vol-b".into()), &shared_pack, "pin-2");
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=?",
            vec![text(&shared_pack.0)]
        ),
        Some(1)
    );
}

struct TestIdentity {
    kem_pk: [u8; pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN],
    kem_seed: [u8; pqc_auth::ML_KEM_1024_SEED_LEN],
    kem_kid_hex: String,
    dsa_pk: [u8; pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN],
    dsa_pk_b64: String,
    dsa_seed: [u8; pqc_auth::ML_DSA_87_SEED_LEN],
    dsa_kid_hex: String,
}

impl TestIdentity {
    fn generate() -> Self {
        let kp = pqc_auth::generate_sa_keypair().expect("sa keypair");
        let kem_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &kp.kem_public_key_b64,
            "kem_pk",
        )
        .unwrap();
        let kem_seed = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_SEED_LEN }>(
            &kp.kem_seed_b64,
            "kem_seed",
        )
        .unwrap();
        let dsa_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
            &kp.public_jwk.pub_b64,
            "dsa_pk",
        )
        .unwrap();
        let dsa_seed = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_SEED_LEN }>(
            &kp.private_jwk.priv_b64,
            "dsa_seed",
        )
        .unwrap();
        Self {
            kem_kid_hex: pqc_auth::volume_key_id_hex(&kem_pk),
            dsa_kid_hex: pqc_auth::volume_key_id_hex(&dsa_pk),
            dsa_pk_b64: kp.public_jwk.pub_b64.clone(),
            kem_pk,
            kem_seed,
            dsa_pk,
            dsa_seed,
        }
    }

    fn caller_key(&self) -> CallerPqcKey {
        CallerPqcKey {
            kem_kid_hex: self.kem_kid_hex.clone(),
            dsa_kid_hex: self.dsa_kid_hex.clone(),
            ml_dsa_87_pk_b64: self.dsa_pk_b64.clone(),
        }
    }

    fn grant(&self, tenant: &str, owner: &str, admin: bool) -> Grant {
        Grant {
            tenant: tenant.into(),
            ns: "session.test".into(),
            owner: owner.into(),
            scope: RemoteScope::full(),
            admin,
            tenant_admin: admin,
            can_read: true,
            can_write: true,
            volume_generation: None,
            fork_generation: None,
            fork_destination: None,
            kem_kid_hex: Some(self.kem_kid_hex.clone()),
            dsa_kid_hex: Some(self.dsa_kid_hex.clone()),
            ml_dsa_87_pk_b64: Some(self.dsa_pk_b64.clone()),
            caller_keys: vec![CallerPqcKey {
                kem_kid_hex: self.kem_kid_hex.clone(),
                dsa_kid_hex: self.dsa_kid_hex.clone(),
                ml_dsa_87_pk_b64: self.dsa_pk_b64.clone(),
            }],
            allow_public_unencrypted: false,
            expected_public_root_sha384: None,
            public_staging_revision: None,
        }
    }

    fn wrap_for(
        &self,
        recipient: &TestIdentity,
        lineage: LineageId,
        epoch: KeyEpoch,
        dek: &cowtree::VolumeDek,
    ) -> w::StoredDekWrap {
        let wrap = pqc_auth::wrap_volume_dek_v2(
            lineage.as_bytes(),
            epoch,
            dek.as_bytes(),
            &recipient.kem_pk,
            &self.dsa_seed,
        )
        .expect("wrap_volume_dek_v2");
        w::StoredDekWrap {
            recipient_kid_hex: wrap.recipient_kid_hex.clone(),
            granter_kid_hex: wrap.granter_kid_hex.clone(),
            origin_lineage_id: lineage,
            key_epoch: epoch,
            wrap_json: serde_json::to_string(&wrap).unwrap(),
        }
    }
}

fn init_test_db(tenant: &str) -> Db {
    let mut db = Db::testing(&[SCHEMA]);
    db.run(
        "INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq) VALUES(4,?,1,1,'start',1)",
        vec![text(tenant)],
    );
    db
}

fn approve_test_wrap(
    db: &mut Db,
    granter: &TestIdentity,
    vol: &VolumeId,
    stored: &w::StoredDekWrap,
) {
    let dw: pqc_auth::DekWrapV2 = serde_json::from_str(&stored.wrap_json).unwrap();
    let ck = CallerPqcKey {
        kem_kid_hex: granter.kem_kid_hex.clone(),
        dsa_kid_hex: granter.dsa_kid_hex.clone(),
        ml_dsa_87_pk_b64: granter.dsa_pk_b64.clone(),
    };
    install_approved_wrap_db(db, vol, &dw, &[ck]).unwrap();
}

fn make_plaintext_tree(
    volume: &VolumeId,
    inline_secret: &[u8],
    outline: Option<(Digest, u32)>,
) -> (Digest, Vec<(Digest, Vec<u8>)>) {
    use cowtree::{ExtentDataValue, KIND_DIR_ITEM, KIND_EXTENT_DATA, LeafEntry, TreeKey};
    let mut entries = vec![
        LeafEntry {
            key: TreeKey {
                ino: 1,
                kind: KIND_DIR_ITEM,
                tail: b"top-secret-filename.txt".to_vec(),
            },
            value: b"dir-entry-payload".to_vec(),
        },
        LeafEntry {
            key: TreeKey {
                ino: 2,
                kind: KIND_EXTENT_DATA,
                tail: 0u64.to_be_bytes().to_vec(),
            },
            value: ExtentDataValue::Inline(inline_secret.to_vec())
                .encode()
                .unwrap(),
        },
    ];
    if let Some((digest, len)) = outline {
        entries.push(LeafEntry {
            key: TreeKey {
                ino: 3,
                kind: KIND_EXTENT_DATA,
                tail: 0u64.to_be_bytes().to_vec(),
            },
            value: ExtentDataValue::Extent {
                digest,
                len,
                block_offset: 0,
            }
            .encode()
            .unwrap(),
        });
    }
    let leaf = Node::Leaf { entries };
    let (leaf_digest, leaf_bytes) = leaf.encode().unwrap();
    let mut subvols = std::collections::BTreeMap::new();
    subvols.insert("default".into(), leaf_digest);
    let root = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: volume.0.clone(),
        subvols,
        next_ino: 4,
        generation: 1,
        parent_root: None,
        allocated_bytes: 0,
        inode_count: 3,
        subvol_catalog: None,
    };
    let (root_digest, root_bytes) = root.encode().unwrap();
    (
        root_digest,
        vec![(leaf_digest, leaf_bytes), (root_digest, root_bytes)],
    )
}

fn make_encrypted_tree(
    volume: &VolumeId,
    ctx: &cowtree::PackEncryptionCtx,
    inline_secret: &[u8],
    outline: Option<(Digest, u32)>,
    use_internal: bool,
) -> (Digest, Digest, Vec<(Digest, Vec<u8>)>) {
    use cowtree::{
        ExtentDataValue, InternalEntry, KIND_DIR_ITEM, KIND_EXTENT_DATA, KIND_XATTR_ITEM,
        LeafEntry, TreeKey,
    };
    let mut entries = vec![
        LeafEntry {
            key: TreeKey {
                ino: 1,
                kind: KIND_DIR_ITEM,
                tail: b"ultra-secret-plan.md".to_vec(),
            },
            value: b"secret-dir-target".to_vec(),
        },
        LeafEntry {
            key: TreeKey {
                ino: 2,
                kind: KIND_XATTR_ITEM,
                tail: b"user.secret_xattr".to_vec(),
            },
            value: b"classified-xattr-value".to_vec(),
        },
        LeafEntry {
            key: TreeKey {
                ino: 2,
                kind: KIND_EXTENT_DATA,
                tail: 0u64.to_be_bytes().to_vec(),
            },
            value: ExtentDataValue::Inline(inline_secret.to_vec())
                .encode()
                .unwrap(),
        },
    ];
    if let Some((digest, len)) = outline {
        entries.push(LeafEntry {
            key: TreeKey {
                ino: 3,
                kind: KIND_EXTENT_DATA,
                tail: 0u64.to_be_bytes().to_vec(),
            },
            value: ExtentDataValue::Extent {
                digest,
                len,
                block_offset: 0,
            }
            .encode()
            .unwrap(),
        });
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let leaf = Node::Leaf { entries };
    let (leaf_digest, leaf_bytes) = ctx.seal_node(&leaf).unwrap();
    let mut out_nodes = vec![(leaf_digest, leaf_bytes)];
    let subvol_root = if use_internal {
        let internal = Node::Internal {
            level: 1,
            entries: vec![InternalEntry {
                key: TreeKey {
                    ino: 1,
                    kind: KIND_DIR_ITEM,
                    tail: b"ultra-secret-plan.md".to_vec(),
                },
                child: leaf_digest,
            }],
        };
        let (int_digest, int_bytes) = ctx.seal_node(&internal).unwrap();
        out_nodes.push((int_digest, int_bytes));
        int_digest
    } else {
        leaf_digest
    };
    let mut subvols = std::collections::BTreeMap::new();
    subvols.insert("default".into(), subvol_root);
    let mut subvol_levels = std::collections::BTreeMap::new();
    subvol_levels.insert("default".into(), if use_internal { 1u8 } else { 0u8 });
    let root = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: volume.0.clone(),
        subvols,
        next_ino: 4,
        generation: 1,
        parent_root: None,
        allocated_bytes: 0,
        inode_count: 3,
        subvol_catalog: None,
    };
    let (root_digest, root_bytes) = ctx.seal_root_with_levels(&root, &subvol_levels).unwrap();
    out_nodes.push((root_digest, root_bytes));
    (root_digest, leaf_digest, out_nodes)
}

fn run_rpc_iam(
    db: &mut Db,
    grant: &Grant,
    vol: &VolumeId,
    op: Op,
    iam_allowed_kids: &[String],
) -> VolResult<Reply> {
    let fork_allow_public = grant.allow_public_unencrypted;
    let fork_expected_public_root = grant.expected_public_root_sha384.clone();
    let v = dispatch_with_fork_policy(
        db,
        Command {
            grant: grant.clone(),
            volume: vol.clone(),
            action: Action::Rpc(op),
        },
        64 * 1024 * 1024,
        60,
        fork_allow_public,
        fork_expected_public_root.as_deref(),
        Some(iam_allowed_kids),
    )?;
    Ok(serde_json::from_value(v).unwrap())
}

fn iam_map_for(
    entries: &[(&VolumeId, &[&TestIdentity])],
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut map = std::collections::BTreeMap::new();
    for (vol, ids) in entries {
        map.insert(
            vol.0.clone(),
            ids.iter().map(|id| id.kem_kid_hex.clone()).collect(),
        );
    }
    map
}

fn run_rpc(db: &mut Db, grant: &Grant, vol: &VolumeId, op: Op) -> VolResult<Reply> {
    let v = dispatch(
        db,
        Command {
            grant: grant.clone(),
            volume: vol.clone(),
            action: Action::Rpc(op),
        },
        64 * 1024 * 1024,
        60,
    )?;
    Ok(serde_json::from_value(v).unwrap())
}

#[test]
fn wave_e_option2_verify_nodes_gc_scope_and_zero_knowledge_storage() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let grant = alice.grant("org-acme", "alice-tok", true);
    let vol = VolumeId("vol-private-1".into());
    let other_vol = VolumeId("vol-private-2".into());

    let lineage = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(lineage, 1, dek1.clone()).unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(lineage, 1, dek1.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(lineage, 1, &dek1).unwrap();

    let (root0, _leaf0, nodes0) =
        make_encrypted_tree(&vol, &ctx1, b"inline-secret-alpha-001", None, false);
    let init_update = w::KeyEpochUpdate {
        origin_lineage_id: lineage,
        new_key_epoch: 1,
        wraps: vec![alice.wrap_for(&alice, lineage, 1, &dek1)],
        sealed_keyring: sealed_kr,
    };

    // 1. Default CreateVolume (encryption_mode = None) is strictly Encrypted and populates head.encryption.
    let mut req_head = empty_head(&vol, root0, 1);
    req_head.encryption = Some(VolumeEncryptionMeta::encrypted(lineage, 1).unwrap());
    let Reply::Head(created) = run_rpc(
        &mut db,
        &grant,
        &vol,
        Op::CreateVolume {
            head: req_head,
            nodes: nodes0,
            encryption_mode: None,
            initial_epoch: Some(init_update),
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    let meta = created
        .encryption
        .clone()
        .expect("head.encryption populated");
    assert_eq!(meta.mode, VolumeEncryptionMode::Encrypted);
    assert_eq!(meta.origin_lineage_id, lineage);
    assert_eq!(meta.key_epoch, 1);
    assert_eq!(meta.min_write_epoch, 1);
    assert!(!meta.rekey_required);

    // Zero-knowledge storage check: no plaintext filename, xattr, or inline content in SQLite nodes.
    for b64 in strings(&db, "SELECT data_b64 v FROM nodes", vec![]) {
        let raw = STANDARD.decode(b64).unwrap();
        assert!(is_encrypted_envelope(&raw));
        for needle in [
            b"ultra-secret-plan.md".as_slice(),
            b"classified-xattr-value".as_slice(),
            b"inline-secret-alpha-001".as_slice(),
        ] {
            assert!(
                !raw.windows(needle.len()).any(|w| w == needle),
                "found plaintext secret inside stored COWE envelope"
            );
        }
    }

    // Verify VolumeHead.encryption is populated on ReadHead, ListVolumes, PinRo, AttachRw.
    let Reply::Head(rh) = run_rpc(&mut db, &grant, &vol, Op::ReadHead {}).unwrap() else {
        panic!("expected Head");
    };
    assert_eq!(rh.encryption, Some(meta.clone()));
    let Reply::Heads(heads) = run_rpc(&mut db, &grant, &vol, Op::ListVolumes {}).unwrap() else {
        panic!("expected Heads");
    };
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].encryption, Some(meta.clone()));
    let Reply::Pinned {
        head: pinned_head,
        pin_id,
        ..
    } = run_rpc(
        &mut db,
        &grant,
        &vol,
        Op::PinRo {
            snapshot: None,
            root: None,
        },
    )
    .unwrap()
    else {
        panic!("expected Pinned");
    };
    assert_eq!(pinned_head.encryption, Some(meta.clone()));
    run_rpc(&mut db, &grant, &vol, Op::UnpinRo { pin_id }).unwrap();

    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &grant,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    assert_eq!(att.encryption, Some(meta.clone()));
    let lease = w::Fence::from(&att);

    // 2. Upload & seal a real IND-CPA COWP v2 encrypted pack, stage + discover_staged + Commit.
    let block_pt = vec![0x55u8; 4096];
    let built = cowtree::encode_encrypted_pack(&ctx1, &[&block_pt]).unwrap();
    assert_eq!(built.key_epoch, 1);
    assert_eq!(built.entries[0].flags, PACK_FLAG_ENC_AES256GCM);
    assert_eq!(built.entries[0].raw_len, 0);
    let begin_reply = begin(
        &mut db,
        &grant,
        &vol,
        lease,
        &built.pack_id,
        built.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(begin_reply.encryption, meta);
    let pack_meta = seal(
        &mut db,
        &grant,
        &vol,
        lease,
        &built.pack_id,
        &begin_reply.id,
        built.key_epoch,
        ("etag-enc-1".into(), built.entries.clone()),
    )
    .unwrap();
    let (blk_digest, blk_loc) = built.locations[0].clone();
    let (root1, leaf1, nodes1) = make_encrypted_tree(
        &vol,
        &ctx1,
        b"inline-secret-v2",
        Some((blk_digest, block_pt.len() as u32)),
        true,
    );
    // Stage leaf + internal node + pack/block, then commit with only root1 in put_nodes to exercise discover_staged!
    let (staged_only, root_only): (Vec<_>, Vec<_>) =
        nodes1.into_iter().partition(|(d, _)| *d != root1);
    run_rpc(
        &mut db,
        &grant,
        &vol,
        Op::StageObjects {
            lease,
            nodes: staged_only,
            packs: vec![pack_meta],
            blocks: vec![(blk_digest, blk_loc.clone())],
        },
    )
    .unwrap();
    let Reply::Receipt(rec1) = run_rpc(
        &mut db,
        &grant,
        &vol,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [1u8; 16],
                volume: vol.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: att.epoch,
                new_root: root1,
                put_nodes: root_only,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap() else {
        panic!("expected Receipt");
    };
    assert_eq!(rec1.head.encryption, Some(meta.clone()));
    assert_eq!(rec1.head.epoch, 1);

    // Scoped volume reader (`scope.allows`) can see vol's encrypted nodes & blocks, NOT other_vol!
    let mut scoped_g = grant.clone();
    scoped_g.scope.volume_ids = vec![vol.0.clone()];
    assert!(run_rpc(&mut db, &scoped_g, &vol, Op::GetNode { digest: leaf1 }).is_ok());
    assert_eq!(
        match run_rpc(
            &mut db,
            &scoped_g,
            &vol,
            Op::LookupBlock { digest: blk_digest }
        )
        .unwrap()
        {
            Reply::Block(b) => b,
            _ => panic!("expected Block"),
        },
        Some(blk_loc)
    );
    // Create other_vol and verify scoped reader on other_vol cannot see vol's leaf1 or blk_digest.
    let lineage2 = generate_lineage_id().unwrap();
    let dek_other = cowtree::VolumeDek::generate().unwrap();
    let ctx_other = cowtree::PackEncryptionCtx::new(lineage2, 1, dek_other.clone()).unwrap();
    let (other_root, _, other_nodes) =
        make_encrypted_tree(&other_vol, &ctx_other, b"other-vol", None, false);
    run_rpc(
        &mut db,
        &grant,
        &other_vol,
        Op::CreateVolume {
            head: empty_head(&other_vol, other_root, 1),
            nodes: other_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage2,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lineage2, 1, &dek_other)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let mut other_scoped = grant.clone();
    other_scoped.scope.volume_ids = vec![other_vol.0.clone()];
    assert_eq!(
        run_rpc(
            &mut db,
            &other_scoped,
            &other_vol,
            Op::GetNode { digest: leaf1 }
        )
        .unwrap_err(),
        VolErr::new(Errno::ENOENT)
    );
    assert!(matches!(
        run_rpc(
            &mut db,
            &other_scoped,
            &other_vol,
            Op::LookupBlock { digest: blk_digest }
        )
        .unwrap(),
        Reply::Block(None)
    ));

    // 3. GC reachability over outer_edges & outer_blocks keeps live encrypted pack alive,
    // then sweeps it once unreferenced & aged past grace window!
    db.run("UPDATE nodes SET created_at = 0", vec![]);
    db.run("UPDATE packs SET created_at = 0", vec![]);
    db.run("DELETE FROM grace_pins", vec![]);
    let gc_live = collect(&mut db, 0).unwrap();
    assert!(gc_live.swept_packs.is_empty());
    assert!(gc_live.live_blocks >= 1);
    assert_eq!(
        number(
            &db,
            "SELECT 1 n FROM nodes WHERE digest = ?",
            vec![text(&hex(&leaf1))]
        ),
        Some(1)
    );

    // Overwrite vol head with a tree that drops blk_digest and leaf1.
    let (root2, _leaf2, nodes2) =
        make_encrypted_tree(&vol, &ctx1, b"replacement-no-outline", None, false);
    run_rpc(
        &mut db,
        &grant,
        &vol,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [2u8; 16],
                volume: vol.clone(),
                expected_incarnation: rec1.head.incarnation,
                expected_fence: rec1.head.fence,
                expected_epoch: rec1.head.epoch,
                new_root: root2,
                put_nodes: nodes2,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap();
    db.run("UPDATE nodes SET created_at = 0", vec![]);
    db.run("UPDATE packs SET created_at = 0", vec![]);
    db.run("DELETE FROM grace_pins", vec![]);
    let gc_swept = collect(&mut db, 0).unwrap();
    assert!(gc_swept.swept_packs.contains(&built.pack_id.0));
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM nodes WHERE digest = ?",
            vec![text(&hex(&leaf1))]
        ),
        Some(0)
    );
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM node_encryption WHERE digest = ?",
            vec![text(&hex(&leaf1))]
        ),
        Some(0)
    );
}

#[test]
fn wave_e_rejects_plaintext_on_encrypted_and_cowe_on_public_and_forbids_downgrade() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let mut user_grant = alice.grant("org-acme", "alice-tok", false);
    let admin_grant = alice.grant("org-acme", "admin-tok", true);

    let priv_vol = VolumeId("my-private-vol".into());
    let (pt_root, pt_nodes) = make_plaintext_tree(&priv_vol, b"plaintext-data", None);

    // Private volume rejects PublicUnencrypted for both non-admin and admin without sysroot grant.
    assert_eq!(
        run_rpc(
            &mut db,
            &user_grant,
            &priv_vol,
            Op::CreateVolume {
                head: empty_head(&priv_vol, pt_root, 1),
                nodes: pt_nodes.clone(),
                encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &admin_grant,
            &priv_vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::PublicUnencrypted,
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // Private volume with default Encrypted rejects plaintext nodes on CreateVolume!
    assert_eq!(
        run_rpc(
            &mut db,
            &user_grant,
            &priv_vol,
            Op::CreateVolume {
                head: empty_head(&priv_vol, pt_root, 1),
                nodes: pt_nodes.clone(),
                encryption_mode: None,
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Create valid encrypted private volume.
    let lineage = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lineage, 1, dek.clone()).unwrap();
    let (enc_root, _, enc_nodes) = make_encrypted_tree(&priv_vol, &ctx, b"secret", None, false);
    run_rpc(
        &mut db,
        &user_grant,
        &priv_vol,
        Op::CreateVolume {
            head: empty_head(&priv_vol, enc_root, 1),
            nodes: enc_nodes,
            encryption_mode: None,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lineage, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &user_grant,
        &priv_vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&att);

    // Plaintext node rejected in StageObjects and Commit on Encrypted volume.
    assert_eq!(
        run_rpc(
            &mut db,
            &user_grant,
            &priv_vol,
            Op::StageObjects {
                lease,
                nodes: pt_nodes.clone(),
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &user_grant,
            &priv_vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [9u8; 16],
                    volume: priv_vol.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: pt_root,
                    put_nodes: pt_nodes.clone(),
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Plaintext pack, non-zero raw_len, bad length, and mixed entries rejected on Encrypted volume.
    let enc_meta = load_encryption_meta(&db, &priv_vol).unwrap().unwrap();
    let pt_entry = PackIndexEntry {
        digest: sha384(b"plain"),
        offset: 0,
        len: 5,
        raw_len: 5,
        flags: 0,
    };
    let enc_entry_ok = PackIndexEntry {
        digest: sha384(b"enc"),
        offset: 0,
        len: w::PACK_ENC_FRAMING_BYTES + 16,
        raw_len: 0,
        flags: PACK_FLAG_ENC_AES256GCM,
    };
    assert_eq!(
        validate_pack_for_encryption(&enc_meta, 0, std::slice::from_ref(&pt_entry)),
        Err(VolErr::new(Errno::EINVAL))
    );
    assert_eq!(
        validate_pack_for_encryption(&enc_meta, 1, std::slice::from_ref(&pt_entry)),
        Err(VolErr::new(Errno::EINVAL))
    );
    assert_eq!(
        validate_pack_for_encryption(&enc_meta, 1, &[enc_entry_ok.clone(), pt_entry.clone()]),
        Err(VolErr::new(Errno::EINVAL))
    );
    assert_eq!(
        validate_pack_for_encryption(
            &enc_meta,
            1,
            &[PackIndexEntry {
                raw_len: 16,
                ..enc_entry_ok.clone()
            }]
        ),
        Err(VolErr::new(Errno::EINVAL))
    );
    assert_eq!(
        validate_pack_for_encryption(
            &enc_meta,
            1,
            &[PackIndexEntry {
                len: w::PACK_ENC_FRAMING_BYTES,
                ..enc_entry_ok.clone()
            }]
        ),
        Err(VolErr::new(Errno::EINVAL))
    );
    assert_eq!(
        validate_pack_for_encryption(
            &enc_meta,
            1,
            &[PackIndexEntry {
                len: w::EXTENT_MAX_BYTES + w::PACK_ENC_FRAMING_BYTES + 1,
                ..enc_entry_ok.clone()
            }]
        ),
        Err(VolErr::new(Errno::EFBIG))
    );
    // Foreign lineage rejected on Commit!
    let foreign_ctx = cowtree::PackEncryptionCtx::new(
        generate_lineage_id().unwrap(),
        1,
        cowtree::VolumeDek::generate().unwrap(),
    )
    .unwrap();
    let (f_root, _, f_nodes) = make_encrypted_tree(&priv_vol, &foreign_ctx, b"x", None, false);
    assert_eq!(
        run_rpc(
            &mut db,
            &user_grant,
            &priv_vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [10u8; 16],
                    volume: priv_vol.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: f_root,
                    put_nodes: f_nodes,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Downgrading Encrypted -> PublicUnencrypted via ReformatVolume or InitVolumeMode MUST fail even with allow_public_unencrypted!
    user_grant.allow_public_unencrypted = true;
    assert_eq!(
        run_rpc(
            &mut db,
            &user_grant,
            &priv_vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::PublicUnencrypted,
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &user_grant,
            &priv_vol,
            Op::ReformatVolume {
                expected: att,
                head: empty_head(&priv_vol, pt_root, 2),
                nodes: pt_nodes,
                encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // Arbitrary `public-` / `sysroot-` / unverified `sr_` name prefixes MUST be rejected even for admin
    // unless `allow_public_unencrypted` was explicitly granted by a registered catalog sysroot lookup (B3)!
    for fake_name in [
        "public-foo",
        "public_bar",
        "sysroot-baz",
        "sr_acme_prod_unregistered",
    ] {
        let fake_vol = VolumeId(fake_name.into());
        assert_eq!(
            run_rpc(
                &mut db,
                &admin_grant,
                &fake_vol,
                Op::InitVolumeMode {
                    mode: VolumeEncryptionMode::PublicUnencrypted,
                    initial_epoch: None,
                },
            )
            .unwrap_err(),
            VolErr::new(Errno::EACCES),
            "unverified prefix {fake_name} must be rejected without catalog allow_public_unencrypted"
        );
    }

    // Authorized immutable signed catalog sysroot (`allow_public_unencrypted = true`) CAN explicitly opt in to PublicUnencrypted.
    let mut sr_admin_grant = admin_grant.clone();
    sr_admin_grant.allow_public_unencrypted = true;
    let sr_vol = VolumeId("sr_acme_prod_base".into());
    let (sr_pt_root, sr_pt_nodes) = make_plaintext_tree(&sr_vol, b"signed-sysroot", None);
    let (sr_enc_root, _, sr_enc_nodes) =
        make_encrypted_tree(&sr_vol, &ctx, b"cowe-not-allowed", None, false);
    let Reply::EncryptionMeta(sr_meta) = run_rpc(
        &mut db,
        &sr_admin_grant,
        &sr_vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::PublicUnencrypted,
            initial_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert_eq!(sr_meta, VolumeEncryptionMeta::public_unencrypted());
    // PublicUnencrypted rejects COWE v2 envelopes and key_epoch != 0 / ENC pack flag!
    assert_eq!(
        run_rpc(
            &mut db,
            &sr_admin_grant,
            &sr_vol,
            Op::CreateVolume {
                head: empty_head(&sr_vol, sr_enc_root, 1),
                nodes: sr_enc_nodes.clone(),
                encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    assert_eq!(
        validate_pack_for_encryption(&sr_meta, 1, &[enc_entry_ok]),
        Err(VolErr::new(Errno::EINVAL))
    );
    assert_eq!(
        validate_pack_for_encryption(
            &sr_meta,
            0,
            &[PackIndexEntry {
                flags: PACK_FLAG_ENC_AES256GCM,
                raw_len: 0,
                len: w::PACK_ENC_FRAMING_BYTES + 16,
                ..pt_entry
            }]
        ),
        Err(VolErr::new(Errno::EINVAL))
    );
    // Valid plaintext sysroot creation succeeds (epoch == 0).
    let Reply::Head(sr_created) = run_rpc(
        &mut db,
        &sr_admin_grant,
        &sr_vol,
        Op::CreateVolume {
            head: empty_head(&sr_vol, sr_pt_root, 1),
            nodes: sr_pt_nodes.clone(),
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    assert_eq!(
        sr_created.encryption,
        Some(VolumeEncryptionMeta::public_unencrypted())
    );

    // Upgrading PublicUnencrypted -> Encrypted via ReformatVolume works, then downgrading back is forbidden!
    let Reply::Attached { head: sr_att, .. } = run_rpc(
        &mut db,
        &sr_admin_grant,
        &sr_vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let Reply::Head(upgraded) = run_rpc(
        &mut db,
        &sr_admin_grant,
        &sr_vol,
        Op::ReformatVolume {
            expected: sr_att,
            head: empty_head(&sr_vol, sr_enc_root, 2),
            nodes: sr_enc_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lineage, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    assert_eq!(
        upgraded.encryption.as_ref().unwrap().mode,
        VolumeEncryptionMode::Encrypted
    );
    let Reply::Attached { head: sr_att2, .. } = run_rpc(
        &mut db,
        &admin_grant,
        &sr_vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    assert_eq!(
        run_rpc(
            &mut db,
            &admin_grant,
            &sr_vol,
            Op::ReformatVolume {
                expected: sr_att2,
                head: empty_head(&sr_vol, sr_pt_root, 3),
                nodes: sr_pt_nodes,
                encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // Pre-initialized Encrypted volume cannot be downgraded on CreateVolume either!
    let sr_enc_first = VolumeId("sr_acme_prod_enc".into());
    run_rpc(
        &mut db,
        &admin_grant,
        &sr_enc_first,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: None,
        },
    )
    .unwrap();
    let (r_pt, n_pt) = make_plaintext_tree(&sr_enc_first, b"downgrade", None);
    assert_eq!(
        run_rpc(
            &mut db,
            &admin_grant,
            &sr_enc_first,
            Op::CreateVolume {
                head: empty_head(&sr_enc_first, r_pt, 1),
                nodes: n_pt,
                encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
}

#[test]
fn wave_e_dek_wraps_sig_uniform_commit_revocation_rekey_and_rotation() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let alice_admin = alice.grant("org-acme", "alice-tok", true);
    let bob_member = bob.grant("org-acme", "bob-tok", false);
    let carol_member = carol.grant("org-acme", "carol-tok", false);
    let mut keyless_admin = alice_admin.clone();
    keyless_admin.kem_kid_hex = None;
    keyless_admin.dsa_kid_hex = None;
    keyless_admin.ml_dsa_87_pk_b64 = None;
    keyless_admin.caller_keys.clear();

    let vol = VolumeId("vol-shared".into());
    let lineage = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let dek_other = cowtree::VolumeDek::generate().unwrap();

    // 1. Keyless caller rejected even if admin.
    let valid_w_alice = alice.wrap_for(&alice, lineage, 1, &dek1);
    let valid_w_bob = alice.wrap_for(&bob, lineage, 1, &dek1);
    let valid_w_carol = alice.wrap_for(&carol, lineage, 1, &dek1);
    assert_eq!(
        run_rpc(
            &mut db,
            &keyless_admin,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 1,
                    wraps: vec![valid_w_alice.clone()],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // 2. Forged ML-DSA-87 signature rejected (EACCES).
    let mut forged = valid_w_alice.clone();
    let mut forged_dw: pqc_auth::DekWrapV2 = serde_json::from_str(&forged.wrap_json).unwrap();
    let mut sig_bytes = forged_dw.granter_sig_b64.into_bytes();
    sig_bytes[10] = if sig_bytes[10] == b'A' { b'B' } else { b'A' };
    forged_dw.granter_sig_b64 = String::from_utf8(sig_bytes).unwrap();
    forged.wrap_json = serde_json::to_string(&forged_dw).unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 1,
                    wraps: vec![forged],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // 3. Mismatched granter key (Bob submitting Alice-signed wrap) rejected (EACCES).
    assert_eq!(
        run_rpc(
            &mut db,
            &bob_member,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 1,
                    wraps: vec![valid_w_bob.clone()],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // 4. Split-brain dek_commit_b64 (different DEKs for Alice & Bob) rejected (EINVAL)!
    let split_w_bob = alice.wrap_for(&bob, lineage, 1, &dek_other);
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 1,
                    wraps: vec![valid_w_alice.clone(), split_w_bob],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 5. Malformed sealed_keyring rejected (EINVAL).
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 1,
                    wraps: vec![valid_w_alice.clone()],
                    sealed_keyring: b"NOT_A_COWK_KEYRING_0123456789012345678901234567".to_vec(),
                }),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 6. Atomically create populated encrypted genesis volume WITH epoch-1 wraps (M4)!
    let ctx1 = cowtree::PackEncryptionCtx::new(lineage, 1, dek1.clone()).unwrap();
    let (root1, leaf1, nodes1) = make_encrypted_tree(&vol, &ctx1, b"epoch-1-data", None, false);
    let mut kr1 = cowtree::LineageKeyring::new();
    kr1.insert(lineage, 1, dek1.clone()).unwrap();
    let sealed_kr1 = kr1.seal_keyring(lineage, 1, &dek1).unwrap();
    let epoch1_upd = w::KeyEpochUpdate {
        origin_lineage_id: lineage,
        new_key_epoch: 1,
        wraps: vec![valid_w_alice.clone()],
        sealed_keyring: sealed_kr1.clone(),
    };
    run_rpc(
        &mut db,
        &alice_admin,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, root1, 1),
            nodes: nodes1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(epoch1_upd.clone()),
        },
    )
    .unwrap();
    approve_test_wrap(&mut db, &alice, &vol, &valid_w_bob);
    approve_test_wrap(&mut db, &alice, &vol, &valid_w_carol);
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &alice_admin,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&att);
    // Second epoch-1 overwrite is rejected (EINVAL).
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::RotateKeyEpoch {
                lease,
                update: epoch1_upd,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 7. GetDekWraps non-admin recipient binding & cryptographic unwrap.
    assert_eq!(
        run_rpc(
            &mut db,
            &bob_member,
            &vol,
            Op::GetDekWraps {
                recipient_kid_hex: alice.kem_kid_hex.clone(),
                key_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    let Reply::DekWraps {
        wraps: bob_wraps,
        sealed_keyring: bob_kr,
        ..
    } = run_rpc(
        &mut db,
        &bob_member,
        &vol,
        Op::GetDekWraps {
            recipient_kid_hex: bob.kem_kid_hex.clone(),
            key_epoch: Some(1),
        },
    )
    .unwrap()
    else {
        panic!("expected DekWraps");
    };
    assert_eq!(bob_wraps.len(), 1);
    assert_eq!(bob_kr.as_deref(), Some(sealed_kr1.as_slice()));
    let dw: pqc_auth::DekWrapV2 = serde_json::from_str(&bob_wraps[0].wrap_json).unwrap();
    let unwrapped = pqc_auth::unwrap_volume_dek_v2(
        &dw,
        lineage.as_bytes(),
        1,
        &bob.kem_seed,
        &bob.kem_pk,
        &alice.dsa_pk,
    )
    .unwrap();
    assert_eq!(unwrapped.as_slice(), dek1.as_slice());

    // Start a pack upload BEFORE revoking Carol, plus seal another epoch-1 pack before revocation.
    let pack_inflight = cowtree::encode_encrypted_pack(&ctx1, &[b"inflight-block"]).unwrap();
    let pin_inflight = begin(
        &mut db,
        &alice_admin,
        &vol,
        lease,
        &pack_inflight.pack_id,
        pack_inflight.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    let pack_pre_sealed = cowtree::encode_encrypted_pack(&ctx1, &[b"pre-sealed-e1"]).unwrap();
    let pin_pre = begin(
        &mut db,
        &alice_admin,
        &vol,
        lease,
        &pack_pre_sealed.pack_id,
        pack_pre_sealed.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    let meta_pre_sealed = seal(
        &mut db,
        &alice_admin,
        &vol,
        lease,
        &pack_pre_sealed.pack_id,
        &pin_pre.id,
        1,
        ("etag-pre".into(), pack_pre_sealed.entries.clone()),
    )
    .unwrap();

    // 8. Non-admin org member cannot revoke Carol; org admin revokes Carol.
    assert_eq!(
        run_rpc(
            &mut db,
            &bob_member,
            &vol,
            Op::RevokeMemberRequireRekey {
                revoked_recipient_kids: vec![carol.kem_kid_hex.clone()],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    let Reply::EncryptionMeta(rev_meta) = run_rpc(
        &mut db,
        &alice_admin,
        &vol,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![carol.kem_kid_hex.clone()],
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert!(rev_meta.rekey_required);
    assert_eq!(rev_meta.key_epoch, 1);
    assert_eq!(rev_meta.min_write_epoch, 2);

    // Second revocation before rotation keeps min_write_epoch == 2 (no skipped epoch).
    let extra_kid = "cd".repeat(48);
    let Reply::EncryptionMeta(rev_meta2) = run_rpc(
        &mut db,
        &alice_admin,
        &vol,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![extra_kid],
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert_eq!(rev_meta2.min_write_epoch, 2);

    // Revoked Carol rejected on GetDekWraps (even when requested by admin!).
    for g in [&carol_member, &alice_admin] {
        assert_eq!(
            run_rpc(
                &mut db,
                g,
                &vol,
                Op::GetDekWraps {
                    recipient_kid_hex: carol.kem_kid_hex.clone(),
                    key_epoch: None,
                },
            )
            .unwrap_err(),
            VolErr::new(Errno::EACCES)
        );
    }

    // While rekey_required == true: Begin, Seal (on pre-existing pin!), StageObjects, and Commit ALL fail with rekey_required (ESTALE / HTTP 412)!
    assert_eq!(
        begin(
            &mut db,
            &alice_admin,
            &vol,
            lease,
            &PackId("ef".repeat(48)),
            1024,
            64 * 1024 * 1024,
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
    assert_eq!(
        seal(
            &mut db,
            &alice_admin,
            &vol,
            lease,
            &pack_inflight.pack_id,
            &pin_inflight.id,
            1,
            ("etag-stale".into(), pack_inflight.entries.clone()),
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
    let (stale_root, _, stale_nodes) =
        make_encrypted_tree(&vol, &ctx1, b"stale-write", None, false);
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::StageObjects {
                lease,
                nodes: stale_nodes.clone(),
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [11u8; 16],
                    volume: vol.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: stale_root,
                    put_nodes: stale_nodes.clone(),
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );

    // 9. RotateKeyEpoch rejecting revoked Carol, epoch skipping (3), and stale epoch (1).
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::RotateKeyEpoch {
                lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 2,
                    wraps: vec![
                        alice.wrap_for(&alice, lineage, 2, &dek2),
                        alice.wrap_for(&carol, lineage, 2, &dek2),
                    ],
                    sealed_keyring: vec![],
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::RotateKeyEpoch {
                lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 3,
                    wraps: vec![alice.wrap_for(&alice, lineage, 3, &dek2)],
                    sealed_keyring: vec![],
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::RotateKeyEpoch {
                lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 1,
                    wraps: vec![valid_w_alice],
                    sealed_keyring: vec![],
                },
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );

    // Valid RotateKeyEpoch to epoch 2 (Alice + Bob + updated LineageKeyring carrying epoch 1 + 2).
    let mut kr2 = kr1;
    kr2.insert(lineage, 2, dek2.clone()).unwrap();
    let sealed_kr2 = kr2.seal_keyring(lineage, 2, &dek2).unwrap();
    let Reply::EncryptionMeta(rot_meta) = run_rpc_iam(
        &mut db,
        &alice_admin,
        &vol,
        Op::RotateKeyEpoch {
            lease,
            update: w::KeyEpochUpdate {
                origin_lineage_id: lineage,
                new_key_epoch: 2,
                wraps: vec![
                    alice.wrap_for(&alice, lineage, 2, &dek2),
                    alice.wrap_for(&bob, lineage, 2, &dek2),
                ],
                sealed_keyring: sealed_kr2.clone(),
            },
        },
        &[alice.kem_kid_hex.clone(), bob.kem_kid_hex.clone()],
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert!(!rot_meta.rekey_required);
    assert_eq!(rot_meta.key_epoch, 2);
    assert_eq!(rot_meta.min_write_epoch, 2);

    // After rotation to epoch 2, stale epoch-1 node commit AND pre-sealed epoch-1 staged pack are rejected with rekey_required!
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [12u8; 16],
                    volume: vol.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: stale_root,
                    put_nodes: stale_nodes,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
    let ctx2 = cowtree::PackEncryptionCtx::new(lineage, 2, dek2.clone()).unwrap();
    let (e2_with_e1_pack_root, _, e2_with_e1_pack_nodes) = make_encrypted_tree(
        &vol,
        &ctx2,
        b"bad-mix",
        Some((pack_pre_sealed.locations[0].0, 13)),
        false,
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_admin,
            &vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [13u8; 16],
                    volume: vol.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: e2_with_e1_pack_root,
                    put_nodes: e2_with_e1_pack_nodes,
                    put_packs: vec![meta_pre_sealed],
                    put_blocks: pack_pre_sealed.locations,
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );

    // Epoch-2 root pointing to unchanged historical epoch-1 child leaf1 SUCCEEDS (no rewrite needed!).
    let mut subvols_e2 = std::collections::BTreeMap::new();
    subvols_e2.insert("default".into(), leaf1);
    let e2_root_obj = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: vol.0.clone(),
        subvols: subvols_e2,
        next_ino: 10,
        generation: 2,
        parent_root: Some(root1),
        allocated_bytes: 0,
        inode_count: 3,
        subvol_catalog: None,
    };
    let mut subvol_levels_e2 = std::collections::BTreeMap::new();
    subvol_levels_e2.insert("default".into(), 0u8);
    let (e2_root, e2_root_bytes) = ctx2
        .seal_root_with_levels(&e2_root_obj, &subvol_levels_e2)
        .unwrap();
    let Reply::Receipt(rec_e2) = run_rpc(
        &mut db,
        &alice_admin,
        &vol,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [14u8; 16],
                volume: vol.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: att.epoch,
                new_root: e2_root,
                put_nodes: vec![(e2_root, e2_root_bytes)],
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap() else {
        panic!("expected Receipt");
    };
    assert_eq!(rec_e2.head.encryption.as_ref().unwrap().key_epoch, 2);

    // Bob fetches latest GetDekWraps (key_epoch = None), gets epoch-2 wrap + epoch-2 sealed_keyring,
    // and recovers BOTH epoch-1 and epoch-2 DEKs!
    let Reply::DekWraps {
        wraps: bob_all,
        sealed_keyring: bob_kr2,
        ..
    } = run_rpc(
        &mut db,
        &bob_member,
        &vol,
        Op::GetDekWraps {
            recipient_kid_hex: bob.kem_kid_hex.clone(),
            key_epoch: None,
        },
    )
    .unwrap()
    else {
        panic!("expected DekWraps");
    };
    assert_eq!(bob_all[0].key_epoch, 2);
    let opened =
        cowtree::LineageKeyring::open_keyring(bob_kr2.as_deref().unwrap(), lineage, 2, &dek2)
            .unwrap();
    assert_eq!(opened.get(&lineage, 1), Some(&dek1));
    assert_eq!(opened.get(&lineage, 2), Some(&dek2));
}

#[test]
fn wave_e_fork_preserves_lineage_wraps_revocation_and_allows_ancestor_reads_and_writes() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let mut alice_g = alice.grant("org-acme", "alice-tok", true);
    let bob_g = bob.grant("org-acme", "bob-tok", false);
    let parent = VolumeId("vol-parent".into());
    let child = VolumeId("vol-fork".into());
    let auto_fork = VolumeId("vol-autofork".into());

    let lineage = generate_lineage_id().unwrap();
    let anc_lineage = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(lineage, 1, dek1.clone()).unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(lineage, 1, dek1.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(lineage, 1, &dek1).unwrap();

    let (p_root, p_leaf, p_nodes) =
        make_encrypted_tree(&parent, &ctx1, b"inherited-parent-secret", None, false);
    run_rpc(
        &mut db,
        &alice_g,
        &parent,
        Op::CreateVolume {
            head: empty_head(&parent, p_root, 1),
            nodes: p_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lineage, 1, &dek1)],
                sealed_keyring: sealed_kr.clone(),
            }),
        },
    )
    .unwrap();
    approve_test_wrap(
        &mut db,
        &alice,
        &parent,
        &alice.wrap_for(&bob, lineage, 1, &dek1),
    );
    approve_test_wrap(
        &mut db,
        &alice,
        &parent,
        &alice.wrap_for(&carol, lineage, 1, &dek1),
    );

    // Fork parent -> child.
    alice_g.fork_destination = Some(child.0.clone());
    let Reply::Head(fork_head) = run_rpc(
        &mut db,
        &alice_g,
        &parent,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent.clone(),
                source_snapshot: None,
                source_root: p_root,
                new_volume: child.clone(),
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    let fmeta = fork_head.encryption.clone().unwrap();
    assert_eq!(fmeta.mode, VolumeEncryptionMode::Encrypted);
    // H5: forked child mints a fresh origin_lineage_id, preserves parent in ancestor_lineages,
    // and forces rekey_required = true (min_write_epoch = key_epoch + 1) before first write!
    assert_ne!(fmeta.origin_lineage_id, lineage);
    assert_eq!(fmeta.ancestor_lineages, vec![lineage]);
    assert_eq!(fmeta.key_epoch, 1);
    assert_eq!(fmeta.min_write_epoch, 2);
    assert!(fmeta.rekey_required);
    let child_lineage = fmeta.origin_lineage_id;

    // Bob can immediately fetch his copied parent wrap + sealed_keyring and read inherited parent encrypted node on fork!
    let mut bob_scoped = bob_g.clone();
    bob_scoped.scope.volume_ids = vec![child.0.clone()];
    let Reply::DekWraps {
        wraps,
        sealed_keyring,
        ..
    } = run_rpc(
        &mut db,
        &bob_scoped,
        &child,
        Op::GetDekWraps {
            recipient_kid_hex: bob.kem_kid_hex.clone(),
            key_epoch: None,
        },
    )
    .unwrap()
    else {
        panic!("expected DekWraps");
    };
    assert_eq!(wraps.len(), 1);
    assert_eq!(wraps[0].origin_lineage_id, lineage);
    assert_eq!(sealed_keyring.as_deref(), Some(sealed_kr.as_slice()));
    assert!(run_rpc(&mut db, &bob_scoped, &child, Op::GetNode { digest: p_leaf }).is_ok());

    // Writing onto the fork BEFORE rotating to a fresh child DEK MUST fail with rekey_required (H5)!
    let Reply::Attached { head: f_att, .. } = run_rpc(
        &mut db,
        &bob_scoped,
        &child,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let f_lease = w::Fence::from(&f_att);
    let stale_built = cowtree::encode_encrypted_pack(&ctx1, &[b"fork-stale-block"]).unwrap();
    assert_eq!(
        begin(
            &mut db,
            &bob_scoped,
            &child,
            f_lease,
            &stale_built.pack_id,
            stale_built.bytes.len() as u32,
            64 * 1024 * 1024,
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
    let (stale_root, _, stale_nodes) =
        make_encrypted_tree(&child, &ctx1, b"fork-stale-write", None, false);
    assert_eq!(
        run_rpc(
            &mut db,
            &bob_scoped,
            &child,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [20u8; 16],
                    volume: child.clone(),
                    expected_incarnation: f_att.incarnation,
                    expected_fence: f_att.fence,
                    expected_epoch: f_att.epoch,
                    new_root: stale_root,
                    put_nodes: stale_nodes,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );

    // Rotating fork to epoch 2 on `child_lineage` (wrapped ONLY to Bob, excluding parent-only Carol!)
    // unblocks child writes while leaving parent completely isolated at `(lineage, 1)`.
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let ctx_child2 = cowtree::PackEncryptionCtx::new(child_lineage, 2, dek2.clone()).unwrap();
    run_rpc_iam(
        &mut db,
        &bob_scoped,
        &child,
        Op::RotateKeyEpoch {
            lease: f_lease,
            update: w::KeyEpochUpdate {
                origin_lineage_id: child_lineage,
                new_key_epoch: 2,
                wraps: vec![bob.wrap_for(&bob, child_lineage, 2, &dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&bob.kem_kid_hex),
    )
    .unwrap();
    let rotated_child_meta = load_encryption_meta(&db, &child).unwrap().unwrap();
    assert_eq!(rotated_child_meta.key_epoch, 2);
    assert!(!rotated_child_meta.rekey_required);
    assert_eq!(
        load_encryption_meta(&db, &parent)
            .unwrap()
            .unwrap()
            .key_epoch,
        1
    );

    let built = cowtree::encode_encrypted_pack(&ctx_child2, &[b"fork-new-block"]).unwrap();
    let b_rep = begin(
        &mut db,
        &bob_scoped,
        &child,
        f_lease,
        &built.pack_id,
        built.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    let p_meta = seal(
        &mut db,
        &bob_scoped,
        &child,
        f_lease,
        &built.pack_id,
        &b_rep.id,
        2,
        ("etag-fork".into(), built.entries.clone()),
    )
    .unwrap();
    let (f_root2, _, f_nodes2) = make_encrypted_tree(
        &child,
        &ctx_child2,
        b"fork-child-write",
        Some((built.locations[0].0, 14)),
        false,
    );
    run_rpc(
        &mut db,
        &bob_scoped,
        &child,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [21u8; 16],
                volume: child.clone(),
                expected_incarnation: f_att.incarnation,
                expected_fence: f_att.fence,
                expected_epoch: f_att.epoch,
                new_root: f_root2,
                put_nodes: f_nodes2,
                put_packs: vec![p_meta],
                put_blocks: built.locations,
                committed_at: now(),
            },
        },
    )
    .unwrap();

    // Revoking Carol on parent and then auto-forking (ForkOnBusy) MUST carry over rekey_required & exclude Carol!
    run_rpc(
        &mut db,
        &alice_g,
        &parent,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap();
    run_rpc(
        &mut db,
        &alice_g,
        &parent,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![carol.kem_kid_hex.clone()],
        },
    )
    .unwrap();
    alice_g.fork_destination = Some(auto_fork.0.clone());
    let Reply::Attached {
        head: af_head,
        forked_from,
        ..
    } = run_rpc(
        &mut db,
        &alice_g,
        &parent,
        Op::AttachRw {
            mode: WriterMode::ForkOnBusy,
        },
    )
    .unwrap()
    else {
        panic!("expected Attached");
    };
    assert_eq!(forked_from, Some(parent.clone()));
    assert!(af_head.encryption.as_ref().unwrap().rekey_required);
    assert!(is_kid_revoked(&db, &auto_fork, &carol.kem_kid_hex));

    // Ancestor lineage verification: child referencing an existing anc_lineage node passes when anc_lineage is in ancestor_lineages!
    let anc_ctx =
        cowtree::PackEncryptionCtx::new(anc_lineage, 1, cowtree::VolumeDek::generate().unwrap())
            .unwrap();
    let (_, anc_leaf, anc_nodes) =
        make_encrypted_tree(&child, &anc_ctx, b"ancestor-leaf", None, false);
    let (anc_leaf_d, anc_leaf_bytes) = anc_nodes.into_iter().find(|(d, _)| *d == anc_leaf).unwrap();
    db.run(
        "INSERT INTO nodes VALUES(?, 0, ?, 1)",
        vec![
            text(&hex(&anc_leaf_d)),
            text(&STANDARD.encode(&anc_leaf_bytes)),
        ],
    );
    db.run(
        "INSERT INTO node_encryption VALUES(?, 1, ?, 1)",
        vec![
            text(&hex(&anc_leaf_d)),
            text(&lineage_id_to_hex(&anc_lineage)),
        ],
    );
    let mut child_meta = load_encryption_meta(&db, &child).unwrap().unwrap();
    assert!(!child_meta.allows_lineage(&anc_lineage));
    assert_eq!(
        verify_existing_node_encryption(&db, &hex(&anc_leaf_d), &child_meta),
        Err(Errno::EINVAL)
    );
    child_meta.ancestor_lineages.push(anc_lineage);
    save_encryption_meta(&mut db, &child, &child_meta).unwrap();
    assert!(child_meta.allows_lineage(&anc_lineage));
    assert!(verify_existing_node_encryption(&db, &hex(&anc_leaf_d), &child_meta).is_ok());

    // Multi-key SA caller_keys authorization + tenant-wide revocation ignores PublicUnencrypted sysroots.
    let sa_k1 = TestIdentity::generate();
    let sa_k2 = TestIdentity::generate();
    let mut sa_grant = sa_k1.grant("org-acme", "sa-tok", false);
    sa_grant.caller_keys.push(CallerPqcKey {
        kem_kid_hex: sa_k2.kem_kid_hex.clone(),
        dsa_kid_hex: sa_k2.dsa_kid_hex.clone(),
        ml_dsa_87_pk_b64: sa_k2.dsa_pk_b64.clone(),
    });
    assert!(sa_grant.has_caller_kem_kid(&sa_k2.kem_kid_hex));
    assert_eq!(
        sa_grant.caller_dsa_pk_for(&sa_k2.dsa_kid_hex),
        Some(sa_k2.dsa_pk)
    );

    let pub_sr = VolumeId("sr_acme_prod_pub".into());
    let mut alice_sr_g = alice_g.clone();
    alice_sr_g.allow_public_unencrypted = true;
    run_rpc(
        &mut db,
        &alice_sr_g,
        &pub_sr,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::PublicUnencrypted,
            initial_epoch: None,
        },
    )
    .unwrap();
    let revoked_count =
        apply_tenant_key_revocation(&mut db, None, std::slice::from_ref(&bob.kem_kid_hex)).unwrap();
    assert!(revoked_count >= 2);
    assert!(
        load_encryption_meta(&db, &child)
            .unwrap()
            .unwrap()
            .rekey_required
    );
    assert!(
        !load_encryption_meta(&db, &pub_sr)
            .unwrap()
            .unwrap()
            .rekey_required
    );
}

#[test]
fn wave_e_blocks_revoked_granter_cross_volume_splicing_wrap_mismatch_and_catalog_fork() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let alice_g = alice.grant("org-acme", "alice-tok", true);
    let carol_g = carol.grant("org-acme", "carol-tok", false);

    // 1. Cross-volume plaintext/encrypted node & block splicing under unscoped Tenant grant!
    let pub_sr = VolumeId("sr_acme_prod_plain".into());
    let pt_block_data = b"public-sysroot-block-bytes";
    let pt_pack = cowtree::encode_pack(&[(sha384(pt_block_data), pt_block_data.to_vec())]).unwrap();
    let (pt_blk_d, pt_blk_loc) = pt_pack.locations[0].clone();
    let (pub_root0, pub_nodes0) = make_plaintext_tree(&pub_sr, b"pub-init", None);
    let mut alice_pub_g = alice_g.clone();
    alice_pub_g.allow_public_unencrypted = true;
    run_rpc(
        &mut db,
        &alice_pub_g,
        &pub_sr,
        Op::CreateVolume {
            head: empty_head(&pub_sr, pub_root0, 1),
            nodes: pub_nodes0,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap();
    let Reply::Attached { head: pub_att, .. } = run_rpc(
        &mut db,
        &alice_pub_g,
        &pub_sr,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let pub_lease = w::Fence::from(&pub_att);
    let pub_begin = begin(
        &mut db,
        &alice_pub_g,
        &pub_sr,
        pub_lease,
        &pt_pack.pack_id,
        pt_pack.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    let pub_pmeta = seal(
        &mut db,
        &alice_pub_g,
        &pub_sr,
        pub_lease,
        &pt_pack.pack_id,
        &pub_begin.id,
        0,
        ("etag-pub".into(), pt_pack.entries.clone()),
    )
    .unwrap();
    let (pub_root1, pub_nodes1) = make_plaintext_tree(
        &pub_sr,
        b"pub-v1",
        Some((pt_blk_d, pt_block_data.len() as u32)),
    );
    let pub_leaf_d = pub_nodes1[0].0;
    alice_pub_g.expected_public_root_sha384 = Some(hex(&pub_root1));
    run_rpc(
        &mut db,
        &alice_pub_g,
        &pub_sr,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [30u8; 16],
                volume: pub_sr.clone(),
                expected_incarnation: pub_att.incarnation,
                expected_fence: pub_att.fence,
                expected_epoch: pub_att.epoch,
                new_root: pub_root1,
                put_nodes: pub_nodes1,
                put_packs: vec![pub_pmeta],
                put_blocks: vec![(pt_blk_d, pt_blk_loc)],
                committed_at: now(),
            },
        },
    )
    .unwrap();

    let enc_vol = VolumeId("vol-enc-iso".into());
    let lineage = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(lineage, 1, dek1.clone()).unwrap();
    let (enc_root0, enc_leaf0, enc_nodes0) =
        make_encrypted_tree(&enc_vol, &ctx1, b"enc-init", None, false);
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(lineage, 1, dek1.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(lineage, 1, &dek1).unwrap();
    let Reply::Head(enc_created) = run_rpc(
        &mut db,
        &alice_g,
        &enc_vol,
        Op::CreateVolume {
            head: empty_head(&enc_vol, enc_root0, 1),
            nodes: enc_nodes0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lineage, 1, &dek1)],
                sealed_keyring: sealed_kr.clone(),
            }),
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    approve_test_wrap(
        &mut db,
        &alice,
        &enc_vol,
        &alice.wrap_for(&carol, lineage, 1, &dek1),
    );
    let Reply::Attached { head: enc_att, .. } = run_rpc(
        &mut db,
        &alice_g,
        &enc_vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    // Attempt to splice plaintext leaf `pub_leaf_d` into encrypted volume root -> EINVAL!
    let mut splice_subvols = std::collections::BTreeMap::new();
    splice_subvols.insert("default".into(), pub_leaf_d);
    let mut splice_levels = std::collections::BTreeMap::new();
    splice_levels.insert("default".into(), 0u8);
    let (splice_root_d, splice_root_b) = ctx1
        .seal_root_with_levels(
            &RootObject {
                format_version: cowtree::COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: enc_vol.0.clone(),
                subvols: splice_subvols,
                next_ino: 4,
                generation: 2,
                parent_root: Some(enc_root0),
                allocated_bytes: 0,
                inode_count: 1,
                subvol_catalog: None,
            },
            &splice_levels,
        )
        .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_g,
            &enc_vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [31u8; 16],
                    volume: enc_vol.clone(),
                    expected_incarnation: enc_att.incarnation,
                    expected_fence: enc_att.fence,
                    expected_epoch: enc_att.epoch,
                    new_root: splice_root_d,
                    put_nodes: vec![(splice_root_d, splice_root_b)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Attempt to reference plaintext block `pt_blk_d` from encrypted leaf -> EINVAL!
    let (blk_splice_root, _, blk_splice_nodes) = make_encrypted_tree(
        &enc_vol,
        &ctx1,
        b"bad",
        Some((pt_blk_d, pt_block_data.len() as u32)),
        false,
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_g,
            &enc_vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [32u8; 16],
                    volume: enc_vol.clone(),
                    expected_incarnation: enc_att.incarnation,
                    expected_fence: enc_att.fence,
                    expected_epoch: enc_att.epoch,
                    new_root: blk_splice_root,
                    put_nodes: blk_splice_nodes,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Attempt to splice encrypted leaf `enc_leaf0` into PublicUnencrypted sysroot -> EINVAL!
    let mut rev_splice = std::collections::BTreeMap::new();
    rev_splice.insert("default".into(), enc_leaf0);
    let (rev_root_d, rev_root_b) = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: pub_sr.0.clone(),
        subvols: rev_splice,
        next_ino: 4,
        generation: 2,
        parent_root: Some(pub_root1),
        allocated_bytes: 0,
        inode_count: 1,
        subvol_catalog: None,
    }
    .encode()
    .unwrap();
    // Published PublicUnencrypted sysroot (`epoch >= 1`) refuses a second Commit (`EROFS`, B3)!
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_g,
            &pub_sr,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [33u8; 16],
                    volume: pub_sr.clone(),
                    expected_incarnation: pub_att.incarnation,
                    expected_fence: pub_att.fence,
                    expected_epoch: pub_att.epoch + 1,
                    new_root: rev_root_d,
                    put_nodes: vec![(rev_root_d, rev_root_b)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EROFS)
    );
    // Attempt to splice encrypted leaf `enc_leaf0` into a fresh `epoch == 0` PublicUnencrypted sysroot -> EINVAL!
    let pub_sr_fresh = VolumeId("sr_acme_prod_plain_fresh".into());
    let (pf_root0, pf_nodes0) = make_plaintext_tree(&pub_sr_fresh, b"pub-fresh", None);
    run_rpc(
        &mut db,
        &alice_pub_g,
        &pub_sr_fresh,
        Op::CreateVolume {
            head: empty_head(&pub_sr_fresh, pf_root0, 1),
            nodes: pf_nodes0,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap();
    let Reply::Attached { head: pf_att, .. } = run_rpc(
        &mut db,
        &alice_pub_g,
        &pub_sr_fresh,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let mut rev_splice_fresh = std::collections::BTreeMap::new();
    rev_splice_fresh.insert("default".into(), enc_leaf0);
    let (rev_root_fd, rev_root_fb) = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: pub_sr_fresh.0.clone(),
        subvols: rev_splice_fresh,
        next_ino: 4,
        generation: 2,
        parent_root: Some(pf_root0),
        allocated_bytes: 0,
        inode_count: 1,
        subvol_catalog: None,
    }
    .encode()
    .unwrap();
    alice_pub_g.expected_public_root_sha384 = Some(hex(&rev_root_fd));
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_pub_g,
            &pub_sr_fresh,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [34u8; 16],
                    volume: pub_sr_fresh.clone(),
                    expected_incarnation: pf_att.incarnation,
                    expected_fence: pf_att.fence,
                    expected_epoch: pf_att.epoch,
                    new_root: rev_root_fd,
                    put_nodes: vec![(rev_root_fd, rev_root_fb)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 2. StoredDekWrap outer/inner field parity mismatch rejected with EINVAL.
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let mut bad_parity = alice.wrap_for(&alice, lineage, 1, &dek2);
    bad_parity.key_epoch = 2; // inner wrap_json still says key_epoch = 1
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_g,
            &enc_vol,
            Op::RotateKeyEpoch {
                lease: w::Fence::from(&enc_att),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lineage,
                    new_key_epoch: 2,
                    wraps: vec![bad_parity],
                    sealed_keyring: vec![],
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 3. apply_catalog_fork preserves encryption metadata, wraps, and sealed_keyring!
    run_rpc(
        &mut db,
        &alice_g,
        &enc_vol,
        Op::DetachRw {
            lease: w::Fence::from(&enc_att),
        },
    )
    .unwrap();
    let src_gen = "1".repeat(32);
    let dst_gen = "2".repeat(32);
    let cat_dst = VolumeId("vol-enc-catfork".into());
    let mut expected_src = enc_created;
    expected_src.fence = enc_att.fence;
    db.run(
        "INSERT INTO volume_generations VALUES(?, ?, 0)",
        vec![text(&enc_vol.0), text(&src_gen)],
    );
    apply_catalog_fork(
        &mut db,
        CatalogFork {
            tenant: "org-acme".into(),
            source: enc_vol.clone(),
            source_generation: src_gen,
            commit: Some(ForkReservation {
                op: "op-cat-1".into(),
                target: cat_dst.clone(),
                target_generation: dst_gen,
                source_head: Some(expected_src),
            }),
        },
    )
    .unwrap();
    let cat_head = head(&db, &cat_dst).unwrap();
    let cat_meta = cat_head.encryption.as_ref().unwrap();
    assert_ne!(cat_meta.origin_lineage_id, lineage);
    assert_eq!(cat_meta.ancestor_lineages, vec![lineage]);
    assert!(cat_meta.rekey_required);
    assert_eq!(cat_meta.min_write_epoch, 2);
    let cat_lineage = cat_meta.origin_lineage_id;
    assert_eq!(wrap_count(&db, &cat_dst), 2);

    // 4. Revoked writer holding an existing lease CANNOT rotate the key epoch to hijack epoch 2!
    let mut carol_cat_g = carol_g;
    carol_cat_g.volume_generation = Some("2".repeat(32));
    let mut alice_cat_g = alice_g;
    alice_cat_g.volume_generation = Some("2".repeat(32));
    let Reply::Attached {
        head: carol_att, ..
    } = run_rpc(
        &mut db,
        &carol_cat_g,
        &cat_dst,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap()
    else {
        panic!("expected Attached");
    };
    run_rpc(
        &mut db,
        &alice_cat_g,
        &cat_dst,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![carol.kem_kid_hex.clone()],
        },
    )
    .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &carol_cat_g,
            &cat_dst,
            Op::RotateKeyEpoch {
                lease: w::Fence::from(&carol_att),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: cat_lineage,
                    new_key_epoch: 2,
                    wraps: vec![carol.wrap_for(&alice, cat_lineage, 2, &dek2)],
                    sealed_keyring: vec![],
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // 5. Personal tenant owner (non-admin `u1001`) CAN call RevokeMemberRequireRekey on their own volume!
    //    Phase 2 (#133): revoking a kid with NO active wrap records revocation without write-fencing;
    //    revoking an active wrap holder sets `rekey_required = true` and bumps `min_write_epoch`.
    let mut p_db = init_test_db("u1001");
    let owner_g = alice.grant("u1001", "owner-tok", false);
    let p_vol = VolumeId("home".into());
    let p_lin = generate_lineage_id().unwrap();
    let p_dek = cowtree::VolumeDek::generate().unwrap();
    run_rpc(
        &mut p_db,
        &owner_g,
        &p_vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: p_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, p_lin, 1, &p_dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let non_holder = TestIdentity::generate();
    let Reply::EncryptionMeta(pm_no_fence) = run_rpc(
        &mut p_db,
        &owner_g,
        &p_vol,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![non_holder.kem_kid_hex.clone()],
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert!(!pm_no_fence.rekey_required);
    assert_eq!(pm_no_fence.min_write_epoch, 1);
    assert!(is_kid_revoked(&p_db, &p_vol, &non_holder.kem_kid_hex));

    approve_test_wrap(
        &mut p_db,
        &alice,
        &p_vol,
        &alice.wrap_for(&carol, p_lin, 1, &p_dek),
    );
    let Reply::EncryptionMeta(pm) = run_rpc(
        &mut p_db,
        &owner_g,
        &p_vol,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![carol.kem_kid_hex],
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert!(pm.rekey_required);
    assert_eq!(pm.min_write_epoch, 2);
}

#[test]
fn b2_identity_rotation_preserves_sole_owner_wrap_until_handoff_and_purges_multi_member() {
    let mut db = init_test_db("u1001");
    let alice_old = TestIdentity::generate();
    let alice_new = TestIdentity::generate();
    let alice_v3 = TestIdentity::generate();
    let bob = TestIdentity::generate();

    let sole_vol = VolumeId("home".into());
    let shared_vol = VolumeId("shared".into());
    let handoff_vol = VolumeId("handed-off".into());
    let lineage_sole = generate_lineage_id().unwrap();
    let lineage_shared = generate_lineage_id().unwrap();
    let lineage_handoff = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let ctx_sole = cowtree::PackEncryptionCtx::new(lineage_sole, 1, dek1.clone()).unwrap();
    let ctx_shared = cowtree::PackEncryptionCtx::new(lineage_shared, 1, dek1.clone()).unwrap();
    let ctx_handoff = cowtree::PackEncryptionCtx::new(lineage_handoff, 1, dek1.clone()).unwrap();

    let g_old = alice_old.grant("u1001", "tok-old", false);
    let g_new = alice_new.grant("u1001", "tok-new", false);
    let g_v3 = alice_v3.grant("u1001", "tok-v3", false);

    // Create sole-owner populated encrypted volume.
    let (r_sole, _, n_sole) = make_encrypted_tree(&sole_vol, &ctx_sole, b"personal", None, false);
    run_rpc(
        &mut db,
        &g_old,
        &sole_vol,
        Op::CreateVolume {
            head: empty_head(&sole_vol, r_sole, 1),
            nodes: n_sole,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage_sole,
                new_key_epoch: 1,
                wraps: vec![alice_old.wrap_for(&alice_old, lineage_sole, 1, &dek1)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();

    // Create multi-member volume (alice_old + bob).
    let (r_sh, _, n_sh) = make_encrypted_tree(&shared_vol, &ctx_shared, b"team", None, false);
    run_rpc(
        &mut db,
        &g_old,
        &shared_vol,
        Op::CreateVolume {
            head: empty_head(&shared_vol, r_sh, 1),
            nodes: n_sh,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage_shared,
                new_key_epoch: 1,
                wraps: vec![alice_old.wrap_for(&alice_old, lineage_shared, 1, &dek1)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    approve_test_wrap(
        &mut db,
        &alice_old,
        &shared_vol,
        &alice_old.wrap_for(&bob, lineage_shared, 1, &dek1),
    );

    // Create sole-owner volume that supplies a pre-signed rotation handoff!
    let (r_ho, _, n_ho) = make_encrypted_tree(&handoff_vol, &ctx_handoff, b"handoff", None, false);
    run_rpc(
        &mut db,
        &g_old,
        &handoff_vol,
        Op::CreateVolume {
            head: empty_head(&handoff_vol, r_ho, 1),
            nodes: n_ho,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lineage_handoff,
                new_key_epoch: 1,
                wraps: vec![alice_old.wrap_for(&alice_old, lineage_handoff, 1, &dek1)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();

    let dek_ho2 = cowtree::VolumeDek::generate().unwrap();
    let mut kr_ho = cowtree::LineageKeyring::new();
    kr_ho.insert(lineage_handoff, 1, dek1.clone()).unwrap();
    kr_ho.insert(lineage_handoff, 2, dek_ho2.clone()).unwrap();
    let sealed_kr_ho = kr_ho.seal_keyring(lineage_handoff, 2, &dek_ho2).unwrap();
    let rot_cmd = RevokeMemberKeysCmd {
        tenant: "u1001".into(),
        volume_id: None,
        exclude_volume_ids: Vec::new(),
        exclude_sysroot_prefix: false,
        revoked_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
        reason: RevocationReason::IdentityRotation,
        replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
        handoffs: vec![VolumeHandoffCmd {
            volume_id: handoff_vol.clone(),
            update: w::KeyEpochUpdate {
                origin_lineage_id: lineage_handoff,
                new_key_epoch: 2,
                wraps: vec![alice_old.wrap_for(&alice_new, lineage_handoff, 2, &dek_ho2)],
                sealed_keyring: sealed_kr_ho,
            },
            raw_tenant: None,
        }],
        handoff_granter_dsa_pks_b64: vec![alice_old.dsa_pk_b64.clone()],
        expected_staged_handoffs: Vec::new(),
        sole_writer_volume_ids: Vec::new(),
        writer_policy: None,
        defer_tenant_sweep: false,
    };
    let rot_iam = iam_map_for(&[(&handoff_vol, &[&alice_new])]);
    let outcome = apply_revoke_member_keys_cmd_with_iam(&mut db, &rot_cmd, Some(&rot_iam)).unwrap();
    assert_eq!(outcome.revoked_volumes, 3);
    assert!(outcome.skipped_handoffs.is_empty());

    // 1. `handoff_vol`: immediately advanced to epoch 2, `alice_new` wrap saved, `alice_old` purged & revoked!
    let ho_meta = load_encryption_meta(&db, &handoff_vol).unwrap().unwrap();
    assert_eq!(ho_meta.key_epoch, 2);
    assert!(!ho_meta.rekey_required);
    assert!(is_kid_revoked(&db, &handoff_vol, &alice_old.kem_kid_hex));
    assert_eq!(wrap_count(&db, &handoff_vol), 1);

    // 2. `shared_vol` (Bob still has an active wrap): `alice_old` purged immediately & revoked!
    let sh_meta = load_encryption_meta(&db, &shared_vol).unwrap().unwrap();
    assert!(sh_meta.rekey_required);
    assert_eq!(sh_meta.min_write_epoch, 2);
    assert!(is_kid_revoked(&db, &shared_vol, &alice_old.kem_kid_hex));
    assert_eq!(wrap_count(&db, &shared_vol), 1);

    // 3. `sole_vol` (sole owner): wrap MUST NOT be deleted, flagged pending_rotation_handoff = 1,
    //    rekey_required = true, min_write_epoch = 2!
    let sole_meta = load_encryption_meta(&db, &sole_vol).unwrap().unwrap();
    assert!(sole_meta.rekey_required);
    assert_eq!(sole_meta.key_epoch, 1);
    assert_eq!(sole_meta.min_write_epoch, 2);
    assert!(!is_kid_revoked(&db, &sole_vol, &alice_old.kem_kid_hex));
    assert!(is_kid_pending_rotation(
        &db,
        &sole_vol,
        &alice_old.kem_kid_hex
    ));
    assert_eq!(wrap_count(&db, &sole_vol), 1);
    assert_eq!(
        number(
            &db,
            "SELECT pending_rotation_handoff n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&sole_vol.0), text(&alice_old.kem_kid_hex)],
        ),
        Some(1)
    );
    // `Action::RevokedKids` includes pending-rotation kid so `members-keys` excludes it from new wraps.
    assert!(list_revoked_kids(&db, &sole_vol).contains(&alice_old.kem_kid_hex));
    // Rotating user presenting `alice_new` can still fetch `alice_old`'s retained wrap to migrate!
    let Reply::DekWraps { wraps, .. } = run_rpc(
        &mut db,
        &g_new,
        &sole_vol,
        Op::GetDekWraps {
            recipient_kid_hex: alice_old.kem_kid_hex.clone(),
            key_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected DekWraps");
    };
    assert_eq!(wraps.len(), 1);
    // Another user on an org tenant cannot read someone else's pending handoff wrap.
    let mut intruder = bob.grant("org-other", "bob-tok", false);
    intruder.admin = false;
    assert_eq!(
        run_rpc(
            &mut db,
            &intruder,
            &sole_vol,
            Op::GetDekWraps {
                recipient_kid_hex: alice_old.kem_kid_hex.clone(),
                key_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // Chained second rotation (`alice_new -> alice_v3`) updates replacement pointer and keeps `alice_old` wrap!
    let rot2 = RevokeMemberKeysCmd {
        tenant: "u1001".into(),
        volume_id: Some(sole_vol.clone()),
        exclude_volume_ids: Vec::new(),
        exclude_sysroot_prefix: false,
        revoked_recipient_kids: vec![alice_new.kem_kid_hex.clone()],
        reason: RevocationReason::IdentityRotation,
        replacement_recipient_kid: Some(alice_v3.kem_kid_hex.clone()),
        handoffs: Vec::new(),
        handoff_granter_dsa_pks_b64: Vec::new(),
        expected_staged_handoffs: Vec::new(),
        sole_writer_volume_ids: Vec::new(),
        writer_policy: None,
        defer_tenant_sweep: false,
    };
    apply_revoke_member_keys_cmd(&mut db, &rot2).unwrap();
    assert_eq!(wrap_count(&db, &sole_vol), 1);
    assert!(is_kid_revoked(&db, &sole_vol, &alice_new.kem_kid_hex));

    // Stale writes are blocked immediately while pending handoff is active.
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &g_v3,
        &sole_vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&att);
    assert_eq!(
        begin(
            &mut db,
            &g_v3,
            &sole_vol,
            lease,
            &PackId("ab".repeat(48)),
            512,
            1024 * 1024,
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
    // RotateKeyEpoch MUST reject wrapping epoch 2 back to `alice_old` (`EACCES`).
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &g_v3,
            &sole_vol,
            Op::RotateKeyEpoch {
                lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lineage_sole,
                    new_key_epoch: 2,
                    wraps: vec![alice_v3.wrap_for(&alice_old, lineage_sole, 2, &dek2)],
                    sealed_keyring: vec![],
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // Committing RotateKeyEpoch with `alice_v3` wrap atomically purges `alice_old` and adds it to `volume_revoked_kids`!
    let Reply::EncryptionMeta(done_meta) = run_rpc_iam(
        &mut db,
        &g_v3,
        &sole_vol,
        Op::RotateKeyEpoch {
            lease,
            update: w::KeyEpochUpdate {
                origin_lineage_id: lineage_sole,
                new_key_epoch: 2,
                wraps: vec![alice_v3.wrap_for(&alice_v3, lineage_sole, 2, &dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&alice_v3.kem_kid_hex),
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert!(!done_meta.rekey_required);
    assert_eq!(done_meta.key_epoch, 2);
    assert!(is_kid_revoked(&db, &sole_vol, &alice_old.kem_kid_hex));
    assert!(!is_kid_pending_rotation(
        &db,
        &sole_vol,
        &alice_old.kem_kid_hex
    ));
    assert_eq!(wrap_count(&db, &sole_vol), 1);

    // Explicit `MemberRemoved` on a sole-owner volume STILL deletes the last wrap immediately!
    apply_tenant_key_revocation(
        &mut db,
        Some(&sole_vol),
        std::slice::from_ref(&alice_v3.kem_kid_hex),
    )
    .unwrap();
    assert!(is_kid_revoked(&db, &sole_vol, &alice_v3.kem_kid_hex));
    assert_eq!(wrap_count(&db, &sole_vol), 0);

    // Idempotent replay of already-applied `MemberRemoved` does not re-trigger `rekey_required` after rekey.
    let mut db2 = init_test_db("org-acme");
    let a_g = alice_old.grant("org-acme", "t1", true);
    let v2 = VolumeId("v-idem".into());
    let lin2 = generate_lineage_id().unwrap();
    let (r2, _, n2) = make_encrypted_tree(
        &v2,
        &cowtree::PackEncryptionCtx::new(lin2, 1, dek1.clone()).unwrap(),
        b"x",
        None,
        false,
    );
    run_rpc(
        &mut db2,
        &a_g,
        &v2,
        Op::CreateVolume {
            head: empty_head(&v2, r2, 1),
            nodes: n2,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin2,
                new_key_epoch: 1,
                wraps: vec![alice_old.wrap_for(&alice_old, lin2, 1, &dek1)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    approve_test_wrap(
        &mut db2,
        &alice_old,
        &v2,
        &alice_old.wrap_for(&bob, lin2, 1, &dek1),
    );
    assert_eq!(
        apply_tenant_key_revocation(&mut db2, Some(&v2), std::slice::from_ref(&bob.kem_kid_hex))
            .unwrap(),
        1
    );
    let Reply::Attached { head: att2, .. } = run_rpc(
        &mut db2,
        &a_g,
        &v2,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    run_rpc_iam(
        &mut db2,
        &a_g,
        &v2,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&att2),
            update: w::KeyEpochUpdate {
                origin_lineage_id: lin2,
                new_key_epoch: 2,
                wraps: vec![alice_old.wrap_for(&alice_old, lin2, 2, &dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&alice_old.kem_kid_hex),
    )
    .unwrap();
    // Replaying the same Bob revocation returns 0 updated and leaves rekey_required = false!
    assert_eq!(
        apply_tenant_key_revocation(&mut db2, Some(&v2), std::slice::from_ref(&bob.kem_kid_hex))
            .unwrap(),
        0
    );
    assert!(
        !load_encryption_meta(&db2, &v2)
            .unwrap()
            .unwrap()
            .rekey_required
    );
}

#[test]
fn b3_public_unencrypted_immutability_and_fork_destination_mode_checks() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let mut sr_grant = alice.grant("org-acme", "alice-sr", true);
    sr_grant.allow_public_unencrypted = true;
    let priv_grant = alice.grant("org-acme", "alice-priv", true);

    let sr_src = VolumeId("sr_acme_prod_pub1".into());
    let (r0, n0) = make_plaintext_tree(&sr_src, b"v0", None);
    run_rpc(
        &mut db,
        &sr_grant,
        &sr_src,
        Op::CreateVolume {
            head: empty_head(&sr_src, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap();

    // Pre-initialized Encrypted destinations MUST NEVER be overwritten with PublicUnencrypted
    // across ALL three fork paths (`Op::Fork`, `ForkOnBusy`, `apply_catalog_fork`)!
    let enc_dst_fork = VolumeId("vol-enc-dst-fork".into());
    let enc_dst_busy = VolumeId("vol-enc-dst-busy".into());
    let enc_dst_cat = VolumeId("sr_acme_prod_enc_cat".into());
    for dst in [&enc_dst_fork, &enc_dst_busy, &enc_dst_cat] {
        run_rpc(
            &mut db,
            &priv_grant,
            dst,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: None,
            },
        )
        .unwrap();
    }
    let mut f_grant = sr_grant.clone();
    f_grant.fork_destination = Some(enc_dst_fork.0.clone());
    assert_eq!(
        run_rpc(
            &mut db,
            &f_grant,
            &sr_src,
            Op::Fork {
                request: w::ForkRequest {
                    source_volume: sr_src.clone(),
                    source_snapshot: None,
                    source_root: r0,
                    new_volume: enc_dst_fork.clone(),
                    ephemeral_if_unmodified: false,
                    created_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        load_encryption_meta(&db, &enc_dst_fork)
            .unwrap()
            .unwrap()
            .mode,
        VolumeEncryptionMode::Encrypted
    );

    // Forking PublicUnencrypted to an uninitialized non-sysroot destination (`fork_allow_public = false`) -> EACCES!
    let uninit_priv_dst = VolumeId("vol-private-dst".into());
    let mut p_fork_g = priv_grant.clone();
    p_fork_g.fork_destination = Some(uninit_priv_dst.0.clone());
    assert_eq!(
        rpc_with_fork_policy(
            &mut db,
            &p_fork_g,
            &sr_src,
            Op::Fork {
                request: w::ForkRequest {
                    source_volume: sr_src.clone(),
                    source_snapshot: None,
                    source_root: r0,
                    new_volume: uninit_priv_dst,
                    ephemeral_if_unmodified: false,
                    created_at: now(),
                },
            },
            false,
            None,
            None,
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // AttachRw at `epoch == 0` succeeds for initial publish; ForkOnBusy onto Encrypted dest fails with EACCES!
    let Reply::Attached { head: att0, .. } = run_rpc(
        &mut db,
        &sr_grant,
        &sr_src,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let mut busy_grant = sr_grant.clone();
    busy_grant.fork_destination = Some(enc_dst_busy.0.clone());
    assert_eq!(
        run_rpc(
            &mut db,
            &busy_grant,
            &sr_src,
            Op::AttachRw {
                mode: WriterMode::ForkOnBusy,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        load_encryption_meta(&db, &enc_dst_busy)
            .unwrap()
            .unwrap()
            .mode,
        VolumeEncryptionMode::Encrypted
    );

    // `apply_catalog_fork` onto Encrypted dest fails with EACCES!
    let g_src = "a".repeat(32);
    let g_dst = "b".repeat(32);
    db.run(
        "INSERT INTO volume_generations VALUES(?, ?, 0)",
        vec![text(&sr_src.0), text(&g_src)],
    );
    db.run(
        "INSERT INTO volume_generations VALUES(?, ?, 0)",
        vec![text(&enc_dst_cat.0), text(&g_dst)],
    );
    let src_head_snap = head(&db, &sr_src).unwrap();
    assert_eq!(
        apply_catalog_fork(
            &mut db,
            CatalogFork {
                tenant: "org-acme".into(),
                source: sr_src.clone(),
                source_generation: g_src,
                commit: Some(ForkReservation {
                    op: "op-downgrade".into(),
                    target: enc_dst_cat.clone(),
                    target_generation: g_dst,
                    source_head: Some(src_head_snap),
                }),
            },
        )
        .unwrap_err(),
        Errno::EACCES
    );
    assert_eq!(
        load_encryption_meta(&db, &enc_dst_cat)
            .unwrap()
            .unwrap()
            .mode,
        VolumeEncryptionMode::Encrypted
    );

    // Initial Commit (epoch 0 -> 1) publishes the immutable sysroot cleanly.
    sr_grant.volume_generation = Some("a".repeat(32));
    let (r1, n1) = make_plaintext_tree(&sr_src, b"published-v1", None);
    sr_grant.expected_public_root_sha384 = Some(hex(&r1));
    run_rpc(
        &mut db,
        &sr_grant,
        &sr_src,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [41u8; 16],
                volume: sr_src.clone(),
                expected_incarnation: att0.incarnation,
                expected_fence: att0.fence,
                expected_epoch: att0.epoch,
                new_root: r1,
                put_nodes: n1,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap();
    // Detach, then verify any further `AttachRw` on committed `PublicUnencrypted` (`epoch >= 1`) returns `EROFS`!
    run_rpc(
        &mut db,
        &sr_grant,
        &sr_src,
        Op::DetachRw {
            lease: w::Fence::from(&att0),
        },
    )
    .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &sr_grant,
            &sr_src,
            Op::AttachRw {
                mode: WriterMode::Exclusive,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EROFS)
    );
}

#[test]
fn h3_exclude_volume_ids_preserves_retained_direct_sysroot_grant() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let g = alice.grant("org-acme", "alice-tok", true);
    let dek = cowtree::VolumeDek::generate().unwrap();
    let sr_keep = VolumeId("sr_acme_default_keep".into());
    let sr_drop = VolumeId("sr_acme_default_drop".into());
    let generic_vol = VolumeId("team-data".into());
    for vol in [&sr_keep, &sr_drop, &generic_vol] {
        let lin = generate_lineage_id().unwrap();
        let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
        let (r, _, n) = make_encrypted_tree(vol, &ctx, b"secret", None, false);
        run_rpc(
            &mut db,
            &g,
            vol,
            Op::CreateVolume {
                head: empty_head(vol, r, 1),
                nodes: n,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 1,
                    wraps: vec![alice.wrap_for(&alice, lin, 1, &dek)],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap();
        approve_test_wrap(&mut db, &alice, vol, &alice.wrap_for(&bob, lin, 1, &dek));
    }
    let cmd = RevokeMemberKeysCmd {
        tenant: "org-acme".into(),
        volume_id: None,
        exclude_volume_ids: vec![sr_keep.clone()],
        exclude_sysroot_prefix: false,
        revoked_recipient_kids: vec![bob.kem_kid_hex.clone()],
        reason: RevocationReason::MemberRemoved,
        replacement_recipient_kid: None,
        handoffs: Vec::new(),
        handoff_granter_dsa_pks_b64: Vec::new(),
        expected_staged_handoffs: Vec::new(),
        sole_writer_volume_ids: Vec::new(),
        writer_policy: None,
        defer_tenant_sweep: false,
    };
    let outcome = apply_revoke_member_keys_cmd(&mut db, &cmd).unwrap();
    assert_eq!(outcome.revoked_volumes, 2);
    assert!(outcome.skipped_handoffs.is_empty());
    // `sr_keep` MUST retain Bob's wrap and NOT set rekey_required!
    assert!(!is_kid_revoked(&db, &sr_keep, &bob.kem_kid_hex));
    assert!(
        !load_encryption_meta(&db, &sr_keep)
            .unwrap()
            .unwrap()
            .rekey_required
    );
    assert_eq!(wrap_count(&db, &sr_keep), 2);
    // `sr_drop` and `generic_vol` MUST revoke Bob immediately!
    for dropped in [&sr_drop, &generic_vol] {
        assert!(is_kid_revoked(&db, dropped, &bob.kem_kid_hex));
        assert!(
            load_encryption_meta(&db, dropped)
                .unwrap()
                .unwrap()
                .rekey_required
        );
        assert_eq!(wrap_count(&db, dropped), 1);
    }
}

#[test]
fn h7_scoped_stat_allows_single_volume_pack_trailer_and_denies_shared_pack_trailer() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let vol_a = VolumeId("vol-a".into());
    let vol_b = VolumeId("vol-b".into());
    let mut g_a = alice.grant("org-acme", "tok-a", false);
    g_a.scope.volume_ids = vec![vol_a.0.clone()];
    let g_unscoped = alice.grant("org-acme", "tok-admin", true);

    let lin_a = generate_lineage_id().unwrap();
    let lin_b = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx_a = cowtree::PackEncryptionCtx::new(lin_a, 1, dek.clone()).unwrap();
    let ctx_b = cowtree::PackEncryptionCtx::new(lin_b, 1, dek.clone()).unwrap();

    let (ra0, _, na0) = make_encrypted_tree(&vol_a, &ctx_a, b"init-a", None, false);
    run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::CreateVolume {
            head: empty_head(&vol_a, ra0, 1),
            nodes: na0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_a,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_a, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: att_a, .. } = run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease_a = w::Fence::from(&att_a);

    // Single-volume pack with 1 entry owned exclusively by `vol_a`.
    let solo_pack = cowtree::encode_encrypted_pack(&ctx_a, &[b"solo-block-data"]).unwrap();
    let solo_size = solo_pack.bytes.len() as u64;
    let solo_payload_end = u64::from(solo_pack.entries[0].offset + solo_pack.entries[0].len);
    let b_rep = begin(
        &mut db,
        &g_a,
        &vol_a,
        lease_a,
        &solo_pack.pack_id,
        solo_size as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    let p_meta = seal(
        &mut db,
        &g_a,
        &vol_a,
        lease_a,
        &solo_pack.pack_id,
        &b_rep.id,
        1,
        ("etag-solo".into(), solo_pack.entries.clone()),
    )
    .unwrap();
    let (ra1, _, na1) = make_encrypted_tree(
        &vol_a,
        &ctx_a,
        b"solo",
        Some((solo_pack.locations[0].0, 15)),
        false,
    );
    run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [51u8; 16],
                volume: vol_a.clone(),
                expected_incarnation: att_a.incarnation,
                expected_fence: att_a.fence,
                expected_epoch: att_a.epoch,
                new_root: ra1,
                put_nodes: na1,
                put_packs: vec![p_meta],
                put_blocks: solo_pack.locations.clone(),
                committed_at: now(),
            },
        },
    )
    .unwrap();

    let stat_range = |db: &mut Db, pid: &PackId, range: &str| {
        dispatch(
            db,
            Command {
                grant: g_a.clone(),
                volume: vol_a.clone(),
                action: Action::Stat {
                    pack_id: pid.clone(),
                    read: true,
                    range: Some(range.into()),
                },
            },
            64 * 1024 * 1024,
            0,
        )
    };
    // Full pack, trailer+footer, footer-only, and payload-only ALL succeed for single-volume pack!
    assert!(
        stat_range(
            &mut db,
            &solo_pack.pack_id,
            &format!("bytes=0-{}", solo_size - 1)
        )
        .is_ok()
    );
    assert!(
        stat_range(
            &mut db,
            &solo_pack.pack_id,
            &format!("bytes={solo_payload_end}-{}", solo_size - 1)
        )
        .is_ok()
    );
    assert!(
        stat_range(
            &mut db,
            &solo_pack.pack_id,
            &format!("bytes={}-{}", solo_size - 56, solo_size - 1)
        )
        .is_ok()
    );
    assert!(
        stat_range(
            &mut db,
            &solo_pack.pack_id,
            &format!("bytes=0-{}", solo_payload_end - 1)
        )
        .is_ok()
    );

    // Shared pack: 2 entries — entry 0 referenced by `vol_a`, entry 1 referenced ONLY by `vol_b`!
    let (rb0, _, nb0) = make_encrypted_tree(&vol_b, &ctx_b, b"init-b", None, false);
    run_rpc(
        &mut db,
        &g_unscoped,
        &vol_b,
        Op::CreateVolume {
            head: empty_head(&vol_b, rb0, 1),
            nodes: nb0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_b,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_b, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: att_b, .. } = run_rpc(
        &mut db,
        &g_unscoped,
        &vol_b,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached for vol_b");
    };
    let lease_b = w::Fence::from(&att_b);
    let shared_pack =
        cowtree::encode_encrypted_pack(&ctx_a, &[b"vol-a-owned", b"vol-b-foreign"]).unwrap();
    let sh_size = shared_pack.bytes.len() as u64;
    let e0_end = u64::from(shared_pack.entries[0].offset + shared_pack.entries[0].len);
    let e1_end = u64::from(shared_pack.entries[1].offset + shared_pack.entries[1].len);
    let sh_begin = begin(
        &mut db,
        &g_a,
        &vol_a,
        lease_a,
        &shared_pack.pack_id,
        sh_size as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    let sh_meta = seal(
        &mut db,
        &g_a,
        &vol_a,
        lease_a,
        &shared_pack.pack_id,
        &sh_begin.id,
        1,
        ("etag-sh".into(), shared_pack.entries.clone()),
    )
    .unwrap();
    // `vol_a` commits ONLY entry 0, while `vol_b` commits entry 1 (making `shared_pack` shared across volumes!).
    let (ra2, _, na2) = make_encrypted_tree(
        &vol_a,
        &ctx_a,
        b"shared-a",
        Some((shared_pack.locations[0].0, 11)),
        false,
    );
    run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [52u8; 16],
                volume: vol_a.clone(),
                expected_incarnation: att_a.incarnation,
                expected_fence: att_a.fence,
                expected_epoch: att_a.epoch + 1,
                new_root: ra2,
                put_nodes: na2,
                put_packs: vec![sh_meta.clone()],
                put_blocks: vec![shared_pack.locations[0].clone()],
                committed_at: now(),
            },
        },
    )
    .unwrap();
    // Under H5-remote, unrelated `vol_b` cannot re-seal `vol_a`'s lineage pack as a new write;
    // model a legitimate shared pack by giving `vol_b` ancestor lineage `lin_a` (as after fork)
    // and reusing already-indexed sealed entry 1 by digest.
    assert_eq!(
        begin(
            &mut db,
            &g_unscoped,
            &vol_b,
            lease_b,
            &shared_pack.pack_id,
            sh_size as u32,
            64 * 1024 * 1024,
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    let mut meta_b_fork = load_encryption_meta(&db, &vol_b).unwrap().unwrap();
    meta_b_fork.ancestor_lineages.push(ctx_a.origin_lineage_id);
    save_encryption_meta(&mut db, &vol_b, &meta_b_fork).unwrap();
    db.run(
        "INSERT OR REPLACE INTO blocks VALUES(?,?,?)",
        vec![
            text(&hex(&shared_pack.locations[1].0)),
            text(&shared_pack.pack_id.0),
            text(&json(&shared_pack.locations[1].1).unwrap()),
        ],
    );
    let sh_meta_b = sh_meta.clone();
    let (rb1, _, nb1) = make_encrypted_tree(
        &vol_b,
        &ctx_b,
        b"shared-b",
        Some((shared_pack.locations[1].0, 13)),
        false,
    );
    run_rpc(
        &mut db,
        &g_unscoped,
        &vol_b,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [53u8; 16],
                volume: vol_b.clone(),
                expected_incarnation: att_b.incarnation,
                expected_fence: att_b.fence,
                expected_epoch: att_b.epoch,
                new_root: rb1,
                put_nodes: nb1,
                put_packs: vec![sh_meta_b],
                put_blocks: vec![shared_pack.locations[1].clone()],
                committed_at: now(),
            },
        },
    )
    .unwrap();
    // Reading `vol_a`'s own entry 0 payload works, while foreign entry 1, trailer, footer, and full pack MUST fail with EACCES!
    assert!(
        stat_range(
            &mut db,
            &shared_pack.pack_id,
            &format!("bytes=0-{}", e0_end - 1)
        )
        .is_ok()
    );
    assert_eq!(
        stat_range(
            &mut db,
            &shared_pack.pack_id,
            &format!("bytes={e0_end}-{}", e1_end - 1)
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        stat_range(
            &mut db,
            &shared_pack.pack_id,
            &format!("bytes={e1_end}-{}", sh_size - 1)
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        stat_range(
            &mut db,
            &shared_pack.pack_id,
            &format!("bytes=0-{}", sh_size - 1)
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
}

#[test]
fn h8_encrypted_oci_restore_adopts_imported_lineage_epoch_and_ancestors() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let g = alice.grant("org-acme", "alice-tok", true);
    let dst = VolumeId("vol-restored".into());

    let anc_lineage = generate_lineage_id().unwrap();
    let imported_lineage = generate_lineage_id().unwrap();
    let dek_anc = cowtree::VolumeDek::generate().unwrap();
    let dek_ep1 = cowtree::VolumeDek::generate().unwrap();
    let dek_ep3 = cowtree::VolumeDek::generate().unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(anc_lineage, 1, dek_anc.clone()).unwrap();
    kr.insert(imported_lineage, 1, dek_ep1.clone()).unwrap();
    kr.insert(imported_lineage, 3, dek_ep3.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(imported_lineage, 3, &dek_ep3).unwrap();

    // Even if an empty volume already had a random epoch-1 row (no wraps/head/staging),
    // `InitVolumeMode` with `initial_epoch` adopts `(imported_lineage, key_epoch = 3)`!
    run_rpc(
        &mut db,
        &g,
        &dst,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: None,
        },
    )
    .unwrap();
    let Reply::EncryptionMeta(init_meta) = run_rpc(
        &mut db,
        &g,
        &dst,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: imported_lineage,
                new_key_epoch: 3,
                wraps: vec![alice.wrap_for(&alice, imported_lineage, 3, &dek_ep3)],
                sealed_keyring: sealed_kr,
            }),
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert_eq!(init_meta.origin_lineage_id, imported_lineage);
    assert_eq!(init_meta.key_epoch, 3);
    assert_eq!(init_meta.min_write_epoch, 3);

    // `BeginReceive` MUST preserve `(imported_lineage, 3)` instead of generating a random lineage!
    let Reply::Attached { head: rcv_head, .. } =
        run_rpc(&mut db, &g, &dst, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    assert_eq!(
        rcv_head.encryption.as_ref().unwrap().origin_lineage_id,
        imported_lineage
    );
    assert_eq!(rcv_head.encryption.as_ref().unwrap().key_epoch, 3);
    let lease = w::Fence::from(&rcv_head);

    // Stage a historical epoch-1 pack + ancestor-lineage leaf + epoch-3 root!
    let ctx_ep1 = cowtree::PackEncryptionCtx::new(imported_lineage, 1, dek_ep1).unwrap();
    let ctx_anc = cowtree::PackEncryptionCtx::new(anc_lineage, 1, dek_anc).unwrap();
    let ctx_ep3 = cowtree::PackEncryptionCtx::new(imported_lineage, 3, dek_ep3).unwrap();
    let hist_pack = cowtree::encode_encrypted_pack(&ctx_ep1, &[b"historical-epoch-1"]).unwrap();
    let b_rep = begin(
        &mut db,
        &g,
        &dst,
        lease,
        &hist_pack.pack_id,
        hist_pack.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    assert!(b_rep.allow_historical_restore_epochs);
    let p_meta = seal(
        &mut db,
        &g,
        &dst,
        lease,
        &hist_pack.pack_id,
        &b_rep.id,
        1,
        ("etag-hist".into(), hist_pack.entries.clone()),
    )
    .unwrap();
    let (_, anc_leaf_d, anc_nodes) = make_encrypted_tree(
        &dst,
        &ctx_anc,
        b"anc-file",
        Some((hist_pack.locations[0].0, 18)),
        false,
    );
    let anc_leaf_bytes = anc_nodes
        .into_iter()
        .find(|(d, _)| *d == anc_leaf_d)
        .unwrap()
        .1;
    let mut subvols = std::collections::BTreeMap::new();
    subvols.insert("default".into(), anc_leaf_d);
    let root_obj = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: dst.0.clone(),
        subvols,
        next_ino: 4,
        generation: 1,
        parent_root: None,
        allocated_bytes: 0,
        inode_count: 1,
        subvol_catalog: None,
    };
    let mut root_levels = std::collections::BTreeMap::new();
    root_levels.insert("default".into(), 0u8);
    let (root_d, root_b) = ctx_ep3
        .seal_root_with_levels(&root_obj, &root_levels)
        .unwrap();

    run_rpc(
        &mut db,
        &g,
        &dst,
        Op::StageObjects {
            lease,
            nodes: vec![(anc_leaf_d, anc_leaf_bytes), (root_d, root_b)],
            packs: vec![p_meta],
            blocks: hist_pack.locations,
        },
    )
    .unwrap();
    let Reply::Receipt(rec) = run_rpc(
        &mut db,
        &g,
        &dst,
        Op::Receive {
            request: w::CommitRequest {
                op_id: [61u8; 16],
                volume: dst.clone(),
                expected_incarnation: rcv_head.incarnation,
                expected_fence: rcv_head.fence,
                expected_epoch: rcv_head.epoch,
                new_root: root_d,
                put_nodes: vec![],
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
            snapshot: Some("snap-v3".into()),
        },
    )
    .unwrap() else {
        panic!("expected Receipt");
    };
    let final_meta = rec.head.encryption.unwrap();
    assert_eq!(final_meta.origin_lineage_id, imported_lineage);
    assert_eq!(final_meta.key_epoch, 3);
    assert_eq!(final_meta.ancestor_lineages, vec![anc_lineage]);

    // Without a sealed keyring on a fresh volume, foreign-lineage staging stays rejected (`EINVAL`)!
    let dst_no_kr = VolumeId("vol-restored-nokr".into());
    let dek_only = cowtree::VolumeDek::generate().unwrap();
    run_rpc(
        &mut db,
        &g,
        &dst_no_kr,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: imported_lineage,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&alice, imported_lineage, 2, &dek_only)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: nkr_head, .. } =
        run_rpc(&mut db, &g, &dst_no_kr, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    let (_, bad_leaf_d, bad_nodes) =
        make_encrypted_tree(&dst_no_kr, &ctx_anc, b"bad-anc", None, false);
    let bad_leaf_b = bad_nodes
        .into_iter()
        .find(|(d, _)| *d == bad_leaf_d)
        .unwrap()
        .1;
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &dst_no_kr,
            Op::StageObjects {
                lease: w::Fence::from(&nkr_head),
                nodes: vec![(bad_leaf_d, bad_leaf_b)],
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
}

#[test]
fn h5_fork_initial_seed_epoch_one_supports_browser_rw_mount() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let mut g = alice.grant("org-acme", "alice-tok", true);
    let parent = VolumeId("p-seed".into());
    let child = VolumeId("c-seed".into());
    let p_lin = generate_lineage_id().unwrap();
    let p_dek = cowtree::VolumeDek::generate().unwrap();
    let p_ctx = cowtree::PackEncryptionCtx::new(p_lin, 1, p_dek.clone()).unwrap();
    let (pr, _, pn) = make_encrypted_tree(&parent, &p_ctx, b"p", None, false);
    run_rpc(
        &mut db,
        &g,
        &parent,
        Op::CreateVolume {
            head: empty_head(&parent, pr, 1),
            nodes: pn,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: p_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, p_lin, 1, &p_dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    g.fork_destination = Some(child.0.clone());
    let Reply::Head(ch) = run_rpc(
        &mut db,
        &g,
        &parent,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent.clone(),
                source_snapshot: None,
                source_root: pr,
                new_volume: child.clone(),
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    let c_lin = ch.encryption.as_ref().unwrap().origin_lineage_id;
    assert!(ch.encryption.as_ref().unwrap().rekey_required);
    let Reply::Attached { head: c_att, .. } = run_rpc(
        &mut db,
        &g,
        &child,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let c_dek = cowtree::VolumeDek::generate().unwrap();
    let Reply::EncryptionMeta(seeded) = run_rpc_iam(
        &mut db,
        &g,
        &child,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&c_att),
            update: w::KeyEpochUpdate {
                origin_lineage_id: c_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, c_lin, 1, &c_dek)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert_eq!(seeded.key_epoch, 1);
    assert_eq!(seeded.min_write_epoch, 1);
    assert!(!seeded.rekey_required);
}

#[test]
fn m3_aborted_commit_receipt_persists_rekey_required_across_rotation() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let g = alice.grant("org-acme", "alice-tok", true);
    let vol = VolumeId("vol-m3".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
    let (r0, _, n0) = make_encrypted_tree(&vol, &ctx, b"init", None, false);
    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    // `volume_encryption.rekey_required` is FALSE (simulating another writer already rotated!).
    assert!(
        !load_encryption_meta(&db, &vol)
            .unwrap()
            .unwrap()
            .rekey_required
    );
    let (r1, _, n1) = make_encrypted_tree(&vol, &ctx, b"stale", None, false);
    let req_rekey = w::CommitRequest {
        op_id: [71u8; 16],
        volume: vol.clone(),
        expected_incarnation: 1,
        expected_fence: 1,
        expected_epoch: 0,
        new_root: r1,
        put_nodes: n1.clone(),
        put_packs: vec![],
        put_blocks: vec![],
        committed_at: now(),
    };
    let hash_rekey = publication_hash(&req_rekey, None).unwrap();
    save_status_with_rekey(
        &mut db,
        &vol,
        &req_rekey.op_id,
        &hash_rekey,
        &w::Status::Aborted {
            errno: Errno::ESTALE,
        },
        true,
    )
    .unwrap();
    // Both `Op::Status` and `Op::Commit` replay MUST return `VolErr::rekey_required()`!
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::Status {
                op_id: req_rekey.op_id,
                lease: None,
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
    assert_eq!(
        run_rpc(&mut db, &g, &vol, Op::Commit { request: req_rekey }).unwrap_err(),
        VolErr::rekey_required()
    );

    // Plain lease-fenced aborted receipt (`rekey_required = false`) stays bare `ESTALE`.
    let req_plain = w::CommitRequest {
        op_id: [72u8; 16],
        volume: vol.clone(),
        expected_incarnation: 1,
        expected_fence: 1,
        expected_epoch: 0,
        new_root: r1,
        put_nodes: n1,
        put_packs: vec![],
        put_blocks: vec![],
        committed_at: now(),
    };
    let hash_plain = publication_hash(&req_plain, None).unwrap();
    save_status_with_rekey(
        &mut db,
        &vol,
        &req_plain.op_id,
        &hash_plain,
        &w::Status::Aborted {
            errno: Errno::ESTALE,
        },
        false,
    )
    .unwrap();
    let Reply::Status(st) = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::Status {
            op_id: req_plain.op_id,
            lease: None,
        },
    )
    .unwrap() else {
        panic!("expected Status");
    };
    assert_eq!(
        st,
        w::Status::Aborted {
            errno: Errno::ESTALE
        }
    );
    assert_eq!(
        run_rpc(&mut db, &g, &vol, Op::Commit { request: req_plain }).unwrap_err(),
        VolErr::new(Errno::ESTALE)
    );
}

#[test]
fn new_high_1_rejected_rotation_handoff_skips_per_volume_and_lists_rotation_volumes() {
    let mut db = init_test_db("org-acme");
    let alice_old = TestIdentity::generate();
    let alice_new = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let rogue = TestIdentity::generate();
    let g_old = alice_old.grant("org-acme", "alice-tok", true);

    let mk_vol = |db: &mut Db,
                  name: &str,
                  wraps_for: &[&TestIdentity],
                  sealed_kr: Vec<u8>|
     -> (VolumeId, LineageId, cowtree::VolumeDek) {
        let v = VolumeId(name.into());
        let lin = generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
        let (r0, _, n0) = make_encrypted_tree(&v, &ctx, name.as_bytes(), None, false);
        run_rpc(
            db,
            &g_old,
            &v,
            Op::CreateVolume {
                head: empty_head(&v, r0, 1),
                nodes: n0,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 1,
                    wraps: vec![alice_old.wrap_for(&alice_old, lin, 1, &dek)],
                    sealed_keyring: sealed_kr,
                }),
            },
        )
        .unwrap();
        for id in wraps_for {
            if id.kem_kid_hex != alice_old.kem_kid_hex {
                approve_test_wrap(db, &alice_old, &v, &alice_old.wrap_for(id, lin, 1, &dek));
            }
        }
        (v, lin, dek)
    };

    // Create a real COWK v2 sealed keyring on `vol-good` to verify `list_rotation_volumes_db`
    // re-encodes it with unpadded base64url.
    let v_good_id = VolumeId("vol-good".into());
    let lin_good = generate_lineage_id().unwrap();
    let dek_good = cowtree::VolumeDek::generate().unwrap();
    let mut kr_good = cowtree::LineageKeyring::new();
    kr_good.insert(lin_good, 1, dek_good.clone()).unwrap();
    let sealed_kr_good = kr_good.seal_keyring(lin_good, 1, &dek_good).unwrap();
    {
        let ctx = cowtree::PackEncryptionCtx::new(lin_good, 1, dek_good.clone()).unwrap();
        let (r0, _, n0) = make_encrypted_tree(&v_good_id, &ctx, b"good", None, false);
        run_rpc(
            &mut db,
            &g_old,
            &v_good_id,
            Op::CreateVolume {
                head: empty_head(&v_good_id, r0, 1),
                nodes: n0,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin_good,
                    new_key_epoch: 1,
                    wraps: vec![alice_old.wrap_for(&alice_old, lin_good, 1, &dek_good)],
                    sealed_keyring: sealed_kr_good.clone(),
                }),
            },
        )
        .unwrap();
    }
    let (v_rev_recip, lin_rev, _) =
        mk_vol(&mut db, "vol-revoked-recip", &[&alice_old, &bob], vec![]);
    let (v_stale, lin_stale, _) = mk_vol(&mut db, "vol-stale-epoch", &[&alice_old, &carol], vec![]);
    let (v_bad_sig, lin_bad, _) = mk_vol(&mut db, "vol-bad-sig", &[&alice_old], vec![]);
    let (v_plain, _, _) = mk_vol(&mut db, "vol-plain", &[&alice_old], vec![]);

    // Concurrently revoke Bob on `vol-revoked-recip` AFTER the rotation handoff was prepared.
    apply_tenant_key_revocation(
        &mut db,
        Some(&v_rev_recip),
        std::slice::from_ref(&bob.kem_kid_hex),
    )
    .unwrap();

    // Advance `vol-stale-epoch` to epoch 2 BEFORE the stale epoch-2 handoff arrives.
    let Reply::Attached { head: st_att, .. } = run_rpc(
        &mut db,
        &g_old,
        &v_stale,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let dek_st2 = cowtree::VolumeDek::generate().unwrap();
    run_rpc_iam(
        &mut db,
        &g_old,
        &v_stale,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&st_att),
            update: w::KeyEpochUpdate {
                origin_lineage_id: lin_stale,
                new_key_epoch: 2,
                wraps: vec![
                    alice_old.wrap_for(&alice_old, lin_stale, 2, &dek_st2),
                    alice_old.wrap_for(&carol, lin_stale, 2, &dek_st2),
                ],
                sealed_keyring: vec![],
            },
        },
        &[alice_old.kem_kid_hex.clone(), carol.kem_kid_hex.clone()],
    )
    .unwrap();

    // Verify `list_rotation_volumes_db` before rotation returns accurate `sole_owner`,
    // `populated` (even at `head_epoch == 0` genesis!), `sealed_keyring_b64`, and `revoked_kids`.
    let listed = list_rotation_volumes_db(&db, &alice_old.kem_kid_hex).unwrap();
    assert_eq!(listed.len(), 5);
    let good_info = listed.iter().find(|v| v.volume_id == "vol-good").unwrap();
    assert!(good_info.populated);
    assert_eq!(good_info.head_epoch, 0);
    assert!(good_info.sole_owner);
    assert_eq!(
        good_info.sealed_keyring_b64.as_deref(),
        Some(URL_SAFE_NO_PAD.encode(&sealed_kr_good).as_str())
    );
    let rev_info = listed
        .iter()
        .find(|v| v.volume_id == "vol-revoked-recip")
        .unwrap();
    assert!(
        rev_info.sole_owner,
        "Bob was revoked, so Alice is now sole owner"
    );
    assert!(rev_info.revoked_kids.contains(&bob.kem_kid_hex));
    let stale_info = listed
        .iter()
        .find(|v| v.volume_id == "vol-stale-epoch")
        .unwrap();
    assert!(!stale_info.sole_owner, "Carol holds an active epoch-2 wrap");
    assert_eq!(stale_info.wraps[0].key_epoch, 2);

    // Submit ONE tenant-wide `IdentityRotation` command mixing 3 rejected handoffs + 1 valid handoff.
    let dek_new = cowtree::VolumeDek::generate().unwrap();
    let seal_kr = |lin: LineageId, ep: u32, d: &cowtree::VolumeDek| {
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, ep, d.clone()).unwrap();
        kr.seal_keyring(lin, ep, d).unwrap()
    };
    let cmd = RevokeMemberKeysCmd {
        tenant: "org-acme".into(),
        volume_id: None,
        exclude_volume_ids: Vec::new(),
        exclude_sysroot_prefix: false,
        revoked_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
        reason: RevocationReason::IdentityRotation,
        replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
        handoffs: vec![
            VolumeHandoffCmd {
                volume_id: v_rev_recip.clone(),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_rev,
                    new_key_epoch: 2,
                    wraps: vec![
                        alice_old.wrap_for(&alice_new, lin_rev, 2, &dek_new),
                        alice_old.wrap_for(&bob, lin_rev, 2, &dek_new),
                    ],
                    sealed_keyring: seal_kr(lin_rev, 2, &dek_new),
                },
                raw_tenant: None,
            },
            VolumeHandoffCmd {
                volume_id: v_stale.clone(),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_stale,
                    new_key_epoch: 2,
                    wraps: vec![
                        alice_old.wrap_for(&alice_new, lin_stale, 2, &dek_new),
                        alice_old.wrap_for(&carol, lin_stale, 2, &dek_new),
                    ],
                    sealed_keyring: seal_kr(lin_stale, 2, &dek_new),
                },
                raw_tenant: None,
            },
            VolumeHandoffCmd {
                volume_id: v_bad_sig.clone(),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_bad,
                    new_key_epoch: 2,
                    wraps: vec![rogue.wrap_for(&alice_new, lin_bad, 2, &dek_new)],
                    sealed_keyring: seal_kr(lin_bad, 2, &dek_new),
                },
                raw_tenant: None,
            },
            VolumeHandoffCmd {
                volume_id: v_good_id.clone(),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_good,
                    new_key_epoch: 2,
                    wraps: vec![alice_old.wrap_for(&alice_new, lin_good, 2, &dek_new)],
                    sealed_keyring: seal_kr(lin_good, 2, &dek_new),
                },
                raw_tenant: None,
            },
        ],
        handoff_granter_dsa_pks_b64: vec![alice_old.dsa_pk_b64.clone()],
        expected_staged_handoffs: Vec::new(),
        sole_writer_volume_ids: Vec::new(),
        writer_policy: None,
        defer_tenant_sweep: false,
    };
    let cmd_iam = iam_map_for(&[
        (&v_rev_recip, &[&alice_new, &bob]),
        (&v_stale, &[&alice_new, &carol]),
        (&v_bad_sig, &[&alice_new]),
        (&v_good_id, &[&alice_new]),
    ]);
    let outcome = apply_revoke_member_keys_cmd_with_iam(&mut db, &cmd, Some(&cmd_iam)).expect(
        "rejected per-volume handoffs must NEVER abort the tenant batch or deadlock outbox",
    );
    assert_eq!(outcome.revoked_volumes, 5);
    assert_eq!(
        outcome.skipped_handoffs,
        vec![
            SkippedRotationHandoff {
                volume_id: "vol-revoked-recip".into(),
                errno: "EACCES".into(),
            },
            SkippedRotationHandoff {
                volume_id: "vol-stale-epoch".into(),
                errno: "ESTALE".into(),
            },
            SkippedRotationHandoff {
                volume_id: "vol-bad-sig".into(),
                errno: "EACCES".into(),
            },
        ]
    );

    // Valid handoff succeeded atomically.
    let m_good = load_encryption_meta(&db, &v_good_id).unwrap().unwrap();
    assert_eq!(m_good.key_epoch, 2);
    assert!(!m_good.rekey_required);
    assert!(is_kid_revoked(&db, &v_good_id, &alice_old.kem_kid_hex));

    // Sole-owner volumes whose handoffs were skipped (or absent) retained `pending_rotation_handoff = 1`
    // AND received `rekey_required = true`, `min_write_epoch = 2`!
    for solo in [&v_rev_recip, &v_bad_sig, &v_plain] {
        let m = load_encryption_meta(&db, solo).unwrap().unwrap();
        assert_eq!(m.key_epoch, 1);
        assert!(m.rekey_required);
        assert_eq!(m.min_write_epoch, 2);
        assert!(is_kid_pending_rotation(&db, solo, &alice_old.kem_kid_hex));
        assert!(!is_kid_revoked(&db, solo, &alice_old.kem_kid_hex));
        assert_eq!(
            number(
                &db,
                "SELECT pending_rotation_handoff n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&solo.0), text(&alice_old.kem_kid_hex)],
            ),
            Some(1)
        );
    }

    // Multi-member stale-epoch volume purged `alice_old` and bumped `min_write_epoch = 3` (Carol stays active).
    let m_stale = load_encryption_meta(&db, &v_stale).unwrap().unwrap();
    assert_eq!(m_stale.key_epoch, 2);
    assert!(m_stale.rekey_required);
    assert_eq!(m_stale.min_write_epoch, 3);
    assert!(is_kid_revoked(&db, &v_stale, &alice_old.kem_kid_hex));
    assert!(!is_kid_revoked(&db, &v_stale, &carol.kem_kid_hex));

    // Replaying the same command is idempotent (0 mutations / no spurious checkpoint bump).
    let replay = apply_revoke_member_keys_cmd(&mut db, &cmd).unwrap();
    assert_eq!(replay.revoked_volumes, 0);
    assert_eq!(replay.skipped_handoffs.len(), 2);
}

#[test]
fn b3_refuses_reformat_on_committed_public_unencrypted_sysroot() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let mut g = alice.grant("org-acme", "alice-tok", true);
    g.allow_public_unencrypted = true;
    let vol = VolumeId("sr_acme_default_public".into());
    let (r0, n0) = make_plaintext_tree(&vol, b"sysroot-v0", None);
    let Reply::Head(created) = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    assert_eq!(created.epoch, 0);

    // Uncommitted (`epoch == 0`) public sysroot may still be reformatted while leased during initial build.
    let Reply::Attached { head: att0, .. } = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let (r0_b, n0_b) = make_plaintext_tree(&vol, b"sysroot-v0-reformatted", None);
    let Reply::Head(reformatted) = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::ReformatVolume {
            expected: att0,
            head: empty_head(&vol, r0_b, 1),
            nodes: n0_b,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected reformatted Head");
    };
    assert_eq!(reformatted.epoch, 0);

    // Attach the initial writer lease and publish commit (`epoch == 1`).
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let (r1, n1) = make_plaintext_tree(&vol, b"sysroot-published", None);
    g.expected_public_root_sha384 = Some(hex(&r1));
    let Reply::Receipt(rec) = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [71u8; 16],
                volume: vol.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: att.epoch,
                new_root: r1,
                put_nodes: n1,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap() else {
        panic!("expected Receipt");
    };
    assert_eq!(rec.head.epoch, 1);

    // Even while the initial writer lease is STILL live and zero readers are pinned,
    // `ReformatVolume` on a committed `PublicUnencrypted` volume MUST fail with `EROFS`!
    let (r_evil, n_evil) = make_plaintext_tree(&vol, b"tampered", None);
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::ReformatVolume {
                expected: rec.head,
                head: empty_head(&vol, r_evil, 1),
                nodes: n_evil,
                encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EROFS)
    );
}

#[test]
fn h5_rejects_newly_uploaded_ancestor_lineage_nodes_on_ordinary_stage_and_commit() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let mut g = alice.grant("org-acme", "alice-tok", true);
    let parent = VolumeId("h5-parent".into());
    let child = VolumeId("h5-child".into());
    let p_lin = generate_lineage_id().unwrap();
    let p_dek = cowtree::VolumeDek::generate().unwrap();
    let p_ctx1 = cowtree::PackEncryptionCtx::new(p_lin, 1, p_dek.clone()).unwrap();
    let (pr, p_leaf, pn) = make_encrypted_tree(&parent, &p_ctx1, b"inherited", None, false);
    run_rpc(
        &mut db,
        &g,
        &parent,
        Op::CreateVolume {
            head: empty_head(&parent, pr, 1),
            nodes: pn,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: p_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, p_lin, 1, &p_dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();

    g.fork_destination = Some(child.0.clone());
    let Reply::Head(child_h) = run_rpc(
        &mut db,
        &g,
        &parent,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent.clone(),
                source_root: pr,
                source_snapshot: None,
                new_volume: child.clone(),
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap() else {
        panic!("expected forked Head");
    };
    let c_lin = child_h.encryption.as_ref().unwrap().origin_lineage_id;
    assert_ne!(c_lin, p_lin);

    // Rekey child to epoch 2 with its own DEK.
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &g,
        &child,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&att);
    let c_dek2 = cowtree::VolumeDek::generate().unwrap();
    run_rpc_iam(
        &mut db,
        &g,
        &child,
        Op::RotateKeyEpoch {
            lease,
            update: w::KeyEpochUpdate {
                origin_lineage_id: c_lin,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&alice, c_lin, 2, &c_dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();

    // Forge a newly uploaded node & root encrypted under ancestor `p_lin` at matching epoch 2!
    let p_ctx2 = cowtree::PackEncryptionCtx::new(p_lin, 2, p_dek).unwrap();
    let (bad_root, bad_leaf, bad_nodes) =
        make_encrypted_tree(&child, &p_ctx2, b"forged-parent-dek-write", None, false);
    let bad_leaf_bytes = bad_nodes
        .iter()
        .find(|(d, _)| *d == bad_leaf)
        .unwrap()
        .1
        .clone();

    // 1. Ordinary `StageObjects` MUST reject newly uploaded ancestor-lineage node (`EINVAL`).
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &child,
            Op::StageObjects {
                lease,
                nodes: vec![(bad_leaf, bad_leaf_bytes.clone())],
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 2. Ordinary `Commit` with newly uploaded ancestor-lineage root/leaf MUST fail (`EINVAL`).
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &child,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [72u8; 16],
                    volume: child.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: bad_root,
                    put_nodes: bad_nodes,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 3. Own-lineage child root wrapping a newly uploaded ancestor-lineage leaf MUST fail (`EINVAL`).
    let c_ctx2 = cowtree::PackEncryptionCtx::new(c_lin, 2, c_dek2).unwrap();
    let mut bad_subvols = std::collections::BTreeMap::new();
    bad_subvols.insert("default".into(), bad_leaf);
    let mut levels0 = std::collections::BTreeMap::new();
    levels0.insert("default".into(), 0u8);
    let (mix_root, mix_root_b) = c_ctx2
        .seal_root_with_levels(
            &RootObject {
                format_version: cowtree::COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: child.0.clone(),
                subvols: bad_subvols,
                next_ino: 4,
                generation: 2,
                parent_root: Some(pr),
                allocated_bytes: 0,
                inode_count: 1,
                subvol_catalog: None,
            },
            &levels0,
        )
        .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &child,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [73u8; 16],
                    volume: child.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: mix_root,
                    put_nodes: vec![(bad_leaf, bad_leaf_bytes), (mix_root, mix_root_b)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // 4. Own-lineage child root referencing the ALREADY-STORED inherited ancestor leaf `p_leaf` succeeds!
    let mut ok_subvols = std::collections::BTreeMap::new();
    ok_subvols.insert("default".into(), p_leaf);
    let (ok_root, ok_root_b) = c_ctx2
        .seal_root_with_levels(
            &RootObject {
                format_version: cowtree::COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: child.0.clone(),
                subvols: ok_subvols,
                next_ino: 4,
                generation: 2,
                parent_root: Some(pr),
                allocated_bytes: 0,
                inode_count: 1,
                subvol_catalog: None,
            },
            &levels0,
        )
        .unwrap();
    run_rpc(
        &mut db,
        &g,
        &child,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [74u8; 16],
                volume: child.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: att.epoch,
                new_root: ok_root,
                put_nodes: vec![(ok_root, ok_root_b)],
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap();
}

#[test]
fn h7_single_volume_pack_ownership_survives_unreachable_entry_expiry() {
    let mut db = init_test_db("org-acme");
    // Verify idempotent migration check works cleanly.
    migrate_wave_e_columns(&mut db);
    let alice = TestIdentity::generate();
    let vol_a = VolumeId("h7-solo".into());
    let mut g_a = alice.grant("org-acme", "tok-a", false);
    g_a.scope.volume_ids = vec![vol_a.0.clone()];

    let lin_a = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx_a = cowtree::PackEncryptionCtx::new(lin_a, 1, dek.clone()).unwrap();
    let (r0, _, n0) = make_encrypted_tree(&vol_a, &ctx_a, b"init", None, false);
    run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::CreateVolume {
            head: empty_head(&vol_a, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_a,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_a, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&att);

    // Seal a 2-entry pack exclusively for `vol_a`.
    let pack = cowtree::encode_encrypted_pack(&ctx_a, &[b"keep-live-0", b"expire-dead-1"]).unwrap();
    let p_size = pack.bytes.len() as u64;
    let payload_end = u64::from(pack.entries[1].offset + pack.entries[1].len);
    let b_rep = begin(
        &mut db,
        &g_a,
        &vol_a,
        lease,
        &pack.pack_id,
        p_size as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    let p_meta = seal(
        &mut db,
        &g_a,
        &vol_a,
        lease,
        &pack.pack_id,
        &b_rep.id,
        1,
        ("etag-h7".into(), pack.entries.clone()),
    )
    .unwrap();

    // Commit both entry 0 and entry 1 in root1 (two leaf subvols).
    let (_, leaf0, nodes_l0) = make_encrypted_tree(
        &vol_a,
        &ctx_a,
        b"live",
        Some((pack.locations[0].0, 11)),
        false,
    );
    let (_, leaf1, nodes_l1) = make_encrypted_tree(
        &vol_a,
        &ctx_a,
        b"dead",
        Some((pack.locations[1].0, 13)),
        false,
    );
    let l0_b = nodes_l0.into_iter().find(|(d, _)| *d == leaf0).unwrap().1;
    let l1_b = nodes_l1.into_iter().find(|(d, _)| *d == leaf1).unwrap().1;
    let mut subvols1 = std::collections::BTreeMap::new();
    subvols1.insert("default".into(), leaf0);
    subvols1.insert("temp".into(), leaf1);
    let mut levels1 = std::collections::BTreeMap::new();
    levels1.insert("default".into(), 0u8);
    levels1.insert("temp".into(), 0u8);
    let (r1, r1_b) = ctx_a
        .seal_root_with_levels(
            &RootObject {
                format_version: cowtree::COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: vol_a.0.clone(),
                subvols: subvols1,
                next_ino: 10,
                generation: 2,
                parent_root: Some(r0),
                allocated_bytes: 0,
                inode_count: 2,
                subvol_catalog: None,
            },
            &levels1,
        )
        .unwrap();
    run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [75u8; 16],
                volume: vol_a.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: att.epoch,
                new_root: r1,
                put_nodes: vec![(leaf0, l0_b), (leaf1, l1_b), (r1, r1_b)],
                put_packs: vec![p_meta],
                put_blocks: pack.locations.clone(),
                committed_at: now(),
            },
        },
    )
    .unwrap();

    // Commit root2 dropping `temp` (entry 1 becomes unreachable) and expire its grace pin!
    let mut subvols2 = std::collections::BTreeMap::new();
    subvols2.insert("default".into(), leaf0);
    let mut levels2 = std::collections::BTreeMap::new();
    levels2.insert("default".into(), 0u8);
    let (r2, r2_b) = ctx_a
        .seal_root_with_levels(
            &RootObject {
                format_version: cowtree::COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: vol_a.0.clone(),
                subvols: subvols2,
                next_ino: 11,
                generation: 3,
                parent_root: Some(r1),
                allocated_bytes: 0,
                inode_count: 1,
                subvol_catalog: None,
            },
            &levels2,
        )
        .unwrap();
    run_rpc(
        &mut db,
        &g_a,
        &vol_a,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [76u8; 16],
                volume: vol_a.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: att.epoch + 1,
                new_root: r2,
                put_nodes: vec![(r2, r2_b)],
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap();
    db.run("UPDATE grace_pins SET expires = 1", vec![]);
    db.run(
        "UPDATE volume_roots SET expires = 1 WHERE expires > 0",
        vec![],
    );
    ensure_volume_index(&mut db, &vol_a);
    assert!(visible_block(&db, &vol_a, &hex(&pack.locations[0].0)));
    assert!(!visible_block(&db, &vol_a, &hex(&pack.locations[1].0)));

    let stat_range = |db: &mut Db, range: &str| {
        dispatch(
            db,
            Command {
                grant: g_a.clone(),
                volume: vol_a.clone(),
                action: Action::Stat {
                    pack_id: pack.pack_id.clone(),
                    read: true,
                    range: Some(range.into()),
                },
            },
            64 * 1024 * 1024,
            0,
        )
    };
    // Even with entry 1 expired from `volume_blocks`, `vol_a` is the sole `owner_volume`, so
    // trailer+footer (`cowfsck`), footer-only, AND full-pack (`oci_snapshot`) reads ALL succeed!
    assert!(stat_range(&mut db, &format!("bytes={payload_end}-{}", p_size - 1)).is_ok());
    assert!(stat_range(&mut db, &format!("bytes={}-{}", p_size - 56, p_size - 1)).is_ok());
    assert!(stat_range(&mut db, &format!("bytes=0-{}", p_size - 1)).is_ok());

    // Legacy/shared pack (`owner_volume = NULL`) with an expired unreachable entry MUST fail closed (`EACCES`).
    db.run(
        "UPDATE packs SET owner_volume = NULL WHERE pack_id = ?",
        vec![text(&pack.pack_id.0)],
    );
    assert_eq!(
        stat_range(&mut db, &format!("bytes={payload_end}-{}", p_size - 1)).unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        stat_range(&mut db, &format!("bytes=0-{}", p_size - 1)).unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // Pack owned by another volume also returns `EACCES` on trailer/footer/full pack.
    db.run(
        "UPDATE packs SET owner_volume = 'other-vol' WHERE pack_id = ?",
        vec![text(&pack.pack_id.0)],
    );
    assert_eq!(
        stat_range(&mut db, &format!("bytes={payload_end}-{}", p_size - 1)).unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
}

#[test]
fn h8_encrypted_oci_restore_allows_ancestor_epoch_above_child_epoch() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let g = alice.grant("org-acme", "alice-tok", true);
    let dst = VolumeId("h8-child-restore".into());

    // Parent was at epoch 5 when forked into child now at epoch 2 (`5 > 2`)!
    let parent_lin = generate_lineage_id().unwrap();
    let child_lin = generate_lineage_id().unwrap();
    let dek_p5 = cowtree::VolumeDek::generate().unwrap();
    let dek_c1 = cowtree::VolumeDek::generate().unwrap();
    let dek_c2 = cowtree::VolumeDek::generate().unwrap();
    let dek_c3 = cowtree::VolumeDek::generate().unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(parent_lin, 5, dek_p5.clone()).unwrap();
    kr.insert(child_lin, 1, dek_c1.clone()).unwrap();
    kr.insert(child_lin, 2, dek_c2.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(child_lin, 2, &dek_c2).unwrap();

    run_rpc(
        &mut db,
        &g,
        &dst,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: child_lin,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&alice, child_lin, 2, &dek_c2)],
                sealed_keyring: sealed_kr,
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: rcv_h, .. } =
        run_rpc(&mut db, &g, &dst, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&rcv_h);

    // Inherited parent-lineage epoch-5 pack & leaf (epoch 5 > child meta.key_epoch 2).
    let ctx_p5 = cowtree::PackEncryptionCtx::new(parent_lin, 5, dek_p5).unwrap();
    let ctx_c1 = cowtree::PackEncryptionCtx::new(child_lin, 1, dek_c1).unwrap();
    let ctx_c2 = cowtree::PackEncryptionCtx::new(child_lin, 2, dek_c2).unwrap();
    let ctx_c3 = cowtree::PackEncryptionCtx::new(child_lin, 3, dek_c3).unwrap();
    let p5_pack = cowtree::encode_encrypted_pack(&ctx_p5, &[b"parent-epoch-5-blk"]).unwrap();
    let b_rep = begin(
        &mut db,
        &g,
        &dst,
        lease,
        &p5_pack.pack_id,
        p5_pack.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    assert!(b_rep.allow_historical_restore_epochs);
    let p5_meta = seal(
        &mut db,
        &g,
        &dst,
        lease,
        &p5_pack.pack_id,
        &b_rep.id,
        5,
        ("etag-p5".into(), p5_pack.entries.clone()),
    )
    .unwrap();
    let (_, p5_leaf, p5_nodes) = make_encrypted_tree(
        &dst,
        &ctx_p5,
        b"parent-ep5",
        Some((p5_pack.locations[0].0, 18)),
        false,
    );
    let p5_leaf_b = p5_nodes.into_iter().find(|(d, _)| *d == p5_leaf).unwrap().1;
    let (_, c1_leaf, c1_nodes) = make_encrypted_tree(&dst, &ctx_c1, b"child-ep1", None, false);
    let c1_leaf_b = c1_nodes.into_iter().find(|(d, _)| *d == c1_leaf).unwrap().1;

    // Negative 1: own-lineage node above `meta.key_epoch` (`3 > 2`) MUST still be rejected!
    let (_, c3_leaf, c3_nodes) = make_encrypted_tree(&dst, &ctx_c3, b"future-ep3", None, false);
    let c3_leaf_b = c3_nodes.into_iter().find(|(d, _)| *d == c3_leaf).unwrap().1;
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &dst,
            Op::StageObjects {
                lease,
                nodes: vec![(c3_leaf, c3_leaf_b)],
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );

    // Negative 2: root with stale own-lineage epoch (`1 != 2`) MUST be rejected!
    let (c1_root, _, c1_rnodes) = make_encrypted_tree(&dst, &ctx_c1, b"stale-root", None, false);
    let c1_root_b = c1_rnodes
        .into_iter()
        .find(|(d, _)| *d == c1_root)
        .unwrap()
        .1;
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &dst,
            Op::StageObjects {
                lease,
                nodes: vec![(c1_root, c1_root_b)],
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );

    // Negative 3: root with ancestor lineage MUST be rejected (`EINVAL`)!
    let (p5_root, _, p5_rnodes) = make_encrypted_tree(&dst, &ctx_p5, b"anc-root", None, false);
    let p5_root_b = p5_rnodes
        .into_iter()
        .find(|(d, _)| *d == p5_root)
        .unwrap()
        .1;
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &dst,
            Op::StageObjects {
                lease,
                nodes: vec![(p5_root, p5_root_b)],
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Positive: exact `(child_lin, 2)` root referencing inherited `(parent_lin, 5)` leaf + `(child_lin, 1)` leaf succeeds!
    let mut subvols = std::collections::BTreeMap::new();
    subvols.insert("default".into(), p5_leaf);
    subvols.insert("child".into(), c1_leaf);
    let mut levels = std::collections::BTreeMap::new();
    levels.insert("default".into(), 0u8);
    levels.insert("child".into(), 0u8);
    let (root_d, root_b) = ctx_c2
        .seal_root_with_levels(
            &RootObject {
                format_version: cowtree::COWFS_FORMAT_VERSION,
                features: 0,
                volume_uuid: dst.0.clone(),
                subvols,
                next_ino: 8,
                generation: 2,
                parent_root: None,
                allocated_bytes: 0,
                inode_count: 2,
                subvol_catalog: None,
            },
            &levels,
        )
        .unwrap();
    run_rpc(
        &mut db,
        &g,
        &dst,
        Op::StageObjects {
            lease,
            nodes: vec![(p5_leaf, p5_leaf_b), (c1_leaf, c1_leaf_b), (root_d, root_b)],
            packs: vec![p5_meta],
            blocks: p5_pack.locations,
        },
    )
    .unwrap();
    let Reply::Receipt(rec) = run_rpc(
        &mut db,
        &g,
        &dst,
        Op::Receive {
            request: w::CommitRequest {
                op_id: [77u8; 16],
                volume: dst.clone(),
                expected_incarnation: rcv_h.incarnation,
                expected_fence: rcv_h.fence,
                expected_epoch: rcv_h.epoch,
                new_root: root_d,
                put_nodes: vec![],
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
            snapshot: Some("restored-fork".into()),
        },
    )
    .unwrap() else {
        panic!("expected Receipt");
    };
    let meta = rec.head.encryption.unwrap();
    assert_eq!(meta.origin_lineage_id, child_lin);
    assert_eq!(meta.key_epoch, 2);
    assert_eq!(meta.ancestor_lineages, vec![parent_lin]);
}

#[test]
fn m2_rejects_wildcard_0xff_subvolume_edge_level_on_encrypted_root() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let g = alice.grant("org-acme", "alice-tok", true);
    let vol = VolumeId("m2-strict-levels".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
    let (r0, leaf0, n0) = make_encrypted_tree(&vol, &ctx, b"m2", None, false);
    let leaf0_b = n0.iter().find(|(d, _)| *d == leaf0).unwrap().1.clone();

    let mut subvols = std::collections::BTreeMap::new();
    subvols.insert("default".into(), leaf0);
    let root_obj = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: vol.0.clone(),
        subvols,
        next_ino: 4,
        generation: 1,
        parent_root: None,
        allocated_bytes: 0,
        inode_count: 1,
        subvol_catalog: None,
    };
    // `seal_root` emits wildcard `0xff` (`ENVELOPE_EDGE_LEVEL_ANY`).
    let (wild_root, wild_root_b) = ctx.seal_root(&root_obj).unwrap();
    let upd = w::KeyEpochUpdate {
        origin_lineage_id: lin,
        new_key_epoch: 1,
        wraps: vec![alice.wrap_for(&alice, lin, 1, &dek)],
        sealed_keyring: vec![],
    };
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::CreateVolume {
                head: empty_head(&vol, wild_root, 1),
                nodes: vec![(leaf0, leaf0_b), (wild_root, wild_root_b.clone())],
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(upd.clone()),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Create with exact level 0 succeeds; staging & committing wildcard `0xff` fails `EINVAL`.
    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(upd),
        },
    )
    .unwrap();
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::StageObjects {
                lease: w::Fence::from(&att),
                nodes: vec![(wild_root, wild_root_b.clone())],
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [78u8; 16],
                    volume: vol.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: wild_root,
                    put_nodes: vec![(wild_root, wild_root_b)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Wrong explicit child level (1 for a level-0 leaf) is also rejected (`EIO`).
    let mut wrong_levels = std::collections::BTreeMap::new();
    wrong_levels.insert("default".into(), 1u8);
    let (wrong_root, wrong_root_b) = ctx.seal_root_with_levels(&root_obj, &wrong_levels).unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::Commit {
                request: w::CommitRequest {
                    op_id: [79u8; 16],
                    volume: vol.clone(),
                    expected_incarnation: att.incarnation,
                    expected_fence: att.fence,
                    expected_epoch: att.epoch,
                    new_root: wrong_root,
                    put_nodes: vec![(wrong_root, wrong_root_b)],
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EIO)
    );
}

#[test]
fn m4_rejects_wrapless_populated_encrypted_genesis_on_create_and_reformat() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let g = alice.grant("org-acme", "alice-tok", true);
    let vol = VolumeId("m4-genesis".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
    let (r0, _, n0) = make_encrypted_tree(&vol, &ctx, b"genesis", None, false);

    // Fresh CreateVolume with populated encrypted genesis and `initial_epoch: None` -> `EINVAL`!
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::CreateVolume {
                head: empty_head(&vol, r0, 1),
                nodes: n0.clone(),
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Same after pre-initializing `volume_encryption` via `InitVolumeMode(None)` -> still `EINVAL`!
    let vol_pre = VolumeId("m4-preinit".into());
    let Reply::EncryptionMeta(pre_meta) = run_rpc(
        &mut db,
        &g,
        &vol_pre,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    let pre_ctx =
        cowtree::PackEncryptionCtx::new(pre_meta.origin_lineage_id, 1, dek.clone()).unwrap();
    let (rp, _, np) = make_encrypted_tree(&vol_pre, &pre_ctx, b"pre", None, false);
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol_pre,
            Op::CreateVolume {
                head: empty_head(&vol_pre, rp, 1),
                nodes: np,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Atomic CreateVolume WITH `initial_epoch: Some(...)` succeeds.
    let Reply::Head(created) = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };

    // Attach writer lease before `ReformatVolume`.
    let Reply::Attached { head: att_m4, .. } = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let _ = created;

    // ReformatVolume with populated encrypted genesis and `initial_epoch: None` -> `EINVAL`!
    let lin2 = generate_lineage_id().unwrap();
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let ctx2 = cowtree::PackEncryptionCtx::new(lin2, 1, dek2.clone()).unwrap();
    let (r2, _, n2) = make_encrypted_tree(&vol, &ctx2, b"reformat", None, false);
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::ReformatVolume {
                expected: att_m4.clone(),
                head: empty_head(&vol, r2, 1),
                nodes: n2.clone(),
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Atomic ReformatVolume WITH `initial_epoch: Some(...)` succeeds!
    run_rpc_iam(
        &mut db,
        &g,
        &vol,
        Op::ReformatVolume {
            expected: att_m4,
            head: empty_head(&vol, r2, 1),
            nodes: n2,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin2,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin2, 1, &dek2)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
}

#[test]
fn wer3_empty_sealed_keyring_rejected_on_populated_handoff_allowed_on_empty() {
    let mut db = init_test_db("u40");
    let old_id = TestIdentity::generate();
    let new_id = TestIdentity::generate();
    let g = old_id.grant("u40", "tok-old", true);

    let v_pop = VolumeId("vol-pop".into());
    let lin_p = generate_lineage_id().unwrap();
    let dek_p1 = cowtree::VolumeDek::generate().unwrap();
    let ctx_p = cowtree::PackEncryptionCtx::new(lin_p, 1, dek_p1.clone()).unwrap();
    let (rp, _, np) = make_encrypted_tree(&v_pop, &ctx_p, b"populated", None, false);
    run_rpc(
        &mut db,
        &g,
        &v_pop,
        Op::CreateVolume {
            head: empty_head(&v_pop, rp, 1),
            nodes: np,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_p,
                new_key_epoch: 1,
                wraps: vec![old_id.wrap_for(&old_id, lin_p, 1, &dek_p1)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();

    let v_empty = VolumeId("vol-empty".into());
    let lin_e = generate_lineage_id().unwrap();
    let dek_e1 = cowtree::VolumeDek::generate().unwrap();
    run_rpc(
        &mut db,
        &g,
        &v_empty,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_e,
                new_key_epoch: 1,
                wraps: vec![old_id.wrap_for(&old_id, lin_e, 1, &dek_e1)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();

    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let cmd = RevokeMemberKeysCmd {
        tenant: "u40".into(),
        volume_id: None,
        exclude_volume_ids: Vec::new(),
        exclude_sysroot_prefix: false,
        revoked_recipient_kids: vec![old_id.kem_kid_hex.clone()],
        reason: RevocationReason::IdentityRotation,
        replacement_recipient_kid: Some(new_id.kem_kid_hex.clone()),
        handoffs: vec![
            VolumeHandoffCmd {
                volume_id: v_pop.clone(),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_p,
                    new_key_epoch: 2,
                    wraps: vec![old_id.wrap_for(&new_id, lin_p, 2, &dek2)],
                    sealed_keyring: vec![],
                },
                raw_tenant: None,
            },
            VolumeHandoffCmd {
                volume_id: v_empty.clone(),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_e,
                    new_key_epoch: 2,
                    wraps: vec![old_id.wrap_for(&new_id, lin_e, 2, &dek2)],
                    sealed_keyring: vec![],
                },
                raw_tenant: None,
            },
        ],
        handoff_granter_dsa_pks_b64: vec![old_id.dsa_pk_b64.clone()],
        expected_staged_handoffs: Vec::new(),
        sole_writer_volume_ids: Vec::new(),
        writer_policy: None,
        defer_tenant_sweep: false,
    };
    let empty_iam = iam_map_for(&[(&v_pop, &[&new_id]), (&v_empty, &[&new_id])]);
    let outcome = apply_revoke_member_keys_cmd_with_iam(&mut db, &cmd, Some(&empty_iam)).unwrap();
    assert_eq!(
        outcome.skipped_handoffs,
        vec![SkippedRotationHandoff {
            volume_id: "vol-pop".into(),
            errno: "EINVAL".into(),
        }]
    );
    assert!(is_kid_pending_rotation(&db, &v_pop, &old_id.kem_kid_hex));
    assert_eq!(
        load_encryption_meta(&db, &v_pop)
            .unwrap()
            .unwrap()
            .key_epoch,
        1
    );
    assert_eq!(
        load_encryption_meta(&db, &v_empty)
            .unwrap()
            .unwrap()
            .key_epoch,
        2
    );
    assert!(is_kid_revoked(&db, &v_empty, &old_id.kem_kid_hex));
    assert_eq!(validate_populated_handoff_keyring(&[]), Err(Errno::EINVAL));
}

#[test]
fn wer3_list_rotation_volumes_propagates_non_enoent_head_error_and_reports_other_wraps() {
    let mut db = init_test_db("org-err");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let g = alice.grant("org-err", "tok-a", true);
    let vol = VolumeId("vol-shared".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
    let (r0, _, n0) = make_encrypted_tree(&vol, &ctx, b"data", None, false);
    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    approve_test_wrap(&mut db, &alice, &vol, &alice.wrap_for(&bob, lin, 1, &dek));

    let listed = list_rotation_volumes_db(&db, &alice.kem_kid_hex).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].sole_owner);
    assert_eq!(
        listed[0].other_active_wrap_kids,
        vec![bob.kem_kid_hex.clone()]
    );

    // Corrupt root hex -> EINVAL MUST be propagated (never treated as empty volume!).
    db.run(
        "UPDATE volumes SET root = 'not-valid-hex' WHERE volume = ?",
        vec![text(&vol.0)],
    );
    assert_eq!(
        list_rotation_volumes_db(&db, &alice.kem_kid_hex),
        Err(Errno::EINVAL)
    );

    // Corrupt format_version -> EPROTONOSUPPORT propagated.
    db.run(
        "UPDATE volumes SET root = ?, format_version = 999 WHERE volume = ?",
        vec![text(&hex(&r0)), text(&vol.0)],
    );
    assert_eq!(
        list_rotation_volumes_db(&db, &alice.kem_kid_hex),
        Err(Errno::EPROTONOSUPPORT)
    );
}

#[test]
fn wer3_staged_and_applied_rotation_handoffs_and_pending_query() {
    let mut db = init_test_db("u41");
    let old_id = TestIdentity::generate();
    let discarded_id = TestIdentity::generate();
    let new_id = TestIdentity::generate();
    let g = old_id.grant("u41", "tok-old", true);

    let mk_pop = |db: &mut Db, name: &str| {
        let v = VolumeId(name.into());
        let lin = generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
        let (r, _, n) = make_encrypted_tree(&v, &ctx, name.as_bytes(), None, false);
        run_rpc(
            db,
            &g,
            &v,
            Op::CreateVolume {
                head: empty_head(&v, r, 1),
                nodes: n,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 1,
                    wraps: vec![old_id.wrap_for(&old_id, lin, 1, &dek)],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap();
        (v, lin, dek)
    };
    let (v_staged, lin_s, dek_s1) = mk_pop(&mut db, "v-staged");
    let (v_discard, lin_d, dek_d1) = mk_pop(&mut db, "v-discard");
    let seal2 = |lin: LineageId, d1: &cowtree::VolumeDek, d2: &cowtree::VolumeDek| {
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, 1, d1.clone()).unwrap();
        kr.insert(lin, 2, d2.clone()).unwrap();
        kr.seal_keyring(lin, 2, d2).unwrap()
    };
    let dek_s2 = cowtree::VolumeDek::generate().unwrap();
    let dek_d2 = cowtree::VolumeDek::generate().unwrap();

    // Pre-stage one handoff for `new_id` and one leftover handoff for `discarded_id`.
    let st_out = apply_rotation_handoffs_cmd_with_iam(
        &mut db,
        &RotationHandoffsCmd {
            tenant: "u41".into(),
            mode: RotationHandoffsMode::Stage,
            old_recipient_kids: vec![old_id.kem_kid_hex.clone()],
            replacement_recipient_kid: None,
            handoffs: vec![
                VolumeHandoffCmd {
                    volume_id: v_staged.clone(),
                    update: w::KeyEpochUpdate {
                        origin_lineage_id: lin_s,
                        new_key_epoch: 2,
                        wraps: vec![old_id.wrap_for(&new_id, lin_s, 2, &dek_s2)],
                        sealed_keyring: seal2(lin_s, &dek_s1, &dek_s2),
                    },
                    raw_tenant: Some("u41".into()),
                },
                VolumeHandoffCmd {
                    volume_id: v_discard.clone(),
                    update: w::KeyEpochUpdate {
                        origin_lineage_id: lin_d,
                        new_key_epoch: 2,
                        wraps: vec![old_id.wrap_for(&discarded_id, lin_d, 2, &dek_d2)],
                        sealed_keyring: seal2(lin_d, &dek_d1, &dek_d2),
                    },
                    raw_tenant: Some("u41".into()),
                },
            ],
            handoff_granter_dsa_pks_b64: vec![old_id.dsa_pk_b64.clone()],
        },
        Some(&iam_map_for(&[
            (&v_staged, &[&old_id]),
            (&v_discard, &[&old_id]),
        ])),
    )
    .unwrap();
    assert_eq!(st_out.staged, 2);
    assert_eq!(st_out.staged_items.len(), 2);
    // Pre-staging MUST NOT mutate volume epochs or revoke `old_id` before rotate-identity!
    assert_eq!(
        load_encryption_meta(&db, &v_staged)
            .unwrap()
            .unwrap()
            .key_epoch,
        1
    );
    assert!(!is_kid_revoked(&db, &v_staged, &old_id.kem_kid_hex));

    // Finalize rotate-identity with PoP-bound `expected_staged_handoffs` listing ONLY
    // `v-staged`: `v-staged` consumes pre-staged handoff cleanly; `v-discard` is ignored and
    // falls back to pending handoff.
    let u41_new_iam = iam_map_for(&[(&v_staged, &[&new_id]), (&v_discard, &[&new_id])]);
    let rot = apply_revoke_member_keys_cmd_with_iam(
        &mut db,
        &RevokeMemberKeysCmd {
            tenant: "u41".into(),
            volume_id: None,
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![old_id.kem_kid_hex.clone()],
            reason: RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(new_id.kem_kid_hex.clone()),
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: vec![new_id.dsa_pk_b64.clone()],
            expected_staged_handoffs: vec![st_out.staged_items[0].clone()],
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        },
        Some(&u41_new_iam),
    )
    .unwrap();
    assert!(rot.skipped_handoffs.is_empty());
    assert_eq!(
        load_encryption_meta(&db, &v_staged)
            .unwrap()
            .unwrap()
            .key_epoch,
        2
    );
    assert!(is_kid_revoked(&db, &v_staged, &old_id.kem_kid_hex));
    assert_eq!(
        pending_rotation_handoff_volumes_db(&db, &old_id.kem_kid_hex).unwrap(),
        vec!["v-discard".to_string()]
    );

    // Retry `v-discard` post-rotation using archived `old_id` ML-DSA-87 key via Apply mode!
    let retry_cmd = RotationHandoffsCmd {
        tenant: "u41".into(),
        mode: RotationHandoffsMode::Apply,
        old_recipient_kids: vec![old_id.kem_kid_hex.clone()],
        replacement_recipient_kid: Some(new_id.kem_kid_hex.clone()),
        handoffs: vec![VolumeHandoffCmd {
            volume_id: v_discard.clone(),
            update: w::KeyEpochUpdate {
                origin_lineage_id: lin_d,
                new_key_epoch: 2,
                wraps: vec![old_id.wrap_for(&new_id, lin_d, 2, &dek_d2)],
                sealed_keyring: seal2(lin_d, &dek_d1, &dek_d2),
            },
            raw_tenant: Some("u41".into()),
        }],
        handoff_granter_dsa_pks_b64: vec![old_id.dsa_pk_b64.clone()],
    };
    let r1 = apply_rotation_handoffs_cmd_with_iam(&mut db, &retry_cmd, Some(&u41_new_iam)).unwrap();
    assert_eq!(r1.applied, 1);
    assert!(r1.skipped_handoffs.is_empty());
    assert!(
        pending_rotation_handoff_volumes_db(&db, &old_id.kem_kid_hex)
            .unwrap()
            .is_empty()
    );
    assert!(is_kid_revoked(&db, &v_discard, &old_id.kem_kid_hex));
    assert!(
        !load_encryption_meta(&db, &v_discard)
            .unwrap()
            .unwrap()
            .rekey_required
    );

    // Idempotent replay reports already_done == 1.
    let r2 = apply_rotation_handoffs_cmd_with_iam(&mut db, &retry_cmd, Some(&u41_new_iam)).unwrap();
    assert_eq!(r2.already_done, 1);
    assert_eq!(r2.applied, 0);
}

#[test]
fn wer3_b3_delete_volume_protects_committed_public_unencrypted_sysroot() {
    let mut db = init_test_db("org-sys");
    let alice = TestIdentity::generate();
    let mut writer = alice.grant("org-sys", "writer-tok", true);
    writer.allow_public_unencrypted = true;
    writer.tenant_admin = false;
    writer.admin = false;

    // Uncommitted (epoch == 0) PublicUnencrypted volume may still be deleted by writer.
    let v_uncommitted = VolumeId("sr_sys_uncommitted".into());
    let (r0, n0) = make_plaintext_tree(&v_uncommitted, b"draft", None);
    run_rpc(
        &mut db,
        &writer,
        &v_uncommitted,
        Op::CreateVolume {
            head: empty_head(&v_uncommitted, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap();
    assert!(matches!(
        run_rpc(
            &mut db,
            &writer,
            &v_uncommitted,
            Op::DeleteVolume {
                expected: None,
                only_unmodified: false,
            },
        ),
        Ok(Reply::Deleted(true))
    ));

    // Committed (epoch >= 1) PublicUnencrypted sysroot MUST reject ordinary writer delete with EROFS!
    let v_pub = VolumeId("sr_sys_committed".into());
    let (rp0, np0) = make_plaintext_tree(&v_pub, b"v0", None);
    run_rpc(
        &mut db,
        &writer,
        &v_pub,
        Op::CreateVolume {
            head: empty_head(&v_pub, rp0, 1),
            nodes: np0,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap();
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &writer,
        &v_pub,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let (rp1, np1) = make_plaintext_tree(&v_pub, b"v1", None);
    writer.expected_public_root_sha384 = Some(hex(&rp1));
    let Reply::Receipt(rec) = run_rpc(
        &mut db,
        &writer,
        &v_pub,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [0x33; 16],
                volume: v_pub.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: 0,
                new_root: rp1,
                put_nodes: np1,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap() else {
        panic!("expected Receipt");
    };
    assert_eq!(rec.head.epoch, 1);

    // Leased ordinary writer delete -> EROFS!
    assert_eq!(
        run_rpc(
            &mut db,
            &writer,
            &v_pub,
            Op::DeleteVolume {
                expected: Some(rec.head.clone()),
                only_unmodified: false,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EROFS)
    );
    // Detach lease, unleased ordinary writer delete -> EROFS!
    run_rpc(
        &mut db,
        &writer,
        &v_pub,
        Op::DetachRw {
            lease: w::Fence::from(&rec.head),
        },
    )
    .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &writer,
            &v_pub,
            Op::DeleteVolume {
                expected: None,
                only_unmodified: false,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EROFS)
    );
    assert_eq!(head(&db, &v_pub).unwrap().epoch, 1);

    // Explicit tenant_admin scope CAN retire the committed PublicUnencrypted volume.
    let mut admin = writer.clone();
    admin.admin = true;
    admin.tenant_admin = true;
    assert!(matches!(
        run_rpc(
            &mut db,
            &admin,
            &v_pub,
            Op::DeleteVolume {
                expected: None,
                only_unmodified: false,
            },
        ),
        Ok(Reply::Deleted(true))
    ));
}

#[test]
fn wer3_h5_remote_pack_admission_enforces_origin_lineage() {
    let mut db = init_test_db("u42");
    let alice = TestIdentity::generate();
    let g = alice.grant("u42", "tok-a", true);
    let lin_a = generate_lineage_id().unwrap();
    let lin_b = generate_lineage_id().unwrap();
    let dek_a = cowtree::VolumeDek::generate().unwrap();
    let dek_b = cowtree::VolumeDek::generate().unwrap();
    let meta_a = VolumeEncryptionMeta::encrypted(lin_a, 1).unwrap();
    let ctx_a = cowtree::PackEncryptionCtx::new(lin_a, 1, dek_a.clone()).unwrap();
    let built_a = cowtree::encode_encrypted_pack(&ctx_a, &[b"lineage-a-block"]).unwrap();

    // Direct lineage validation rejects mismatched lineage outside historical restore.
    assert_eq!(
        validate_pack_for_encryption_with_lineage(&meta_a, 1, Some(lin_b), &built_a.entries, false,),
        Err(VolErr::new(Errno::EINVAL))
    );
    assert!(
        validate_pack_for_encryption_with_lineage(
            &meta_a,
            1,
            Some(lin_a),
            &built_a.entries,
            false,
        )
        .is_ok()
    );
    assert!(
        validate_pack_for_encryption_with_lineage(&meta_a, 1, Some(lin_b), &built_a.entries, true,)
            .is_ok()
    );

    // Create and seal `built_a` on vol-a (lineage lin_a).
    let va = VolumeId("vol-a".into());
    let (ra, _, na) = make_encrypted_tree(&va, &ctx_a, b"ra", None, false);
    run_rpc(
        &mut db,
        &g,
        &va,
        Op::CreateVolume {
            head: empty_head(&va, ra, 1),
            nodes: na,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_a,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_a, 1, &dek_a)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: att_a, .. } = run_rpc(
        &mut db,
        &g,
        &va,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let beg_a = begin(
        &mut db,
        &g,
        &va,
        w::Fence::from(&att_a),
        &built_a.pack_id,
        built_a.bytes.len() as u32,
        10 * 1024 * 1024,
    )
    .unwrap();
    seal_with_lineage(
        &mut db,
        &g,
        &va,
        w::Fence::from(&att_a),
        &built_a.pack_id,
        &beg_a.id,
        1,
        Some(lin_a),
        ("etag-a".into(), built_a.entries.clone()),
    )
    .unwrap();
    assert_eq!(
        load_pack_epoch_and_lineage(&db, &built_a.pack_id.0).unwrap(),
        Some((1, Some(lin_a)))
    );

    // Foreign vol-b at matching epoch 1 (different lineage lin_b) MUST fail `begin` AND
    // `verify_pack_epoch_for_commit` with EINVAL, leaving vol-a's owner_volume untouched!
    let vb = VolumeId("vol-b".into());
    let ctx_b = cowtree::PackEncryptionCtx::new(lin_b, 1, dek_b.clone()).unwrap();
    let (rb, _, nb) = make_encrypted_tree(&vb, &ctx_b, b"rb", None, false);
    run_rpc(
        &mut db,
        &g,
        &vb,
        Op::CreateVolume {
            head: empty_head(&vb, rb, 1),
            nodes: nb,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_b,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_b, 1, &dek_b)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: att_b, .. } = run_rpc(
        &mut db,
        &g,
        &vb,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    assert_eq!(
        begin(
            &mut db,
            &g,
            &vb,
            w::Fence::from(&att_b),
            &built_a.pack_id,
            built_a.bytes.len() as u32,
            10 * 1024 * 1024,
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    assert_eq!(
        string(
            &db,
            "SELECT owner_volume v FROM packs WHERE pack_id = ?",
            vec![text(&built_a.pack_id.0)],
        )
        .as_deref(),
        Some("vol-a")
    );
    let mut meta_b = VolumeEncryptionMeta::encrypted(lin_b, 1).unwrap();
    assert_eq!(
        verify_pack_epoch_for_commit(&db, &built_a.pack_id.0, &meta_b, false, false),
        Err(VolErr::new(Errno::EINVAL))
    );
    // Once lin_a is in ancestor_lineages (forked child), existing pack reuse (!newly_staged)
    // is allowed while newly_staged admission still rejects lin_a != lin_b!
    meta_b.ancestor_lineages.push(lin_a);
    assert!(verify_pack_epoch_for_commit(&db, &built_a.pack_id.0, &meta_b, false, false).is_ok());
    assert_eq!(
        verify_pack_epoch_for_commit(&db, &built_a.pack_id.0, &meta_b, true, false),
        Err(VolErr::new(Errno::EINVAL))
    );
}

#[test]
fn wer3_h7_migrate_wave_e_columns_backfills_single_owner_packs() {
    let mut db = init_test_db("u43");
    let ts = auth::now();
    let p_solo_vb = "1".repeat(96);
    let p_solo_stage = "2".repeat(96);
    let p_shared = "3".repeat(96);
    let p_orphan = "4".repeat(96);
    for pid in [&p_solo_vb, &p_solo_stage, &p_shared, &p_orphan] {
        db.run(
            "INSERT INTO packs(pack_id, size, entry_count, status, created_at, owner_volume) VALUES(?, 100, 1, 'sealed', ?, NULL)",
            vec![text(pid), int(ts)],
        );
    }
    let d_vb = "a".repeat(96);
    let d_st = "b".repeat(96);
    let d_sh = "c".repeat(96);
    db.run(
        "INSERT INTO pack_entries VALUES(?, 0, 50, ?), (?, 0, 50, ?), (?, 0, 50, ?)",
        vec![
            text(&p_solo_vb),
            text(&d_vb),
            text(&p_solo_stage),
            text(&d_st),
            text(&p_shared),
            text(&d_sh),
        ],
    );
    db.run(
        "INSERT INTO volume_blocks VALUES('vol-1', ?, 1), ('vol-1', ?, 1)",
        vec![text(&d_vb), text(&d_sh)],
    );
    db.run(
        "INSERT INTO staging_pins VALUES('pin-2', 'vol-2', 1, 1, ?, ?, 1), ('pin-3', 'vol-3', 1, 1, ?, ?, 1)",
        vec![
            text(&p_solo_stage),
            int(ts + 300),
            text(&p_shared),
            int(ts + 300),
        ],
    );
    db.run(
        "INSERT INTO staged_blocks VALUES('pin-2', ?, 0)",
        vec![text(&d_st)],
    );

    migrate_wave_e_columns(&mut db);

    let owner_of = |pid: &str| {
        string(
            &db,
            "SELECT owner_volume v FROM packs WHERE pack_id = ? AND owner_volume IS NOT NULL",
            vec![text(pid)],
        )
    };
    // Wave E Round-4b (#9): NEVER promote legacy/unclassified `owner_volume IS NULL` packs to
    // exclusive ownership via single-survivor backfill — stamp every non-deleting `NULL` pack
    // with the sticky shared sentinel `''` so a previously shared pack whose first owner
    // expired before migration can never expose foreign unreachable entries!
    assert_eq!(
        owner_of(&p_solo_vb).as_deref(),
        Some(""),
        "single-survivor legacy NULL pack must NOT be promoted to exclusive owner"
    );
    assert_eq!(
        owner_of(&p_solo_stage).as_deref(),
        Some(""),
        "single-staging legacy NULL pack must NOT be promoted to exclusive owner"
    );
    assert_eq!(
        owner_of(&p_shared).as_deref(),
        Some(""),
        "shared pack must be stamped with sticky '' sentinel"
    );
    assert_eq!(
        owner_of(&p_orphan).as_deref(),
        Some(""),
        "unreferenced legacy NULL pack must be stamped with sticky '' sentinel"
    );
    assert!(!is_exclusive_pack_owner(
        &db,
        &p_solo_vb,
        &VolumeId("vol-1".into()),
        ts
    ));
    assert!(!is_exclusive_pack_owner(
        &db,
        &p_solo_stage,
        &VolumeId("vol-2".into()),
        ts
    ));
    assert!(!is_exclusive_pack_owner(
        &db,
        &p_shared,
        &VolumeId("vol-1".into()),
        ts
    ));
    assert!(!is_exclusive_pack_owner(
        &db,
        &p_orphan,
        &VolumeId("vol-1".into()),
        ts
    ));
}

#[test]
fn wer3_adopt_receive_initial_epoch_idempotent_retry_and_conflict() {
    let mut db = init_test_db("u44");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let g = alice.grant("u44", "tok-a", true);
    let vol = VolumeId("vol-pull".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(lin, 3, dek.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(lin, 3, &dek).unwrap();
    // Multi-key caller (`alice` + second active key `bob` on the same principal) verifies
    // idempotent reordered-wrap adoption while respecting Phase 2 caller-only genesis.
    let mut g = g;
    g.caller_keys.push(CallerPqcKey {
        kem_kid_hex: bob.kem_kid_hex.clone(),
        dsa_kid_hex: bob.dsa_kid_hex.clone(),
        ml_dsa_87_pk_b64: bob.dsa_pk_b64.clone(),
    });
    let wa = alice.wrap_for(&alice, lin, 3, &dek);
    let wb = alice.wrap_for(&bob, lin, 3, &dek);
    let upd = w::KeyEpochUpdate {
        origin_lineage_id: lin,
        new_key_epoch: 3,
        wraps: vec![wa.clone(), wb.clone()],
        sealed_keyring: sealed_kr.clone(),
    };

    let Reply::EncryptionMeta(m1) = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(upd.clone()),
        },
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert_eq!(m1.key_epoch, 3);

    // Simulate interrupted pull that began receive and left a staged node before head publish.
    let Reply::Attached { head: recv_h, .. } =
        run_rpc(&mut db, &g, &vol, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    let ctx = cowtree::PackEncryptionCtx::new(lin, 3, dek.clone()).unwrap();
    let (root_d, _, nodes) = make_encrypted_tree(&vol, &ctx, b"partial", None, false);
    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::StageObjects {
            lease: w::Fence::from(&recv_h),
            nodes: nodes.clone(),
            packs: vec![],
            blocks: vec![],
        },
    )
    .unwrap();

    // Retry with exact same manifest (even reordered wraps!) succeeds idempotently!
    let mut upd_reordered = upd.clone();
    upd_reordered.wraps = vec![wb.clone(), wa.clone()];
    let adopt_iam = [alice.kem_kid_hex.clone(), bob.kem_kid_hex.clone()];
    let Reply::EncryptionMeta(m2) = run_rpc_iam(
        &mut db,
        &g,
        &vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(upd_reordered),
        },
        &adopt_iam,
    )
    .unwrap() else {
        panic!("expected idempotent EncryptionMeta");
    };
    assert_eq!(m2, m1);

    // Conflicting manifest (missing wrap, different keyring, different epoch, or None) -> EEXIST!
    let mut upd_missing_wrap = upd.clone();
    upd_missing_wrap.wraps = vec![wa.clone()];
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &g,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(upd_missing_wrap),
            },
            &adopt_iam,
        )
        .unwrap_err(),
        VolErr::new(Errno::EEXIST)
    );
    let mut upd_empty_kr = upd.clone();
    upd_empty_kr.sealed_keyring.clear();
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &g,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(upd_empty_kr),
            },
            &adopt_iam,
        )
        .unwrap_err(),
        VolErr::new(Errno::EEXIST)
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EEXIST)
    );

    // Once head is published (epoch == 1), even identical retry returns EEXIST.
    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::Receive {
            request: w::CommitRequest {
                op_id: [0x44; 16],
                volume: vol.clone(),
                expected_incarnation: recv_h.incarnation,
                expected_fence: recv_h.fence,
                expected_epoch: 0,
                new_root: root_d,
                put_nodes: nodes,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
            snapshot: None,
        },
    )
    .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(upd),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EEXIST)
    );
}

#[test]
fn wer3_m4_initial_receive_rejects_wrapless_encrypted_genesis() {
    let mut db = init_test_db("u45");
    let alice = TestIdentity::generate();
    let g = alice.grant("u45", "tok-a", true);
    let vol = VolumeId("vol-wrapless".into());

    // BeginReceive without InitVolumeMode wraps -> auto-defaulted Encrypted with 0 wraps!
    let Reply::Attached { head: rh, .. } = run_rpc(&mut db, &g, &vol, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    let meta = load_encryption_meta(&db, &vol).unwrap().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(meta.origin_lineage_id, 1, dek.clone()).unwrap();
    let (root_d, _, nodes) = make_encrypted_tree(&vol, &ctx, b"secret", None, false);

    // Initial Receive with zero wraps MUST fail closed with EINVAL!
    let req = w::CommitRequest {
        op_id: [0x51; 16],
        volume: vol.clone(),
        expected_incarnation: rh.incarnation,
        expected_fence: rh.fence,
        expected_epoch: 0,
        new_root: root_d,
        put_nodes: nodes.clone(),
        put_packs: vec![],
        put_blocks: vec![],
        committed_at: now(),
    };
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::Receive {
                request: req.clone(),
                snapshot: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // A pending_rotation_handoff = 1 wrap does NOT satisfy active wrap requirement!
    let w_alice = alice.wrap_for(&alice, meta.origin_lineage_id, 1, &dek);
    save_key_epoch_update(
        &mut db,
        &vol,
        &w::KeyEpochUpdate {
            origin_lineage_id: meta.origin_lineage_id,
            new_key_epoch: 1,
            wraps: vec![w_alice],
            sealed_keyring: vec![],
        },
    );
    db.run(
        "UPDATE volume_dek_wraps SET pending_rotation_handoff = 1 WHERE volume_id = ?",
        vec![text(&vol.0)],
    );
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::Receive {
                request: req.clone(),
                snapshot: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Activate the wrap -> initial Receive succeeds!
    db.run(
        "UPDATE volume_dek_wraps SET pending_rotation_handoff = 0 WHERE volume_id = ?",
        vec![text(&vol.0)],
    );
    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::Receive {
            request: req,
            snapshot: None,
        },
    )
    .unwrap();
    assert_eq!(head(&db, &vol).unwrap().epoch, 1);
}

#[test]
fn wer3_new_high_1_u32_max_epoch_revocation_write_fences_without_enospc() {
    let mut db = init_test_db("org-max");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let alice_new = TestIdentity::generate();
    let g = alice.grant("org-max", "tok-a", true);

    // Import one volume right at u32::MAX!
    let v_max = VolumeId("vol-max".into());
    let lin_max = generate_lineage_id().unwrap();
    let dek_max = cowtree::VolumeDek::generate().unwrap();
    run_rpc(
        &mut db,
        &g,
        &v_max,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_max,
                new_key_epoch: u32::MAX,
                wraps: vec![alice.wrap_for(&alice, lin_max, u32::MAX, &dek_max)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    approve_test_wrap(
        &mut db,
        &alice,
        &v_max,
        &alice.wrap_for(&bob, lin_max, u32::MAX, &dek_max),
    );

    // Normal sibling volume at epoch 1.
    let v_ok = VolumeId("vol-normal".into());
    let lin_ok = generate_lineage_id().unwrap();
    let dek_ok = cowtree::VolumeDek::generate().unwrap();
    run_rpc(
        &mut db,
        &g,
        &v_ok,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_ok,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_ok, 1, &dek_ok)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    approve_test_wrap(
        &mut db,
        &alice,
        &v_ok,
        &alice.wrap_for(&bob, lin_ok, 1, &dek_ok),
    );

    // Tenant-wide MemberRemoved revocation MUST succeed (never ENOSPC!), write-fence vol-max
    // at min_write_epoch = 4_294_967_296, AND revoke Bob on vol-normal!
    let revoked_count =
        apply_tenant_key_revocation(&mut db, None, std::slice::from_ref(&bob.kem_kid_hex)).unwrap();
    assert_eq!(revoked_count, 2);
    assert!(is_kid_revoked(&db, &v_ok, &bob.kem_kid_hex));
    assert!(is_kid_revoked(&db, &v_max, &bob.kem_kid_hex));
    let (m_max, min_u64) = load_encryption_meta_u64(&db, &v_max).unwrap().unwrap();
    assert_eq!(m_max.key_epoch, u32::MAX);
    assert!(m_max.rekey_required);
    assert_eq!(min_u64, u64::from(u32::MAX) + 1);
    assert_eq!(min_u64, 4_294_967_296);

    // Idempotent replay succeeds with 0 mutations.
    assert_eq!(
        apply_tenant_key_revocation(&mut db, None, std::slice::from_ref(&bob.kem_kid_hex)).unwrap(),
        0
    );

    // Tenant-wide IdentityRotation with a handoff targeting vol-max also skips cleanly
    // instead of failing with ENOSPC, leaving Alice's sole wrap pending on vol-max!
    let rot = apply_revoke_member_keys_cmd(
        &mut db,
        &RevokeMemberKeysCmd {
            tenant: "org-max".into(),
            volume_id: None,
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![alice.kem_kid_hex.clone()],
            reason: RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
            handoffs: vec![VolumeHandoffCmd {
                volume_id: v_max.clone(),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_max,
                    new_key_epoch: u32::MAX,
                    wraps: vec![alice.wrap_for(&alice_new, lin_max, u32::MAX, &dek_max)],
                    sealed_keyring: vec![],
                },
                raw_tenant: None,
            }],
            handoff_granter_dsa_pks_b64: vec![alice.dsa_pk_b64.clone()],
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        },
    )
    .unwrap();
    assert_eq!(rot.skipped_handoffs.len(), 1);
    assert_eq!(rot.skipped_handoffs[0].volume_id, "vol-max");
    assert!(is_kid_pending_rotation(&db, &v_max, &alice.kem_kid_hex));

    // Exhausted vol-max permanently blocks new writes and RotateKeyEpoch with rekey_required.
    let Reply::Attached { head: rh, .. } =
        run_rpc(&mut db, &g, &v_max, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &v_max,
            Op::RotateKeyEpoch {
                lease: w::Fence::from(&rh),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin_max,
                    new_key_epoch: u32::MAX,
                    wraps: vec![alice.wrap_for(&alice_new, lin_max, u32::MAX, &dek_max)],
                    sealed_keyring: vec![],
                },
            },
        )
        .unwrap_err(),
        VolErr::rekey_required()
    );
}

#[test]
fn wer3_restore_reuse_adopts_existing_ancestor_subtree_and_blocks_without_pin() {
    let mut db = init_test_db("u46");
    let alice = TestIdentity::generate();
    let g = alice.grant("u46", "tok-a", true);

    // Seed sibling source volume with parent lineage node + sealed pack block.
    let v_src = VolumeId("vol-src".into());
    let lin_parent = generate_lineage_id().unwrap();
    let dek_parent = cowtree::VolumeDek::generate().unwrap();
    let ctx_p = cowtree::PackEncryptionCtx::new(lin_parent, 2, dek_parent.clone()).unwrap();
    let built_p = cowtree::encode_encrypted_pack(&ctx_p, &[b"shared-parent-extent"]).unwrap();
    let blk_digest = built_p.entries[0].digest;
    let blk_loc = built_p.locations[0].1.clone();
    let (r_src0, _, n_src0) = make_encrypted_tree(&v_src, &ctx_p, b"init", None, false);
    run_rpc(
        &mut db,
        &g,
        &v_src,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_parent,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&alice, lin_parent, 2, &dek_parent)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: rh_src, .. } =
        run_rpc(&mut db, &g, &v_src, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    let beg = begin(
        &mut db,
        &g,
        &v_src,
        w::Fence::from(&rh_src),
        &built_p.pack_id,
        built_p.bytes.len() as u32,
        10 * 1024 * 1024,
    )
    .unwrap();
    let p_meta = seal_with_lineage(
        &mut db,
        &g,
        &v_src,
        w::Fence::from(&rh_src),
        &built_p.pack_id,
        &beg.id,
        2,
        Some(lin_parent),
        ("etag-p".into(), built_p.entries.clone()),
    )
    .unwrap();
    let (r_src, anc_leaf, n_src) = make_encrypted_tree(
        &v_src,
        &ctx_p,
        b"parent-leaf",
        Some((blk_digest, 20)),
        false,
    );
    let _ = (r_src0, n_src0);
    run_rpc(
        &mut db,
        &g,
        &v_src,
        Op::Receive {
            request: w::CommitRequest {
                op_id: [0x61; 16],
                volume: v_src.clone(),
                expected_incarnation: rh_src.incarnation,
                expected_fence: rh_src.fence,
                expected_epoch: 0,
                new_root: r_src,
                put_nodes: n_src,
                put_packs: vec![p_meta],
                put_blocks: vec![(blk_digest, blk_loc.clone())],
                committed_at: now(),
            },
            snapshot: None,
        },
    )
    .unwrap();

    // Build child root referencing existing `anc_leaf` (NOT resubmitting `anc_leaf` in put_nodes!).
    let v_dst = VolumeId("vol-dst".into());
    let lin_child = generate_lineage_id().unwrap();
    let dek_child = cowtree::VolumeDek::generate().unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(lin_parent, 2, dek_parent.clone()).unwrap();
    kr.insert(lin_child, 1, dek_child.clone()).unwrap();
    let sealed_kr = kr.seal_keyring(lin_child, 1, &dek_child).unwrap();
    run_rpc(
        &mut db,
        &g,
        &v_dst,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_child,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_child, 1, &dek_child)],
                sealed_keyring: sealed_kr,
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: rh_dst, .. } =
        run_rpc(&mut db, &g, &v_dst, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };

    // StageObjects with already-sealed visible block WITHOUT pack pin succeeds idempotently!
    run_rpc(
        &mut db,
        &g,
        &v_dst,
        Op::StageObjects {
            lease: w::Fence::from(&rh_dst),
            nodes: vec![],
            packs: vec![],
            blocks: vec![(blk_digest, blk_loc.clone())],
        },
    )
    .unwrap();
    // Bogus offset without pack pin still rejected with EIO!
    let mut bogus_loc = blk_loc.clone();
    bogus_loc.offset = 9999;
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &v_dst,
            Op::StageObjects {
                lease: w::Fence::from(&rh_dst),
                nodes: vec![],
                packs: vec![],
                blocks: vec![(blk_digest, bogus_loc)],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EIO)
    );

    let mut subvols = std::collections::BTreeMap::new();
    subvols.insert("default".into(), anc_leaf);
    let mut subvol_levels = std::collections::BTreeMap::new();
    subvol_levels.insert("default".into(), 0u8);
    let root_obj = RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: v_dst.0.clone(),
        subvols,
        next_ino: 4,
        generation: 1,
        parent_root: None,
        allocated_bytes: 0,
        inode_count: 3,
        subvol_catalog: None,
    };
    let ctx_child = cowtree::PackEncryptionCtx::new(lin_child, 1, dek_child.clone()).unwrap();
    let (child_root_d, child_root_bytes) = ctx_child
        .seal_root_with_levels(&root_obj, &subvol_levels)
        .unwrap();
    run_rpc(
        &mut db,
        &g,
        &v_dst,
        Op::Receive {
            request: w::CommitRequest {
                op_id: [0x62; 16],
                volume: v_dst.clone(),
                expected_incarnation: rh_dst.incarnation,
                expected_fence: rh_dst.fence,
                expected_epoch: 0,
                new_root: child_root_d,
                put_nodes: vec![(child_root_d, child_root_bytes)],
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
            snapshot: None,
        },
    )
    .unwrap();

    let dst_meta = load_encryption_meta(&db, &v_dst).unwrap().unwrap();
    assert_eq!(dst_meta.ancestor_lineages, vec![lin_parent]);
    // Shared pack's exclusive owner_volume was stamped with sticky shared sentinel `''`!
    assert_eq!(
        string(
            &db,
            "SELECT owner_volume v FROM packs WHERE pack_id = ? AND owner_volume IS NOT NULL",
            vec![text(&built_p.pack_id.0)],
        )
        .as_deref(),
        Some("")
    );
    assert!(!is_exclusive_pack_owner(
        &db,
        &built_p.pack_id.0,
        &v_dst,
        auth::now()
    ));

    // On the now-populated `vol-dst` (!allow_historical), StageObjects accepts re-staging the
    // identical already-stored ancestor leaf (no-op reuse), while rejecting a brand-new
    // parent-lineage node with EINVAL!
    let anc_leaf_b64 = string(
        &db,
        "SELECT data_b64 v FROM nodes WHERE digest = ?",
        vec![text(&hex(&anc_leaf))],
    )
    .unwrap();
    let anc_leaf_bytes = STANDARD.decode(anc_leaf_b64).unwrap();
    run_rpc(
        &mut db,
        &g,
        &v_dst,
        Op::StageObjects {
            lease: w::Fence::from(&rh_dst),
            nodes: vec![(anc_leaf, anc_leaf_bytes)],
            packs: vec![],
            blocks: vec![],
        },
    )
    .unwrap();
    let (_, brand_new_anc_d, brand_new_anc_nodes) =
        make_encrypted_tree(&v_dst, &ctx_p, b"brand-new-forged-parent", None, false);
    let brand_new_anc_bytes = brand_new_anc_nodes
        .into_iter()
        .find(|(d, _)| *d == brand_new_anc_d)
        .unwrap()
        .1;
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &v_dst,
            Op::StageObjects {
                lease: w::Fence::from(&rh_dst),
                nodes: vec![(brand_new_anc_d, brand_new_anc_bytes)],
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
}

#[test]
fn wer4_b2_apply_requires_pending_rotation_and_preserves_other_pending_wraps() {
    let mut db = init_test_db("org-b2");
    let alice_old = TestIdentity::generate();
    let alice_new = TestIdentity::generate();
    let bob_old = TestIdentity::generate();
    let bob_new = TestIdentity::generate();
    let g_alice = alice_old.grant("org-b2", "alice-tok", true);
    let vol = VolumeId("v-shared".into());
    let lin = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let dek3 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(lin, 1, dek1.clone()).unwrap();
    let (root1, _, nodes1) = make_encrypted_tree(&vol, &ctx1, b"hello", None, false);

    run_rpc(
        &mut db,
        &g_alice,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, root1, 1),
            nodes: nodes1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice_old.wrap_for(&alice_old, lin, 1, &dek1)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    approve_test_wrap(
        &mut db,
        &alice_old,
        &vol,
        &alice_old.wrap_for(&bob_old, lin, 1, &dek1),
    );

    let seal_kr =
        |entries: &[(u32, &cowtree::VolumeDek)], active_ep: u32, active: &cowtree::VolumeDek| {
            let mut kr = cowtree::LineageKeyring::new();
            for &(ep, d) in entries {
                kr.insert(lin, ep, d.clone()).unwrap();
            }
            kr.seal_keyring(lin, active_ep, active).unwrap()
        };
    let upd2 = w::KeyEpochUpdate {
        origin_lineage_id: lin,
        new_key_epoch: 2,
        wraps: vec![
            alice_old.wrap_for(&alice_new, lin, 2, &dek2),
            alice_old.wrap_for(&bob_new, lin, 2, &dek2),
        ],
        sealed_keyring: seal_kr(&[(1, &dek1), (2, &dek2)], 2, &dek2),
    };

    // 1. Apply with empty `old_recipient_kids` -> EACCES (epoch stays 1).
    assert_eq!(
        apply_rotation_handoffs_cmd(
            &mut db,
            &RotationHandoffsCmd {
                tenant: "org-b2".into(),
                mode: RotationHandoffsMode::Apply,
                old_recipient_kids: vec![],
                replacement_recipient_kid: Some(alice_old.kem_kid_hex.clone()),
                handoffs: vec![VolumeHandoffCmd {
                    volume_id: vol.clone(),
                    update: w::KeyEpochUpdate {
                        origin_lineage_id: lin,
                        new_key_epoch: 2,
                        wraps: vec![alice_old.wrap_for(&alice_old, lin, 2, &dek2)],
                        sealed_keyring: seal_kr(&[(1, &dek1), (2, &dek2)], 2, &dek2),
                    },
                    raw_tenant: Some("org-b2".into()),
                }],
                handoff_granter_dsa_pks_b64: vec![alice_old.dsa_pk_b64.clone()],
            },
        ),
        Err(Errno::EACCES)
    );
    assert_eq!(
        load_encryption_meta(&db, &vol).unwrap().unwrap().key_epoch,
        1
    );

    // 2. Apply with prior key ID that has NO `volume_pending_rotation_handoffs` row -> EACCES!
    assert_eq!(
        apply_rotation_handoffs_cmd(
            &mut db,
            &RotationHandoffsCmd {
                tenant: "org-b2".into(),
                mode: RotationHandoffsMode::Apply,
                old_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
                replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
                handoffs: vec![VolumeHandoffCmd {
                    volume_id: vol.clone(),
                    update: upd2.clone(),
                    raw_tenant: Some("org-b2".into()),
                }],
                handoff_granter_dsa_pks_b64: vec![alice_old.dsa_pk_b64.clone()],
            },
        ),
        Err(Errno::EACCES)
    );
    assert_eq!(
        load_encryption_meta(&db, &vol).unwrap().unwrap().key_epoch,
        1
    );

    // 3. Both Alice (sole writer) AND Bob (ro viewer who also rotated after Alice became pending)
    //    hold `pending_rotation_handoff = 1` recovery wraps on `vol`.
    apply_revoke_member_keys_cmd(
        &mut db,
        &RevokeMemberKeysCmd {
            tenant: "org-b2".into(),
            volume_id: Some(vol.clone()),
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
            reason: RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: vec![vol.0.clone()],
            writer_policy: None,
            defer_tenant_sweep: false,
        },
    )
    .unwrap();
    apply_revoke_member_keys_cmd(
        &mut db,
        &RevokeMemberKeysCmd {
            tenant: "org-b2".into(),
            volume_id: Some(vol.clone()),
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![bob_old.kem_kid_hex.clone()],
            reason: RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(bob_new.kem_kid_hex.clone()),
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        },
    )
    .unwrap();
    assert_eq!(
        pending_rotation_handoff_volumes_db(&db, &alice_old.kem_kid_hex).unwrap(),
        vec![vol.0.clone()]
    );
    assert_eq!(
        pending_rotation_handoff_volumes_db(&db, &bob_old.kem_kid_hex).unwrap(),
        vec![vol.0.clone()]
    );

    // Wrong `replacement_recipient_kid` rejected with EACCES!
    assert_eq!(
        apply_rotation_handoffs_cmd(
            &mut db,
            &RotationHandoffsCmd {
                tenant: "org-b2".into(),
                mode: RotationHandoffsMode::Apply,
                old_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
                replacement_recipient_kid: Some(bob_new.kem_kid_hex.clone()),
                handoffs: vec![VolumeHandoffCmd {
                    volume_id: vol.clone(),
                    update: w::KeyEpochUpdate {
                        origin_lineage_id: lin,
                        new_key_epoch: 2,
                        wraps: vec![alice_old.wrap_for(&bob_new, lin, 2, &dek2)],
                        sealed_keyring: seal_kr(&[(1, &dek1), (2, &dek2)], 2, &dek2),
                    },
                    raw_tenant: Some("org-b2".into()),
                }],
                handoff_granter_dsa_pks_b64: vec![alice_old.dsa_pk_b64.clone()],
            },
        ),
        Err(Errno::EACCES)
    );

    // Alice applies her own recovery handoff -> advances to epoch 2, revokes ONLY `alice_old`,
    // and PRESERVES Bob's `pending_rotation_handoff = 1` wrap & pending row!
    let alice_apply = RotationHandoffsCmd {
        tenant: "org-b2".into(),
        mode: RotationHandoffsMode::Apply,
        old_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
        replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
        handoffs: vec![VolumeHandoffCmd {
            volume_id: vol.clone(),
            update: upd2,
            raw_tenant: Some("org-b2".into()),
        }],
        handoff_granter_dsa_pks_b64: vec![alice_old.dsa_pk_b64.clone()],
    };
    let b2_iam = iam_map_for(&[(&vol, &[&alice_new, &bob_new])]);
    let out = apply_rotation_handoffs_cmd_with_iam(&mut db, &alice_apply, Some(&b2_iam)).unwrap();
    assert_eq!(out.applied, 1);
    assert!(is_kid_revoked(&db, &vol, &alice_old.kem_kid_hex));
    assert!(
        pending_rotation_handoff_volumes_db(&db, &alice_old.kem_kid_hex)
            .unwrap()
            .is_empty()
    );
    assert!(!is_kid_revoked(&db, &vol, &bob_old.kem_kid_hex));
    assert_eq!(
        pending_rotation_handoff_volumes_db(&db, &bob_old.kem_kid_hex).unwrap(),
        vec![vol.0.clone()],
        "Bob's pending rotation handoff row must be preserved"
    );
    assert_eq!(
        number(
            &db,
            "SELECT pending_rotation_handoff n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&vol.0), text(&bob_old.kem_kid_hex)],
        ),
        Some(1),
        "Bob's pending recovery wrap must be preserved"
    );

    // Idempotent replay of epoch 2 returns already_done == 1.
    let replay = apply_rotation_handoffs_cmd(&mut db, &alice_apply).unwrap();
    assert_eq!(replay.already_done, 1);
    assert_eq!(replay.applied, 0);

    // Attempting to advance to epoch 3 without a pending rotation fails with EACCES!
    assert_eq!(
        apply_rotation_handoffs_cmd(
            &mut db,
            &RotationHandoffsCmd {
                tenant: "org-b2".into(),
                mode: RotationHandoffsMode::Apply,
                old_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
                replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
                handoffs: vec![VolumeHandoffCmd {
                    volume_id: vol.clone(),
                    update: w::KeyEpochUpdate {
                        origin_lineage_id: lin,
                        new_key_epoch: 3,
                        wraps: vec![alice_new.wrap_for(&alice_new, lin, 3, &dek3)],
                        sealed_keyring: seal_kr(&[(1, &dek1), (2, &dek2), (3, &dek3)], 3, &dek3),
                    },
                    raw_tenant: Some("org-b2".into()),
                }],
                handoff_granter_dsa_pks_b64: vec![alice_new.dsa_pk_b64.clone()],
            },
        ),
        Err(Errno::EACCES)
    );
    assert_eq!(
        load_encryption_meta(&db, &vol).unwrap().unwrap().key_epoch,
        2
    );
}

#[test]
fn wer4_handoff_completeness_sole_writer_retains_wrap_with_ro_viewer() {
    let mut db = init_test_db("org-hc");
    let alice_old = TestIdentity::generate();
    let alice_new = TestIdentity::generate();
    let bob_ro = TestIdentity::generate();
    let carol_rw = TestIdentity::generate();
    let g = alice_old.grant("org-hc", "tok", true);
    let seed_vol = |db: &mut Db, name: &str, recipients: &[&TestIdentity]| -> VolumeId {
        let v = VolumeId(name.into());
        let lin = generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
        let (root, _, nodes) = make_encrypted_tree(&v, &ctx, name.as_bytes(), None, false);
        run_rpc(
            db,
            &g,
            &v,
            Op::CreateVolume {
                head: empty_head(&v, root, 1),
                nodes,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 1,
                    wraps: vec![alice_old.wrap_for(&alice_old, lin, 1, &dek)],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap();
        for r in recipients {
            if r.kem_kid_hex != alice_old.kem_kid_hex {
                approve_test_wrap(db, &alice_old, &v, &alice_old.wrap_for(r, lin, 1, &dek));
            }
        }
        v
    };
    // `v-sole-writer`: Alice + read-only Bob (Carol is a writer in IAM, NOT wrapped here!).
    let v_sole = seed_vol(&mut db, "v-sole-writer", &[&alice_old, &bob_ro]);
    // `v-cowriter`: Alice + read-only Bob + co-writer Carol (wrapped!).
    let v_co = seed_vol(&mut db, "v-cowriter", &[&alice_old, &bob_ro, &carol_rw]);
    // `sr_alice_ro`: sysroot where Alice is read-only viewer + Bob holds active wrap.
    let v_ro = seed_vol(&mut db, "sr_alice_ro", &[&alice_old, &bob_ro]);

    let mut per_vol = std::collections::BTreeMap::new();
    per_vol.insert(
        v_ro.0.clone(),
        VolumeWriterPolicy {
            caller_can_write: false,
            writer_recipient_kids: vec![carol_rw.kem_kid_hex.clone()],
        },
    );
    let policy = RotationWriterPolicy {
        default_policy: VolumeWriterPolicy {
            caller_can_write: true,
            writer_recipient_kids: vec![
                alice_new.kem_kid_hex.clone(),
                carol_rw.kem_kid_hex.clone(),
            ],
        },
        default_applies_to_sysroots: false,
        per_volume: per_vol,
    };
    apply_revoke_member_keys_cmd(
        &mut db,
        &RevokeMemberKeysCmd {
            tenant: "org-hc".into(),
            volume_id: None,
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![alice_old.kem_kid_hex.clone()],
            reason: RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(alice_new.kem_kid_hex.clone()),
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: Some(policy),
            defer_tenant_sweep: false,
        },
    )
    .unwrap();

    // `v-sole-writer`: retained `pending_rotation_handoff = 1` despite read-only Bob's wrap!
    assert!(!is_kid_revoked(&db, &v_sole, &alice_old.kem_kid_hex));
    assert!(is_kid_pending_rotation(
        &db,
        &v_sole,
        &alice_old.kem_kid_hex
    ));
    assert_eq!(
        number(
            &db,
            "SELECT pending_rotation_handoff n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&v_sole.0), text(&alice_old.kem_kid_hex)],
        ),
        Some(1)
    );
    assert!(
        load_encryption_meta(&db, &v_sole)
            .unwrap()
            .unwrap()
            .rekey_required
    );

    // `v-cowriter`: active co-writer Carol holds a wrap -> `alice_old` revoked immediately!
    assert!(is_kid_revoked(&db, &v_co, &alice_old.kem_kid_hex));
    assert!(!is_kid_pending_rotation(&db, &v_co, &alice_old.kem_kid_hex));

    // `sr_alice_ro`: Alice is read-only and Bob still holds a wrap -> `alice_old` revoked!
    assert!(is_kid_revoked(&db, &v_ro, &alice_old.kem_kid_hex));
    assert!(!is_kid_pending_rotation(&db, &v_ro, &alice_old.kem_kid_hex));
}

#[test]
fn wer4_staged_handoff_pop_binding_and_chunked_sweep() {
    let mut db = init_test_db("u49");
    let old_id = TestIdentity::generate();
    let new_id = TestIdentity::generate();
    let g = old_id.grant("u49", "tok", true);
    let mk_vol = |db: &mut Db, name: &str| {
        let v = VolumeId(name.into());
        let lin = generate_lineage_id().unwrap();
        let dek1 = cowtree::VolumeDek::generate().unwrap();
        let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek1.clone()).unwrap();
        let (root, _, nodes) = make_encrypted_tree(&v, &ctx, name.as_bytes(), None, false);
        run_rpc(
            db,
            &g,
            &v,
            Op::CreateVolume {
                head: empty_head(&v, root, 1),
                nodes,
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 1,
                    wraps: vec![old_id.wrap_for(&old_id, lin, 1, &dek1)],
                    sealed_keyring: vec![],
                }),
            },
        )
        .unwrap();
        let dek2 = cowtree::VolumeDek::generate().unwrap();
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, 1, dek1.clone()).unwrap();
        kr.insert(lin, 2, dek2.clone()).unwrap();
        let sealed = kr.seal_keyring(lin, 2, &dek2).unwrap();
        let upd = w::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 2,
            wraps: vec![old_id.wrap_for(&new_id, lin, 2, &dek2)],
            sealed_keyring: sealed,
        };
        (v, lin, dek2, upd)
    };
    let (v_good, _, _, upd_good) = mk_vol(&mut db, "v-good");
    let (v_tamp, lin_t, dek_t2, upd_tamp) = mk_vol(&mut db, "v-tamp");
    let (v_unlist, _, _, upd_unlist) = mk_vol(&mut db, "v-unlist");
    let (v_miss, _, _, upd_miss) = mk_vol(&mut db, "v-miss");

    let st = apply_rotation_handoffs_cmd_with_iam(
        &mut db,
        &RotationHandoffsCmd {
            tenant: "u49".into(),
            mode: RotationHandoffsMode::Stage,
            old_recipient_kids: vec![old_id.kem_kid_hex.clone()],
            replacement_recipient_kid: None,
            handoffs: vec![
                VolumeHandoffCmd {
                    volume_id: v_good.clone(),
                    update: upd_good,
                    raw_tenant: Some("u49".into()),
                },
                VolumeHandoffCmd {
                    volume_id: v_tamp.clone(),
                    update: upd_tamp,
                    raw_tenant: Some("u49".into()),
                },
                VolumeHandoffCmd {
                    volume_id: v_unlist.clone(),
                    update: upd_unlist,
                    raw_tenant: Some("u49".into()),
                },
            ],
            handoff_granter_dsa_pks_b64: vec![old_id.dsa_pk_b64.clone()],
        },
        Some(&iam_map_for(&[
            (&v_good, &[&old_id]),
            (&v_tamp, &[&old_id]),
            (&v_unlist, &[&old_id]),
        ])),
    )
    .unwrap();
    assert_eq!(st.staged, 3);
    let dig_good = st.staged_items[0].clone();
    let dig_tamp = st.staged_items[1].clone();
    let dig_miss = auth::StagedHandoffDigest {
        tenant: Some("u49".into()),
        volume_id: v_miss.0.clone(),
        handoff_sha384_hex: auth::rotate_identity_handoff_item_sha384_hex(
            &auth::RotateHandoffDigestItem {
                tenant: Some("u49"),
                volume_id: &v_miss.0,
                update: &upd_miss,
            },
        )
        .unwrap(),
    };

    // Simulate compromised storage replacing `v-tamp`'s staged keyring with a DIFFERENT
    // validly signed update (dropping historical epoch-1 DEK!).
    let mut bad_kr = cowtree::LineageKeyring::new();
    bad_kr.insert(lin_t, 2, dek_t2.clone()).unwrap();
    let replaced_upd = w::KeyEpochUpdate {
        origin_lineage_id: lin_t,
        new_key_epoch: 2,
        wraps: vec![old_id.wrap_for(&new_id, lin_t, 2, &dek_t2)],
        sealed_keyring: bad_kr.seal_keyring(lin_t, 2, &dek_t2).unwrap(),
    };
    db.run(
        "UPDATE volume_staged_rotation_handoffs SET update_json = ? WHERE volume_id = ?",
        vec![text(&json(&replaced_upd).unwrap()), text(&v_tamp.0)],
    );

    // Chunk 1 (`defer_tenant_sweep = true`): applies `v-good` ONLY, preserving sibling rows!
    let chunk1 = RevokeMemberKeysCmd {
        tenant: "u49".into(),
        volume_id: None,
        exclude_volume_ids: Vec::new(),
        exclude_sysroot_prefix: false,
        revoked_recipient_kids: vec![old_id.kem_kid_hex.clone()],
        reason: RevocationReason::IdentityRotation,
        replacement_recipient_kid: Some(new_id.kem_kid_hex.clone()),
        handoffs: Vec::new(),
        handoff_granter_dsa_pks_b64: vec![new_id.dsa_pk_b64.clone()],
        expected_staged_handoffs: vec![dig_good],
        sole_writer_volume_ids: Vec::new(),
        writer_policy: None,
        defer_tenant_sweep: true,
    };
    let u49_new_iam = iam_map_for(&[
        (&v_good, &[&new_id]),
        (&v_tamp, &[&new_id]),
        (&v_unlist, &[&new_id]),
        (&v_miss, &[&new_id]),
    ]);
    let o1 = apply_revoke_member_keys_cmd_with_iam(&mut db, &chunk1, Some(&u49_new_iam)).unwrap();
    assert!(o1.skipped_handoffs.is_empty());
    assert_eq!(
        load_encryption_meta(&db, &v_good)
            .unwrap()
            .unwrap()
            .key_epoch,
        2
    );
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM volume_staged_rotation_handoffs",
            vec![]
        ),
        Some(2),
        "leading chunk must preserve sibling chunks' staged rows"
    );

    // Idempotent replay of Chunk 1 after `v-good`'s staged row was deleted reports 0 skips!
    let o1_replay =
        apply_revoke_member_keys_cmd_with_iam(&mut db, &chunk1, Some(&u49_new_iam)).unwrap();
    assert!(o1_replay.skipped_handoffs.is_empty());

    // Chunk 2 (`defer_tenant_sweep = false`): checks `v-tamp` (replaced -> EACCES) and
    // `v-miss` (missing -> ENOENT), discards unlisted `v-unlist`, and runs final sweep!
    let o2 = apply_revoke_member_keys_cmd_with_iam(
        &mut db,
        &RevokeMemberKeysCmd {
            tenant: "u49".into(),
            volume_id: None,
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: vec![old_id.kem_kid_hex.clone()],
            reason: RevocationReason::IdentityRotation,
            replacement_recipient_kid: Some(new_id.kem_kid_hex.clone()),
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: vec![new_id.dsa_pk_b64.clone()],
            expected_staged_handoffs: vec![dig_tamp, dig_miss],
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        },
        Some(&u49_new_iam),
    )
    .unwrap();
    assert_eq!(
        o2.skipped_handoffs,
        vec![
            SkippedRotationHandoff {
                volume_id: v_tamp.0.clone(),
                errno: "EACCES".into(),
            },
            SkippedRotationHandoff {
                volume_id: v_miss.0.clone(),
                errno: "ENOENT".into(),
            },
        ]
    );
    // `v-good` stays epoch 2 with `rekey_required == false` (not re-fenced by final sweep!).
    let m_good = load_encryption_meta(&db, &v_good).unwrap().unwrap();
    assert_eq!(m_good.key_epoch, 2);
    assert!(!m_good.rekey_required);
    // `v-tamp`, `v-miss`, and `v-unlist` all stayed at epoch 1 with safe pending handoff wraps!
    for v in [&v_tamp, &v_miss, &v_unlist] {
        assert_eq!(load_encryption_meta(&db, v).unwrap().unwrap().key_epoch, 1);
        assert!(is_kid_pending_rotation(&db, v, &old_id.kem_kid_hex));
        assert!(!is_kid_revoked(&db, v, &old_id.kem_kid_hex));
    }
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM volume_staged_rotation_handoffs",
            vec![]
        ),
        Some(0)
    );
}

#[test]
fn wer4_h7_owner_volume_sticky_shared_sentinel_survives_parent_expiry_and_remigration() {
    let mut db = init_test_db("u50");
    let alice = TestIdentity::generate();
    let g = alice.grant("u50", "tok", true);
    let parent = VolumeId("vol-parent".into());
    let fork = VolumeId("vol-fork".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
    let built =
        cowtree::encode_encrypted_pack(&ctx, &[b"shared-entry-0", b"parent-only-1"]).unwrap();
    let e0 = &built.entries[0];
    let e1 = &built.entries[1];
    let p_size = built.bytes.len() as u64;
    let payload_end = (e1.offset + e1.len) as u64;

    // Seed `vol-parent` referencing both e0 and e1 inside one pack owned exclusively by parent.
    let ts = auth::now();
    let (root_p, _, nodes_p) = make_encrypted_tree(&parent, &ctx, b"p-root", None, false);
    run_rpc(
        &mut db,
        &g,
        &parent,
        Op::CreateVolume {
            head: empty_head(&parent, root_p, 1),
            nodes: nodes_p,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    db.run(
        "INSERT INTO packs(pack_id, size, entry_count, status, created_at, owner_volume) \
         VALUES(?, ?, 2, 'sealed', ?, ?)",
        vec![
            text(&built.pack_id.0),
            int(p_size),
            int(ts),
            text(&parent.0),
        ],
    );
    for e in [e0, e1] {
        db.run(
            "INSERT INTO pack_entries VALUES(?, ?, ?, ?)",
            vec![
                text(&built.pack_id.0),
                int(e.offset),
                int(e.offset + e.len),
                text(&hex(&e.digest)),
            ],
        );
        let loc = BlockLoc {
            pack_id: built.pack_id.clone(),
            offset: e.offset,
            len: e.len,
            raw_len: e.raw_len,
            flags: e.flags,
        };
        db.run(
            "INSERT INTO blocks VALUES(?, ?, ?)",
            vec![
                text(&hex(&e.digest)),
                text(&built.pack_id.0),
                text(&json(&loc).unwrap()),
            ],
        );
        db.run(
            "INSERT INTO volume_blocks VALUES(?, ?, 1)",
            vec![text(&parent.0), text(&hex(&e.digest))],
        );
    }
    // Attach root->pack edge via `node_blocks` so `mark` finds `built.pack_id` during fork.
    db.run(
        "INSERT OR IGNORE INTO node_blocks VALUES(?, ?)",
        vec![text(&hex(&root_p)), text(&hex(&e0.digest))],
    );
    db.run(
        "INSERT OR REPLACE INTO indexed_volumes VALUES(?)",
        vec![text(&parent.0)],
    );

    // Fork `vol-parent` -> `vol-fork` (which only retains reference to `e0`, NOT `e1`).
    let mut g_fork = g.clone();
    g_fork.fork_destination = Some(fork.0.clone());
    run_rpc(
        &mut db,
        &g_fork,
        &parent,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent.clone(),
                source_snapshot: None,
                source_root: root_p,
                new_volume: fork.clone(),
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    db.run(
        "DELETE FROM volume_blocks WHERE volume = ? AND digest = ?",
        vec![text(&fork.0), text(&hex(&e1.digest))],
    );
    db.run(
        "INSERT OR REPLACE INTO volume_blocks VALUES(?, ?, 1)",
        vec![text(&fork.0), text(&hex(&e0.digest))],
    );
    db.run(
        "INSERT OR REPLACE INTO indexed_volumes VALUES(?)",
        vec![text(&fork.0)],
    );
    assert_eq!(
        string(
            &db,
            "SELECT owner_volume v FROM packs WHERE pack_id = ? AND owner_volume IS NOT NULL",
            vec![text(&built.pack_id.0)],
        )
        .as_deref(),
        Some(""),
        "fork must stamp sticky shared sentinel '' (never NULL)"
    );

    // Parent's references expire (`clear_volume_keep_revoked`), leaving only `vol-fork` holding `e0`.
    clear_volume_keep_revoked(&mut db, &parent);
    // Re-running `migrate_wave_e_columns` MUST NOT promote `vol-fork` to exclusive owner!
    migrate_wave_e_columns(&mut db);
    assert_eq!(
        string(
            &db,
            "SELECT owner_volume v FROM packs WHERE pack_id = ? AND owner_volume IS NOT NULL",
            vec![text(&built.pack_id.0)],
        )
        .as_deref(),
        Some("")
    );
    assert!(!is_exclusive_pack_owner(
        &db,
        &built.pack_id.0,
        &fork,
        auth::now()
    ));

    let mut g_scoped = g.clone();
    g_scoped.scope.volume_ids = vec![fork.0.clone()];
    let stat_fork = |db: &mut Db, range: &str| {
        dispatch(
            db,
            Command {
                grant: g_scoped.clone(),
                volume: fork.clone(),
                action: Action::Stat {
                    pack_id: built.pack_id.clone(),
                    read: true,
                    range: Some(range.into()),
                },
            },
            64 * 1024 * 1024,
            0,
        )
    };
    // Authorized shared entry `e0` stays readable; source-only `e1` and trailer fail with EACCES!
    assert!(
        stat_fork(
            &mut db,
            &format!("bytes={}-{}", e0.offset, e0.offset + e0.len - 1)
        )
        .is_ok()
    );
    assert_eq!(
        stat_fork(
            &mut db,
            &format!("bytes={}-{}", e1.offset, e1.offset + e1.len - 1)
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert_eq!(
        stat_fork(&mut db, &format!("bytes={payload_end}-{}", p_size - 1)).unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
}

#[test]
fn wer4_adopt_receive_initial_epoch_idempotent_after_aborted_receive() {
    let mut db = init_test_db("u51");
    let alice = TestIdentity::generate();
    let g = alice.grant("u51", "tok", true);
    let vol = VolumeId("vol-aborted-recv".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(lin, 2, dek.clone()).unwrap();
    let upd = w::KeyEpochUpdate {
        origin_lineage_id: lin,
        new_key_epoch: 2,
        wraps: vec![alice.wrap_for(&alice, lin, 2, &dek)],
        sealed_keyring: kr.seal_keyring(lin, 2, &dek).unwrap(),
    };

    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(upd.clone()),
        },
    )
    .unwrap();
    let _ = run_rpc(&mut db, &g, &vol, Op::BeginReceive {}).unwrap();
    // Record an aborted Receive receipt (no head published!).
    save_status_with_rekey(
        &mut db,
        &vol,
        &[0x11u8; 16],
        &CasDigest([0x22u8; 48]),
        &w::Status::Aborted {
            errno: Errno::ESTALE,
        },
        false,
    )
    .unwrap();

    // Identical retry MUST succeed idempotently despite the aborted receipt!
    let Reply::EncryptionMeta(m_retry) = run_rpc_iam(
        &mut db,
        &g,
        &vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(upd.clone()),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert_eq!(m_retry.key_epoch, 2);

    // Conflicting manifest MUST still fail closed with EEXIST!
    let dek_other = cowtree::VolumeDek::generate().unwrap();
    let mut kr_other = cowtree::LineageKeyring::new();
    kr_other.insert(lin, 2, dek_other.clone()).unwrap();
    let upd_conflict = w::KeyEpochUpdate {
        origin_lineage_id: lin,
        new_key_epoch: 2,
        wraps: vec![alice.wrap_for(&alice, lin, 2, &dek_other)],
        sealed_keyring: kr_other.seal_keyring(lin, 2, &dek_other).unwrap(),
    };
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &g,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(upd_conflict),
            },
            std::slice::from_ref(&alice.kem_kid_hex),
        )
        .unwrap_err(),
        VolErr::new(Errno::EEXIST)
    );

    // Once a committed receipt exists, even identical retry returns EEXIST!
    save_status(
        &mut db,
        &vol,
        &[0x33u8; 16],
        &CasDigest([0x44u8; 48]),
        &w::Status::Committed(w::Receipt {
            op_id: [0x33u8; 16],
            payload_hash: CasDigest([0x44u8; 48]),
            head: empty_head(&vol, CasDigest([0x55u8; 48]), 1),
        }),
    )
    .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &g,
            &vol,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(upd),
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EEXIST)
    );
}

#[test]
fn wer4_h5_seal_with_lineage_rejects_mismatched_lineage_and_epoch() {
    let mut db = init_test_db("u52");
    let alice = TestIdentity::generate();
    let g = alice.grant("u52", "tok", true);
    let vol = VolumeId("vol-lin".into());
    let lin_a = generate_lineage_id().unwrap();
    let lin_b = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx_a = cowtree::PackEncryptionCtx::new(lin_a, 1, dek.clone()).unwrap();
    let (r_init, _, n_init) = make_encrypted_tree(&vol, &ctx_a, b"init", None, false);
    run_rpc(
        &mut db,
        &g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, r_init, 1),
            nodes: n_init,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_a,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_a, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
    )
    .unwrap();
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&att);
    let built = cowtree::encode_encrypted_pack(&ctx_a, &[b"payload"]).unwrap();
    let br = begin(
        &mut db,
        &g,
        &vol,
        lease,
        &built.pack_id,
        built.bytes.len() as u32,
        64 * 1024 * 1024,
    )
    .unwrap();
    // Mismatched lineage -> EINVAL!
    assert_eq!(
        seal_with_lineage(
            &mut db,
            &g,
            &vol,
            lease,
            &built.pack_id,
            &br.id,
            1,
            Some(lin_b),
            ("etag".into(), built.entries.clone()),
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Zero lineage -> EINVAL!
    assert_eq!(
        seal_with_lineage(
            &mut db,
            &g,
            &vol,
            lease,
            &built.pack_id,
            &br.id,
            1,
            Some(LineageId::ZERO),
            ("etag".into(), built.entries.clone()),
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Missing lineage (`None`) on encrypted pack seal -> EINVAL (never fall back to meta)!
    assert_eq!(
        seal_with_lineage(
            &mut db,
            &g,
            &vol,
            lease,
            &built.pack_id,
            &br.id,
            1,
            None,
            ("etag".into(), built.entries.clone()),
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
    // Matching lineage succeeds and records `lin_a`.
    seal_with_lineage(
        &mut db,
        &g,
        &vol,
        lease,
        &built.pack_id,
        &br.id,
        1,
        Some(lin_a),
        ("etag".into(), built.entries.clone()),
    )
    .unwrap();
    assert_eq!(
        load_pack_epoch_and_lineage(&db, &built.pack_id.0).unwrap(),
        Some((1, Some(lin_a)))
    );
    // Advance volume to epoch 2, then attempt re-sealing the same epoch-1 pack_id as epoch 2 -> EINVAL!
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let mut kr2 = cowtree::LineageKeyring::new();
    kr2.insert(lin_a, 1, dek).unwrap();
    kr2.insert(lin_a, 2, dek2.clone()).unwrap();
    run_rpc_iam(
        &mut db,
        &g,
        &vol,
        Op::RotateKeyEpoch {
            lease,
            update: w::KeyEpochUpdate {
                origin_lineage_id: lin_a,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&alice, lin_a, 2, &dek2)],
                sealed_keyring: kr2.seal_keyring(lin_a, 2, &dek2).unwrap(),
            },
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    assert_eq!(
        seal_with_lineage(
            &mut db,
            &g,
            &vol,
            lease,
            &built.pack_id,
            &br.id,
            2,
            Some(lin_a),
            ("etag".into(), built.entries),
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );
}

#[test]
fn phase2_approved_only_rotation_rejects_unapproved_iam_member_and_avoids_spurious_fence() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let alice_new = TestIdentity::generate();
    let vol = VolumeId("vol-approved-rot".into());
    let lin = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(lin, 1, dek1.clone()).unwrap();
    let (root1, _, nodes1) = make_encrypted_tree(&vol, &ctx1, b"secret-v1", None, false);
    let mut kr1 = cowtree::LineageKeyring::new();
    kr1.insert(lin, 1, dek1.clone()).unwrap();
    let sealed_kr1 = kr1.seal_keyring(lin, 1, &dek1).unwrap();

    let alice_g = alice.grant("org-acme", "tok-a", true);
    let iam_all = vec![
        alice.kem_kid_hex.clone(),
        bob.kem_kid_hex.clone(),
        carol.kem_kid_hex.clone(),
    ];
    // Genesis rejects wrapping to another member (even IAM-allowed Carol)!
    assert_eq!(
        rpc_with_fork_policy(
            &mut db,
            &alice_g,
            &vol,
            Op::CreateVolume {
                head: empty_head(&vol, root1, 1),
                nodes: nodes1.clone(),
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 1,
                    wraps: vec![
                        alice.wrap_for(&alice, lin, 1, &dek1),
                        alice.wrap_for(&carol, lin, 1, &dek1),
                    ],
                    sealed_keyring: sealed_kr1.clone(),
                }),
            },
            false,
            None,
            Some(&iam_all),
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // Genesis with caller-only (Alice) succeeds.
    rpc_with_fork_policy(
        &mut db,
        &alice_g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, root1, 1),
            nodes: nodes1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek1)],
                sealed_keyring: sealed_kr1,
            }),
        },
        false,
        None,
        Some(&iam_all),
    )
    .unwrap();

    // Approve Bob via `Action::InstallApprovedWrap` (Carol remains an unapproved active org member!).
    let bob_stored = alice.wrap_for(&bob, lin, 1, &dek1);
    let bob_dw: pqc_auth::DekWrapV2 = serde_json::from_str(&bob_stored.wrap_json).unwrap();
    dispatch(
        &mut db,
        Command {
            grant: alice_g.clone(),
            volume: vol.clone(),
            action: Action::InstallApprovedWrap {
                wrap: bob_dw,
                request_id: None,
                attempt_seq: 0,
            },
        },
        1024 * 1024,
        60,
    )
    .unwrap();

    let holders: ActiveWrapHoldersReply = serde_json::from_value(
        dispatch(
            &mut db,
            Command {
                grant: alice_g.clone(),
                volume: vol.clone(),
                action: Action::ActiveWrapHolders,
            },
            1024 * 1024,
            60,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(holders.wrap_count, 2);
    assert!(holders.active_kids.contains(&alice.kem_kid_hex));
    assert!(holders.active_kids.contains(&bob.kem_kid_hex));
    assert!(!holders.active_kids.contains(&carol.kem_kid_hex));

    // Revoking an unapproved member (dave, never held a wrap) does NOT set `rekey_required`!
    let dave = TestIdentity::generate();
    let after_dave =
        apply_revoke_on_volume(&mut db, &vol, std::slice::from_ref(&dave.kem_kid_hex)).unwrap();
    assert!(!after_dave.rekey_required);
    assert_eq!(after_dave.min_write_epoch, 1);
    assert!(is_kid_revoked(&db, &vol, &dave.kem_kid_hex));

    // Revoking Bob (active wrap holder) DOES set `rekey_required = true` and bumps `min_write_epoch`!
    let after_bob =
        apply_revoke_on_volume(&mut db, &vol, std::slice::from_ref(&bob.kem_kid_hex)).unwrap();
    assert!(after_bob.rekey_required);
    assert_eq!(after_bob.min_write_epoch, 2);
    let iam_after_bob = vec![alice.kem_kid_hex.clone(), carol.kem_kid_hex.clone()];

    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &alice_g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let lease = w::Fence::from(&att);
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let mut kr2 = kr1;
    kr2.insert(lin, 2, dek2.clone()).unwrap();
    let sealed_kr2 = kr2.seal_keyring(lin, 2, &dek2).unwrap();

    // Identity rotation handoff attempting to smuggle unapproved Carol is REJECTED (`EACCES`)!
    let bad_handoff = VolumeHandoffCmd {
        volume_id: vol.clone(),
        update: w::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 2,
            wraps: vec![
                alice.wrap_for(&alice_new, lin, 2, &dek2),
                alice.wrap_for(&carol, lin, 2, &dek2),
            ],
            sealed_keyring: sealed_kr2.clone(),
        },
        raw_tenant: None,
    };
    assert_eq!(
        validate_rotation_handoff_for_volume(
            &db,
            &bad_handoff,
            std::slice::from_ref(&alice.kem_kid_hex),
            Some(&alice_new.kem_kid_hex),
            std::slice::from_ref(&alice.dsa_pk_b64),
            Some(&[alice_new.kem_kid_hex.clone(), carol.kem_kid_hex.clone()]),
        )
        .err(),
        Some(Errno::EACCES)
    );

    // Rotating to epoch 2 WITH a wrap addressed to IAM-allowed unapproved Carol is REJECTED (`EACCES`)!
    assert_eq!(
        rpc_with_fork_policy(
            &mut db,
            &alice_g,
            &vol,
            Op::RotateKeyEpoch {
                lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 2,
                    wraps: vec![
                        alice.wrap_for(&alice, lin, 2, &dek2),
                        alice.wrap_for(&carol, lin, 2, &dek2),
                    ],
                    sealed_keyring: sealed_kr2.clone(),
                },
            },
            false,
            None,
            Some(&iam_after_bob),
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // Rotating to epoch 2 with Alice-only SUCCEEDS and clears `rekey_required`!
    let Reply::EncryptionMeta(rot) = rpc_with_fork_policy(
        &mut db,
        &alice_g,
        &vol,
        Op::RotateKeyEpoch {
            lease,
            update: w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&alice, lin, 2, &dek2)],
                sealed_keyring: sealed_kr2,
            },
        },
        false,
        None,
        Some(&iam_after_bob),
    )
    .unwrap() else {
        panic!("expected EncryptionMeta");
    };
    assert_eq!(rot.key_epoch, 2);
    assert!(!rot.rekey_required);
}

#[test]
fn phase2_catalog_fork_supports_optional_source_snapshot_with_fresh_lineage_and_rekey() {
    let mut db = init_test_db("org-acme");
    let alice = TestIdentity::generate();
    let alice_g = alice.grant("org-acme", "tok-a", true);
    let src = VolumeId("vol-snap-src".into());
    let dst = VolumeId("vol-snap-dst".into());
    let lin = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(lin, 1, dek1.clone()).unwrap();
    let (root1, _, nodes1) = make_encrypted_tree(&src, &ctx1, b"snapshot-one-bytes", None, false);
    let mut kr1 = cowtree::LineageKeyring::new();
    kr1.insert(lin, 1, dek1.clone()).unwrap();
    let sealed_kr1 = kr1.seal_keyring(lin, 1, &dek1).unwrap();

    let src_gen = "1".repeat(32);
    let dst_gen = "2".repeat(32);
    db.run(
        "INSERT INTO volume_generations VALUES(?, ?, 0)",
        vec![text(&src.0), text(&src_gen)],
    );
    let mut g_src = alice_g.clone();
    g_src.volume_generation = Some(src_gen.clone());
    let Reply::Head(_h1) = run_rpc(
        &mut db,
        &g_src,
        &src,
        Op::CreateVolume {
            head: empty_head(&src, root1, 1),
            nodes: nodes1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek1)],
                sealed_keyring: sealed_kr1,
            }),
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    let Reply::Attached { head: att, .. } = run_rpc(
        &mut db,
        &g_src,
        &src,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    run_rpc(
        &mut db,
        &g_src,
        &src,
        Op::CreateSnapshot {
            name: "snap-1".into(),
            head: att.clone(),
        },
    )
    .unwrap();

    // Advance HEAD to a different root2 so we prove snapshot fork clones root1, NOT HEAD root2!
    let (root2, _, nodes2) = make_encrypted_tree(&src, &ctx1, b"newer-head-two", None, false);
    assert_ne!(root1, root2);
    run_rpc(
        &mut db,
        &g_src,
        &src,
        Op::Commit {
            request: w::CommitRequest {
                op_id: [0x55; 16],
                volume: src.clone(),
                expected_incarnation: att.incarnation,
                expected_fence: att.fence,
                expected_epoch: att.epoch,
                new_root: root2,
                put_nodes: nodes2,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
        },
    )
    .unwrap();

    // Missing snapshot -> ENOENT.
    assert_eq!(
        apply_catalog_fork_with_snapshot(
            &mut db,
            CatalogFork {
                tenant: "org-acme".into(),
                source: src.clone(),
                source_generation: src_gen.clone(),
                commit: None,
            },
            Some("does-not-exist"),
        )
        .unwrap_err(),
        Errno::ENOENT
    );

    // Observe via wire JSON with `source_snapshot: "snap-1"`.
    let obs_wire: CatalogForkRequest = serde_json::from_value(serde_json::json!({
        "tenant": "org-acme",
        "source": src.0,
        "source_generation": src_gen,
        "commit": null,
        "source_snapshot": "snap-1",
    }))
    .unwrap();
    assert_eq!(obs_wire.source_snapshot.as_deref(), Some("snap-1"));
    let observed = apply_catalog_fork_with_snapshot(
        &mut db,
        obs_wire.fork,
        obs_wire.source_snapshot.as_deref(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(observed.root, root1);
    assert_eq!(observed.epoch, att.epoch);

    // Commit fork of `snap-1` (even while source HEAD has an active writer lease and newer root2!).
    let committed = apply_catalog_fork_with_snapshot(
        &mut db,
        CatalogFork {
            tenant: "org-acme".into(),
            source: src.clone(),
            source_generation: src_gen,
            commit: Some(ForkReservation {
                op: "op-snap-fork-1".into(),
                target: dst.clone(),
                target_generation: dst_gen,
                source_head: Some(observed.clone()),
            }),
        },
        Some("snap-1"),
    )
    .unwrap();
    assert_eq!(committed, Some(observed));

    let dst_head = head(&db, &dst).unwrap();
    assert_eq!(dst_head.root, root1);
    assert_eq!(dst_head.parent_volume, Some(src));
    let dst_meta = dst_head.encryption.unwrap();
    assert_ne!(dst_meta.origin_lineage_id, lin);
    assert_eq!(dst_meta.ancestor_lineages, vec![lin]);
    assert!(dst_meta.rekey_required);
    assert_eq!(dst_meta.min_write_epoch, 2);
}

#[test]
fn phase2_rotation_blocks_unapproved_caller_none_iam_strict_subset_last_holder_reseed_and_historical_handoff()
 {
    let mut db = init_test_db("org-sec");
    let alice = TestIdentity::generate();
    let alice_new = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let carol_new = TestIdentity::generate();
    let eve_hist = TestIdentity::generate();
    let alice_g = alice.grant("org-sec", "tok-a", true);
    let carol_g = carol.grant("org-sec", "tok-c", true);
    let vol = VolumeId("vol-sec-hardening".into());
    let lin = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(lin, 1, dek1.clone()).unwrap();
    let (root1, _, nodes1) = make_encrypted_tree(&vol, &ctx1, b"secret-bytes", None, false);
    let mut kr1 = cowtree::LineageKeyring::new();
    kr1.insert(lin, 1, dek1.clone()).unwrap();
    let sealed_kr1 = kr1.seal_keyring(lin, 1, &dek1).unwrap();
    let iam_all = vec![
        alice.kem_kid_hex.clone(),
        bob.kem_kid_hex.clone(),
        carol.kem_kid_hex.clone(),
        eve_hist.kem_kid_hex.clone(),
    ];

    // Genesis: Alice only.
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, root1, 1),
            nodes: nodes1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek1)],
                sealed_keyring: sealed_kr1,
            }),
        },
        &iam_all,
    )
    .unwrap();
    // Approve Bob AND Eve at epoch 1 (Carol stays an unapproved IAM writer).
    approve_test_wrap(&mut db, &alice, &vol, &alice.wrap_for(&bob, lin, 1, &dek1));
    approve_test_wrap(
        &mut db,
        &alice,
        &vol,
        &alice.wrap_for(&eve_hist, lin, 1, &dek1),
    );

    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let mut kr2 = kr1;
    kr2.insert(lin, 2, dek2.clone()).unwrap();
    let sealed_kr2 = kr2.seal_keyring(lin, 2, &dek2).unwrap();

    // 1. Unapproved IAM writer Carol (holds exclusive writer lease!) CANNOT run RotateKeyEpoch
    //    even if every submitted wrap targets currently approved holders Alice + Bob + Eve!
    let Reply::Attached { head: c_att, .. } = run_rpc(
        &mut db,
        &carol_g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let c_lease = w::Fence::from(&c_att);
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &carol_g,
            &vol,
            Op::RotateKeyEpoch {
                lease: c_lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 2,
                    wraps: vec![
                        carol.wrap_for(&alice, lin, 2, &dek2),
                        carol.wrap_for(&bob, lin, 2, &dek2),
                        carol.wrap_for(&eve_hist, lin, 2, &dek2),
                    ],
                    sealed_keyring: sealed_kr2.clone(),
                },
            },
            &iam_all,
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    run_rpc(&mut db, &carol_g, &vol, Op::DetachRw { lease: c_lease }).unwrap();

    // 2. Unapproved Carol submitting an inline IdentityRotation handoff (`carol -> carol_new`)
    //    is REJECTED (`EACCES`) because outgoing `carol` never held a wrap on `vol`!
    let rogue_handoff = VolumeHandoffCmd {
        volume_id: vol.clone(),
        update: w::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 2,
            wraps: vec![
                carol.wrap_for(&alice, lin, 2, &dek2),
                carol.wrap_for(&bob, lin, 2, &dek2),
                carol.wrap_for(&eve_hist, lin, 2, &dek2),
                carol.wrap_for(&carol_new, lin, 2, &dek2),
            ],
            sealed_keyring: sealed_kr2.clone(),
        },
        raw_tenant: None,
    };
    assert_eq!(
        validate_rotation_handoff_for_volume(
            &db,
            &rogue_handoff,
            std::slice::from_ref(&carol.kem_kid_hex),
            Some(&carol_new.kem_kid_hex),
            std::slice::from_ref(&carol.dsa_pk_b64),
            Some(&[
                alice.kem_kid_hex.clone(),
                bob.kem_kid_hex.clone(),
                eve_hist.kem_kid_hex.clone(),
                carol_new.kem_kid_hex.clone(),
            ]),
        )
        .err(),
        Some(Errno::EACCES)
    );

    // 3. `iam_allowed_kids: None` fails closed (`EACCES`) on both RotateKeyEpoch and handoff!
    let Reply::Attached { head: a_att, .. } = run_rpc(
        &mut db,
        &alice_g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let a_lease = w::Fence::from(&a_att);
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_g,
            &vol,
            Op::RotateKeyEpoch {
                lease: a_lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 2,
                    wraps: vec![
                        alice.wrap_for(&alice, lin, 2, &dek2),
                        alice.wrap_for(&bob, lin, 2, &dek2),
                        alice.wrap_for(&eve_hist, lin, 2, &dek2),
                    ],
                    sealed_keyring: sealed_kr2.clone(),
                },
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    let alice_handoff_full = VolumeHandoffCmd {
        volume_id: vol.clone(),
        update: w::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 2,
            wraps: vec![
                alice.wrap_for(&alice_new, lin, 2, &dek2),
                alice.wrap_for(&bob, lin, 2, &dek2),
                alice.wrap_for(&eve_hist, lin, 2, &dek2),
            ],
            sealed_keyring: sealed_kr2.clone(),
        },
        raw_tenant: None,
    };
    assert_eq!(
        validate_rotation_handoff_for_volume(
            &db,
            &alice_handoff_full,
            std::slice::from_ref(&alice.kem_kid_hex),
            Some(&alice_new.kem_kid_hex),
            std::slice::from_ref(&alice.dsa_pk_b64),
            None,
        )
        .err(),
        Some(Errno::EACCES)
    );

    // 4. Strict-subset check: omitting IAM-allowed approved holder Bob fails `ESTALE` on both
    //    `RotateKeyEpoch` and `validate_rotation_handoff_for_volume`.
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &vol,
            Op::RotateKeyEpoch {
                lease: a_lease,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 2,
                    wraps: vec![
                        alice.wrap_for(&alice, lin, 2, &dek2),
                        alice.wrap_for(&eve_hist, lin, 2, &dek2),
                    ],
                    sealed_keyring: sealed_kr2.clone(),
                },
            },
            &iam_all,
        )
        .unwrap_err(),
        VolErr::new(Errno::ESTALE)
    );
    let alice_handoff_subset = VolumeHandoffCmd {
        volume_id: vol.clone(),
        update: w::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 2,
            wraps: vec![alice.wrap_for(&alice_new, lin, 2, &dek2)],
            sealed_keyring: sealed_kr2.clone(),
        },
        raw_tenant: None,
    };
    assert_eq!(
        validate_rotation_handoff_for_volume(
            &db,
            &alice_handoff_subset,
            std::slice::from_ref(&alice.kem_kid_hex),
            Some(&alice_new.kem_kid_hex),
            std::slice::from_ref(&alice.dsa_pk_b64),
            Some(&[
                alice_new.kem_kid_hex.clone(),
                bob.kem_kid_hex.clone(),
                eve_hist.kem_kid_hex.clone(),
            ]),
        )
        .err(),
        Some(Errno::ESTALE)
    );

    // Rotate to epoch 2 dropping Eve because Eve left IAM (NOT revoked in volume_revoked_kids,
    // so Eve's historical epoch-1 wrap remains in `volume_dek_wraps`!).
    let iam_no_eve = vec![
        alice.kem_kid_hex.clone(),
        bob.kem_kid_hex.clone(),
        carol.kem_kid_hex.clone(),
    ];
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::RotateKeyEpoch {
            lease: a_lease,
            update: w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 2,
                wraps: vec![
                    alice.wrap_for(&alice, lin, 2, &dek2),
                    alice.wrap_for(&bob, lin, 2, &dek2),
                ],
                sealed_keyring: sealed_kr2,
            },
        },
        &iam_no_eve,
    )
    .unwrap();

    // 5. Handoff inventory (`list_rotation_volumes_db`) on a freshly forked child inherits
    //    strictly epoch 2 (`bob`), NEVER historical-only `eve_hist` from epoch 1!
    let fork_vol = VolumeId("vol-sec-fork".into());
    let mut fork_g = alice_g.clone();
    fork_g.fork_destination = Some(fork_vol.0.clone());
    run_rpc(
        &mut db,
        &fork_g,
        &vol,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: vol.clone(),
                new_volume: fork_vol.clone(),
                source_snapshot: None,
                source_root: root1,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    let inv = list_rotation_volumes_db(&db, &alice.kem_kid_hex).unwrap();
    let fork_info = inv.iter().find(|r| r.volume_id == fork_vol.0).unwrap();
    assert_eq!(
        fork_info.other_active_wrap_kids,
        vec![bob.kem_kid_hex.clone()]
    );
    assert!(
        !fork_info
            .other_active_wrap_kids
            .contains(&eve_hist.kem_kid_hex)
    );

    // 6. Revoking EVERY remaining holder (`wrap_count == 0`) MUST NOT reopen genesis!
    let _ = apply_revoke_on_volume(
        &mut db,
        &vol,
        &[
            alice.kem_kid_hex.clone(),
            bob.kem_kid_hex.clone(),
            eve_hist.kem_kid_hex.clone(),
        ],
    )
    .unwrap();
    let empty_after_rev = active_wrap_holders_db(&db, &vol, None).unwrap();
    assert_eq!(empty_after_rev.wrap_count, 0);
    assert!(empty_after_rev.initialized);
    assert!(!empty_after_rev.is_uninitialized_genesis());
    assert!(empty_after_rev.active_kids.is_empty());

    run_rpc(&mut db, &alice_g, &vol, Op::DetachRw { lease: a_lease }).unwrap();
    let Reply::Attached { head: c_att2, .. } = run_rpc(
        &mut db,
        &carol_g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let c_lease2 = w::Fence::from(&c_att2);
    let dek3 = cowtree::VolumeDek::generate().unwrap();
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &carol_g,
            &vol,
            Op::RotateKeyEpoch {
                lease: c_lease2,
                update: w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 3,
                    wraps: vec![carol.wrap_for(&carol, lin, 3, &dek3)],
                    sealed_keyring: vec![],
                },
            },
            std::slice::from_ref(&carol.kem_kid_hex),
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // Same on an empty (epoch 0) volume whose sole epoch-1 holder was revoked!
    let v_empty = VolumeId("vol-empty-revoked".into());
    let lin_e = generate_lineage_id().unwrap();
    run_rpc_iam(
        &mut db,
        &alice_g,
        &v_empty,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_e,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_e, 1, &dek1)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let _ = apply_revoke_on_volume(&mut db, &v_empty, std::slice::from_ref(&alice.kem_kid_hex))
        .unwrap();
    assert_eq!(wrap_count(&db, &v_empty), 0);
    assert!(volume_ever_initialized_wraps(&db, &v_empty));
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &carol_g,
            &v_empty,
            Op::InitVolumeMode {
                mode: VolumeEncryptionMode::Encrypted,
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin_e,
                    new_key_epoch: 1,
                    wraps: vec![carol.wrap_for(&carol, lin_e, 1, &dek3)],
                    sealed_keyring: vec![],
                }),
            },
            std::slice::from_ref(&carol.kem_kid_hex),
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
}

#[test]
fn phase2_h8_h9_h10_receipts_fork_epoch_pin_and_empty_reformat_guards() {
    let tenant = "org-r3".to_owned();
    let mut db = init_test_db(&tenant);
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let alice_g = alice.grant(&tenant, "u1", true);
    let carol_g = carol.grant(&tenant, "u3", false);

    // --- H8: Durable receipt + fencing against delayed in-flight install ---
    let vol_h8 = VolumeId("vol-h8-receipts".into());
    let lin_h8 = generate_lineage_id().unwrap();
    let dek_h8 = cowtree::VolumeDek::generate().unwrap();
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol_h8,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_h8,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_h8, 1, &dek_h8)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let bob_dw: pqc_auth::DekWrapV2 =
        serde_json::from_str(&alice.wrap_for(&bob, lin_h8, 1, &dek_h8).wrap_json).unwrap();
    let carol_dw: pqc_auth::DekWrapV2 =
        serde_json::from_str(&alice.wrap_for(&carol, lin_h8, 1, &dek_h8).wrap_json).unwrap();

    // Ambiguous recovery when absent fences attempt_seq = 1 before reverting to pending.
    let (fenced_reply, mutated) = check_approved_wrap_receipt_db(
        &mut db,
        &vol_h8,
        "req-delayed",
        Some(&bob.kem_kid_hex),
        true,
        1,
    )
    .unwrap();
    assert!(mutated && !fenced_reply.installed && fenced_reply.fenced);
    assert_eq!(fenced_reply.fenced_attempt_seq, 1);

    // Delayed in-flight attempt 1 is permanently rejected (`409 approval_attempt_fenced`)!
    assert_eq!(
        install_approved_wrap_with_receipt_db(
            &mut db,
            &vol_h8,
            &bob_dw,
            &[alice.caller_key()],
            Some("req-delayed"),
            1,
        ),
        Err(InstallWrapErr::Conflict("approval_attempt_fenced"))
    );
    assert!(
        !active_wrap_holders_db(&db, &vol_h8, None)
            .unwrap()
            .active_kids
            .contains(&bob.kem_kid_hex)
    );

    // Fresh retry with strictly higher attempt_seq = 2 installs wrap + receipt atomically!
    install_approved_wrap_with_receipt_db(
        &mut db,
        &vol_h8,
        &bob_dw,
        &[alice.caller_key()],
        Some("req-delayed"),
        2,
    )
    .unwrap();
    let (installed_reply, mutated2) = check_approved_wrap_receipt_db(
        &mut db,
        &vol_h8,
        "req-delayed",
        Some(&bob.kem_kid_hex),
        true,
        2,
    )
    .unwrap();
    assert!(!mutated2 && installed_reply.installed && !installed_reply.fenced);
    let rcpt = installed_reply.receipt.expect("expected durable receipt");
    assert_eq!(rcpt.request_id, "req-delayed");
    assert_eq!(rcpt.recipient_kid_hex, bob.kem_kid_hex);
    assert_eq!(rcpt.key_epoch, 1);

    // Reusing the same request_id for a different recipient conflicts (409).
    assert_eq!(
        install_approved_wrap_with_receipt_db(
            &mut db,
            &vol_h8,
            &carol_dw,
            &[alice.caller_key()],
            Some("req-delayed"),
            3,
        ),
        Err(InstallWrapErr::Conflict("request_id_conflict"))
    );

    // Even after epoch advances / rekey_required flips, replaying the exact already-installed
    // request_id returns Ok(()) idempotently!
    db.run(
        "UPDATE volume_encryption SET key_epoch = 2, rekey_required = 1 WHERE volume_id = ?",
        vec![text(&vol_h8.0)],
    );
    install_approved_wrap_with_receipt_db(
        &mut db,
        &vol_h8,
        &bob_dw,
        &[alice.caller_key()],
        Some("req-delayed"),
        2,
    )
    .unwrap();

    // --- H9: Fork epoch pin never falls back to ancestor or historical epoch; revocation
    // counts only active current-epoch writers; empty immediate ancestor doesn't fail NULL! ---
    let parent = VolumeId("vol-h9-parent".into());
    let child = VolumeId("vol-h9-child".into());
    let p_lin = generate_lineage_id().unwrap();
    let p_dek1 = cowtree::VolumeDek::generate().unwrap();
    let p_dek2 = cowtree::VolumeDek::generate().unwrap();
    let p_ctx = cowtree::PackEncryptionCtx::new(p_lin, 1, p_dek1.clone()).unwrap();
    let (p_root, _, p_nodes) = make_encrypted_tree(&parent, &p_ctx, b"p1", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &parent,
        Op::CreateVolume {
            head: empty_head(&parent, p_root, 1),
            nodes: p_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: p_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, p_lin, 1, &p_dek1)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    // Add Bob at epoch 1, then rotate to epoch 2 keeping ONLY Bob (Alice becomes historical-only!).
    let bob_p1: pqc_auth::DekWrapV2 =
        serde_json::from_str(&alice.wrap_for(&bob, p_lin, 1, &p_dek1).wrap_json).unwrap();
    install_approved_wrap_db(&mut db, &parent, &bob_p1, &[alice.caller_key()]).unwrap();
    let Reply::Attached { head: att_p, .. } = run_rpc(
        &mut db,
        &alice_g,
        &parent,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let bob_g = bob.grant(&tenant, "u2", false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &parent,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&att_p),
            update: w::KeyEpochUpdate {
                origin_lineage_id: p_lin,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&bob, p_lin, 2, &p_dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&bob.kem_kid_hex),
    )
    .unwrap();

    // IdentityRotation of Bob (sole epoch-2 writer!) while Alice is a historical epoch-1
    // writer in `writer_policy`: MUST retain Bob with `pending_rotation_handoff = 1`!
    let wp = VolumeWriterPolicy {
        caller_can_write: true,
        writer_recipient_kids: vec![alice.kem_kid_hex.clone()],
    };
    let (rev_meta, _) = apply_revoke_on_volume_with_reason(
        &mut db,
        &parent,
        std::slice::from_ref(&bob.kem_kid_hex),
        RevocationReason::IdentityRotation,
        Some(&carol.kem_kid_hex),
        false,
        Some(&wp),
        false,
    )
    .unwrap();
    assert!(rev_meta.rekey_required);
    assert!(
        is_kid_pending_rotation(&db, &parent, &bob.kem_kid_hex),
        "sole current-epoch writer must not be deleted just because a historical writer exists"
    );
    // Clear pending handoff and test fork directly on a fresh volume `parent2`.
    let parent2 = VolumeId("vol-h9-parent2".into());
    let p2_lin = generate_lineage_id().unwrap();
    let p2_ctx = cowtree::PackEncryptionCtx::new(p2_lin, 1, p_dek1.clone()).unwrap();
    let (p2_root, _, p2_nodes) = make_encrypted_tree(&parent2, &p2_ctx, b"p2", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &parent2,
        Op::CreateVolume {
            head: empty_head(&parent2, p2_root, 1),
            nodes: p2_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: p2_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, p2_lin, 1, &p_dek1)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let bob_p2: pqc_auth::DekWrapV2 =
        serde_json::from_str(&alice.wrap_for(&bob, p2_lin, 1, &p_dek1).wrap_json).unwrap();
    install_approved_wrap_db(&mut db, &parent2, &bob_p2, &[alice.caller_key()]).unwrap();
    let Reply::Attached { head: att_p2, .. } = run_rpc(
        &mut db,
        &alice_g,
        &parent2,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    run_rpc_iam(
        &mut db,
        &alice_g,
        &parent2,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&att_p2),
            update: w::KeyEpochUpdate {
                origin_lineage_id: p2_lin,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&bob, p2_lin, 2, &p_dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&bob.kem_kid_hex),
    )
    .unwrap();
    let mut fork_g = bob_g.clone();
    fork_g.fork_destination = Some(child.0.clone());
    let p2_head = head(&db, &parent2).unwrap();
    run_rpc(
        &mut db,
        &fork_g,
        &parent2,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent2.clone(),
                new_volume: child.clone(),
                source_snapshot: None,
                source_root: p2_head.root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    // Child inherits pinned epoch `(p2_lin, 2)` -> revoking Bob MUST leave `active_kids` empty
    // and `resolve_active_wrap_epoch == None`, NEVER promoting historical epoch-1 Alice!
    let _ =
        apply_revoke_on_volume(&mut db, &child, std::slice::from_ref(&bob.kem_kid_hex)).unwrap();
    let child_meta = load_encryption_meta(&db, &child).unwrap().unwrap();
    assert_eq!(resolve_active_wrap_epoch(&db, &child, &child_meta), None);
    let child_holders = active_wrap_holders_db(&db, &child, None).unwrap();
    assert!(child_holders.active_kids.is_empty());
    assert!(child_holders.initialized);

    // Medium #14: Nested fork with empty immediate ancestor and populated grandparent resolves
    // cleanly without NULL decode failure when `active_wrap_lineage` is unset (pre-migration).
    let nested = VolumeId("vol-h9-nested".into());
    let gp_lin = generate_lineage_id().unwrap();
    let mid_lin = generate_lineage_id().unwrap();
    let leaf_lin = generate_lineage_id().unwrap();
    let nested_meta = VolumeEncryptionMeta {
        mode: VolumeEncryptionMode::Encrypted,
        origin_lineage_id: leaf_lin,
        key_epoch: 1,
        min_write_epoch: 2,
        rekey_required: true,
        ancestor_lineages: vec![mid_lin, gp_lin],
    };
    save_encryption_meta(&mut db, &nested, &nested_meta).unwrap();
    let gp_wrap = alice.wrap_for(&alice, gp_lin, 3, &p_dek1);
    db.run(
        "INSERT INTO volume_dek_wraps(volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff) \
         VALUES(?, ?, 3, ?, ?, ?, 0)",
        vec![
            text(&nested.0),
            text(&lineage_id_to_hex(&gp_lin)),
            text(&gp_wrap.recipient_kid_hex),
            text(&gp_wrap.granter_kid_hex),
            text(&gp_wrap.wrap_json),
        ],
    );
    assert_eq!(
        resolve_active_wrap_epoch(&db, &nested, &nested_meta),
        Some((lineage_id_to_hex(&gp_lin), 3))
    );

    // Also verify rotated child whose own-lineage wraps are all revoked NEVER resurrects ancestor!
    let child_rot = VolumeId("vol-h9-child-rot".into());
    let mut fork_g2 = bob_g.clone();
    fork_g2.fork_destination = Some(child_rot.0.clone());
    run_rpc(
        &mut db,
        &fork_g2,
        &parent2,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent2.clone(),
                new_volume: child_rot.clone(),
                source_snapshot: None,
                source_root: p2_head.root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    let crot_meta = load_encryption_meta(&db, &child_rot).unwrap().unwrap();
    let Reply::Attached { head: att_cr, .. } = run_rpc(
        &mut db,
        &bob_g,
        &child_rot,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let c_dek2 = cowtree::VolumeDek::generate().unwrap();
    run_rpc_iam(
        &mut db,
        &bob_g,
        &child_rot,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&att_cr),
            update: w::KeyEpochUpdate {
                origin_lineage_id: crot_meta.origin_lineage_id,
                new_key_epoch: 2,
                wraps: vec![bob.wrap_for(&bob, crot_meta.origin_lineage_id, 2, &c_dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&bob.kem_kid_hex),
    )
    .unwrap();
    let _ = apply_revoke_on_volume(&mut db, &child_rot, std::slice::from_ref(&bob.kem_kid_hex))
        .unwrap();
    let crot_after = load_encryption_meta(&db, &child_rot).unwrap().unwrap();
    assert_eq!(
        resolve_active_wrap_epoch(&db, &child_rot, &crot_after),
        None
    );
    assert!(
        active_wrap_holders_db(&db, &child_rot, None)
            .unwrap()
            .active_kids
            .is_empty()
    );

    // --- H10: Empty `ReformatVolume` (`initial_epoch: None`) enforces active wrap holder and
    // preserves `wraps_initialized = 1`! ---
    let vol_h10 = VolumeId("vol-h10-reformat".into());
    let lin_h10 = generate_lineage_id().unwrap();
    let dek_h10 = cowtree::VolumeDek::generate().unwrap();
    let h10_ctx = cowtree::PackEncryptionCtx::new(lin_h10, 1, dek_h10.clone()).unwrap();
    let (h10_root, _, h10_nodes) = make_encrypted_tree(&vol_h10, &h10_ctx, b"h10", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol_h10,
        Op::CreateVolume {
            head: empty_head(&vol_h10, h10_root, 1),
            nodes: h10_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_h10,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_h10, 1, &dek_h10)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let Reply::Attached { head: c_att, .. } = run_rpc(
        &mut db,
        &carol_g,
        &vol_h10,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let reformat_head = empty_head(&vol_h10, CasDigest::ZERO, 0);
    // Unapproved IAM writer Carol MUST get `EACCES` on empty `ReformatVolume`!
    assert_eq!(
        run_rpc(
            &mut db,
            &carol_g,
            &vol_h10,
            Op::ReformatVolume {
                expected: c_att.clone(),
                head: reformat_head.clone(),
                nodes: vec![],
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert!(volume_ever_initialized_wraps(&db, &vol_h10));
    // Detach Carol; approved active holder Alice succeeds, AND `wraps_initialized` stays 1!
    let _ = run_rpc(
        &mut db,
        &carol_g,
        &vol_h10,
        Op::DetachRw {
            lease: w::Fence::from(&c_att),
        },
    );
    let Reply::Attached { head: a_att, .. } = run_rpc(
        &mut db,
        &alice_g,
        &vol_h10,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    // Unapproved holder Carol was rejected with `EACCES` BEFORE node checks. Approved active
    // holder Alice passes the holder check (empty root then fails `verify_nodes` with `EIO`,
    // leaving `wraps_initialized = 1` intact) and succeeds with a signed `initial_epoch`.
    assert_eq!(
        run_rpc(
            &mut db,
            &alice_g,
            &vol_h10,
            Op::ReformatVolume {
                expected: a_att.clone(),
                head: reformat_head,
                nodes: vec![],
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EIO)
    );
    assert!(volume_ever_initialized_wraps(&db, &vol_h10));
    let lin_h10_2 = generate_lineage_id().unwrap();
    let dek_h10_2 = cowtree::VolumeDek::generate().unwrap();
    let h10_ctx2 = cowtree::PackEncryptionCtx::new(lin_h10_2, 1, dek_h10_2.clone()).unwrap();
    let (h10_root2, _, h10_nodes2) =
        make_encrypted_tree(&vol_h10, &h10_ctx2, b"h10-new", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol_h10,
        Op::ReformatVolume {
            expected: a_att,
            head: empty_head(&vol_h10, h10_root2, 2),
            nodes: h10_nodes2,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_h10_2,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_h10_2, 1, &dek_h10_2)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    assert!(volume_ever_initialized_wraps(&db, &vol_h10));
    assert!(
        !active_wrap_holders_db(&db, &vol_h10, None)
            .unwrap()
            .is_uninitialized_genesis()
    );
}

#[test]
fn r4_h4_upgraded_affdd96_epoch1_fork_pinned_and_blocks_historical_promotion() {
    let mut db = init_test_db("org-r4-h4");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let alice_g = alice.grant("org-r4-h4", "tok-alice", false);
    let bob_g = bob.grant("org-r4-h4", "tok-bob", false);

    // Parent initialized at epoch 1 (Alice), then rotated to epoch 2 (Bob only).
    let parent = VolumeId("vol-r4-h4-parent".into());
    let p_lin = generate_lineage_id().unwrap();
    let p_dek1 = cowtree::VolumeDek::generate().unwrap();
    let p_dek2 = cowtree::VolumeDek::generate().unwrap();
    let ctx1 = cowtree::PackEncryptionCtx::new(p_lin, 1, p_dek1.clone()).unwrap();
    let (r1, _, n1) = make_encrypted_tree(&parent, &ctx1, b"ep1", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &parent,
        Op::CreateVolume {
            head: empty_head(&parent, r1, 1),
            nodes: n1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: p_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, p_lin, 1, &p_dek1)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let bob_p1: pqc_auth::DekWrapV2 =
        serde_json::from_str(&alice.wrap_for(&bob, p_lin, 1, &p_dek1).wrap_json).unwrap();
    install_approved_wrap_db(&mut db, &parent, &bob_p1, &[alice.caller_key()]).unwrap();
    let Reply::Attached { head: p_att, .. } = run_rpc(
        &mut db,
        &alice_g,
        &parent,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    run_rpc_iam(
        &mut db,
        &alice_g,
        &parent,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&p_att),
            update: w::KeyEpochUpdate {
                origin_lineage_id: p_lin,
                new_key_epoch: 2,
                wraps: vec![alice.wrap_for(&bob, p_lin, 2, &p_dek2)],
                sealed_keyring: vec![],
            },
        },
        std::slice::from_ref(&bob.kem_kid_hex),
    )
    .unwrap();
    let p_head = head(&db, &parent).unwrap();
    let p_lin_hex = lineage_id_to_hex(&p_lin);

    // Case A: Upgraded `affdd96` fork with Bob's epoch-2 wrap present at migration time.
    let child_a = VolumeId("vol-r4-h4-child-a".into());
    let mut fg = bob_g.clone();
    fg.fork_destination = Some(child_a.0.clone());
    run_rpc(
        &mut db,
        &fg,
        &parent,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent.clone(),
                new_volume: child_a.clone(),
                source_snapshot: None,
                source_root: p_head.root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    // Simulate pre-Phase-2 `affdd96` row with NULL active_wrap_lineage/epoch & wraps_initialized=0.
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id = ?",
        vec![text(&child_a.0)],
    );
    migrate_wave_e_columns(&mut db);
    assert_eq!(
        load_persisted_active_wrap_epoch(&db, &child_a),
        Some((p_lin_hex.clone(), 2))
    );
    // Removing Bob's epoch-2 wrap directly MUST NOT promote historical epoch-1 Alice!
    db.run(
        "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND key_epoch = 2",
        vec![text(&child_a.0)],
    );
    let ca_meta = load_encryption_meta(&db, &child_a).unwrap().unwrap();
    assert_eq!(resolve_active_wrap_epoch(&db, &child_a, &ca_meta), None);
    let Reply::Attached { head: ca_att, .. } = run_rpc(
        &mut db,
        &alice_g,
        &child_a,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let hijack_dek = cowtree::VolumeDek::generate().unwrap();
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &child_a,
            Op::RotateKeyEpoch {
                lease: w::Fence::from(&ca_att),
                update: w::KeyEpochUpdate {
                    origin_lineage_id: ca_meta.origin_lineage_id,
                    new_key_epoch: 2,
                    wraps: vec![alice.wrap_for(&alice, ca_meta.origin_lineage_id, 2, &hijack_dek)],
                    sealed_keyring: vec![],
                },
            },
            std::slice::from_ref(&alice.kem_kid_hex),
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // Case B: Bob's epoch-2 wrap removed BEFORE upgrade while `volume_keyrings` witnesses epoch 2.
    let child_b = VolumeId("vol-r4-h4-child-b".into());
    fg.fork_destination = Some(child_b.0.clone());
    run_rpc(
        &mut db,
        &fg,
        &parent,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent.clone(),
                new_volume: child_b.clone(),
                source_snapshot: None,
                source_root: p_head.root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    db.run(
        "INSERT INTO volume_keyrings(volume_id, origin_lineage_id, key_epoch, sealed_keyring) VALUES(?, ?, 2, 'Q09XSw==')",
        vec![text(&child_b.0), text(&p_lin_hex)],
    );
    db.run(
        "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND key_epoch = 2",
        vec![text(&child_b.0)],
    );
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id = ?",
        vec![text(&child_b.0)],
    );
    migrate_wave_e_columns(&mut db);
    assert_eq!(
        load_persisted_active_wrap_epoch(&db, &child_b),
        Some((p_lin_hex.clone(), 2))
    );
    let cb_meta = load_encryption_meta(&db, &child_b).unwrap().unwrap();
    assert_eq!(resolve_active_wrap_epoch(&db, &child_b, &cb_meta), None);

    // Case C: Bob revoked BEFORE upgrade with NO keyring (ambiguous un-keyed fork, parent at ep 2)
    // -> fail closed pinned to own `(origin_lineage_id, 1)`, never promoting epoch-1 Alice.
    let child_c = VolumeId("vol-r4-h4-child-c".into());
    fg.fork_destination = Some(child_c.0.clone());
    run_rpc(
        &mut db,
        &fg,
        &parent,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: parent.clone(),
                new_volume: child_c.clone(),
                source_snapshot: None,
                source_root: p_head.root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    db.run(
        "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND key_epoch = 2",
        vec![text(&child_c.0)],
    );
    db.run(
        "INSERT INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at) VALUES(?, ?, 1)",
        vec![text(&child_c.0), text(&bob.kem_kid_hex)],
    );
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id = ?",
        vec![text(&child_c.0)],
    );
    migrate_wave_e_columns(&mut db);
    let cc_meta = load_encryption_meta(&db, &child_c).unwrap().unwrap();
    assert_eq!(
        load_persisted_active_wrap_epoch(&db, &child_c),
        Some((lineage_id_to_hex(&cc_meta.origin_lineage_id), 1))
    );
    assert_eq!(resolve_active_wrap_epoch(&db, &child_c, &cc_meta), None);
    assert!(volume_ever_initialized_wraps(&db, &child_c));

    // Case D: Pre-upgrade co-holder revocation while parent is proven still at epoch 1
    // keeps surviving epoch-1 holder Alice pinned and active.
    let p_ep1 = VolumeId("vol-r4-h4-p-ep1".into());
    let p1_lin = generate_lineage_id().unwrap();
    let p1_dek = cowtree::VolumeDek::generate().unwrap();
    let p1_ctx = cowtree::PackEncryptionCtx::new(p1_lin, 1, p1_dek.clone()).unwrap();
    let (pr1, _, pn1) = make_encrypted_tree(&p_ep1, &p1_ctx, b"co", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &p_ep1,
        Op::CreateVolume {
            head: empty_head(&p_ep1, pr1, 1),
            nodes: pn1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: p1_lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, p1_lin, 1, &p1_dek)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let child_d = VolumeId("vol-r4-h4-child-d".into());
    let mut fg_d = alice_g.clone();
    fg_d.fork_destination = Some(child_d.0.clone());
    let p1_head = head(&db, &p_ep1).unwrap();
    run_rpc(
        &mut db,
        &fg_d,
        &p_ep1,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: p_ep1.clone(),
                new_volume: child_d.clone(),
                source_snapshot: None,
                source_root: p1_head.root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    // Non-holder revocation (`had_wrap = 0`) leaves surviving epoch-1 holder Alice pinned.
    db.run(
        "INSERT INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at, had_wrap) VALUES(?, ?, 1, 0)",
        vec![text(&child_d.0), text(&bob.kem_kid_hex)],
    );
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id = ?",
        vec![text(&child_d.0)],
    );
    migrate_wave_e_columns(&mut db);
    let cd_meta = load_encryption_meta(&db, &child_d).unwrap().unwrap();
    assert_eq!(
        resolve_active_wrap_epoch(&db, &child_d, &cd_meta),
        Some((lineage_id_to_hex(&p1_lin), 1))
    );
}

#[test]
fn r4_h5_delete_volume_requires_active_wrap_holder_while_catalog_delete_purges() {
    let mut db = init_test_db("org-r4-h5");
    let alice = TestIdentity::generate();
    let mallory = TestIdentity::generate();
    let gen1 = "a".repeat(32);
    let gen2 = "b".repeat(32);
    let mut alice_g = alice.grant("org-r4-h5", "tok-alice", false);
    alice_g.volume_generation = Some(gen1.clone());
    let mut mallory_g = mallory.grant("org-r4-h5", "tok-mallory", false);
    mallory_g.volume_generation = Some(gen1.clone());
    let mut admin_no_wrap = mallory_g.clone();
    admin_no_wrap.admin = true;
    admin_no_wrap.tenant_admin = true;

    let vol = VolumeId("vol-r4-h5".into());
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek.clone()).unwrap();
    let (r0, _, n0) = make_encrypted_tree(&vol, &ctx, b"secret", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, r0, 1),
            nodes: n0,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin, 1, &dek)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();

    // Unapproved ordinary writer (unleased, leased, and tenant_admin without wrap) -> EACCES.
    assert_eq!(
        run_rpc(
            &mut db,
            &mallory_g,
            &vol,
            Op::DeleteVolume {
                expected: None,
                only_unmodified: false,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    let Reply::Attached { head: m_att, .. } = run_rpc(
        &mut db,
        &mallory_g,
        &vol,
        Op::AttachRw {
            mode: cowtree::WriterMode::Exclusive,
        },
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    assert_eq!(
        run_rpc(
            &mut db,
            &mallory_g,
            &vol,
            Op::DeleteVolume {
                expected: Some(m_att.clone()),
                only_unmodified: false,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    run_rpc(
        &mut db,
        &mallory_g,
        &vol,
        Op::DetachRw {
            lease: w::Fence::from(&m_att),
        },
    )
    .unwrap();
    assert_eq!(
        run_rpc(
            &mut db,
            &admin_no_wrap,
            &vol,
            Op::DeleteVolume {
                expected: None,
                only_unmodified: false,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    assert!(head(&db, &vol).is_ok());
    assert_eq!(wrap_count(&db, &vol), 1);

    // Active non-revoked holder Alice CAN delete, while same-generation genesis stays locked.
    assert!(matches!(
        run_rpc(
            &mut db,
            &alice_g,
            &vol,
            Op::DeleteVolume {
                expected: None,
                only_unmodified: false,
            },
        ),
        Ok(Reply::Deleted(true))
    ));
    assert_eq!(head(&db, &vol).unwrap_err(), Errno::ENOENT);
    assert!(volume_ever_initialized_wraps(&db, &vol));

    // Unapproved writer CANNOT reopen caller-only genesis on the same live catalog generation!
    let m_lin = generate_lineage_id().unwrap();
    let m_dek = cowtree::VolumeDek::generate().unwrap();
    let m_ctx = cowtree::PackEncryptionCtx::new(m_lin, 1, m_dek.clone()).unwrap();
    let (mr, _, mn) = make_encrypted_tree(&vol, &m_ctx, b"hijack", None, false);
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &mallory_g,
            &vol,
            Op::CreateVolume {
                head: empty_head(&vol, mr, 1),
                nodes: mn.clone(),
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin,
                    new_key_epoch: 1,
                    wraps: vec![mallory.wrap_for(&mallory, lin, 1, &m_dek)],
                    sealed_keyring: vec![],
                }),
            },
            std::slice::from_ref(&mallory.kem_kid_hex),
        )
        .unwrap_err(),
        VolErr::new(Errno::EEXIST)
    );

    // Internal catalog retirement (`/internal/catalog-delete` -> `purge_sysroot`) cleans all
    // metadata and retires `gen1`; recreated `gen2` starts fresh cleanly.
    assert!(fence_volume_generation(&mut db, &vol, Some(&gen1), true).unwrap());
    assert!(!volume_ever_initialized_wraps(&db, &vol));
    assert!(load_encryption_meta(&db, &vol).unwrap().is_none());
    let mut mallory_g2 = mallory_g.clone();
    mallory_g2.volume_generation = Some(gen2);
    run_rpc_iam(
        &mut db,
        &mallory_g2,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, mr, 1),
            nodes: mn,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: m_lin,
                new_key_epoch: 1,
                wraps: vec![mallory.wrap_for(&mallory, m_lin, 1, &m_dek)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&mallory.kem_kid_hex),
    )
    .unwrap();
}

#[test]
fn r5_h3_h4_h5_revoked_intermediate_tombstone_and_fork_dest_guards() {
    let mut db = init_test_db("org-r5-h345");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let mallory = TestIdentity::generate();
    let gen1 = "c".repeat(32);
    let gen2 = "d".repeat(32);
    let alice_g = alice.grant("org-r5-h345", "tok-alice", false);
    let mallory_g = mallory.grant("org-r5-h345", "tok-mallory", false);

    // H3: `A -> B -> C` where clean pass-through `B` pins `A`, whereas revoked epoch-1
    // intermediate `B` (e.g. sole `fork_initial_seed` wrap revoked leaving a tombstone)
    // returns `Ambiguous` instead of pinning grandparent `A`.
    let vol_a = VolumeId("vol-r5-a".into());
    let lin_a = generate_lineage_id().unwrap();
    let dek_a = cowtree::VolumeDek::generate().unwrap();
    let ctx_a = cowtree::PackEncryptionCtx::new(lin_a, 1, dek_a.clone()).unwrap();
    let (ra, _, na) = make_encrypted_tree(&vol_a, &ctx_a, b"root-a", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol_a,
        Op::CreateVolume {
            head: empty_head(&vol_a, ra, 1),
            nodes: na,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_a,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_a, 1, &dek_a)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let fork_vol = |db: &mut Db, src: &VolumeId, dst: &VolumeId, g: &Grant| {
        let mut fg = g.clone();
        fg.fork_destination = Some(dst.0.clone());
        let sh = head(db, src).unwrap();
        run_rpc(
            db,
            &fg,
            src,
            Op::Fork {
                request: w::ForkRequest {
                    source_volume: src.clone(),
                    new_volume: dst.clone(),
                    source_snapshot: None,
                    source_root: sh.root,
                    ephemeral_if_unmodified: false,
                    created_at: now(),
                },
            },
        )
    };
    let vol_b = VolumeId("vol-r5-b".into());
    let vol_c = VolumeId("vol-r5-c".into());
    fork_vol(&mut db, &vol_a, &vol_b, &alice_g).unwrap();
    fork_vol(&mut db, &vol_b, &vol_c, &alice_g).unwrap();
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id IN (?, ?)",
        vec![text(&vol_b.0), text(&vol_c.0)],
    );
    // Clean pass-through `B` still pins grandparent `A` (even after `B` itself migrates first).
    migrate_wave_e_columns(&mut db);
    let mc_clean = load_encryption_meta(&db, &vol_c).unwrap().unwrap();
    assert_eq!(
        resolve_active_wrap_epoch(&db, &vol_c, &mc_clean),
        Some((lineage_id_to_hex(&lin_a), 1))
    );
    // Now simulate revoked epoch-1 intermediate `B` (`volume_revoked_kids` tombstone on `B`).
    db.run(
        "INSERT INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at) VALUES(?, ?, 1)",
        vec![text(&vol_b.0), text(&bob.kem_kid_hex)],
    );
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id IN (?, ?)",
        vec![text(&vol_b.0), text(&vol_c.0)],
    );
    let mc_dirty = load_encryption_meta(&db, &vol_c).unwrap().unwrap();
    assert!(matches!(
        infer_inherited_active_wrap_epoch(&db, &vol_c, &mc_dirty),
        InheritedWrapInference::Ambiguous
    ));
    // Even with `non_wrap_best > wrap_best` (grandparent node_encryption, zero wraps on `C`),
    // revoked intermediate `B` must still yield `Ambiguous`.
    db.run(
        "DELETE FROM volume_dek_wraps WHERE volume_id = ?",
        vec![text(&vol_c.0)],
    );
    assert!(matches!(
        infer_inherited_active_wrap_epoch(&db, &vol_c, &mc_dirty),
        InheritedWrapInference::Ambiguous
    ));

    // H4: Legacy epoch-1 fork whose only evidence is a `volume_revoked_kids` tombstone
    // (zero wraps, keyrings, receipts, node_encryption, or pack_epochs).
    let vol_tomb = VolumeId("vol-r5-tomb".into());
    let tomb_lin = generate_lineage_id().unwrap();
    let tomb_root = "55".repeat(48);
    fork_vol(&mut db, &vol_a, &vol_tomb, &alice_g).unwrap();
    db.run(
        "DELETE FROM volume_dek_wraps WHERE volume_id = ?",
        vec![text(&vol_tomb.0)],
    );
    db.run(
        "DELETE FROM volume_keyrings WHERE volume_id = ?",
        vec![text(&vol_tomb.0)],
    );
    db.run(
        "DELETE FROM volume_dek_request_receipts WHERE volume_id = ?",
        vec![text(&vol_tomb.0)],
    );
    db.run(
        "DELETE FROM volume_nodes WHERE volume = ?",
        vec![text(&vol_tomb.0)],
    );
    db.run(
        "DELETE FROM volume_blocks WHERE volume = ?",
        vec![text(&vol_tomb.0)],
    );
    db.run(
        "UPDATE volumes SET root = ? WHERE volume = ?",
        vec![text(&tomb_root), text(&vol_tomb.0)],
    );
    db.run(
        "INSERT INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at) VALUES(?, ?, 1)",
        vec![text(&vol_tomb.0), text(&bob.kem_kid_hex)],
    );
    db.run(
        "UPDATE volume_encryption SET origin_lineage_id = ?, wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id = ?",
        vec![text(&lineage_id_to_hex(&tomb_lin)), text(&vol_tomb.0)],
    );
    assert!(volume_ever_initialized_wraps(&db, &vol_tomb));
    migrate_wave_e_columns(&mut db);
    let tomb_meta = load_encryption_meta(&db, &vol_tomb).unwrap().unwrap();
    assert_eq!(
        number(
            &db,
            "SELECT wraps_initialized n FROM volume_encryption WHERE volume_id = ?",
            vec![text(&vol_tomb.0)],
        ),
        Some(1)
    );
    assert!(matches!(
        infer_inherited_active_wrap_epoch(&db, &vol_tomb, &tomb_meta),
        InheritedWrapInference::Ambiguous
    ));
    assert_eq!(resolve_active_wrap_epoch(&db, &vol_tomb, &tomb_meta), None);
    assert_eq!(
        run_rpc(
            &mut db,
            &mallory_g,
            &vol_tomb,
            Op::DeleteVolume {
                expected: None,
                only_unmodified: false,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // H5: Authorized `DeleteVolume` preserves initialization marker so `Op::Fork` cannot
    // overwrite the deleted destination in the same catalog generation (`EEXIST`).
    let vol_dst = VolumeId("vol-r5-dst".into());
    let mut alice_gen1 = alice_g.clone();
    alice_gen1.volume_generation = Some(gen1.clone());
    let lin_d = generate_lineage_id().unwrap();
    let dek_d = cowtree::VolumeDek::generate().unwrap();
    let ctx_d = cowtree::PackEncryptionCtx::new(lin_d, 1, dek_d.clone()).unwrap();
    let (rd, _, nd) = make_encrypted_tree(&vol_dst, &ctx_d, b"dst-secret", None, false);
    run_rpc_iam(
        &mut db,
        &alice_gen1,
        &vol_dst,
        Op::CreateVolume {
            head: empty_head(&vol_dst, rd, 1),
            nodes: nd,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_d,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_d, 1, &dek_d)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    run_rpc(
        &mut db,
        &alice_gen1,
        &vol_dst,
        Op::DeleteVolume {
            expected: None,
            only_unmodified: false,
        },
    )
    .unwrap();
    let mut fork_gen1 = alice_g.clone();
    fork_gen1.fork_generation = Some(gen1.clone());
    assert_eq!(
        fork_vol(&mut db, &vol_a, &vol_dst, &fork_gen1).unwrap_err(),
        VolErr::new(Errno::EEXIST),
        "Op::Fork must not overwrite deleted encrypted destination in same catalog gen"
    );
    // After catalog retirement (`fence_volume_generation(..., true)`), `Op::Fork` succeeds.
    assert!(fence_volume_generation(&mut db, &vol_dst, Some(&gen1), true).unwrap());
    let mut fork_gen2 = alice_g.clone();
    fork_gen2.fork_generation = Some(gen2);
    fork_vol(&mut db, &vol_a, &vol_dst, &fork_gen2).unwrap();
}

#[test]
fn r6_h3_own_revoked_seed_and_m1_uninitialized_non_holder_revocation() {
    let mut db = init_test_db("org-r6-h3m1");
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let alice_g = alice.grant("org-r6-h3m1", "tok-alice", true);

    // R5 H3 (Codex H4): Legacy epoch-1 child `C` forked from parent `P` (`{Alice}`),
    // seeded its own lineage with `Bob` (no keyring), and revoked `Bob` (`had_wrap = 1`
    // legacy tombstone). On upgrade, `C` MUST fail closed (`Ambiguous` / pinned to `C`)
    // instead of promoting parent holder `Alice` at `(P, 1)`.
    let vol_p = VolumeId("vol-r6-parent".into());
    let lin_p = generate_lineage_id().unwrap();
    let dek_p = cowtree::VolumeDek::generate().unwrap();
    let ctx_p = cowtree::PackEncryptionCtx::new(lin_p, 1, dek_p.clone()).unwrap();
    let (rp, _, np) = make_encrypted_tree(&vol_p, &ctx_p, b"parent-p", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol_p,
        Op::CreateVolume {
            head: empty_head(&vol_p, rp, 1),
            nodes: np,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_p,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_p, 1, &dek_p)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    let vol_c = VolumeId("vol-r6-child".into());
    let p_root = head(&db, &vol_p).unwrap().root;
    let mut fg = alice_g.clone();
    fg.fork_destination = Some(vol_c.0.clone());
    run_rpc(
        &mut db,
        &fg,
        &vol_p,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: vol_p.clone(),
                new_volume: vol_c.clone(),
                source_snapshot: None,
                source_root: p_root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    // Simulate legacy pre-pin state: `active_wrap_lineage = NULL`, inherited `(P, 1, Alice)`
    // intact, and legacy revocation tombstone for `Bob` (default `had_wrap = 1`).
    db.run(
        "INSERT INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at) VALUES(?, ?, 1)",
        vec![text(&vol_c.0), text(&bob.kem_kid_hex)],
    );
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL, rekey_required = 1, min_write_epoch = 2 WHERE volume_id = ?",
        vec![text(&vol_c.0)],
    );
    let mc_before = load_encryption_meta(&db, &vol_c).unwrap().unwrap();
    assert!(matches!(
        infer_inherited_active_wrap_epoch(&db, &vol_c, &mc_before),
        InheritedWrapInference::Ambiguous
    ));
    migrate_wave_e_columns(&mut db);
    let mc_after = load_encryption_meta(&db, &vol_c).unwrap().unwrap();
    assert_eq!(
        resolve_active_wrap_epoch(&db, &vol_c, &mc_after),
        None,
        "superseded historical parent holder Alice must not become active on C"
    );

    // Also check own-lineage receipt with zero wraps/revocations pins directly to C.
    let vol_c2 = VolumeId("vol-r6-child-receipt".into());
    fg.fork_destination = Some(vol_c2.0.clone());
    run_rpc(
        &mut db,
        &fg,
        &vol_p,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: vol_p.clone(),
                new_volume: vol_c2.clone(),
                source_snapshot: None,
                source_root: p_root,
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
    )
    .unwrap();
    let c2_meta = load_encryption_meta(&db, &vol_c2).unwrap().unwrap();
    let c2_hex = lineage_id_to_hex(&c2_meta.origin_lineage_id);
    db.run(
        "INSERT INTO volume_dek_request_receipts(request_id, volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, dek_commit_b64, installed_at) \
         VALUES('req-r6-1', ?, ?, 1, ?, ?, 'commit', 1)",
        vec![text(&vol_c2.0), text(&c2_hex), text(&bob.kem_kid_hex), text(&alice.kem_kid_hex)],
    );
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 0, active_wrap_lineage = NULL, active_wrap_epoch = NULL WHERE volume_id = ?",
        vec![text(&vol_c2.0)],
    );
    assert!(matches!(
        infer_inherited_active_wrap_epoch(&db, &vol_c2, &c2_meta),
        InheritedWrapInference::Ambiguous
    ));
    migrate_wave_e_columns(&mut db);
    assert_eq!(resolve_active_wrap_epoch(&db, &vol_c2, &c2_meta), None);

    // R5 M1: Revoking unrelated member Carol on a fresh never-wrapped encrypted volume records
    // `had_wrap = 0` — excluding Carol from future wraps WITHOUT blocking Alice's genesis!
    let vol_fresh = VolumeId("vol-r6-fresh".into());
    run_rpc(
        &mut db,
        &alice_g,
        &vol_fresh,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::Encrypted,
            initial_epoch: None,
        },
    )
    .unwrap();
    apply_tenant_key_revocation(&mut db, None, std::slice::from_ref(&carol.kem_kid_hex)).unwrap();
    assert!(is_kid_revoked(&db, &vol_fresh, &carol.kem_kid_hex));
    assert_eq!(
        number(
            &db,
            "SELECT had_wrap n FROM volume_revoked_kids WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&vol_fresh.0), text(&carol.kem_kid_hex)],
        ),
        Some(0)
    );
    assert!(!volume_ever_initialized_wraps(&db, &vol_fresh));
    let lin_f = load_encryption_meta(&db, &vol_fresh)
        .unwrap()
        .unwrap()
        .origin_lineage_id;
    let dek_f = cowtree::VolumeDek::generate().unwrap();
    let ctx_f = cowtree::PackEncryptionCtx::new(lin_f, 1, dek_f.clone()).unwrap();
    let (rf, _, nf) = make_encrypted_tree(&vol_fresh, &ctx_f, b"fresh-genesis", None, false);
    // Wrapping to revoked Carol is still rejected (EACCES).
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &vol_fresh,
            Op::CreateVolume {
                head: empty_head(&vol_fresh, rf, 1),
                nodes: nf.clone(),
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin_f,
                    new_key_epoch: 1,
                    wraps: vec![
                        alice.wrap_for(&alice, lin_f, 1, &dek_f),
                        alice.wrap_for(&carol, lin_f, 1, &dek_f),
                    ],
                    sealed_keyring: vec![],
                }),
            },
            &[alice.kem_kid_hex.clone(), carol.kem_kid_hex.clone()],
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // Alice's first-time epoch-1 genesis succeeds cleanly!
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol_fresh,
        Op::CreateVolume {
            head: empty_head(&vol_fresh, rf, 1),
            nodes: nf,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_f,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_f, 1, &dek_f)],
                sealed_keyring: vec![],
            }),
        },
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    // Revoking wrap holder Alice records `had_wrap = 1` and cannot be downgraded to `0`.
    apply_tenant_key_revocation(
        &mut db,
        Some(&vol_fresh),
        std::slice::from_ref(&alice.kem_kid_hex),
    )
    .unwrap();
    record_revoked_kid(&mut db, &vol_fresh, &alice.kem_kid_hex, auth::now(), false);
    assert_eq!(
        number(
            &db,
            "SELECT had_wrap n FROM volume_revoked_kids WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&vol_fresh.0), text(&alice.kem_kid_hex)],
        ),
        Some(1)
    );
}

#[test]
fn phase3_r2_h6_catalog_fork_plaintext_policy_and_epoch_sealing() {
    let mut db = init_test_db("org-personal-0");
    let root_id = TestIdentity::generate();
    let src_vol = VolumeId("vol_official_os_base".into());
    let (src_root, src_nodes) = make_plaintext_tree(&src_vol, b"official-os-base-root", None);

    // Wire `CatalogForkRequest` defaults `dst_allow_public_unencrypted` to `false` (fail-closed).
    let wire: CatalogForkRequest = serde_json::from_value(serde_json::json!({
        "tenant": "org-personal-0",
        "source": "vol_official_os_base",
        "source_generation": "",
        "commit": null
    }))
    .unwrap();
    assert!(!wire.dst_allow_public_unencrypted);
    assert!(!wire.source_is_catalog_volume);

    // Initialize a `PublicUnencrypted` catalog source volume at `epoch == 0`.
    let mut root_pub_grant = root_id.grant("org-personal-0", "root-pub", true);
    root_pub_grant.allow_public_unencrypted = true;
    let Reply::Head(src_head) = run_rpc(
        &mut db,
        &root_pub_grant,
        &src_vol,
        Op::CreateVolume {
            head: empty_head(&src_vol, src_root, 1),
            nodes: src_nodes,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected Head");
    };
    assert_eq!(src_head.epoch, 0);

    // H6: `Op::AttachRw` at `epoch == 0` on `PublicUnencrypted` MUST reject callers lacking
    // `allow_public_unencrypted` (`EACCES`).
    let mut no_pub_grant = root_id.grant("org-personal-0", "no-pub", true);
    no_pub_grant.allow_public_unencrypted = false;
    assert_eq!(
        run_rpc(
            &mut db,
            &no_pub_grant,
            &src_vol,
            Op::AttachRw {
                mode: WriterMode::Exclusive,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );

    // H6: Forking a `PublicUnencrypted` volume with `dst_allow_public_unencrypted = false`
    // (all private/org forks and non-root callers) MUST fail closed with `Errno::EACCES`!
    let priv_dst = VolumeId("sr_personal-0_default_privfork".into());
    let g_priv = "1".repeat(32);
    db.run(
        "INSERT INTO volume_generations VALUES(?, ?, 0)",
        vec![text(&priv_dst.0), text(&g_priv)],
    );
    let obs = apply_catalog_fork_with_options(
        &mut db,
        CatalogFork {
            tenant: "org-personal-0".into(),
            source: src_vol.clone(),
            source_generation: String::new(),
            commit: None,
        },
        None,
        false,
        None,
        true,
    )
    .unwrap();
    assert_eq!(obs.as_ref().map(|h| h.root), Some(src_root));

    assert_eq!(
        apply_catalog_fork_with_options(
            &mut db,
            CatalogFork {
                tenant: "org-personal-0".into(),
                source: src_vol.clone(),
                source_generation: String::new(),
                commit: Some(ForkReservation {
                    op: "op-priv-reject".into(),
                    target: priv_dst.clone(),
                    target_generation: g_priv,
                    source_head: obs.clone(),
                }),
            },
            None,
            false,
            None,
            true,
        )
        .unwrap_err(),
        Errno::EACCES
    );
    assert_eq!(head(&db, &priv_dst).unwrap_err(), Errno::ENOENT);

    // H6: Authorized `official_public` fork (`dst_allow_public_unencrypted = true`) succeeds
    // AND initializes child at `epoch = 1` (never `0`!) even when source was `epoch == 0`.
    let pub_dst = VolumeId("sr_personal-0_default_pubfork".into());
    let g_pub = "2".repeat(32);
    db.run(
        "INSERT INTO volume_generations VALUES(?, ?, 0)",
        vec![text(&pub_dst.0), text(&g_pub)],
    );
    let src_root_hex = hex(&src_root);
    let committed = apply_catalog_fork_with_options(
        &mut db,
        CatalogFork {
            tenant: "org-personal-0".into(),
            source: src_vol.clone(),
            source_generation: String::new(),
            commit: Some(ForkReservation {
                op: "op-pub-ok".into(),
                target: pub_dst.clone(),
                target_generation: g_pub.clone(),
                source_head: obs,
            }),
        },
        None,
        true,
        Some(&src_root_hex),
        true,
    )
    .unwrap();
    assert!(committed.is_some());
    let child_head = head_with_encryption(&mut db, &pub_dst).unwrap();
    assert_eq!(child_head.root, src_root);
    assert!(
        child_head.epoch >= 1,
        "PublicUnencrypted forked child must start at epoch >= 1, got {}",
        child_head.epoch
    );
    assert_eq!(
        child_head.encryption.as_ref().map(|e| e.mode),
        Some(VolumeEncryptionMode::PublicUnencrypted)
    );

    // `Op::AttachRw` on the forked `PublicUnencrypted` child immediately returns `EROFS`!
    let mut child_grant = root_pub_grant.clone();
    child_grant.volume_generation = Some(g_pub);
    assert_eq!(
        run_rpc(
            &mut db,
            &child_grant,
            &pub_dst,
            Op::AttachRw {
                mode: WriterMode::Exclusive,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EROFS)
    );

    // `source_is_catalog_volume = true` with empty `source_generation` MUST fail with `ESTALE`
    // when targeting a sysroot-fenced volume (cannot bypass generation fencing!).
    assert_eq!(
        apply_catalog_fork_with_options(
            &mut db,
            CatalogFork {
                tenant: "org-personal-0".into(),
                source: pub_dst.clone(),
                source_generation: String::new(),
                commit: None,
            },
            None,
            false,
            None,
            true,
        )
        .unwrap_err(),
        Errno::ESTALE
    );

    // `Op::Fork` on a `PublicUnencrypted` source with `fork_allow_public = true` also seals
    // the child at `epoch >= 1` (`EROFS` on `AttachRw`).
    let rpc_dst = VolumeId("vol_official_rpc_fork".into());
    let mut rpc_fork_g = root_pub_grant.clone();
    rpc_fork_g.fork_destination = Some(rpc_dst.0.clone());
    let Reply::Head(rpc_child) = rpc_with_fork_policy(
        &mut db,
        &rpc_fork_g,
        &src_vol,
        Op::Fork {
            request: w::ForkRequest {
                source_volume: src_vol.clone(),
                source_snapshot: None,
                source_root: src_root,
                new_volume: rpc_dst.clone(),
                ephemeral_if_unmodified: false,
                created_at: now(),
            },
        },
        true,
        Some(&src_root_hex),
        None,
    )
    .unwrap() else {
        panic!("expected Head from Op::Fork");
    };
    assert!(rpc_child.epoch >= 1);
    assert_eq!(
        run_rpc(
            &mut db,
            &root_pub_grant,
            &rpc_dst,
            Op::AttachRw {
                mode: WriterMode::Exclusive,
            },
        )
        .unwrap_err(),
        VolErr::new(Errno::EROFS)
    );
}

fn build_test_root_object(uuid: &str) -> (Digest, Vec<u8>) {
    let leaf = cowtree::Digest::from_slice(&[0x11u8; CasDigest::LEN]).unwrap();
    let mut subvols = std::collections::BTreeMap::new();
    subvols.insert("default".into(), leaf);
    RootObject {
        format_version: cowtree::COWFS_FORMAT_VERSION,
        features: 0,
        volume_uuid: uuid.into(),
        subvols,
        next_ino: 2,
        generation: 1,
        parent_root: None,
        allocated_bytes: 0,
        inode_count: 1,
        subvol_catalog: None,
    }
    .encode()
    .unwrap()
}

fn build_test_nodepack(mut entries: Vec<(Digest, Vec<u8>)>) -> Vec<u8> {
    entries.sort_by_key(|e| e.0);
    let mut out = Vec::new();
    out.extend_from_slice(&OCI_NODEPACK_MAGIC);
    out.extend_from_slice(&OCI_NODEPACK_VERSION.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (d, b) in entries {
        out.extend_from_slice(d.as_slice());
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(&b);
    }
    out
}

fn build_test_snapshot_config(root_sha: &str) -> Vec<u8> {
    serde_json::to_vec(&os_oci::CowfsSnapshotConfig {
        format: OCI_SNAPSHOT_ARTIFACT_FORMAT.into(),
        version: OCI_SNAPSHOT_ARTIFACT_VERSION,
        cowfs_format_version: cowtree::COWFS_FORMAT_VERSION,
        volume_uuid: "vol-test".into(),
        root_digest: root_sha.into(),
        subvols: std::collections::BTreeMap::new(),
        shard_index: 0,
        shard_count: 1,
        node_count: 1,
        pack_count: 0,
        total_bytes: 0,
    })
    .unwrap()
}

fn build_test_snapshot_manifest(
    cfg_bytes: &[u8],
    np_bytes: &[u8],
    ann: Option<std::collections::BTreeMap<String, String>>,
) -> (Vec<u8>, String, String, String) {
    let cfg_hex = cowtree::oci_sha256(cfg_bytes).to_hex();
    let np_hex = cowtree::oci_sha256(np_bytes).to_hex();
    let manifest = os_oci::OciImageManifest {
        schema_version: 2,
        media_type: Some(os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
        artifact_type: Some(os_oci::COWFS_SNAPSHOT_ARTIFACT_TYPE.into()),
        config: os_oci::OciDescriptor {
            media_type: os_oci::COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE.into(),
            digest: format!("sha256:{cfg_hex}"),
            size: cfg_bytes.len() as u64,
            urls: None,
            annotations: None,
            artifact_type: None,
            platform: None,
            data: None,
        },
        layers: vec![os_oci::OciDescriptor {
            media_type: os_oci::COWFS_NODEPACK_LAYER_MEDIA_TYPE.into(),
            digest: format!("sha256:{np_hex}"),
            size: np_bytes.len() as u64,
            urls: None,
            annotations: None,
            artifact_type: None,
            platform: None,
            data: None,
        }],
        subject: None,
        annotations: ann,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let m_hex = cowtree::oci_sha256(&manifest_bytes).to_hex();
    (manifest_bytes, m_hex, cfg_hex, np_hex)
}

#[test]
fn r3_b4_oci_claim_pin_repo_membership_root_binding_and_gc_retention() {
    let mut db = init_test_db("org-acme");
    let (root_dig, root_bytes) = build_test_root_object("vol-b4");
    let root_sha = hex(&root_dig);
    let wrong_root = "b".repeat(96);
    let cfg_bytes = build_test_snapshot_config(&root_sha);
    let layer_bytes = build_test_nodepack(vec![(root_dig, root_bytes)]);
    let mut ann = std::collections::BTreeMap::new();
    ann.insert(OCI_COWFS_ROOT_ANNOTATION.into(), root_sha.clone());
    ann.insert(
        "org.os.cowfs.encryption_mode".into(),
        "public_unencrypted".into(),
    );
    let (manifest_bytes, m_hex, cfg_hex, layer_hex) =
        build_test_snapshot_manifest(&cfg_bytes, &layer_bytes, Some(ann));

    // Seed old sealed blobs and `(acme/app, m_hex)` manifest membership.
    for (dig, sz) in [(&cfg_hex, cfg_bytes.len()), (&layer_hex, layer_bytes.len())] {
        db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at,retain_until) VALUES(?,?,'e','sealed',0,0)",
            vec![text(dig), int(sz)],
        );
        db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
            vec![text(&m_hex), text(dig)],
        );
    }
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/app',?,?,?,'{}',0)",
        vec![
            text(&m_hex),
            text(os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
            int(manifest_bytes.len()),
        ],
    );

    // Wrong repository MUST fail with ENOENT even though the tenant holds `m_hex` in `acme/app`.
    assert_eq!(
        collect_oci_manifest_graph_db(&db, "org-acme", "other/repo", &m_hex).unwrap_err(),
        Errno::ENOENT
    );
    let (manifests, blobs, _) =
        collect_oci_manifest_graph_db(&db, "org-acme", "acme/app", &m_hex).unwrap();
    assert_eq!(manifests, vec![m_hex.clone()]);
    let blob_set: HashSet<String> = blobs.into_iter().collect();
    let read_blob = |h: &str| {
        if h == cfg_hex {
            Ok(Some(cfg_bytes.clone()))
        } else if h == layer_hex {
            Ok(Some(layer_bytes.clone()))
        } else {
            Ok(None)
        }
    };

    // Snapshot root binding helper accepts exact match and rejects mismatches.
    assert_eq!(
        verify_oci_snapshot_single_manifest_root(
            &manifest_bytes,
            &m_hex,
            &root_sha,
            true,
            &blob_set,
            read_blob,
        ),
        OciSnapshotRootCheck::Matched
    );
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &manifest_bytes,
            &m_hex,
            &wrong_root,
            true,
            &blob_set,
            read_blob,
        ),
        OciSnapshotRootCheck::Mismatch(_)
    ));
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &manifest_bytes,
            &m_hex,
            &root_sha,
            false,
            &blob_set,
            read_blob,
        ),
        OciSnapshotRootCheck::EncryptionMismatch(_)
    ));
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &manifest_bytes,
            &m_hex,
            &root_sha,
            true,
            &HashSet::new(),
            read_blob,
        ),
        OciSnapshotRootCheck::NotFound(_)
    ));

    // Manifest pending deletion cannot be pinned.
    let mkey = manifest_key("org-acme", &m_hex);
    db.run(
        "INSERT INTO registry_pending_deletes(r2_key,in_flight,delete_after) VALUES(?,0,9999999999)",
        vec![text(&mkey)],
    );
    assert_eq!(
        pin_oci_claim_db(
            &mut db,
            "org-acme",
            "sr:acme:default:app",
            "gen1",
            "acme/app",
            &m_hex,
            1
        )
        .unwrap_err(),
        Errno::ENOENT
    );
    db.run(
        "DELETE FROM registry_pending_deletes WHERE r2_key=?",
        vec![text(&mkey)],
    );

    // Pin succeeds and keeps both manifest & blobs protected from registry GC.
    pin_oci_claim_db(
        &mut db,
        "org-acme",
        "sr:acme:default:app",
        "gen1",
        "acme/app",
        &m_hex,
        1,
    )
    .unwrap();
    assert!(is_oci_manifest_pinned(&db, "acme/app", &m_hex));
    assert!(!is_oci_manifest_pinned(&db, "other/repo", &m_hex));

    // Even if manifest refs are cleared, `oci_claim_pin_blobs` keeps blobs alive across `collect`.
    db.run("DELETE FROM registry_manifest_refs", vec![]);
    let _ = collect(&mut db, 60).unwrap();
    assert_eq!(
        string(
            &db,
            "SELECT status v FROM registry_blobs WHERE digest=?",
            vec![text(&layer_hex)],
        )
        .as_deref(),
        Some("sealed")
    );

    // Unpin releases retention idempotently so subsequent `collect` sweeps the blobs.
    assert!(unpin_oci_claim_db(&mut db, "sr:acme:default:app", "gen1"));
    assert!(!unpin_oci_claim_db(&mut db, "sr:acme:default:app", "gen1"));
    assert!(!is_oci_manifest_pinned(&db, "acme/app", &m_hex));
    let _ = collect(&mut db, 60).unwrap();
    assert_eq!(
        string(
            &db,
            "SELECT status v FROM registry_blobs WHERE digest=?",
            vec![text(&layer_hex)],
        )
        .as_deref(),
        Some("deleting")
    );
}

#[test]
fn r4_h1_h2_h6_nodepack_root_canonical_encryption_mode_and_volume_backing() {
    assert_eq!(
        OCI_COWFS_ENCRYPTION_ANNOTATION,
        "org.os.cowfs.encryption_mode"
    );
    let (root_dig, root_bytes) = build_test_root_object("vol-root-a");
    let (other_dig, other_bytes) = build_test_root_object("vol-root-b");
    let root_sha = hex(&root_dig);
    let cfg_bytes = build_test_snapshot_config(&root_sha);
    let good_np = build_test_nodepack(vec![(root_dig, root_bytes.clone())]);

    // R3-H2: Missing `org.os.cowfs.encryption_mode` annotation MUST fail closed.
    let (no_ann_m, no_ann_hex, cfg_hex, np_hex) =
        build_test_snapshot_manifest(&cfg_bytes, &good_np, None);
    let allowed: HashSet<String> = [cfg_hex.clone(), np_hex.clone()].into_iter().collect();
    let read_good = |h: &str| {
        if h == cfg_hex {
            Ok(Some(cfg_bytes.clone()))
        } else if h == np_hex {
            Ok(Some(good_np.clone()))
        } else {
            Ok(None)
        }
    };
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &no_ann_m,
            &no_ann_hex,
            &root_sha,
            true,
            &allowed,
            read_good
        ),
        OciSnapshotRootCheck::EncryptionMismatch(_)
    ));
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &no_ann_m,
            &no_ann_hex,
            &root_sha,
            false,
            &allowed,
            read_good
        ),
        OciSnapshotRootCheck::EncryptionMismatch(_)
    ));

    // R3-H2: Legacy typo key `org.os.cowfs.encryption` MUST also be rejected as missing.
    let mut wrong_key_ann = std::collections::BTreeMap::new();
    wrong_key_ann.insert(
        "org.os.cowfs.encryption".into(),
        "public_unencrypted".into(),
    );
    let (wk_m, wk_hex, _, _) =
        build_test_snapshot_manifest(&cfg_bytes, &good_np, Some(wrong_key_ann));
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &wk_m, &wk_hex, &root_sha, true, &allowed, read_good
        ),
        OciSnapshotRootCheck::EncryptionMismatch(_)
    ));

    // R3-H2: `encrypted` annotation requires canonical non-zero lineage + key_epoch >= 1.
    let mut enc_incomplete = std::collections::BTreeMap::new();
    enc_incomplete.insert("org.os.cowfs.encryption_mode".into(), "encrypted".into());
    assert!(check_snapshot_encryption_annotation(Some(&enc_incomplete), false).is_err());

    // R3-H1: Literal non-COWNP2 bytes (`b"cowfs-nodepack-bytes"`) MUST fail closed even when
    // `config.root_digest` matches `expected_root_sha384`.
    let mut pub_ann = std::collections::BTreeMap::new();
    pub_ann.insert(
        "org.os.cowfs.encryption_mode".into(),
        "public_unencrypted".into(),
    );
    let bogus_np = b"cowfs-nodepack-bytes".to_vec();
    let (bog_m, bog_hex, bog_cfg_hex, bog_np_hex) =
        build_test_snapshot_manifest(&cfg_bytes, &bogus_np, Some(pub_ann.clone()));
    let bog_allowed: HashSet<String> = [bog_cfg_hex.clone(), bog_np_hex.clone()]
        .into_iter()
        .collect();
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &bog_m,
            &bog_hex,
            &root_sha,
            true,
            &bog_allowed,
            |h| {
                if h == bog_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else {
                    Ok(Some(bogus_np.clone()))
                }
            }
        ),
        OciSnapshotRootCheck::Mismatch(_)
    ));

    // R3-H1: Valid `COWNP2\0\0` NodePack missing `root_dig` (contains only `other_dig`) fails.
    let wrong_np = build_test_nodepack(vec![(other_dig, other_bytes)]);
    let (wn_m, wn_hex, wn_cfg_hex, wn_np_hex) =
        build_test_snapshot_manifest(&cfg_bytes, &wrong_np, Some(pub_ann.clone()));
    let wn_allowed: HashSet<String> = [wn_cfg_hex.clone(), wn_np_hex.clone()]
        .into_iter()
        .collect();
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &wn_m,
            &wn_hex,
            &root_sha,
            true,
            &wn_allowed,
            |h| {
                if h == wn_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else {
                    Ok(Some(wrong_np.clone()))
                }
            }
        ),
        OciSnapshotRootCheck::Mismatch(_)
    ));

    // R3-H1: Matching NodePack containing real verified `RootObject` succeeds.
    let (ok_m, ok_hex, _, _) = build_test_snapshot_manifest(&cfg_bytes, &good_np, Some(pub_ann));
    assert_eq!(
        verify_oci_snapshot_single_manifest_root(
            &ok_m, &ok_hex, &root_sha, true, &allowed, read_good
        ),
        OciSnapshotRootCheck::Matched
    );

    // R3-H6: `verify_volume_backing_db` rejects missing volume, unannotated/wrong mode, and
    // mismatched head root, and accepts matching volume head + mode.
    let mut db = init_test_db("org-acme");
    assert!(matches!(
        verify_volume_backing_db(&db, "vol_missing", &root_sha, false),
        OciSnapshotRootCheck::NotFound(_)
    ));
    db.run(
        "INSERT INTO volumes(volume,format_version,incarnation,fence,epoch,root,ephemeral,modified,updated_at) VALUES('vol_ok',?,1,1,1,?,0,1,1)",
        vec![int(cowtree::COWFS_FORMAT_VERSION), text(&root_sha)],
    );
    assert!(matches!(
        verify_volume_backing_db(&db, "vol_ok", &root_sha, false),
        OciSnapshotRootCheck::EncryptionMismatch(_)
    ));
    let lin = "11".repeat(16);
    db.run(
        "INSERT INTO volume_encryption(volume_id,mode,origin_lineage_id,key_epoch,min_write_epoch,rekey_required,ancestor_lineages_json,wraps_initialized) VALUES('vol_ok','encrypted',?,1,1,0,'[]',1)",
        vec![text(&lin)],
    );
    assert!(matches!(
        verify_volume_backing_db(&db, "vol_ok", &root_sha, true),
        OciSnapshotRootCheck::EncryptionMismatch(_)
    ));
    assert!(matches!(
        verify_volume_backing_db(&db, "vol_ok", &hex(&other_dig), false),
        OciSnapshotRootCheck::Mismatch(_)
    ));
    assert_eq!(
        verify_volume_backing_db(&db, "vol_ok", &root_sha, false),
        OciSnapshotRootCheck::Matched
    );
}

#[test]
fn r4_h3_inbound_v4_signature_referrers_retained_by_pin_and_gc() {
    let mut db = init_test_db("org-acme");
    let subj_hex = "11".repeat(32);
    let subj_blob = "22".repeat(32);
    let ref1_hex = "33".repeat(32);
    let ref1_blob = "44".repeat(32);
    let ref2_hex = "55".repeat(32);
    let ref2_blob = "66".repeat(32);
    for d in [&subj_blob, &ref1_blob, &ref2_blob] {
        db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at,retain_until) VALUES(?,16,'e','sealed',0,0)",
            vec![text(d)],
        );
        db.run(
            "INSERT INTO registry_repo_blobs(repo,digest,created_at) VALUES('acme/app',?,0)",
            vec![text(d)],
        );
    }
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/app',?,?,10,'{}',0)",
        vec![text(&subj_hex), text(os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE)],
    );
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
        vec![text(&subj_hex), text(&subj_blob)],
    );
    // Inbound v4 OCI signature referrer pointing at `subj_hex`.
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/app',?,?,?,?,10,'{}',0)",
        vec![
            text(&ref1_hex),
            text(os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE),
            text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
            text(&subj_hex),
        ],
    );
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
        vec![text(&ref1_hex), text(&ref1_blob)],
    );

    pin_oci_claim_db(
        &mut db,
        "org-acme",
        "sr:acme:default:app",
        "gen1",
        "acme/app",
        &subj_hex,
        1,
    )
    .unwrap();
    assert!(is_oci_manifest_pinned(&db, "acme/app", &subj_hex));
    assert!(is_oci_manifest_pinned(&db, "acme/app", &ref1_hex));

    let reg_grant = Grant {
        tenant: "org-acme".into(),
        ns: "session.s".into(),
        owner: "owner".into(),
        scope: RemoteScope::full(),
        admin: true,
        tenant_admin: false,
        can_read: false,
        can_write: false,
        volume_generation: None,
        fork_generation: None,
        fork_destination: None,
        kem_kid_hex: None,
        dsa_kid_hex: None,
        ml_dsa_87_pk_b64: None,
        caller_keys: Vec::new(),
        allow_public_unencrypted: false,
        expected_public_root_sha384: None,
        public_staging_revision: None,
    };
    // Deleting the inbound v4 signature referrer while subject is pinned MUST fail with EBUSY.
    assert_eq!(
        crate::registry_do::dispatch(
            &mut db,
            crate::registry_do::RegistryCommand {
                grant: reg_grant.clone(),
                action: crate::registry_do::RegistryAction::DeleteManifest {
                    repo: "acme/app".into(),
                    reference: ref1_hex.clone(),
                    is_digest: true,
                },
            },
            1_000_000,
            60,
        )
        .unwrap_err(),
        Errno::EBUSY
    );

    // Uploading a new v4 signature referrer after pinning automatically pins it + its blob.
    crate::registry_do::dispatch(
        &mut db,
        crate::registry_do::RegistryCommand {
            grant: reg_grant.clone(),
            action: crate::registry_do::RegistryAction::PutManifest {
                repo: "acme/app".into(),
                digest: ref2_hex.clone(),
                tag: None,
                media_type: os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                artifact_type: Some(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4.into()),
                subject_digest: Some(subj_hex.clone()),
                size: 10,
                annotations_json: "{}".into(),
                refs: vec![("blob".into(), ref2_blob.clone())],
            },
        },
        1_000_000,
        60,
    )
    .unwrap();
    assert!(is_oci_manifest_pinned(&db, "acme/app", &ref2_hex));

    // Even if `registry_manifest_refs` rows are removed, GC `collect` retains BOTH referrer blobs.
    db.run("DELETE FROM registry_manifest_refs", vec![]);
    let _ = collect(&mut db, 60).unwrap();
    for b in [&subj_blob, &ref1_blob, &ref2_blob] {
        assert_eq!(
            string(
                &db,
                "SELECT status v FROM registry_blobs WHERE digest=?",
                vec![text(b)],
            )
            .as_deref(),
            Some("sealed"),
            "pinned blob {b} must survive GC"
        );
    }

    // Unpin releases subject and both inbound signature referrers cleanly.
    assert!(unpin_oci_claim_db(&mut db, "sr:acme:default:app", "gen1"));
    assert!(!is_oci_manifest_pinned(&db, "acme/app", &ref1_hex));
    assert!(!is_oci_manifest_pinned(&db, "acme/app", &ref2_hex));
    crate::registry_do::dispatch(
        &mut db,
        crate::registry_do::RegistryCommand {
            grant: reg_grant,
            action: crate::registry_do::RegistryAction::DeleteManifest {
                repo: "acme/app".into(),
                reference: ref1_hex,
                is_digest: true,
            },
        },
        1_000_000,
        60,
    )
    .unwrap();
    let _ = collect(&mut db, 60).unwrap();
    for b in [&subj_blob, &ref1_blob, &ref2_blob] {
        assert_eq!(
            string(
                &db,
                "SELECT status v FROM registry_blobs WHERE digest=?",
                vec![text(b)],
            )
            .as_deref(),
            Some("deleting"),
            "unpinned blob {b} should sweep after unpin"
        );
    }
}

#[test]
fn r5_h1_h8_l1_nodepack_per_entry_sha384_envelope_budget_and_dedup() {
    let (root_dig, root_raw) = build_test_root_object("vol-r5-h1");
    let root_sha = hex(&root_dig);
    let cfg_bytes = build_test_snapshot_config(&root_sha);
    let mut pub_ann = std::collections::BTreeMap::new();
    pub_ann.insert(
        OCI_COWFS_ENCRYPTION_ANNOTATION.into(),
        "public_unencrypted".into(),
    );
    pub_ann.insert(OCI_COWFS_ROOT_ANNOTATION.into(), root_sha.clone());

    let good_sib_raw = b"plaintext-sibling-node-payload".to_vec();
    let good_sib_dig = sha384(&good_sib_raw);
    let ok_np = build_test_nodepack(vec![
        (root_dig, root_raw.clone()),
        (good_sib_dig, good_sib_raw.clone()),
    ]);
    let (ok_m, ok_hex, ok_cfg_hex, ok_np_hex) =
        build_test_snapshot_manifest(&cfg_bytes, &ok_np, Some(pub_ann.clone()));
    let ok_allowed: HashSet<String> = [ok_cfg_hex.clone(), ok_np_hex.clone()].into();
    assert_eq!(
        verify_oci_snapshot_single_manifest_root(
            &ok_m,
            &ok_hex,
            &root_sha,
            true,
            &ok_allowed,
            |h| {
                if h == ok_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else if h == ok_np_hex {
                    Ok(Some(ok_np.clone()))
                } else {
                    Ok(None)
                }
            }
        ),
        OciSnapshotRootCheck::Matched
    );

    // R4-H1: Corrupt non-root SHA-384 MUST fail even when root entry is valid.
    let mut bad_sib_raw = good_sib_raw.clone();
    bad_sib_raw[0] ^= 0xff;
    let corrupt_np = build_test_nodepack(vec![
        (root_dig, root_raw.clone()),
        (good_sib_dig, bad_sib_raw),
    ]);
    let (cor_m, cor_hex, cor_cfg_hex, cor_np_hex) =
        build_test_snapshot_manifest(&cfg_bytes, &corrupt_np, Some(pub_ann.clone()));
    let cor_allowed: HashSet<String> = [cor_cfg_hex.clone(), cor_np_hex.clone()].into();
    assert!(matches!(
        verify_oci_snapshot_single_manifest_root(
            &cor_m,
            &cor_hex,
            &root_sha,
            true,
            &cor_allowed,
            |h| {
                if h == cor_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else {
                    Ok(Some(corrupt_np.clone()))
                }
            }
        ),
        OciSnapshotRootCheck::Mismatch(_)
    ));

    // Build real encrypted root & node envelopes using PackEncryptionCtx.
    let lin = generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let ctx = cowtree::PackEncryptionCtx::new(lin, 1, dek).unwrap();
    let vol = VolumeId("vol-r5-enc".into());
    let (enc_root_dig, enc_leaf_dig, enc_nodes) =
        make_encrypted_tree(&vol, &ctx, b"r5-h1-enc", None, false);
    let enc_root_raw = enc_nodes
        .iter()
        .find(|(d, _)| *d == enc_root_dig)
        .unwrap()
        .1
        .clone();
    let enc_leaf_raw = enc_nodes
        .iter()
        .find(|(d, _)| *d == enc_leaf_dig)
        .unwrap()
        .1
        .clone();
    let (_, enc_extra_root_raw) = ctx
        .seal_root(&RootObject::decode_verified(&root_dig, &root_raw).unwrap())
        .unwrap();
    let enc_extra_root_dig = sha384(&enc_extra_root_raw);

    // R4-H1: Encrypted non-root envelope inside `public_unencrypted` pack -> EncryptionMismatch.
    let mixed_pub_np = build_test_nodepack(vec![
        (root_dig, root_raw),
        (enc_leaf_dig, enc_leaf_raw.clone()),
    ]);
    let mut budget = NodePackVerifyBudget::default();
    assert!(matches!(
        scan_nodepack_for_root_budgeted(
            &mixed_pub_np,
            &root_dig,
            ParsedOciSnapshotEncryption::PublicUnencrypted,
            &mut budget,
        ),
        NodePackRootScan::EncryptionMismatch(_)
    ));

    let enc_mode = ParsedOciSnapshotEncryption::Encrypted {
        origin_lineage_id: lin,
        key_epoch: 1,
    };
    // R4-H1: Valid encrypted root + valid encrypted non-root Node -> Found.
    let good_enc_np = build_test_nodepack(vec![
        (enc_root_dig, enc_root_raw.clone()),
        (enc_leaf_dig, enc_leaf_raw),
    ]);
    let mut budget_ok = NodePackVerifyBudget::default();
    assert!(matches!(
        scan_nodepack_for_root_budgeted(&good_enc_np, &enc_root_dig, enc_mode, &mut budget_ok),
        NodePackRootScan::Found
    ));

    // R4-H1: Plaintext non-root entry inside `encrypted` pack -> EncryptionMismatch.
    let plain_in_enc_np = build_test_nodepack(vec![
        (enc_root_dig, enc_root_raw.clone()),
        (good_sib_dig, good_sib_raw),
    ]);
    let mut budget_p = NodePackVerifyBudget::default();
    assert!(matches!(
        scan_nodepack_for_root_budgeted(&plain_in_enc_np, &enc_root_dig, enc_mode, &mut budget_p),
        NodePackRootScan::EncryptionMismatch(_)
    ));

    // R4-H1: Non-root `EnvelopeKind::RootObject` inside `encrypted` pack -> EncryptionMismatch.
    let two_roots_np = build_test_nodepack(vec![
        (enc_root_dig, enc_root_raw),
        (enc_extra_root_dig, enc_extra_root_raw),
    ]);
    let mut budget_r = NodePackVerifyBudget::default();
    assert!(matches!(
        scan_nodepack_for_root_budgeted(&two_roots_np, &enc_root_dig, enc_mode, &mut budget_r),
        NodePackRootScan::EncryptionMismatch(_)
    ));

    // R4-H8: Aggregate node count and raw byte budgets fail closed with BudgetExceeded.
    let mut tiny_nodes = NodePackVerifyBudget {
        total_nodes: 0,
        total_raw_bytes: 0,
        max_nodes: 1,
        max_raw_bytes: OCI_SNAPSHOT_MAX_NODE_BYTES,
    };
    assert!(matches!(
        scan_nodepack_for_root_budgeted(
            &ok_np,
            &root_dig,
            ParsedOciSnapshotEncryption::PublicUnencrypted,
            &mut tiny_nodes,
        ),
        NodePackRootScan::BudgetExceeded(_)
    ));
    let mut tiny_bytes = NodePackVerifyBudget {
        total_nodes: 0,
        total_raw_bytes: 0,
        max_nodes: OCI_SNAPSHOT_MAX_NODES,
        max_raw_bytes: 8,
    };
    assert!(matches!(
        scan_nodepack_for_root_budgeted(
            &ok_np,
            &root_dig,
            ParsedOciSnapshotEncryption::PublicUnencrypted,
            &mut tiny_bytes,
        ),
        NodePackRootScan::BudgetExceeded(_)
    ));

    // R4-H8 + R4-L1: Repeated NodePack layer descriptor is read once and cached by digest.
    let dup_manifest = os_oci::OciImageManifest {
        schema_version: 2,
        media_type: Some(os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
        artifact_type: Some(os_oci::COWFS_SNAPSHOT_ARTIFACT_TYPE.into()),
        config: os_oci::OciDescriptor {
            media_type: os_oci::COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE.into(),
            digest: format!("sha256:{ok_cfg_hex}"),
            size: cfg_bytes.len() as u64,
            urls: None,
            annotations: None,
            data: None,
            artifact_type: None,
            platform: None,
        },
        layers: vec![
            os_oci::OciDescriptor {
                media_type: os_oci::COWFS_NODEPACK_LAYER_MEDIA_TYPE.into(),
                digest: format!("sha256:{ok_np_hex}"),
                size: ok_np.len() as u64,
                urls: None,
                annotations: None,
                data: None,
                artifact_type: None,
                platform: None,
            },
            os_oci::OciDescriptor {
                media_type: os_oci::COWFS_NODEPACK_LAYER_MEDIA_TYPE.into(),
                digest: format!("sha256:{ok_np_hex}"),
                size: ok_np.len() as u64,
                urls: None,
                annotations: None,
                data: None,
                artifact_type: None,
                platform: None,
            },
        ],
        subject: None,
        annotations: Some(pub_ann),
    };
    let dup_bytes = serde_json::to_vec(&dup_manifest).unwrap();
    let dup_hex = cowtree::oci_sha256(&dup_bytes).to_hex();
    let mut np_reads = 0usize;
    let mut scanned = std::collections::HashMap::new();
    let mut exact_budget = NodePackVerifyBudget {
        total_nodes: 0,
        total_raw_bytes: 0,
        max_nodes: 2,
        max_raw_bytes: OCI_SNAPSHOT_MAX_NODE_BYTES,
    };
    let found = verify_oci_snapshot_shard_manifest_root_with_budget(
        &dup_bytes,
        &dup_hex,
        &root_sha,
        true,
        None,
        &ok_allowed,
        &mut scanned,
        &mut exact_budget,
        |h| {
            if h == ok_cfg_hex {
                Ok(Some(cfg_bytes.clone()))
            } else if h == ok_np_hex {
                np_reads += 1;
                Ok(Some(ok_np.clone()))
            } else {
                Ok(None)
            }
        },
    )
    .unwrap();
    assert!(found);
    assert_eq!(
        np_reads, 1,
        "repeated NodePack layer must be read only once"
    );
}

#[test]
fn r5_h3_h4_h7_h9_m7_migration_unresolved_restore_unpinned_index_and_budget() {
    // 1. Canonical OCI claim schema idempotency + empty-repo orphan triggers reconcile scan.
    let mut db = init_test_db("org-acme");
    let b1 = "11".repeat(32);
    let b_orphan = "22".repeat(32);
    let m1 = "33".repeat(32);
    db.run(
        "INSERT INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at) VALUES('sr:acme:default:a','g1','acme/repo-a',?,1)",
        vec![text(&m1)],
    );
    db.run(
        "INSERT INTO oci_claim_pin_blobs(sysroot_id,generation,repo,digest) VALUES('sr:acme:default:a','g1','acme/repo-a',?)",
        vec![text(&b1)],
    );
    db.run(
        "INSERT INTO oci_claim_pin_blobs(sysroot_id,generation,repo,digest) VALUES('sr:acme:default:orphan','g0','',?)",
        vec![text(&b_orphan)],
    );
    migrate_oci_claim_schema(&mut db);
    migrate_oci_claim_schema(&mut db); // idempotent!
    assert!(oci_claim_backfill_pending(&db));
    assert!(oci_claim_backfill_needs_scan(&db));
    assert!(
        oci_claim_backfill_state(&db).0,
        "orphan blob must trigger restore reconcile"
    );

    // 2. R4-H3 + R4-H9: Unresolved claim preserves `backfill_pending = 1`, completes scan so
    // unrelated registry traffic doesn't stall, and protects root + child + referrer from delete.
    let big_root = "aa".repeat(32);
    let big_child = "bb".repeat(32);
    let big_ref = "cc".repeat(32);
    let unrelated = "dd".repeat(32);
    let shared_blob = "ee".repeat(32);
    for d in [&big_root, &big_child, &unrelated] {
        db.run(
            "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/app',?,'application/vnd.oci.image.manifest.v1+json',NULL,NULL,10,'{}',1)",
            vec![text(d)],
        );
    }
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/app',?,'application/vnd.oci.image.manifest.v1+json',?,?,10,'{}',1)",
        vec![text(&big_ref), text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4), text(&big_root)],
    );
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'manifest',?)",
        vec![text(&big_root), text(&big_child)],
    );
    db.run(
        "INSERT INTO registry_blobs(digest,size,etag,status,created_at,retain_until) VALUES(?,10,'e','sealed',1,0)",
        vec![text(&shared_blob)],
    );
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
        vec![text(&big_child), text(&shared_blob)],
    );
    record_oci_claim_unresolved_db(
        &mut db,
        "sr:acme:default:big",
        "g-big",
        "acme/app",
        &big_root,
        "graph_limit_exceeded",
        10,
    );
    finish_oci_backfill_scan_db(&mut db);
    assert!(
        oci_claim_backfill_pending(&db),
        "backfill_pending MUST NOT clear while unresolved ready claim remains"
    );
    assert!(
        !oci_claim_backfill_needs_scan(&db),
        "scan_complete must be 1 so unrelated requests do not spin"
    );
    assert!(is_oci_manifest_pinned(&db, "acme/app", &big_root));
    assert!(is_oci_manifest_pinned(&db, "acme/app", &big_child));
    assert!(is_oci_manifest_pinned(&db, "acme/app", &big_ref));
    assert!(!is_oci_manifest_pinned(&db, "acme/app", &unrelated));

    // Re-uploading the manifest reopens scan_complete = 0.
    note_manifest_uploaded_for_unresolved_claims_db(&mut db, "acme/app", &big_root, None, None);
    assert!(oci_claim_backfill_needs_scan(&db));

    // Pinning resolves the entry and clears `backfill_pending` once scan finishes.
    pin_oci_claim_db(
        &mut db,
        "org-acme",
        "sr:acme:default:big",
        "g-big",
        "acme/app",
        &big_root,
        20,
    )
    .unwrap();
    finish_oci_backfill_scan_db(&mut db);
    assert!(!oci_claim_backfill_pending(&db));
    assert_eq!(
        string(
            &db,
            "SELECT repo v FROM oci_claim_pin_blobs WHERE sysroot_id='sr:acme:default:big' AND generation='g-big' AND digest=?",
            vec![text(&shared_blob)],
        )
        .as_deref(),
        Some("acme/app")
    );

    // R4-H4: Shared child manifest & blob under an ordinary unpinned repository index.
    assert!(!manifest_referenced_by_unpinned_index(
        &db, "acme/app", &big_root
    ));
    assert!(!manifest_referenced_by_unpinned_index(
        &db, "acme/app", &big_child
    ));
    assert!(!blob_used_by_unpinned_manifest(
        &db,
        "acme/app",
        &shared_blob
    ));
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'manifest',?)",
        vec![text(&unrelated), text(&big_child)],
    );
    assert!(manifest_referenced_by_unpinned_index(
        &db, "acme/app", &big_child
    ));
    assert!(blob_used_by_unpinned_manifest(
        &db,
        "acme/app",
        &shared_blob
    ));

    // R4-H3: Restore (`mark_oci_restore_reconcile_pending_db`) forces full reconciliation.
    mark_oci_restore_reconcile_pending_db(&mut db);
    assert!(oci_claim_backfill_pending(&db));
    assert!(oci_claim_backfill_needs_scan(&db));
    assert!(oci_claim_backfill_state(&db).0);

    // R4-M7: Late signature referrer pin enforces `OCI_CLAIM_MAX_MANIFESTS` (512).
    for i in 0..OCI_CLAIM_MAX_MANIFESTS {
        let dig = format!("{i:064x}");
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at) VALUES('sr:acme:default:full','g1','acme/app',?,1)",
            vec![text(&dig)],
        );
    }
    let subj0 = format!("{:064x}", 0usize);
    let extra_ref = "ff".repeat(32);
    assert_eq!(
        pin_referrer_for_existing_claims_db(
            &mut db,
            "acme/app",
            &extra_ref,
            Some(&subj0),
            Some(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
            &[],
            30,
        )
        .unwrap_err(),
        Errno::EFBIG
    );
}

#[test]
fn r6_worker_oci_pin_upgrade_outbox_separation_fanout_and_sealing() {
    let mut db = init_test_db("org-acme");
    // 1. Rows carrying an older `verifier_version` (0) MUST trigger a full reconcile scan
    // while preserving an in-progress cursor across cold starts.
    db.run(
        "INSERT OR REPLACE INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending, restore_epoch) VALUES(1, 0, 1, 0, '', 0, 0, 0, 0)",
        vec![],
    );
    let old_root = "11".repeat(32);
    db.run(
        "INSERT INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at,verifier_version,readable_by_claim,restore_epoch) VALUES('sr:acme:default:old','g-old','acme/app',?,1,0,0,0)",
        vec![text(&old_root)],
    );
    migrate_oci_claim_schema(&mut db);
    assert!(oci_claim_backfill_pending(&db));
    assert!(oci_claim_backfill_needs_scan(&db));
    assert!(oci_claim_migration_incomplete_db(&db));
    assert_eq!(oci_claim_backfill_state(&db), (true, String::new()));
    assert!(
        !has_local_oci_claim_pin_db(&db, "sr:acme:default:old", "g-old", "acme/app", &old_root),
        "R5-H1: pre-v2 local pin must NOT pass has_local_oci_claim_pin_db"
    );
    // R5-M1: Cold-start re-running `migrate_oci_claim_schema` mid-scan must NOT wipe cursor!
    save_oci_backfill_cursor_db(&mut db, "sr:acme:default:mid", true);
    migrate_oci_claim_schema(&mut db);
    assert_eq!(
        oci_claim_backfill_state(&db),
        (true, "sr:acme:default:mid".to_owned()),
        "R5-M1: cold-start migration must preserve in-progress v2 scan cursor"
    );

    // 2. R5-H2: Outbox persists with cursor/finish and keeps `backfill_pending = 1` until
    // AUTHORITY acknowledges exact snapshot rows.
    enqueue_oci_claim_ack_outbox_db(
        &mut db,
        "sr:acme:default:s1",
        "g1",
        "pinned",
        "",
        r#"{"mldsa_kid":"k1","slh_kid":"k2"}"#,
        100,
    );
    record_oci_reconcile_seen_db(&mut db, "sr:acme:default:s1", "g1");
    finish_oci_backfill_scan_db(&mut db);
    assert!(oci_claim_has_pending_outbox(&db));
    assert!(
        oci_claim_backfill_pending(&db),
        "R5-H2: backfill_pending must remain 1 while outbox has undelivered rows"
    );
    assert!(
        oci_claim_orphan_prune_pending(&db),
        "R5-M1: unseen restored local generation (sr:acme:default:old, g-old) must arm orphan prune"
    );
    let unseen = list_unseen_local_oci_claim_generations_db(&db, 16);
    assert_eq!(
        unseen,
        vec![("sr:acme:default:old".to_owned(), "g-old".to_owned())]
    );
    // Overwriting an outbox row while an older ack is in flight must NOT lose the newer row!
    let snap1 = list_oci_claim_ack_outbox_batch_db(&db, 16);
    assert_eq!(snap1.len(), 1);
    enqueue_oci_claim_ack_outbox_db(
        &mut db,
        "sr:acme:default:s1",
        "g1",
        "unresolved",
        "signature_revoked",
        "",
        101,
    );
    ack_oci_claim_outbox_batch_db(&mut db, &snap1);
    let snap2 = list_oci_claim_ack_outbox_batch_db(&db, 16);
    assert_eq!(snap2.len(), 1);
    assert_eq!(snap2[0].outcome, "unresolved");
    ack_oci_claim_outbox_batch_db(&mut db, &snap2);
    assert!(!oci_claim_has_pending_outbox(&db));
    // Confirming orphan removes surplus local pin and clears `backfill_pending`.
    let removed = apply_confirmed_orphan_prune_db(&mut db, &unseen, &unseen);
    assert_eq!(removed, 1);
    assert!(!oci_claim_orphan_prune_pending(&db));
    assert!(!oci_claim_backfill_pending(&db));
    assert!(!oci_claim_migration_incomplete_db(&db));

    // 3. R5-H4: Separate GC retention (`readable_by_claim = 0`) from claim-scoped readable set
    // (`readable_by_claim = 1`), including verified referrer + ancillary blob + ListReferrers!
    let snap_root = "20".repeat(32);
    let snap_blob = "21".repeat(32);
    let ver_ref = "22".repeat(32);
    let ver_sig_blob = "23".repeat(32);
    let ancillary_blob = "24".repeat(32);
    let evil_cfg_blob = "25".repeat(32);
    let late_ref = "26".repeat(32);
    let late_secret_blob = "27".repeat(32);
    let empty_cfg = OCI_EMPTY_JSON_SHA256_HEX.to_owned();
    for b in [
        &snap_blob,
        &ver_sig_blob,
        &ancillary_blob,
        &evil_cfg_blob,
        &late_secret_blob,
        &empty_cfg,
    ] {
        db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at) VALUES(?,10,'etag','sealed',1)",
            vec![text(b)],
        );
    }
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/app',?,'application/vnd.oci.image.manifest.v1+json',NULL,NULL,10,'{}',1)",
        vec![text(&snap_root)],
    );
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
        vec![text(&snap_root), text(&snap_blob)],
    );
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/app',?,'application/vnd.oci.image.manifest.v1+json',?,?,10,'{\"leak\":\"secret\"}',1)",
        vec![
            text(&ver_ref),
            text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
            text(&snap_root),
        ],
    );
    for b in [&empty_cfg, &ver_sig_blob, &ancillary_blob, &evil_cfg_blob] {
        db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
            vec![text(&ver_ref), text(b)],
        );
    }
    pin_oci_claim_with_verified_referrers_db(
        &mut db,
        "org-acme",
        "sr:acme:default:pub",
        "gen-v2",
        "acme/app",
        &snap_root,
        &[(ver_ref.clone(), ver_sig_blob.clone())],
        50,
    )
    .unwrap();
    // Attach a late unverified inbound v4 referrer sharing `snap_blob` + adding `late_secret_blob`.
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/app',?,'application/vnd.oci.image.manifest.v1+json',?,?,10,'{\"evil\":\"annotation\"}',2)",
        vec![
            text(&late_ref),
            text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
            text(&snap_root),
        ],
    );
    pin_referrer_for_existing_claims_db(
        &mut db,
        "acme/app",
        &late_ref,
        Some(&snap_root),
        Some(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
        &[
            ("blob".into(), snap_blob.clone()),
            ("blob".into(), late_secret_blob.clone()),
        ],
        60,
    )
    .unwrap();
    let is_blob_readable = |d: &str| {
        number(
            &db,
            "SELECT readable_by_claim n FROM oci_claim_pin_blobs WHERE sysroot_id='sr:acme:default:pub' AND generation='gen-v2' AND repo='acme/app' AND digest=?",
            vec![text(d)],
        )
    };
    assert_eq!(
        is_blob_readable(&snap_blob),
        Some(1),
        "shared snapshot blob must stay readable=1"
    );
    assert_eq!(
        is_blob_readable(&ver_sig_blob),
        Some(1),
        "verified sig blob must be readable=1"
    );
    assert_eq!(
        is_blob_readable(&empty_cfg),
        Some(1),
        "empty JSON config must be readable=1"
    );
    assert_eq!(
        is_blob_readable(&ancillary_blob),
        Some(0),
        "R5-H4: ancillary layer must be retention-only (0)"
    );
    assert_eq!(
        is_blob_readable(&evil_cfg_blob),
        Some(0),
        "R5-H4: non-empty referrer config must be retention-only (0)"
    );
    assert_eq!(
        is_blob_readable(&late_secret_blob),
        Some(0),
        "R5-H4: late unverified referrer blob must be retention-only (0)"
    );
    assert!(
        is_oci_manifest_pinned(&db, "acme/app", &late_ref),
        "late referrer remains GC-retained"
    );
    assert_eq!(
        number(
            &db,
            "SELECT readable_by_claim n FROM oci_claim_pins WHERE sysroot_id='sr:acme:default:pub' AND generation='gen-v2' AND digest=?",
            vec![text(&late_ref)],
        ),
        Some(0)
    );
    // Claim-scoped ListReferrers returns ONLY `ver_ref` (not `late_ref`) with stripped annotations!
    let scoped_grant = Grant {
        tenant: "org-acme".into(),
        ns: "session.s".into(),
        owner: "owner".into(),
        scope: RemoteScope {
            org_id: Some("org:acme".into()),
            sysroot_id: Some("sr:acme:default:pub".into()),
            registry_pull: true,
            registry_repos: vec!["acme/app".into()],
            ..Default::default()
        },
        admin: false,
        tenant_admin: false,
        can_read: false,
        can_write: false,
        volume_generation: None,
        fork_destination: None,
        fork_generation: None,
        kem_kid_hex: None,
        dsa_kid_hex: None,
        ml_dsa_87_pk_b64: None,
        caller_keys: Vec::new(),
        allow_public_unencrypted: false,
        expected_public_root_sha384: None,
        public_staging_revision: None,
    };
    let crate::registry_do::RegistryReply::Referrers(refs_out) =
        crate::registry_do::dispatch_scoped(
            &mut db,
            crate::registry_do::RegistryCommand {
                grant: scoped_grant.clone(),
                action: crate::registry_do::RegistryAction::ListReferrers {
                    repo: "acme/app".into(),
                    subject_digest: snap_root.clone(),
                    artifact_type: None,
                    n: 50,
                    last: String::new(),
                },
            },
            u64::MAX,
            0,
            Some("gen-v2"),
        )
        .unwrap()
    else {
        panic!("expected Referrers reply");
    };
    assert_eq!(refs_out.len(), 1);
    assert_eq!(refs_out[0].digest, ver_ref);
    assert_eq!(refs_out[0].annotations_json, "{}");
    // Stale generation returns zero referrers!
    let crate::registry_do::RegistryReply::Referrers(wrong_gen_refs) =
        crate::registry_do::dispatch_scoped(
            &mut db,
            crate::registry_do::RegistryCommand {
                grant: scoped_grant,
                action: crate::registry_do::RegistryAction::ListReferrers {
                    repo: "acme/app".into(),
                    subject_digest: snap_root.clone(),
                    artifact_type: None,
                    n: 50,
                    last: String::new(),
                },
            },
            u64::MAX,
            0,
            Some("gen-other"),
        )
        .unwrap()
    else {
        panic!("expected Referrers reply");
    };
    assert!(wrong_gen_refs.is_empty());

    // 4. R5-H3: Descendant child manifest & blob of a quarantined `oci_claim_unresolved` index
    // MUST NOT count as `blob_used_by_unpinned_manifest`!
    let q_idx = "30".repeat(32);
    let q_child = "31".repeat(32);
    let q_blob = "32".repeat(32);
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/q',?,'application/vnd.oci.image.index.v1+json',10,'{}',1)",
        vec![text(&q_idx)],
    );
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/q',?,'application/vnd.oci.image.manifest.v1+json',10,'{}',1)",
        vec![text(&q_child)],
    );
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/q',?,'manifest',?)",
        vec![text(&q_idx), text(&q_child)],
    );
    db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/q',?,'blob',?)",
        vec![text(&q_child), text(&q_blob)],
    );
    record_oci_claim_unresolved_db(
        &mut db,
        "sr:acme:default:q",
        "gq",
        "acme/q",
        &q_idx,
        "graph_limit_exceeded",
        70,
    );
    assert!(
        !blob_used_by_unpinned_manifest(&db, "acme/q", &q_blob),
        "R5-H3: blob under a quarantined index's child manifest is NOT unpinned"
    );
    let (q_holders, _) = blob_unresolved_claim_holders_db(&db, "acme/q", &q_blob);
    assert_eq!(q_holders.len(), 1);
    assert_eq!(q_holders[0].sysroot_id, "sr:acme:default:q");

    // 5. R5-H9: Huge fan-out (> OCI_CLAIM_MAX_MANIFESTS = 512) rejected on enqueue with SQL paging.
    let fan_root = "40".repeat(32);
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/fan',?,'application/vnd.oci.image.index.v1+json',10,'{}',1)",
        vec![text(&fan_root)],
    );
    for i in 0..=OCI_CLAIM_MAX_MANIFESTS {
        let child = format!("41{:062x}", i);
        db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/fan',?,'manifest',?)",
            vec![text(&fan_root), text(&child)],
        );
    }
    assert_eq!(
        collect_oci_manifest_graph_db(&db, "org-acme", "acme/fan", &fan_root).unwrap_err(),
        Errno::EINVAL
    );
    // Inbound v4 referrer fan-out > 512 rejected on enqueue.
    let rfan_root = "42".repeat(32);
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/rfan',?,'application/vnd.oci.image.manifest.v1+json',10,'{}',1)",
        vec![text(&rfan_root)],
    );
    for i in 0..=OCI_CLAIM_MAX_MANIFESTS {
        let rdig = format!("43{:062x}", i);
        db.run(
            "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/rfan',?,'application/vnd.oci.image.manifest.v1+json',?,?,10,'{}',1)",
            vec![
                text(&rdig),
                text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
                text(&rfan_root),
            ],
        );
    }
    assert_eq!(
        collect_oci_manifest_graph_db(&db, "org-acme", "acme/rfan", &rfan_root).unwrap_err(),
        Errno::EINVAL
    );
    // Reverse-parent fan-out > 512 returns false cleanly via keyset SQL paging (`R5-H9`).
    let rev_child = "44".repeat(32);
    db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/rev',?,'application/vnd.oci.image.manifest.v1+json',10,'{}',1)",
        vec![text(&rev_child)],
    );
    for i in 0..=OCI_CLAIM_MAX_MANIFESTS {
        let parent = format!("45{:062x}", i);
        db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/rev',?,'manifest',?)",
            vec![text(&parent), text(&rev_child)],
        );
    }
    assert!(
        !manifest_referenced_by_unpinned_index(&db, "acme/rev", &rev_child),
        "R5-H9: reverse-parent walk must fail closed on fan-out > OCI_CLAIM_MAX_MANIFESTS"
    );

    // 6. R5-H8 (storage side): `InitVolumeMode(PublicUnencrypted)` MUST NOT allow `CreateVolume`
    // after staging expires (`allow_public_unencrypted = false`), and `verify_volume_backing_db`
    // MUST reject unsealed `epoch == 0` `official_public` heads!
    let mut pub_db = init_test_db("org-personal-0");
    let mut pub_grant = Grant {
        tenant: "org-personal-0".into(),
        ns: "session.r".into(),
        owner: "root".into(),
        scope: RemoteScope::full(),
        admin: true,
        tenant_admin: true,
        can_read: true,
        can_write: true,
        volume_generation: None,
        fork_destination: None,
        fork_generation: None,
        kem_kid_hex: None,
        dsa_kid_hex: None,
        ml_dsa_87_pk_b64: None,
        caller_keys: Vec::new(),
        allow_public_unencrypted: true,
        expected_public_root_sha384: None,
        public_staging_revision: None,
    };
    let vol = VolumeId("official-stage-test".into());
    let (pub_root0, pub_nodes0) = make_plaintext_tree(&vol, b"official-init", None);
    rpc(
        &mut pub_db,
        &pub_grant,
        &vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::PublicUnencrypted,
            initial_epoch: None,
        },
    )
    .expect("InitVolumeMode while staged passes");
    // Staging expires -> `allow_public_unencrypted = false` -> `CreateVolume` MUST fail EACCES!
    pub_grant.allow_public_unencrypted = false;
    let head0 = empty_head(&vol, pub_root0, 1);
    assert_eq!(
        rpc(
            &mut pub_db,
            &pub_grant,
            &vol,
            Op::CreateVolume {
                head: head0.clone(),
                nodes: pub_nodes0.clone(),
                encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
                initial_epoch: None,
            },
        )
        .unwrap_err()
        .errno(),
        Errno::EACCES,
        "R5-H8: CreateVolume past staging expiry must fail even after InitVolumeMode"
    );
    // While staged (`allow_public_unencrypted = true`), CreateVolume succeeds at epoch 0,
    // yet `verify_volume_backing_db` MUST reject unsealed `epoch == 0`!
    pub_grant.allow_public_unencrypted = true;
    let Reply::Head(mut created_head) = rpc(
        &mut pub_db,
        &pub_grant,
        &vol,
        Op::CreateVolume {
            head: head0,
            nodes: pub_nodes0,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
    )
    .unwrap() else {
        panic!("expected Head reply");
    };
    assert_eq!(created_head.epoch, 0);
    let root0_hex = hex(&pub_root0);
    assert!(
        matches!(
            verify_volume_backing_db(&pub_db, &vol.0, &root0_hex, true),
            OciSnapshotRootCheck::Mismatch(_)
        ),
        "R5-H8: verify_volume_backing_db must reject unsealed epoch == 0 official_public head"
    );
    // AttachRw at epoch 0 past staging expiry (`allow_public_unencrypted = false`) must fail!
    pub_grant.allow_public_unencrypted = false;
    assert_eq!(
        rpc(
            &mut pub_db,
            &pub_grant,
            &vol,
            Op::AttachRw {
                mode: WriterMode::Exclusive,
            },
        )
        .unwrap_err()
        .errno(),
        Errno::EACCES,
        "R5-H8: AttachRw at epoch 0 past staging expiry must fail"
    );
    // Once sealed (`epoch >= 1`), `verify_volume_backing_db` succeeds!
    created_head.epoch = 1;
    save(&mut pub_db, &created_head);
    assert_eq!(
        verify_volume_backing_db(&pub_db, &vol.0, &root0_hex, true),
        OciSnapshotRootCheck::Matched
    );
    // 7. Restore clears stale pre-restore outbox rows before forcing full re-verification.
    enqueue_oci_claim_ack_outbox_db(&mut pub_db, "sr:p:d:x", "g1", "pinned", "", "", 200);
    assert!(oci_claim_has_pending_outbox(&pub_db));
    mark_oci_restore_reconcile_pending_db(&mut pub_db);
    assert!(!oci_claim_has_pending_outbox(&pub_db));
    assert!(oci_claim_backfill_needs_scan(&pub_db));
}

#[test]
fn r7_worker_r6_h1_h2_h3_h5_h6_m1_m3_m8_closures() {
    // 1. R6-H1: Restore epoch bump invalidates older `readable_by_claim = 1` pins in O(1)
    // until re-pinned under the current `verifier_version` + `restore_epoch`.
    let mut mig_db = init_test_db("org-acme");
    let leg_m = "a1".repeat(32);
    let leg_b = "a2".repeat(32);
    let leg_ref = "a3".repeat(32);
    let leg_sig = "a4".repeat(32);
    let leg_anc = "a5".repeat(32);
    mig_db.run(
        "INSERT OR REPLACE INTO oci_claim_meta(id,backfill_pending,scan_complete,reconcile_restore,backfill_cursor,verifier_version,scan_target_version,orphan_prune_pending,restore_epoch) VALUES(1,0,1,0,'',2,2,0,0)",
        vec![],
    );
    mig_db.run(
        "INSERT INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at,verifier_version,readable_by_claim,restore_epoch) VALUES('sr:acme:default:leg','g1','acme/app',?,1,2,1,0)",
        vec![text(&leg_m)],
    );
    mig_db.run(
        "INSERT INTO oci_claim_pin_blobs(sysroot_id,generation,repo,digest,verifier_version,readable_by_claim,restore_epoch) VALUES('sr:acme:default:leg','g1','acme/app',?,2,1,0)",
        vec![text(&leg_b)],
    );
    mark_oci_restore_reconcile_pending_db(&mut mig_db);
    assert!(current_oci_restore_epoch_db(&mig_db) >= 1);
    assert!(oci_claim_backfill_needs_scan(&mig_db));
    assert!(
        query_oci_manifest_claim_holders_db(&mig_db, "acme/app", &leg_m, true).is_empty(),
        "R6-H1: pre-R7 manifest pin must not be claim-readable prior to re-verification"
    );
    let unpinned_m = query_oci_manifest_claim_holders_db(&mig_db, "acme/app", &leg_m, false);
    assert_eq!(unpinned_m.len(), 1);
    assert!(
        !unpinned_m[0].readable,
        "R6-H1: unpinned view must mark legacy pin retention-only"
    );
    assert!(
        query_oci_blob_claim_holders_db(&mig_db, "acme/app", &leg_b, true).is_empty(),
        "R6-H1: pre-R7 blob pin must not be claim-readable prior to re-verification"
    );
    let unpinned_b = query_oci_blob_claim_holders_db(&mig_db, "acme/app", &leg_b, false);
    assert_eq!(unpinned_b.len(), 1);
    assert!(!unpinned_b[0].readable);
    assert!(
        is_oci_manifest_pinned(&mig_db, "acme/app", &leg_m),
        "GC retention preserved"
    );

    // Freshly pin at current restore epoch -> readable == true; restore bumps epoch -> readable == false!
    for b in [&leg_b, &leg_sig, &leg_anc] {
        mig_db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at) VALUES(?,10,'e','sealed',1)",
            vec![text(b)],
        );
    }
    mig_db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/app',?,'application/vnd.oci.image.manifest.v1+json',10,'{}',1)",
        vec![text(&leg_m)],
    );
    mig_db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
        vec![text(&leg_m), text(&leg_b)],
    );
    mig_db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,artifact_type,subject_digest,size,annotations_json,created_at) VALUES('acme/app',?,'application/vnd.oci.image.manifest.v1+json',?,?,10,'{}',1)",
        vec![
            text(&leg_ref),
            text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
            text(&leg_m),
        ],
    );
    mig_db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
        vec![text(&leg_ref), text(&leg_sig)],
    );
    mig_db.run(
        "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'blob',?)",
        vec![text(&leg_ref), text(&leg_anc)],
    );
    pin_oci_claim_with_verified_referrers_db(
        &mut mig_db,
        "org-acme",
        "sr:acme:default:leg",
        "g1",
        "acme/app",
        &leg_m,
        &[(leg_ref.clone(), leg_sig.clone())],
        100,
    )
    .unwrap();
    assert!(has_local_oci_claim_pin_db(
        &mig_db,
        "sr:acme:default:leg",
        "g1",
        "acme/app",
        &leg_m
    ));
    assert!(query_oci_blob_claim_holders_db(&mig_db, "acme/app", &leg_b, false)[0].readable);
    // R6-H3: Ancillary blob in referrer stays retained (`len == 1`) with `readable == false`!
    let anc_holders = query_oci_blob_claim_holders_db(&mig_db, "acme/app", &leg_anc, false);
    assert_eq!(anc_holders.len(), 1);
    assert!(
        !anc_holders[0].readable,
        "R6-H3: unverified ancillary blob must be readable=false"
    );
    // Missing `readable` field on wire JSON defaults to `false` (fail-closed!).
    let decoded_h: ClaimPinHolder = serde_json::from_str(
        r#"{"repo":"acme/app","sysroot_id":"sr:acme:default:leg","generation":"g1"}"#,
    )
    .unwrap();
    assert!(!decoded_h.readable);

    // R6-M3: Scoped ListReferrers MUST fail closed with EACCES when generation is None or empty!
    let scoped_grant = Grant {
        tenant: "org-acme".into(),
        ns: "session.s".into(),
        owner: "owner".into(),
        scope: RemoteScope {
            org_id: Some("org:acme".into()),
            sysroot_id: Some("sr:acme:default:leg".into()),
            registry_pull: true,
            registry_repos: vec!["acme/app".into()],
            ..Default::default()
        },
        admin: false,
        tenant_admin: false,
        can_read: false,
        can_write: false,
        volume_generation: None,
        fork_destination: None,
        fork_generation: None,
        kem_kid_hex: None,
        dsa_kid_hex: None,
        ml_dsa_87_pk_b64: None,
        caller_keys: Vec::new(),
        allow_public_unencrypted: false,
        expected_public_root_sha384: None,
        public_staging_revision: None,
    };
    let list_cmd = crate::registry_do::RegistryCommand {
        grant: scoped_grant,
        action: crate::registry_do::RegistryAction::ListReferrers {
            repo: "acme/app".into(),
            subject_digest: leg_m.clone(),
            artifact_type: None,
            n: 20,
            last: String::new(),
        },
    };
    assert_eq!(
        crate::registry_do::dispatch_scoped(&mut mig_db, list_cmd.clone(), u64::MAX, 0, None)
            .unwrap_err(),
        Errno::EACCES,
        "R6-M3: missing claim_generation must fail closed on scoped ListReferrers"
    );
    assert_eq!(
        crate::registry_do::dispatch_scoped(&mut mig_db, list_cmd.clone(), u64::MAX, 0, Some(""))
            .unwrap_err(),
        Errno::EACCES,
        "R6-M3: empty claim_generation must fail closed on scoped ListReferrers"
    );
    // After restore (`mark_oci_restore_reconcile_pending_db`), `restore_epoch` bumps ->
    // previously verified pins immediately lose readability (including scoped ListReferrers!).
    let prev_epoch = current_oci_restore_epoch_db(&mig_db);
    mark_oci_restore_reconcile_pending_db(&mut mig_db);
    assert_eq!(current_oci_restore_epoch_db(&mig_db), prev_epoch + 1);
    assert!(!has_local_oci_claim_pin_db(
        &mig_db,
        "sr:acme:default:leg",
        "g1",
        "acme/app",
        &leg_m
    ));
    assert!(query_oci_manifest_claim_holders_db(&mig_db, "acme/app", &leg_m, true).is_empty());
    assert!(!query_oci_blob_claim_holders_db(&mig_db, "acme/app", &leg_b, false)[0].readable);
    let crate::registry_do::RegistryReply::Referrers(post_restore_refs) =
        crate::registry_do::dispatch_scoped(&mut mig_db, list_cmd, u64::MAX, 0, Some("g1"))
            .unwrap()
    else {
        panic!("expected Referrers reply");
    };
    assert!(
        post_restore_refs.is_empty(),
        "R6-H1: pre-restore referrer pin must not appear in scoped ListReferrers"
    );

    // 2. R6-M1: Strict AUTHORITY ack & list response parsing (never drop outbox on `{"ok":true}`).
    assert_eq!(
        parse_oci_claim_ack_response(r#"{"ok":true}"#).unwrap_err(),
        Errno::EIO
    );
    assert_eq!(
        parse_oci_claim_ack_response(r#"{"ok":false,"rejected_signers":[]}"#).unwrap_err(),
        Errno::EIO
    );
    assert_eq!(
        parse_oci_claim_ack_response(r#"{"ok":true,"rejected_signers":"bad"}"#).unwrap_err(),
        Errno::EIO
    );
    assert_eq!(
        parse_oci_claim_ack_response(r#"{"ok":true,"rejected_signers":[["sr:1","g1"]]}"#).unwrap(),
        vec![("sr:1".to_owned(), "g1".to_owned())]
    );
    assert_eq!(
        parse_oci_claim_backfill_list_response(r#"{"ok":true}"#).unwrap_err(),
        Errno::EIO
    );
    assert_eq!(
        parse_oci_claim_backfill_list_response(r#"{"backfill":[],"has_more":true}"#).unwrap_err(),
        Errno::EIO
    );
    assert!(parse_oci_claim_backfill_list_response(r#"{"backfill":[],"has_more":false}"#).is_ok());

    // 3. R6-H6: Shared inspected-edge work budget bounds dense DAGs (many manifests sharing
    // few distinct blobs) and multi-manifest reverse blob walks!
    let mut g_db = init_test_db("org-acme");
    let idx_root = "b0".repeat(32);
    g_db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/dense',?,'application/vnd.oci.image.index.v1+json',10,'{}',1)",
        vec![text(&idx_root)],
    );
    let shared_blobs: Vec<String> = (0..10).map(|j| format!("b2{j:062x}")).collect();
    for sb in &shared_blobs {
        g_db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at) VALUES(?,1,'e','sealed',1)",
            vec![text(sb)],
        );
    }
    for i in 0..10 {
        let child = format!("b1{i:062x}");
        g_db.run(
            "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/dense',?,'application/vnd.oci.image.manifest.v1+json',10,'{}',1)",
            vec![text(&child)],
        );
        g_db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/dense',?,'manifest',?)",
            vec![text(&idx_root), text(&child)],
        );
        for sb in &shared_blobs {
            g_db.run(
                "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/dense',?,'blob',?)",
                vec![text(&child), text(sb)],
            );
        }
    }
    // Only 11 distinct manifests and 10 distinct blobs, but 110 total edges!
    assert!(
        collect_oci_manifest_graph_split_db_with_edge_limit(
            &g_db,
            "org-acme",
            "acme/dense",
            &idx_root,
            110
        )
        .is_ok()
    );
    assert_eq!(
        collect_oci_manifest_graph_split_db_with_edge_limit(
            &g_db,
            "org-acme",
            "acme/dense",
            &idx_root,
            50
        )
        .unwrap_err(),
        Errno::EINVAL,
        "R6-H6: dense repeated edges exceeding shared budget must fail with EINVAL"
    );
    // Reverse shared budget across multiple referencing manifests:
    record_oci_claim_unresolved_db(
        &mut g_db,
        "sr:acme:default:dense",
        "gd",
        "acme/dense",
        &idx_root,
        "graph_limit_exceeded",
        1,
    );
    let (_, hit_tight) =
        blob_unresolved_claim_holders_with_budget(&g_db, "acme/dense", &shared_blobs[0], 5);
    assert!(
        hit_tight,
        "R6-H6: shared reverse budget exhaustion must return limit_hit=true"
    );
    let (found_hs, hit_wide) =
        blob_unresolved_claim_holders_with_budget(&g_db, "acme/dense", &shared_blobs[0], 200);
    assert!(!hit_wide && found_hs.len() == 1 && !found_hs[0].readable);
    assert!(
        !blob_used_by_unpinned_manifest_with_budget(&g_db, "acme/dense", &shared_blobs[0], 5),
        "R6-H6: shared reverse unpinned check must fail closed on tight budget"
    );
    // Also verify real `OCI_CLAIM_MAX_GRAPH_EDGES` (65_536) via dense shared-blob graph
    // (260 manifests × 260 shared blobs = 67_600 edges; 261 < 512 manifests, 260 < 65_536 blobs)!
    let real_root = "c0".repeat(32);
    g_db.run("BEGIN", vec![]);
    g_db.run(
        "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/realdense',?,'application/vnd.oci.image.index.v1+json',10,'{}',1)",
        vec![text(&real_root)],
    );
    let real_blobs: Vec<String> = (0..260).map(|j| format!("c2{j:062x}")).collect();
    for i in 0..260 {
        let child = format!("c1{i:062x}");
        g_db.run(
            "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/realdense',?,'application/vnd.oci.image.manifest.v1+json',10,'{}',1)",
            vec![text(&child)],
        );
        g_db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/realdense',?,'manifest',?)",
            vec![text(&real_root), text(&child)],
        );
        for sb in &real_blobs {
            g_db.run(
                "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/realdense',?,'blob',?)",
                vec![text(&child), text(sb)],
            );
        }
    }
    g_db.run("COMMIT", vec![]);
    assert_eq!(
        collect_oci_manifest_graph_db(&g_db, "org-acme", "acme/realdense", &real_root).unwrap_err(),
        Errno::EINVAL,
        "R6-H6: > OCI_CLAIM_MAX_GRAPH_EDGES repeated edges must fail with EINVAL"
    );

    // 4. R6-H5 + R6-M8: Enforced `expected_public_root_sha384` on epoch-0 -> epoch-1 seal AND
    // fork destinations, plus live `can_use_public_unencrypted` on BeginReceive/Renew/StageObjects!
    let mut p_db = init_test_db("org-personal-0");
    let vol = VolumeId("official-r7-seal".into());
    let (root_a, nodes_a) = make_plaintext_tree(&vol, b"signed-root-a", None);
    let (root_b, nodes_b) = make_plaintext_tree(&vol, b"wrong-root-b", None);
    let root_a_hex = hex(&root_a);
    let root_b_hex = hex(&root_b);
    let mut p_grant = Grant {
        tenant: "org-personal-0".into(),
        ns: "session.r".into(),
        owner: "root".into(),
        scope: RemoteScope::full(),
        admin: true,
        tenant_admin: true,
        can_read: true,
        can_write: true,
        volume_generation: None,
        fork_destination: None,
        fork_generation: None,
        kem_kid_hex: None,
        dsa_kid_hex: None,
        ml_dsa_87_pk_b64: None,
        caller_keys: Vec::new(),
        allow_public_unencrypted: true,
        expected_public_root_sha384: Some(root_a_hex.clone()),
        public_staging_revision: Some(1),
    };
    rpc(
        &mut p_db,
        &p_grant,
        &vol,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::PublicUnencrypted,
            initial_epoch: None,
        },
    )
    .unwrap();
    // R6-M8: Expired staging (`allow_public_unencrypted = false`) rejects `BeginReceive`!
    let mut expired_g = p_grant.clone();
    expired_g.allow_public_unencrypted = false;
    assert_eq!(
        rpc(&mut p_db, &expired_g, &vol, Op::BeginReceive {})
            .unwrap_err()
            .errno(),
        Errno::EACCES,
        "R6-M8: BeginReceive must fail after staging expiry"
    );
    // While staged, BeginReceive succeeds; once expired, Renew and StageObjects fail EACCES!
    let Reply::Attached { head: rcv_h, .. } =
        rpc(&mut p_db, &p_grant, &vol, Op::BeginReceive {}).unwrap()
    else {
        panic!("expected Attached");
    };
    let rcv_lease = w::Fence::from(&rcv_h);
    assert_eq!(
        rpc(&mut p_db, &expired_g, &vol, Op::Renew { lease: rcv_lease })
            .unwrap_err()
            .errno(),
        Errno::EACCES,
        "R6-M8: Renew must fail after staging expiry"
    );
    assert_eq!(
        rpc(
            &mut p_db,
            &expired_g,
            &vol,
            Op::StageObjects {
                lease: rcv_lease,
                nodes: nodes_b.clone(),
                packs: vec![],
                blocks: vec![],
            },
        )
        .unwrap_err()
        .errno(),
        Errno::EACCES,
        "R6-M8: StageObjects must fail after staging expiry"
    );
    // R6-H5: Grant without `expected_public_root_sha384` fails EACCES (fail-closed!).
    let mut no_exp_g = p_grant.clone();
    no_exp_g.expected_public_root_sha384 = None;
    assert_eq!(
        rpc(
            &mut p_db,
            &no_exp_g,
            &vol,
            Op::Receive {
                request: w::CommitRequest {
                    op_id: [0x51; 16],
                    volume: vol.clone(),
                    expected_incarnation: rcv_h.incarnation,
                    expected_fence: rcv_h.fence,
                    expected_epoch: 0,
                    new_root: root_a,
                    put_nodes: nodes_a.clone(),
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
                snapshot: None,
            },
        )
        .unwrap_err()
        .errno(),
        Errno::EACCES,
        "R6-H5: missing expected_public_root_sha384 must fail closed"
    );
    // R6-H5: Grant for `root_a` rejects sealing `root_b` WITHOUT sealing epoch 1!
    assert_eq!(
        rpc(
            &mut p_db,
            &p_grant,
            &vol,
            Op::Receive {
                request: w::CommitRequest {
                    op_id: [0x52; 16],
                    volume: vol.clone(),
                    expected_incarnation: rcv_h.incarnation,
                    expected_fence: rcv_h.fence,
                    expected_epoch: 0,
                    new_root: root_b,
                    put_nodes: nodes_b,
                    put_packs: vec![],
                    put_blocks: vec![],
                    committed_at: now(),
                },
                snapshot: None,
            },
        )
        .unwrap_err()
        .errno(),
        Errno::EACCES,
        "R6-H5: mismatched root_b must NOT seal PublicUnencrypted volume"
    );
    assert_eq!(head(&p_db, &vol).unwrap_err(), Errno::ENOENT);
    // Exact signed `root_a` succeeds and seals epoch == 1!
    let Reply::Receipt(sealed) = rpc(
        &mut p_db,
        &p_grant,
        &vol,
        Op::Receive {
            request: w::CommitRequest {
                op_id: [0x53; 16],
                volume: vol.clone(),
                expected_incarnation: rcv_h.incarnation,
                expected_fence: rcv_h.fence,
                expected_epoch: 0,
                new_root: root_a,
                put_nodes: nodes_a,
                put_packs: vec![],
                put_blocks: vec![],
                committed_at: now(),
            },
            snapshot: None,
        },
    )
    .unwrap() else {
        panic!("expected Receipt");
    };
    assert_eq!(sealed.head.epoch, 1);
    assert_eq!(sealed.head.root, root_a);
    // R6-H5: Fork destination rejects missing OR mismatched `expected_public_root_sha384`!
    let f_dst = VolumeId("official-r7-fork".into());
    p_grant.fork_destination = Some(f_dst.0.clone());
    let fork_op = Op::Fork {
        request: w::ForkRequest {
            source_volume: vol.clone(),
            source_snapshot: None,
            source_root: root_a,
            new_volume: f_dst.clone(),
            ephemeral_if_unmodified: false,
            created_at: now(),
        },
    };
    assert_eq!(
        rpc_with_fork_policy(&mut p_db, &p_grant, &vol, fork_op.clone(), true, None, None)
            .unwrap_err()
            .errno(),
        Errno::EACCES
    );
    assert_eq!(
        rpc_with_fork_policy(
            &mut p_db,
            &p_grant,
            &vol,
            fork_op.clone(),
            true,
            Some(&root_b_hex),
            None,
        )
        .unwrap_err()
        .errno(),
        Errno::EACCES
    );
    assert_eq!(head(&p_db, &f_dst).unwrap_err(), Errno::ENOENT);
    let Reply::Head(fh) = rpc_with_fork_policy(
        &mut p_db,
        &p_grant,
        &vol,
        fork_op,
        true,
        Some(&root_a_hex),
        None,
    )
    .unwrap() else {
        panic!("expected Head");
    };
    assert_eq!(fh.epoch, 1);
    assert_eq!(fh.root, root_a);
}

#[test]
fn r8_worker_r7_h1_h2_h3_h4_h5_closures() {
    // 1. R7-H1: Older `verifier_version = 2` with EMPTY local pin inventory MUST arm a full
    // repair scan (`OCI_CLAIM_VERIFIER_VERSION == 3`).
    assert_eq!(OCI_CLAIM_VERIFIER_VERSION, 3);
    let mut empty_r6 = init_test_db("org-acme");
    empty_r6.run(
        "INSERT OR REPLACE INTO oci_claim_meta(id,backfill_pending,scan_complete,reconcile_restore,backfill_cursor,verifier_version,scan_target_version,orphan_prune_pending,restore_epoch) VALUES(1,0,1,0,'',2,2,0,0)",
        vec![],
    );
    migrate_oci_claim_schema(&mut empty_r6);
    assert!(
        oci_claim_backfill_needs_scan(&empty_r6),
        "R7-H1: empty-pin upgraded R6 DB must arm a full v3 repair scan"
    );
    assert!(oci_claim_needs_verifier_upgrade(&empty_r6));
    assert_eq!(oci_claim_backfill_state(&empty_r6), (true, String::new()));

    // 2. R7-H2: Rebuilding a missing `oci_claim_meta` row must pick `max(restore_epoch) + 1`
    // across BOTH `oci_claim_pins` and `oci_claim_pin_blobs` (at least `1`) with
    // `reconcile_restore = 1`, invalidating surviving epoch >= 1 pins immediately.
    let mut meta_db = init_test_db("org-acme");
    migrate_oci_claim_schema(&mut meta_db);
    meta_db.run("DELETE FROM oci_claim_meta", vec![]);
    rebuild_missing_oci_claim_meta_db(&mut meta_db);
    assert_eq!(current_oci_restore_epoch_db(&meta_db), 1);
    let m_dig = "d1".repeat(32);
    let b_dig = "d2".repeat(32);
    meta_db.run(
        "INSERT INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at,verifier_version,readable_by_claim,restore_epoch) VALUES('sr:acme:default:s1','g1','acme/app',?,1,?,1,1)",
        vec![text(&m_dig), int(OCI_CLAIM_VERIFIER_VERSION)],
    );
    meta_db.run(
        "INSERT INTO oci_claim_pin_blobs(sysroot_id,generation,repo,digest,verifier_version,readable_by_claim,restore_epoch) VALUES('sr:acme:default:s1','g1','acme/app',?,?,1,5)",
        vec![text(&b_dig), int(OCI_CLAIM_VERIFIER_VERSION)],
    );
    meta_db.run("DELETE FROM oci_claim_meta", vec![]);
    rebuild_missing_oci_claim_meta_db(&mut meta_db);
    assert_eq!(current_oci_restore_epoch_db(&meta_db), 6);
    assert!(oci_claim_backfill_needs_scan(&meta_db));
    assert_eq!(oci_claim_backfill_state(&meta_db), (true, String::new()));
    assert!(query_oci_manifest_claim_holders_db(&meta_db, "acme/app", &m_dig, true).is_empty());
    assert!(query_oci_blob_claim_holders_db(&meta_db, "acme/app", &b_dig, true).is_empty());
    assert!(!query_oci_blob_claim_holders_db(&meta_db, "acme/app", &b_dig, false)[0].readable);
    // Saturated `i64::MAX` epoch clears `readable_by_claim = 0` so pins still cannot match.
    meta_db.run(
        "UPDATE oci_claim_pin_blobs SET restore_epoch=?, readable_by_claim=1",
        vec![int(i64::MAX)],
    );
    meta_db.run("DELETE FROM oci_claim_meta", vec![]);
    rebuild_missing_oci_claim_meta_db(&mut meta_db);
    assert!(query_oci_blob_claim_holders_db(&meta_db, "acme/app", &b_dig, true).is_empty());

    // 3. R7-H3: Blob-only orphan generation is enumerated, pruned, and clears upgrade/backfill!
    let mut orph_db = init_test_db("org-acme");
    migrate_oci_claim_schema(&mut orph_db);
    let orph_b = "e1".repeat(32);
    orph_db.run(
        "INSERT INTO oci_claim_pin_blobs(sysroot_id,generation,repo,digest,verifier_version,readable_by_claim,restore_epoch) VALUES('sr:acme:default:blobonly','g-old','',?,1,0,0)",
        vec![text(&orph_b)],
    );
    mark_oci_restore_reconcile_pending_db(&mut orph_db);
    assert!(oci_claim_needs_verifier_upgrade(&orph_db));
    finish_oci_backfill_scan_db(&mut orph_db);
    assert!(oci_claim_orphan_prune_pending(&orph_db));
    let unseen = list_unseen_local_oci_claim_generations_db(&orph_db, 16);
    assert_eq!(
        unseen,
        vec![("sr:acme:default:blobonly".to_owned(), "g-old".to_owned())],
        "R7-H3: blob-only orphan generation must be enumerated for pruning"
    );
    let removed = apply_confirmed_orphan_prune_db(&mut orph_db, &unseen, &unseen);
    assert_eq!(removed, 1);
    assert!(!oci_claim_orphan_prune_pending(&orph_db));
    assert!(!oci_claim_needs_verifier_upgrade(&orph_db));
    assert!(!oci_claim_backfill_pending(&orph_db));
    assert!(
        number(
            &orph_db,
            "SELECT 1 n FROM oci_claim_pin_blobs LIMIT 1",
            vec![]
        )
        .is_none(),
        "R7-H3: confirmed blob-only orphan rows must be deleted"
    );

    // 4. R7-H4: Mixed-version pull-check fails closed whenever `readable: false` holders were
    // sent and AUTHORITY omits or returns `holder_readability_checked != true`.
    let unreadable = vec![ClaimPinHolder {
        repo: "acme/app".into(),
        sysroot_id: "sr:acme:default:s1".into(),
        generation: "g1".into(),
        readable: false,
    }];
    let readable = vec![ClaimPinHolder {
        repo: "acme/app".into(),
        sysroot_id: "sr:acme:default:s1".into(),
        generation: "g1".into(),
        readable: true,
    }];
    assert!(!pull_check_response_allows_read(
        &serde_json::json!({"allowed": true}),
        &unreadable
    ));
    assert!(!pull_check_response_allows_read(
        &serde_json::json!({"allowed": true, "holder_readability_checked": false}),
        &unreadable
    ));
    assert!(pull_check_response_allows_read(
        &serde_json::json!({"allowed": true, "holder_readability_checked": true}),
        &unreadable
    ));
    assert!(!pull_check_response_allows_read(
        &serde_json::json!({"allowed": false, "holder_readability_checked": true}),
        &unreadable
    ));
    assert!(pull_check_response_allows_read(
        &serde_json::json!({"allowed": true}),
        &readable
    ));

    // 5. R7-H5: Reverse blob unpinned walk charges `edges_remaining` even with NO unresolved
    // claims (no unbudgeted fast path), including returning `false` for `max_edges == 0`.
    let mut rev_db = init_test_db("org-acme");
    let target_blob = "f9".repeat(32);
    rev_db.run(
        "INSERT INTO registry_blobs(digest,size,etag,status,created_at) VALUES(?,1,'e','sealed',1)",
        vec![text(&target_blob)],
    );
    for i in 0..4u8 {
        let md = format!("f0{i:062x}");
        rev_db.run(
            "INSERT INTO registry_manifests(repo,digest,media_type,size,annotations_json,created_at) VALUES('acme/rev',?,'application/vnd.oci.image.manifest.v1+json',10,'{}',1)",
            vec![text(&md)],
        );
        rev_db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/rev',?,'blob',?)",
            vec![text(&md), text(&target_blob)],
        );
        if i < 3 {
            rev_db.run(
                "INSERT INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at,verifier_version,readable_by_claim,restore_epoch) VALUES('sr:acme:default:p','g1','acme/rev',?,1,?,1,0)",
                vec![text(&md), int(OCI_CLAIM_VERIFIER_VERSION)],
            );
        }
    }
    assert!(
        !blob_used_by_unpinned_manifest_with_budget(&rev_db, "acme/rev", &target_blob, 0),
        "R7-H5: max_edges == 0 must return false with zero unresolved claims"
    );
    assert!(
        !blob_used_by_unpinned_manifest_with_budget(&rev_db, "acme/rev", &target_blob, 3),
        "R7-H5: budget exhausted on 3 pinned manifests must return false before 4th unpinned"
    );
    assert!(
        blob_used_by_unpinned_manifest_with_budget(&rev_db, "acme/rev", &target_blob, 4),
        "R7-H5: budget of 4 reaches the 4th unpinned manifest"
    );
    #[derive(Deserialize)]
    struct PlanRow {
        detail: String,
    }
    let plan = rev_db.rows::<PlanRow>(
        "EXPLAIN QUERY PLAN SELECT manifest_digest FROM registry_manifest_refs WHERE repo='acme/rev' AND ref_kind='blob' AND ref_digest=? AND manifest_digest > '' ORDER BY manifest_digest ASC LIMIT 4",
        vec![text(&target_blob)],
    );
    assert!(
        plan.iter()
            .any(|r| r.detail.contains("registry_manifest_refs_rev")),
        "R7-H5: expected covering index registry_manifest_refs_rev in plan: {:?}",
        plan.iter().map(|r| &r.detail).collect::<Vec<_>>()
    );
}

#[test]
fn phase5_factory_reset_volume_purges_all_tables_enforces_authz_and_lineage_break() {
    let tenant = "org-p5-reset".to_owned();
    let mut db = init_test_db(&tenant);
    let alice = TestIdentity::generate();
    let bob = TestIdentity::generate();
    let carol = TestIdentity::generate();
    let dave_admin = TestIdentity::generate();

    let alice_g = alice.grant(&tenant, "u-alice", false);
    let bob_g = bob.grant(&tenant, "u-bob", false);
    let carol_g = carol.grant(&tenant, "u-carol", false);
    let dave_g = dave_admin.grant(&tenant, "u-dave", true);
    let all_iam_kids = vec![
        alice.kem_kid_hex.clone(),
        bob.kem_kid_hex.clone(),
        carol.kem_kid_hex.clone(),
        dave_admin.kem_kid_hex.clone(),
    ];

    let vol = VolumeId("vol-cloud-var".into());
    let sibling = VolumeId("vol-sibling".into());
    let lin_old = generate_lineage_id().unwrap();
    let lin_sibling = generate_lineage_id().unwrap();
    let dek1 = cowtree::VolumeDek::generate().unwrap();
    let dek2 = cowtree::VolumeDek::generate().unwrap();
    let dek_sib = cowtree::VolumeDek::generate().unwrap();

    // Seed sibling volume to verify isolation across factory reset.
    let sib_ctx = cowtree::PackEncryptionCtx::new(lin_sibling, 1, dek_sib.clone()).unwrap();
    let (sib_root, _, sib_nodes) =
        make_encrypted_tree(&sibling, &sib_ctx, b"sib-data", None, false);
    run_rpc_iam(
        &mut db,
        &alice_g,
        &sibling,
        Op::CreateVolume {
            head: empty_head(&sibling, sib_root, 1),
            nodes: sib_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_sibling,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_sibling, 1, &dek_sib)],
                sealed_keyring: vec![],
            }),
        },
        &all_iam_kids,
    )
    .unwrap();

    // Create encrypted `/var` volume with Alice at epoch 1.
    let ctx1 = cowtree::PackEncryptionCtx::new(lin_old, 1, dek1.clone()).unwrap();
    let (root1, _, nodes1) = make_encrypted_tree(&vol, &ctx1, b"secret-var-v1", None, false);
    let Reply::Head(h1) = run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::CreateVolume {
            head: empty_head(&vol, root1, 1),
            nodes: nodes1,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_old,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_old, 1, &dek1)],
                sealed_keyring: vec![],
            }),
        },
        &all_iam_kids,
    )
    .unwrap() else {
        panic!("expected Head");
    };

    // Approve Bob as a second wrap holder, then rotate to epoch 2 with a sealed COWK keyring.
    let bob_wrap_e1: pqc_auth::DekWrapV2 =
        serde_json::from_str(&alice.wrap_for(&bob, lin_old, 1, &dek1).wrap_json).unwrap();
    install_approved_wrap_with_receipt_db(
        &mut db,
        &vol,
        &bob_wrap_e1,
        &[alice.caller_key()],
        Some("req-bob-e1"),
        1,
    )
    .unwrap();

    let Reply::Attached { head: att, .. } = run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::AttachRw {
            mode: WriterMode::Exclusive,
        },
        &all_iam_kids,
    )
    .unwrap() else {
        panic!("expected Attached");
    };
    let mut keyring = cowtree::LineageKeyring::new();
    keyring.insert(lin_old, 1, dek1.clone()).unwrap();
    let sealed_kr = keyring.seal_keyring(lin_old, 2, &dek2).unwrap();
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::RotateKeyEpoch {
            lease: w::Fence::from(&att),
            update: w::KeyEpochUpdate {
                origin_lineage_id: lin_old,
                new_key_epoch: 2,
                wraps: vec![
                    alice.wrap_for(&alice, lin_old, 2, &dek2),
                    alice.wrap_for(&bob, lin_old, 2, &dek2),
                ],
                sealed_keyring: sealed_kr.clone(),
            },
        },
        &all_iam_kids,
    )
    .unwrap();

    // Create 2 snapshots + RO pin + grace pin + staging pin + staged node + handoffs + receipt + pack owner.
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::CreateSnapshot {
            name: "snap-1".into(),
            head: att.clone(),
        },
        &all_iam_kids,
    )
    .unwrap();
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::CreateSnapshot {
            name: "snap-2".into(),
            head: att.clone(),
        },
        &all_iam_kids,
    )
    .unwrap();
    run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::PinRo {
            snapshot: Some("snap-1".into()),
            root: None,
        },
        &all_iam_kids,
    )
    .unwrap();
    grace(&mut db, &att);
    ensure_volume_index(&mut db, &vol);
    let old_pack_id = "aa".repeat(48);
    db.run(
        "INSERT INTO packs(pack_id,size,entry_count,status,etag,created_at,retain_until,owner_volume) VALUES(?,128,1,'sealed','e1',1,0,?)",
        vec![text(&old_pack_id), text(&vol.0)],
    );
    db.run(
        "INSERT INTO staging_pins(id,volume,incarnation,fence,pack_id,expires,verified) VALUES('sp-1',?,?,?,?,?,0)",
        vec![
            text(&vol.0),
            int(att.incarnation),
            int(att.fence),
            text(&old_pack_id),
            int(auth::now() + 300),
        ],
    );
    db.run(
        "INSERT INTO staged_nodes(volume,incarnation,fence,digest,data_b64,expires) VALUES(?,?,?,?,'AA==',?)",
        vec![
            text(&vol.0),
            int(att.incarnation),
            int(att.fence),
            text(&"bb".repeat(48)),
            int(auth::now() + 300),
        ],
    );
    db.run(
        "INSERT INTO volume_pending_rotation_handoffs(volume_id,old_recipient_kid_hex,replacement_recipient_kid_hex,flagged_at) VALUES(?,?,NULL,1)",
        vec![text(&vol.0), text(&carol.kem_kid_hex)],
    );
    db.run(
        "INSERT INTO volume_staged_rotation_handoffs(volume_id,old_recipient_kid_hex,update_json,granter_dsa_pks_json,staged_at) VALUES(?,?,'{}','[]',1)",
        vec![text(&vol.0), text(&carol.kem_kid_hex)],
    );
    save_status(&mut db, &vol, &[9u8; 16], &root1, &w::Status::Pending).unwrap();

    let wraps_before = wrap_count(&db, &vol);
    assert_eq!(wraps_before, 4, "2 epoch-1 + 2 epoch-2 wraps expected");

    // --- Fail-closed Authz checks ---
    // 1. Read-only grant denied (`EACCES`).
    let mut ro_alice = alice_g.clone();
    ro_alice.can_write = false;
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &ro_alice,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: None,
                new_nodes: vec![],
                encryption_mode: None,
                initial_epoch: None,
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // 2. Scope excluding target volume denied (`EACCES`).
    let mut wrong_scope_alice = alice_g.clone();
    wrong_scope_alice.scope.volume_ids = vec!["other-vol".into()];
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &wrong_scope_alice,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: None,
                new_nodes: vec![],
                encryption_mode: None,
                initial_epoch: None,
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // 3. Non-admin writer Carol without active wrap denied (`EACCES`).
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &carol_g,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: None,
                new_nodes: vec![],
                encryption_mode: None,
                initial_epoch: None,
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // 4. Revoked holder Bob denied (`EACCES`), while Alice stays active.
    let _ = apply_revoke_on_volume(&mut db, &vol, std::slice::from_ref(&bob.kem_kid_hex)).unwrap();
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &bob_g,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: None,
                new_nodes: vec![],
                encryption_mode: None,
                initial_epoch: None,
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES)
    );
    // 5. Active reader pin without `force_evict_readers` rejected (`EBUSY`).
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: false,
                new_head: None,
                new_nodes: vec![],
                encryption_mode: None,
                initial_epoch: None,
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EBUSY)
    );

    // --- Cryptographic lineage break rejections (zero rows mutated) ---
    let lin_fresh = generate_lineage_id().unwrap();
    let dek_fresh = cowtree::VolumeDek::generate().unwrap();
    let ctx_fresh = cowtree::PackEncryptionCtx::new(lin_fresh, 1, dek_fresh.clone()).unwrap();
    let (fresh_root, _, fresh_nodes) =
        make_encrypted_tree(&vol, &ctx_fresh, b"clean-blank-var", None, false);

    // Reject reusing `old_origin_lineage_id`!
    let mut same_lin_head = empty_head(&vol, root1, h1.incarnation);
    same_lin_head.encryption = Some(VolumeEncryptionMeta::encrypted(lin_old, 1).unwrap());
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: Some(same_lin_head),
                new_nodes: vec![],
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin_old,
                    new_key_epoch: 1,
                    wraps: vec![alice.wrap_for(&alice, lin_old, 1, &dek_fresh)],
                    sealed_keyring: vec![],
                }),
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Reject non-empty `ancestor_lineages`!
    let mut anc_meta = VolumeEncryptionMeta::encrypted(lin_fresh, 1).unwrap();
    anc_meta.ancestor_lineages = vec![lin_old];
    let mut anc_head = empty_head(&vol, fresh_root, h1.incarnation);
    anc_head.encryption = Some(anc_meta);
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: Some(anc_head),
                new_nodes: fresh_nodes.clone(),
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin_fresh,
                    new_key_epoch: 1,
                    wraps: vec![alice.wrap_for(&alice, lin_fresh, 1, &dek_fresh)],
                    sealed_keyring: vec![],
                }),
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Reject non-empty `sealed_keyring`!
    let mut fresh_head = empty_head(&vol, fresh_root, h1.incarnation);
    fresh_head.encryption = Some(VolumeEncryptionMeta::encrypted(lin_fresh, 1).unwrap());
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: Some(fresh_head.clone()),
                new_nodes: fresh_nodes.clone(),
                encryption_mode: Some(VolumeEncryptionMode::Encrypted),
                initial_epoch: Some(w::KeyEpochUpdate {
                    origin_lineage_id: lin_fresh,
                    new_key_epoch: 1,
                    wraps: vec![alice.wrap_for(&alice, lin_fresh, 1, &dek_fresh)],
                    sealed_keyring: sealed_kr,
                }),
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EINVAL)
    );

    // Confirm zero old state was purged by the rejected attempts above!
    let wraps_before_reset = wrap_count(&db, &vol);
    assert_eq!(
        wraps_before_reset, 2,
        "Alice's 2 wraps survive failed reset attempts"
    );
    assert_eq!(
        number(
            &db,
            "SELECT COUNT(*) n FROM snapshots WHERE volume=?",
            vec![text(&vol.0)]
        ),
        Some(2)
    );

    // --- Atomic Factory Reset + clean blank epoch-1 re-init ---
    let Reply::FactoryReset(res1) = run_rpc_iam(
        &mut db,
        &alice_g,
        &vol,
        Op::FactoryResetVolume {
            expected: None,
            force_evict_readers: true,
            new_head: Some(fresh_head),
            new_nodes: fresh_nodes,
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            initial_epoch: Some(w::KeyEpochUpdate {
                origin_lineage_id: lin_fresh,
                new_key_epoch: 1,
                wraps: vec![alice.wrap_for(&alice, lin_fresh, 1, &dek_fresh)],
                sealed_keyring: vec![],
            }),
        },
        &all_iam_kids,
    )
    .unwrap() else {
        panic!("expected FactoryReset reply");
    };
    assert_eq!(res1.purged_wraps, wraps_before_reset);
    assert_eq!(res1.purged_snapshots, 2);
    assert_eq!(res1.purged_keyrings, 1);
    assert!(res1.new_incarnation > att.incarnation);
    assert_eq!(res1.new_origin_lineage_id, Some(lin_fresh));

    // Verify ALL historical tables were purged for `vol`.
    for (table, col) in [
        ("volume_keyrings", "volume_id"),
        ("volume_dek_request_receipts", "volume_id"),
        ("volume_pending_rotation_handoffs", "volume_id"),
        ("volume_staged_rotation_handoffs", "volume_id"),
        ("snapshots", "volume"),
        ("ro_pins", "volume"),
        ("grace_pins", "volume"),
        ("writer_leases", "volume"),
        ("staging_pins", "volume"),
        ("staged_nodes", "volume"),
        ("receipts", "volume"),
    ] {
        assert_eq!(
            number(
                &db,
                &format!("SELECT COUNT(*) n FROM {table} WHERE {col}=?"),
                vec![text(&vol.0)],
            ),
            Some(0),
            "expected 0 rows in {table} after factory reset"
        );
    }
    assert_eq!(
        wrap_count(&db, &vol),
        1,
        "only the fresh epoch-1 wrap at new_origin_lineage_id must exist"
    );
    assert_eq!(
        string(
            &db,
            "SELECT owner_volume v FROM packs WHERE pack_id=?",
            vec![text(&old_pack_id)]
        ),
        Some(String::new()),
        "old pack owner_volume must be cleared for GC"
    );
    // Clean head matches new_incarnation and new_origin_lineage_id.
    let post_head = head_with_encryption(&mut db, &vol).unwrap();
    assert_eq!(post_head.incarnation, res1.new_incarnation);
    assert_eq!(post_head.root, fresh_root);
    let post_meta = post_head.encryption.unwrap();
    assert_eq!(post_meta.origin_lineage_id, lin_fresh);
    assert_eq!(post_meta.key_epoch, 1);
    assert!(post_meta.ancestor_lineages.is_empty());

    // Sibling volume is completely untouched!
    assert_eq!(wrap_count(&db, &sibling), 1);
    assert_eq!(head(&db, &sibling).unwrap().root, sib_root);

    // --- Tenant admin purge-only reset (without holding a wrap) advances incarnation monotonically ---
    let Reply::FactoryReset(res2) = run_rpc_iam(
        &mut db,
        &dave_g,
        &vol,
        Op::FactoryResetVolume {
            expected: None,
            force_evict_readers: true,
            new_head: None,
            new_nodes: vec![],
            encryption_mode: None,
            initial_epoch: None,
        },
        &all_iam_kids,
    )
    .unwrap() else {
        panic!("expected FactoryReset reply");
    };
    assert_eq!(res2.purged_wraps, 1);
    assert_eq!(res2.purged_snapshots, 0);
    assert_eq!(res2.purged_keyrings, 0);
    assert!(res2.new_incarnation > res1.new_incarnation);
    assert_eq!(res2.new_origin_lineage_id, None);
    assert_eq!(wrap_count(&db, &vol), 0);
    assert_eq!(head(&db, &vol).unwrap_err(), Errno::ENOENT);

    // --- PublicUnencrypted volume rejected unless tenant_admin ---
    let pub_vol = VolumeId("vol-public-sr".into());
    let mut pub_admin = dave_g.clone();
    pub_admin.allow_public_unencrypted = true;
    let (pub_root, pub_nodes) = make_plaintext_tree(&pub_vol, b"sysroot-public", None);
    run_rpc_iam(
        &mut db,
        &pub_admin,
        &pub_vol,
        Op::CreateVolume {
            head: empty_head(&pub_vol, pub_root, 1),
            nodes: pub_nodes,
            encryption_mode: Some(VolumeEncryptionMode::PublicUnencrypted),
            initial_epoch: None,
        },
        &all_iam_kids,
    )
    .unwrap();
    assert_eq!(
        run_rpc_iam(
            &mut db,
            &alice_g,
            &pub_vol,
            Op::FactoryResetVolume {
                expected: None,
                force_evict_readers: true,
                new_head: None,
                new_nodes: vec![],
                encryption_mode: None,
                initial_epoch: None,
            },
            &all_iam_kids,
        )
        .unwrap_err(),
        VolErr::new(Errno::EACCES),
        "non-admin must be denied factory-reset on PublicUnencrypted volume"
    );
    let Reply::FactoryReset(pub_res) = run_rpc_iam(
        &mut db,
        &pub_admin,
        &pub_vol,
        Op::FactoryResetVolume {
            expected: None,
            force_evict_readers: true,
            new_head: None,
            new_nodes: vec![],
            encryption_mode: None,
            initial_epoch: None,
        },
        &all_iam_kids,
    )
    .unwrap() else {
        panic!("expected FactoryReset reply");
    };
    assert!(pub_res.new_incarnation > res2.new_incarnation);
    assert_eq!(head(&db, &pub_vol).unwrap_err(), Errno::ENOENT);
}
