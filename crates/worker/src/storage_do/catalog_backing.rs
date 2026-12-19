use super::leases::validate_volume;
use super::objects::mark;
use super::rotation::apply_revoke_member_keys_cmd_with_iam;
use super::rotation::apply_rotation_handoffs_cmd_with_iam;
use super::rotation::list_rotation_volumes_db;
use super::rotation::pending_rotation_handoff_volumes_db;
use super::rotation::validate_revoke_member_keys_cmd;
use super::rotation::validate_rotation_handoffs_cmd;
use super::schema::ENCRYPTION_SCHEMA;
use super::schema::GENERATIONS;
use super::schema::STORAGE_SCHEMA_VERSION;
use super::schema::apply_catalog_fork_with_options;
use super::schema::inventory_cursor;
use super::schema::migrate_wave_e_columns;
use super::schema::save_inventory_cursor;
use super::*;
use crate::{
    auth,
    db::{self, int, text},
};
use abi::{
    Errno,
    remote_volume::{self as w},
};
use cowtree::{PackId, digest_from_hex, oci_sha256_from_hex};
use serde::Deserialize;
use std::collections::HashSet;

impl StorageVolume {
    pub(super) async fn catalog_verify_backing(&self, req: &mut Request) -> Result<Response> {
        let cmd: CatalogVerifyBackingRequest = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => return error(Errno::EINVAL),
        };
        if digest_from_hex(&cmd.expected_root_sha384).is_err() {
            return error(Errno::EINVAL);
        }
        if cmd.repo.is_some() != cmd.digest.is_some() {
            return error(Errno::EINVAL);
        }
        if cmd.volume_id.is_none() && cmd.repo.is_none() {
            return error(Errno::EINVAL);
        }
        if let (Some(r), Some(d)) = (&cmd.repo, &cmd.digest)
            && (!os_oci::valid_repo_name(r) || oci_sha256_from_hex(d).is_err())
        {
            return error(Errno::EINVAL);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        // Avoid initializing a brand-new empty DO checkpoint for tenants that have never stored
        // volumes or OCI manifests.
        let has_tables = match tx(&self.state, |db| {
            Ok(!strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name='schema_meta'",
                vec![],
            )
            .is_empty())
        }) {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if !has_tables {
            let bucket = match self.env.bucket("FILES") {
                Ok(b) => b,
                Err(_) => return error(Errno::EIO),
            };
            let key = format!("t/{tenant}/meta/checkpoint.json");
            let stored = match bucket.get(key).execute().await {
                Ok(o) => o,
                Err(_) => return error(Errno::EIO),
            };
            if stored.is_none() {
                return Response::from_json(&CatalogVerifyBackingReply {
                    status: "not_found".into(),
                    message: Some(
                        "Catalog backing is not materialized in publisher tenant storage".into(),
                    ),
                });
            }
        }
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        if let Some(vol) = cmd.volume_id.clone() {
            let exp_root = cmd.expected_root_sha384.clone();
            let allow_pub = cmd.allow_public_unencrypted;
            let vol_check = match tx(&self.state, move |db| {
                Ok(verify_volume_backing_db(db, &vol, &exp_root, allow_pub))
            }) {
                Ok(c) => c,
                Err(e) => return error(e),
            };
            match vol_check {
                OciSnapshotRootCheck::Matched => {}
                OciSnapshotRootCheck::NotFound(msg) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "not_found".into(),
                        message: Some(msg),
                    });
                }
                OciSnapshotRootCheck::Mismatch(msg) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "root_mismatch".into(),
                        message: Some(msg),
                    });
                }
                OciSnapshotRootCheck::EncryptionMismatch(msg) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "encryption_mismatch".into(),
                        message: Some(msg),
                    });
                }
                OciSnapshotRootCheck::GraphLimit(msg) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "graph_limit".into(),
                        message: Some(msg),
                    });
                }
            }
        }
        if let (Some(repo), Some(digest)) = (cmd.repo.clone(), cmd.digest.clone()) {
            let t = tenant.clone();
            let r = repo.clone();
            let d = digest.clone();
            let (manifests, blobs, root_media_type) = match tx(&self.state, move |db| {
                collect_oci_manifest_graph_db(db, &t, &r, &d)
            }) {
                Ok(g) => g,
                Err(Errno::ENOENT) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "not_found".into(),
                        message: Some(
                            "Digest-pinned OCI manifest or referenced blobs are not present in publisher repository"
                                .into(),
                        ),
                    });
                }
                Err(Errno::EINVAL | Errno::EFBIG) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "graph_limit".into(),
                        message: Some("OCI manifest graph exceeds admission limits".into()),
                    });
                }
                Err(e) => return error(e),
            };
            let bucket = match self.env.bucket("FILES") {
                Ok(b) => b,
                Err(_) => return error(Errno::EIO),
            };
            let manifest_set: HashSet<String> = manifests.into_iter().collect();
            let blob_set: HashSet<String> = blobs.into_iter().collect();
            match Self::verify_oci_snapshot_in_storage(
                &bucket,
                &tenant,
                &digest,
                &root_media_type,
                &cmd.expected_root_sha384,
                cmd.allow_public_unencrypted,
                &manifest_set,
                &blob_set,
            )
            .await
            {
                Ok(OciSnapshotRootCheck::Matched) => {}
                Ok(OciSnapshotRootCheck::NotFound(msg)) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "not_found".into(),
                        message: Some(msg),
                    });
                }
                Ok(OciSnapshotRootCheck::Mismatch(msg)) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "root_mismatch".into(),
                        message: Some(msg),
                    });
                }
                Ok(OciSnapshotRootCheck::EncryptionMismatch(msg)) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "encryption_mismatch".into(),
                        message: Some(msg),
                    });
                }
                Ok(OciSnapshotRootCheck::GraphLimit(msg)) => {
                    return Response::from_json(&CatalogVerifyBackingReply {
                        status: "graph_limit".into(),
                        message: Some(msg),
                    });
                }
                Err(e) => return error(e),
            }
        }
        Response::from_json(&CatalogVerifyBackingReply {
            status: "matched".into(),
            message: None,
        })
    }

    pub(super) async fn oci_claim_pin(&self, req: &mut Request) -> Result<Response> {
        let cmd: OciClaimPinRequest = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => return error(Errno::EINVAL),
        };
        if !os_oci::valid_repo_name(&cmd.repo)
            || oci_sha256_from_hex(&cmd.digest).is_err()
            || cmd.sysroot_id.is_empty()
            || cmd.generation.is_empty()
        {
            return error(Errno::EINVAL);
        }
        if let Some(ref exp_root) = cmd.expected_root_sha384
            && digest_from_hex(exp_root).is_err()
        {
            return error(Errno::EINVAL);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let graph_res = {
            let t = tenant.clone();
            let repo = cmd.repo.clone();
            let digest = cmd.digest.clone();
            tx(&self.state, move |db| {
                collect_oci_manifest_graph_db(db, &t, &repo, &digest)
            })
        };
        let (manifests, blobs, root_media_type) = match graph_res {
            Ok(g) => g,
            Err(Errno::ENOENT) => {
                return Response::from_json(&OciClaimPinReply {
                    status: "not_found".into(),
                    message: Some(
                        "Digest-pinned OCI manifest or referenced blobs are not present in target repository"
                            .into(),
                    ),
                    verified_mldsa_kid: None,
                    verified_slh_kid: None,
                });
            }
            Err(Errno::EINVAL | Errno::EFBIG) => {
                return Response::from_json(&OciClaimPinReply {
                    status: "graph_limit".into(),
                    message: Some("OCI manifest graph exceeds admission limits".into()),
                    verified_mldsa_kid: None,
                    verified_slh_kid: None,
                });
            }
            Err(e) => return error(e),
        };
        let manifest_set: HashSet<String> = manifests.into_iter().collect();
        let blob_set: HashSet<String> = blobs.into_iter().collect();
        let bucket = match self.env.bucket("FILES") {
            Ok(b) => b,
            Err(_) => return error(Errno::EIO),
        };
        if let Some(exp_root) = cmd.expected_root_sha384.as_deref() {
            match Self::verify_oci_snapshot_in_storage(
                &bucket,
                &tenant,
                &cmd.digest,
                &root_media_type,
                exp_root,
                cmd.allow_public_unencrypted,
                &manifest_set,
                &blob_set,
            )
            .await
            {
                Ok(OciSnapshotRootCheck::Matched) => {}
                Ok(OciSnapshotRootCheck::NotFound(msg)) => {
                    return Response::from_json(&OciClaimPinReply {
                        status: "not_found".into(),
                        message: Some(msg),
                        verified_mldsa_kid: None,
                        verified_slh_kid: None,
                    });
                }
                Ok(
                    OciSnapshotRootCheck::Mismatch(msg)
                    | OciSnapshotRootCheck::EncryptionMismatch(msg),
                ) => {
                    return Response::from_json(&OciClaimPinReply {
                        status: "root_mismatch".into(),
                        message: Some(msg),
                        verified_mldsa_kid: None,
                        verified_slh_kid: None,
                    });
                }
                Ok(OciSnapshotRootCheck::GraphLimit(msg)) => {
                    return Response::from_json(&OciClaimPinReply {
                        status: "graph_limit".into(),
                        message: Some(msg),
                        verified_mldsa_kid: None,
                        verified_slh_kid: None,
                    });
                }
                Err(e) => return error(e),
            }
        }
        // Phase 3 R5 (R4-H2): Require and retain at least one cryptographically verified,
        // release-authorized `os.oci.artifact.v4` dual-signature referrer over the exact top-level
        // manifest bytes before marking a public registry-only OCI claim `ready`.
        let mut verified_kids: Option<(String, String)> = None;
        let mut verified_refs: Vec<(String, String)> = Vec::new();
        if cmd.allow_public_unencrypted {
            let Some(trust_json) = cmd.release_trust_json.as_deref() else {
                return Response::from_json(&OciClaimPinReply {
                    status: "signature_required".into(),
                    message: Some(
                        "Public registry-only OCI claim requires active release trust to verify signature referrer"
                            .into(),
                    ),
                    verified_mldsa_kid: None,
                    verified_slh_kid: None,
                });
            };
            let verified = match self
                .verify_oci_release_referrer_in_storage(
                    &bucket,
                    &tenant,
                    &cmd.repo,
                    &cmd.digest,
                    trust_json,
                    &manifest_set,
                    &blob_set,
                )
                .await
            {
                Ok(v) => v,
                Err(e) => return error(e),
            };
            let Some((ref_dig, blob_hex, mldsa_kid, slh_kid)) = verified else {
                return Response::from_json(&OciClaimPinReply {
                    status: "signature_required".into(),
                    message: Some(
                        "Public registry-only OCI claim requires at least one verified release-authorized os.oci.artifact.v4 dual-signature referrer"
                            .into(),
                    ),
                    verified_mldsa_kid: None,
                    verified_slh_kid: None,
                });
            };
            verified_refs.push((ref_dig, blob_hex));
            verified_kids = Some((mldsa_kid, slh_kid));
        }
        let now = auth::now();
        let t_pin = tenant.clone();
        let pin_res = tx(&self.state, move |db| {
            let before = checkpoint(db)?;
            pin_oci_claim_with_verified_referrers_db(
                db,
                &t_pin,
                &cmd.sysroot_id,
                &cmd.generation,
                &cmd.repo,
                &cmd.digest,
                &verified_refs,
                now,
            )?;
            advance(db, &before)?;
            Ok(())
        });
        match pin_res {
            Ok(()) => {}
            Err(Errno::ENOENT) => {
                return Response::from_json(&OciClaimPinReply {
                    status: "not_found".into(),
                    message: Some("OCI manifest disappeared before pin completed".into()),
                    verified_mldsa_kid: None,
                    verified_slh_kid: None,
                });
            }
            Err(Errno::EINVAL | Errno::EFBIG) => {
                return Response::from_json(&OciClaimPinReply {
                    status: "graph_limit".into(),
                    message: Some("OCI manifest graph exceeds admission limits".into()),
                    verified_mldsa_kid: None,
                    verified_slh_kid: None,
                });
            }
            Err(e) => return error(e),
        }
        self.ready.set(false);
        if let Err(e) = self.finish_checkpoint(&tenant).await {
            return error(e);
        }
        self.ready.set(true);
        let (verified_mldsa_kid, verified_slh_kid) = verified_kids.unzip();
        Response::from_json(&OciClaimPinReply {
            status: "pinned".into(),
            message: None,
            verified_mldsa_kid,
            verified_slh_kid,
        })
    }

    pub(super) async fn oci_claim_unpin(&self, req: &mut Request) -> Result<Response> {
        let cmd: OciClaimUnpinRequest = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => return error(Errno::EINVAL),
        };
        if cmd.sysroot_id.is_empty() || cmd.generation.is_empty() {
            return error(Errno::EINVAL);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        // Fast path: if this tenant DO has never been initialized (e.g. deleting a legacy
        // digest-only OCI claim with no storage state), there are no pins to release.
        let uninitialized = tx(&self.state, |db| {
            Ok(strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name='schema_meta'",
                vec![],
            )
            .is_empty())
        })
        .unwrap_or(false);
        if uninitialized {
            let has_checkpoint = match self.env.bucket("FILES") {
                Ok(b) => match b.head(format!("t/{tenant}/meta/checkpoint.json")).await {
                    Ok(opt) => opt.is_some(),
                    Err(_) => return error(Errno::EIO),
                },
                Err(_) => return error(Errno::EIO),
            };
            if !has_checkpoint {
                return Response::ok("");
            }
        }
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let changed = match tx(&self.state, move |db| {
            let before = checkpoint(db)?;
            let removed = unpin_oci_claim_db(db, &cmd.sysroot_id, &cmd.generation);
            if removed {
                advance(db, &before)?;
            }
            Ok(removed)
        }) {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if changed {
            self.ready.set(false);
            if let Err(e) = self.finish_checkpoint(&tenant).await {
                return error(e);
            }
            self.ready.set(true);
        }
        Response::ok("")
    }

    pub(super) async fn catalog_fork(&self, req: &mut Request) -> Result<Response> {
        let wire: CatalogForkRequest = serde_json::from_str(&req.text().await?)?;
        let cmd = wire.fork;
        let source_snapshot = wire.source_snapshot;
        let dst_allow_public_unencrypted = wire.dst_allow_public_unencrypted;
        let dst_expected_public_root_sha384 = wire.dst_expected_public_root_sha384;
        let source_is_catalog_volume = wire.source_is_catalog_volume;
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let commit = cmd.commit.is_some();
        let result = tx(&self.state, move |db| {
            apply_catalog_fork_with_options(
                db,
                cmd,
                source_snapshot.as_deref(),
                dst_allow_public_unencrypted,
                dst_expected_public_root_sha384.as_deref(),
                source_is_catalog_volume,
            )
        });
        match result {
            Ok(head) => {
                if commit {
                    self.ready.set(false);
                    if let Err(e) = self.finish_checkpoint(&tenant).await {
                        return error(e);
                    }
                    self.ready.set(true);
                }
                Response::from_json(&head)
            }
            Err(e) => error(e),
        }
    }

    pub(super) async fn revoke_member_keys(&self, req: &mut Request) -> Result<Response> {
        let wire: RevokeMemberKeysWire = match serde_json::from_str(&req.text().await?) {
            Ok(w) => w,
            Err(_) => return error(Errno::EINVAL),
        };
        let cmd = wire.cmd;
        let iam_by_vol = wire.iam_allowed_kids_by_volume;
        if validate_revoke_member_keys_cmd(&cmd).is_err() {
            return error(Errno::EINVAL);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        // Avoid initializing brand-new empty DO checkpoints for tenants that have never stored
        // volumes, while strictly propagating any SQLite/R2 probe failure as HTTP 500 (never 200).
        let has_tables = match tx(&self.state, |db| {
            Ok(!strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB '__miniflare_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'",
                vec![],
            )
            .is_empty())
        }) {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if !has_tables {
            let bucket = match self.env.bucket("FILES") {
                Ok(b) => b,
                Err(_) => return error(Errno::EIO),
            };
            let anchor_key = format!("t/{tenant}/meta/checkpoint.json");
            let has_anchor = match bucket.head(anchor_key).await {
                Ok(opt) => opt.is_some(),
                Err(_) => return error(Errno::EIO),
            };
            if !has_anchor {
                return Response::from_json(&RevokeMemberKeysOutcome::default());
            }
        }
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let result = tx(&self.state, move |db| {
            let before = checkpoint(db)?;
            let outcome = apply_revoke_member_keys_cmd_with_iam(db, &cmd, iam_by_vol.as_ref())?;
            if outcome.revoked_volumes > 0 {
                advance(db, &before)?;
            }
            Ok(outcome)
        });
        match result {
            Ok(outcome) => {
                if outcome.revoked_volumes > 0 {
                    self.ready.set(false);
                    if let Err(e) = self.finish_checkpoint(&tenant).await {
                        return error(e);
                    }
                    self.ready.set(true);
                }
                Response::from_json(&outcome)
            }
            Err(e) => error(e),
        }
    }

    pub(super) async fn volume_active_wrap_holders(&self, req: &mut Request) -> Result<Response> {
        let cmd: ActiveWrapHoldersCmd = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => return error(Errno::EINVAL),
        };
        if validate_volume(&cmd.volume_id).is_err() {
            return error(Errno::EINVAL);
        }
        if let Some(ref ck) = cmd.caller_kem_kid_hex
            && !w::is_valid_key_id_hex(ck)
        {
            return error(Errno::EINVAL);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        let has_tables = match tx(&self.state, |db| {
            Ok(!strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB '__miniflare_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'",
                vec![],
            )
            .is_empty())
        }) {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if !has_tables {
            let bucket = match self.env.bucket("FILES") {
                Ok(b) => b,
                Err(_) => return error(Errno::EIO),
            };
            let anchor_key = format!("t/{tenant}/meta/checkpoint.json");
            let has_anchor = match bucket.head(anchor_key).await {
                Ok(opt) => opt.is_some(),
                Err(_) => return error(Errno::EIO),
            };
            if !has_anchor {
                return Response::from_json(&ActiveWrapHoldersReply::default());
            }
        }
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let vol = cmd.volume_id;
        let caller_kid = cmd.caller_kem_kid_hex;
        match tx(&self.state, move |db| {
            active_wrap_holders_db(db, &vol, caller_kid.as_deref())
        }) {
            Ok(reply) => Response::from_json(&reply),
            Err(e) => error(e),
        }
    }

    pub(super) async fn install_approved_wrap(&self, req: &mut Request) -> Result<Response> {
        let cmd: InstallApprovedWrapCmd = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => {
                return Ok(Response::from_json(&serde_json::json!({
                    "error": "invalid_request",
                }))?
                .with_status(400));
            }
        };
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return Ok(Response::from_json(&serde_json::json!({
                "error": "forbidden",
            }))?
            .with_status(403));
        }
        let _guard = self.gate.lock().await;
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let res = db::transact(&self.state, move |db| {
            let before = match checkpoint(db) {
                Ok(b) => b,
                Err(_) => return (Err(InstallWrapErr::Internal), false),
            };
            match install_approved_wrap_with_receipt_db(
                db,
                &cmd.volume_id,
                &cmd.wrap,
                &cmd.caller_keys,
                cmd.request_id.as_deref(),
                cmd.attempt_seq,
            ) {
                Ok(()) => match advance(db, &before) {
                    Ok(()) => (Ok(()), true),
                    Err(_) => (Err(InstallWrapErr::Internal), false),
                },
                Err(e) => (Err(e), false),
            }
        })?;
        match res {
            Ok(()) => {
                self.ready.set(false);
                if let Err(e) = self.finish_checkpoint(&tenant).await {
                    return error(e);
                }
                self.ready.set(true);
                Response::from_json(&serde_json::json!({ "ok": true }))
            }
            Err(e) => {
                let (status, code) = e.status_and_code();
                Ok(Response::from_json(&serde_json::json!({
                    "error": code,
                    "rekey_required": matches!(e, InstallWrapErr::RekeyRequired),
                }))?
                .with_status(status))
            }
        }
    }

    pub(super) async fn check_approved_wrap_receipt(&self, req: &mut Request) -> Result<Response> {
        let cmd: CheckApprovedWrapReceiptCmd = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => {
                return Ok(Response::from_json(&serde_json::json!({
                    "error": "invalid_request",
                }))?
                .with_status(400));
            }
        };
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return Ok(Response::from_json(&serde_json::json!({
                "error": "forbidden",
            }))?
            .with_status(403));
        }
        let _guard = self.gate.lock().await;
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let res = db::transact(&self.state, move |db| {
            let before = if cmd.fence_if_absent {
                match checkpoint(db) {
                    Ok(b) => Some(b),
                    Err(_) => return (Err(Errno::EIO), false),
                }
            } else {
                None
            };
            match check_approved_wrap_receipt_db(
                db,
                &cmd.volume_id,
                &cmd.request_id,
                cmd.recipient_kid_hex.as_deref(),
                cmd.fence_if_absent,
                cmd.fence_attempt_seq,
            ) {
                Ok((reply, mutated)) => {
                    if mutated
                        && let Some(ref b) = before
                        && advance(db, b).is_err()
                    {
                        return (Err(Errno::EIO), false);
                    }
                    (Ok((reply, mutated)), mutated)
                }
                Err(e) => (Err(e), false),
            }
        })?;
        match res {
            Ok((reply, mutated)) => {
                if mutated {
                    self.ready.set(false);
                    if let Err(e) = self.finish_checkpoint(&tenant).await {
                        return error(e);
                    }
                    self.ready.set(true);
                }
                Response::from_json(&reply)
            }
            Err(e) => error(e),
        }
    }

    pub(super) async fn list_rotation_volumes(&self, req: &mut Request) -> Result<Response> {
        let cmd: ListRotationVolumesCmd = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => return error(Errno::EINVAL),
        };
        if !w::is_valid_key_id_hex(&cmd.recipient_kid_hex) {
            return error(Errno::EINVAL);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        let has_tables = match tx(&self.state, |db| {
            Ok(!strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB '__miniflare_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'",
                vec![],
            )
            .is_empty())
        }) {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if !has_tables {
            let bucket = match self.env.bucket("FILES") {
                Ok(b) => b,
                Err(_) => return error(Errno::EIO),
            };
            let anchor_key = format!("t/{tenant}/meta/checkpoint.json");
            let has_anchor = match bucket.head(anchor_key).await {
                Ok(opt) => opt.is_some(),
                Err(_) => return error(Errno::EIO),
            };
            if !has_anchor {
                return Response::from_json(&serde_json::json!({ "volumes": [] }));
            }
        }
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let kid = cmd.recipient_kid_hex;
        match tx(&self.state, move |db| list_rotation_volumes_db(db, &kid)) {
            Ok(volumes) => Response::from_json(&serde_json::json!({ "volumes": volumes })),
            Err(e) => error(e),
        }
    }

    pub(super) async fn pending_rotation_handoffs(&self, req: &mut Request) -> Result<Response> {
        let cmd: PendingRotationHandoffsCmd = match serde_json::from_str(&req.text().await?) {
            Ok(c) => c,
            Err(_) => return error(Errno::EINVAL),
        };
        if !w::is_valid_key_id_hex(&cmd.old_recipient_kid_hex) {
            return error(Errno::EINVAL);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        let has_tables = match tx(&self.state, |db| {
            Ok(!strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB '__miniflare_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'",
                vec![],
            )
            .is_empty())
        }) {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if !has_tables {
            let bucket = match self.env.bucket("FILES") {
                Ok(b) => b,
                Err(_) => return error(Errno::EIO),
            };
            let anchor_key = format!("t/{tenant}/meta/checkpoint.json");
            let has_anchor = match bucket.head(anchor_key).await {
                Ok(opt) => opt.is_some(),
                Err(_) => return error(Errno::EIO),
            };
            if !has_anchor {
                return Response::from_json(
                    &serde_json::json!({ "volume_ids": Vec::<String>::new() }),
                );
            }
        }
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let old_kid = cmd.old_recipient_kid_hex;
        match tx(&self.state, move |db| {
            pending_rotation_handoff_volumes_db(db, &old_kid)
        }) {
            Ok(volume_ids) => Response::from_json(&serde_json::json!({ "volume_ids": volume_ids })),
            Err(e) => error(e),
        }
    }

    pub(super) async fn rotation_handoffs(&self, req: &mut Request) -> Result<Response> {
        let wire: RotationHandoffsWire = match serde_json::from_str(&req.text().await?) {
            Ok(w) => w,
            Err(_) => return error(Errno::EINVAL),
        };
        let cmd = wire.cmd;
        let iam_by_vol = wire.iam_allowed_kids_by_volume;
        if let Err(e) = validate_rotation_handoffs_cmd(&cmd) {
            return error(e);
        }
        let tenant = cmd.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let _guard = self.gate.lock().await;
        let has_tables = match tx(&self.state, |db| {
            Ok(!strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB '__miniflare_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'",
                vec![],
            )
            .is_empty())
        }) {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if !has_tables {
            let bucket = match self.env.bucket("FILES") {
                Ok(b) => b,
                Err(_) => return error(Errno::EIO),
            };
            let anchor_key = format!("t/{tenant}/meta/checkpoint.json");
            let has_anchor = match bucket.head(anchor_key).await {
                Ok(opt) => opt.is_some(),
                Err(_) => return error(Errno::EIO),
            };
            if !has_anchor {
                return Response::from_json(&RotationHandoffsOutcome::default());
            }
        }
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let result = tx(&self.state, move |db| {
            let before = checkpoint(db)?;
            let outcome = apply_rotation_handoffs_cmd_with_iam(db, &cmd, iam_by_vol.as_ref())?;
            if outcome.applied > 0 || outcome.staged > 0 {
                advance(db, &before)?;
            }
            Ok(outcome)
        });
        match result {
            Ok(outcome) => {
                if outcome.applied > 0 || outcome.staged > 0 {
                    self.ready.set(false);
                    if let Err(e) = self.finish_checkpoint(&tenant).await {
                        return error(e);
                    }
                    self.ready.set(true);
                }
                Response::from_json(&outcome)
            }
            Err(e) => error(e),
        }
    }

    pub(super) async fn ensure_ready(&self, tenant: &str) -> VResult<()> {
        if self.ready.get() {
            return Ok(());
        }
        let t = tenant.to_owned();
        let (local, previous, pending) = tx(&self.state, move |db| {
            let tables = strings(
                db,
                "SELECT name v FROM sqlite_master WHERE type='table' AND name NOT GLOB '__miniflare_*' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'",
                vec![],
            );
            let fresh = tables.is_empty();
            if fresh {
                for sql in SCHEMA {
                    db.run(sql, vec![]);
                }
                db.run(
                    "INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq,pending_publish) VALUES(?,?,1,0,?,0,1)",
                    vec![
                        int(STORAGE_SCHEMA_VERSION),
                        text(&t),
                        text(&auth::random_token()),
                    ],
                );
            } else if !tables.iter().any(|s| s == "schema_meta")
                || number(
                    db,
                    "SELECT 1 n FROM pragma_table_info('schema_meta') WHERE name='version'",
                    vec![],
                )
                .is_none()
                || number(db, "SELECT version n FROM schema_meta", vec![])
                    != Some(STORAGE_SCHEMA_VERSION.into())
            {
                return Err(Errno::EPROTONOSUPPORT);
            }
            db.run(GENERATIONS, vec![]);
            for sql in ENCRYPTION_SCHEMA {
                db.run(sql, vec![]);
            }
            let needs_oci_backfill = !fresh && !tables.iter().any(|s| s == "oci_claim_meta");
            migrate_oci_claim_schema(db);
            if fresh {
                db.run(
                    "INSERT OR IGNORE INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending) VALUES(1, 0, 1, 0, '', ?1, ?1, 0)",
                    vec![int(OCI_CLAIM_VERIFIER_VERSION)],
                );
            } else if needs_oci_backfill
                || number(db, "SELECT 1 n FROM oci_claim_meta WHERE id=1", vec![]).is_none()
            {
                rebuild_missing_oci_claim_meta_db(db);
            }
            migrate_wave_e_columns(db);
            if string(db, "SELECT tenant v FROM schema_meta", vec![]).as_ref() != Some(&t) {
                return Err(Errno::EACCES);
            }
            Ok((
                checkpoint(db)?,
                string(
                    db,
                    "SELECT prev_checkpoint v FROM schema_meta WHERE prev_checkpoint IS NOT NULL",
                    vec![],
                )
                .map(|s| parse::<Checkpoint>(&s))
                .transpose()?,
                number(db, "SELECT pending_publish n FROM schema_meta", vec![]) == Some(1),
            ))
        })?;
        let bucket = self.env.bucket("FILES").map_err(|_| Errno::EIO)?;
        let key = format!("t/{tenant}/meta/checkpoint.json");
        let stored = bucket.get(key).execute().await.map_err(|_| Errno::EIO)?;
        let anchor = if let Some(obj) = stored {
            Some(parse::<Checkpoint>(
                &obj.body()
                    .ok_or(Errno::EIO)?
                    .text()
                    .await
                    .map_err(|_| Errno::EIO)?,
            )?)
        } else {
            None
        };
        if anchor.as_ref() != Some(&local) && !(pending && anchor == previous) {
            let old = anchor.ok_or(Errno::EIO)?;
            tx(&self.state, move |db| rotate(db, &old))?;
        }
        self.finish_checkpoint(tenant).await?;
        self.ready.set(true);
        Ok(())
    }
    pub(super) async fn finish_checkpoint(&self, tenant: &str) -> VResult<()> {
        let (pending, verify) = tx(&self.state, |db| {
            Ok((
                number(db, "SELECT pending_publish n FROM schema_meta", vec![]) == Some(1),
                number(db, "SELECT verify_restore n FROM schema_meta", vec![]) == Some(1),
            ))
        })?;
        if !pending {
            return Ok(());
        }
        if verify {
            let bucket = self.env.bucket("FILES").map_err(|_| Errno::EIO)?;
            #[derive(Deserialize)]
            struct SealedPack {
                pack_id: String,
                size: u32,
                etag: String,
            }
            let packs = tx(&self.state, |db| {
                Ok(db.rows::<SealedPack>(
                    "SELECT pack_id,size,etag FROM packs WHERE status='sealed'",
                    vec![],
                ))
            })?;
            for p in packs {
                let object = bucket
                    .head(pack_key(tenant, &PackId(p.pack_id.clone())))
                    .await
                    .map_err(|_| Errno::EIO)?;
                if object.is_some_and(|o| o.size() == u64::from(p.size) && o.etag() == p.etag) {
                    continue;
                }
                tx(&self.state, move |db| {
                    db.run(
                        "UPDATE packs SET status='corrupt' WHERE pack_id=?",
                        vec![text(&p.pack_id)],
                    );
                    db.run("DELETE FROM blocks WHERE pack_id=?", vec![text(&p.pack_id)]);
                    db.run(
                        "DELETE FROM pack_entries WHERE pack_id=?",
                        vec![text(&p.pack_id)],
                    );
                    Ok(())
                })?;
            }
            #[derive(Deserialize)]
            struct SealedRegBlob {
                digest: String,
                #[serde(deserialize_with = "db::exact_u64")]
                size: u64,
                etag: String,
            }
            let reg_blobs = tx(&self.state, |db| {
                Ok(db.rows::<SealedRegBlob>(
                    "SELECT digest, CAST(size AS TEXT) size, etag FROM registry_blobs WHERE status='sealed'",
                    vec![],
                ))
            })?;
            for b in reg_blobs {
                let object = bucket
                    .head(oci_blob_key_hex(tenant, &b.digest))
                    .await
                    .map_err(|_| Errno::EIO)?;
                if object.is_some_and(|o| o.size() == b.size && o.etag() == b.etag) {
                    continue;
                }
                tx(&self.state, move |db| {
                    db.run(
                        "UPDATE registry_blobs SET status='corrupt' WHERE digest=?",
                        vec![text(&b.digest)],
                    );
                    Ok(())
                })?;
            }
            let volumes = tx(&self.state, |db| {
                Ok(strings(db, "SELECT volume v FROM volumes", vec![]))
            })?;
            for v in volumes {
                tx(&self.state, move |db| {
                    let roots = strings(
                        db,
                        "SELECT root v FROM volumes WHERE volume=?1 UNION SELECT root FROM snapshots WHERE volume=?1 UNION SELECT root FROM ro_pins WHERE volume=?1 AND expires>?2",
                        vec![text(&v), int(auth::now())],
                    );
                    if mark(db, roots)?.incomplete {
                        db.run(
                            "INSERT OR IGNORE INTO quarantined_volumes VALUES(?)",
                            vec![text(&v)],
                        );
                    } else {
                        db.run(
                            "DELETE FROM quarantined_volumes WHERE volume=?",
                            vec![text(&v)],
                        );
                    }
                    Ok(())
                })?;
            }
        }
        let cp = tx(&self.state, |db| checkpoint(db))?;
        self.env
            .bucket("FILES")
            .map_err(|_| Errno::EIO)?
            .put(format!("t/{tenant}/meta/checkpoint.json"), json(&cp)?)
            .execute()
            .await
            .map_err(|_| Errno::EIO)?;
        tx(&self.state, |db| {
            db.run(
                "UPDATE schema_meta SET pending_publish=0,verify_restore=0",
                vec![],
            );
            Ok(())
        })
    }
    /// Reconcile bounded pages across all four tenant R2 prefixes on each alarm (`cas`,
    /// `oci/sha256`, `manifests`, `uploads`). A PUT can finish after the gateway and its
    /// SQLite reservation have disappeared, including after a restore or an earlier sweep.
    pub(super) async fn inventory(&self, tenant: &str, retain: u64) -> Result<()> {
        let cursors = tx(&self.state, |db| {
            Ok((
                inventory_cursor(db, "cas"),
                inventory_cursor(db, "oci_blobs"),
                inventory_cursor(db, "manifests"),
                inventory_cursor(db, "uploads"),
            ))
        })
        .map_err(|_| Error::RustError("inventory cursor".into()))?;
        let bucket = self.env.bucket("FILES")?;

        let cas_prefix = format!("t/{tenant}/cas/");
        let mut listing = bucket.list().prefix(&cas_prefix).limit(100);
        if let Some(c) = cursors.0 {
            listing = listing.cursor(c);
        }
        let cas_page = listing.execute().await?;
        let cas_next = cas_page.cursor();
        let cas_ids: Vec<String> = cas_page
            .objects()
            .into_iter()
            .filter_map(|obj| obj.key().strip_prefix(&cas_prefix).map(str::to_owned))
            .collect();

        let oci_prefix = format!("t/{tenant}/oci/sha256/");
        let mut listing = bucket.list().prefix(&oci_prefix).limit(100);
        if let Some(c) = cursors.1 {
            listing = listing.cursor(c);
        }
        let oci_page = listing.execute().await?;
        let oci_next = oci_page.cursor();
        let oci_ids: Vec<String> = oci_page
            .objects()
            .into_iter()
            .filter_map(|obj| obj.key().strip_prefix(&oci_prefix).map(str::to_owned))
            .collect();

        let mprefix = format!("t/{tenant}/manifests/");
        let mut listing = bucket.list().prefix(&mprefix).limit(100);
        if let Some(c) = cursors.2 {
            listing = listing.cursor(c);
        }
        let mpage = listing.execute().await?;
        let mnext = mpage.cursor();
        let mkeys: Vec<(String, String)> = mpage
            .objects()
            .into_iter()
            .filter_map(|obj| {
                let key = obj.key();
                let dig = key.strip_prefix(&mprefix)?.to_owned();
                Some((key, dig))
            })
            .collect();

        let uprefix = format!("t/{tenant}/uploads/");
        let mut listing = bucket.list().prefix(&uprefix).limit(100);
        if let Some(c) = cursors.3 {
            listing = listing.cursor(c);
        }
        let upage = listing.execute().await?;
        let unext = upage.cursor();
        let ukeys: Vec<String> = upage.objects().into_iter().map(|obj| obj.key()).collect();

        tx(&self.state, move |db| {
            for (prefix, cursor) in [
                ("cas", cas_next),
                ("oci_blobs", oci_next),
                ("manifests", mnext),
                ("uploads", unext),
            ] {
                save_inventory_cursor(db, prefix, cursor.as_deref());
            }
            let now = auth::now();
            let delete_at = now.saturating_add(retain);
            for id in cas_ids {
                if digest_from_hex(&id).is_ok() {
                    db.run(
                        "INSERT OR IGNORE INTO gc_pending_deletes(namespace, pack_id, in_flight, delete_after)
                         SELECT 'cas', ?1, 0, ?2
                         WHERE NOT EXISTS(SELECT 1 FROM packs WHERE pack_id=?1)
                           AND NOT EXISTS(SELECT 1 FROM staging_pins WHERE volume!='__registry__' AND pack_id=?1 AND expires>?3)",
                        vec![text(&id), int(delete_at), int(now)],
                    );
                }
            }
            for id in oci_ids {
                if oci_sha256_from_hex(&id).is_ok() {
                    db.run(
                        "INSERT OR IGNORE INTO gc_pending_deletes(namespace, pack_id, in_flight, delete_after)
                         SELECT 'oci', ?1, 0, ?2
                         WHERE NOT EXISTS(SELECT 1 FROM registry_blobs WHERE digest=?1)
                           AND NOT EXISTS(SELECT 1 FROM staging_pins WHERE volume='__registry__' AND pack_id=?1 AND expires>?3)
                           AND NOT EXISTS(SELECT 1 FROM oci_claim_pin_blobs WHERE digest=?1)",
                        vec![text(&id), int(delete_at), int(now)],
                    );
                }
            }
            for (key, dig) in mkeys {
                if oci_sha256_from_hex(&dig).is_ok() {
                    db.run(
                        "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after)
                         SELECT ?1, 0, ?2 WHERE NOT EXISTS(SELECT 1 FROM registry_manifests WHERE digest=?3)
                           AND NOT EXISTS(SELECT 1 FROM oci_claim_pins WHERE digest=?3)
                           AND NOT EXISTS(SELECT 1 FROM oci_claim_unresolved WHERE digest=?3)",
                        vec![text(&key), int(delete_at), text(&dig)],
                    );
                }
            }
            for key in ukeys {
                db.run(
                    "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after)
                     SELECT ?1, 0, ?2 WHERE NOT EXISTS(SELECT 1 FROM registry_upload_chunks WHERE r2_key=?1)",
                    vec![text(&key), int(delete_at)],
                );
            }
            Ok(())
        })
        .map_err(|_| Error::RustError("inventory".into()))
    }
    pub(super) async fn drain(&self, tenant: &str) -> Result<()> {
        if self.draining.replace(true) {
            return Ok(());
        }
        let result = async {
            loop {
                #[derive(Deserialize)]
                struct PendingDelete {
                    namespace: String,
                    pack_id: String,
                }
                let batch = tx(&self.state, |db| {
                    let items = db.rows::<PendingDelete>(
                        "SELECT d.namespace, d.pack_id FROM gc_pending_deletes d
                         WHERE d.delete_after<=?1
                           AND (
                             (d.namespace='cas'
                               AND NOT EXISTS(SELECT 1 FROM staging_pins s WHERE s.volume!='__registry__' AND s.pack_id=d.pack_id AND s.expires>?1)
                               AND NOT EXISTS(SELECT 1 FROM packs p WHERE p.pack_id=d.pack_id AND p.status!='deleting'))
                             OR
                             (d.namespace='oci'
                               AND NOT EXISTS(SELECT 1 FROM staging_pins s WHERE s.volume='__registry__' AND s.pack_id=d.pack_id AND s.expires>?1)
                               AND NOT EXISTS(SELECT 1 FROM registry_blobs rb WHERE rb.digest=d.pack_id AND rb.status!='deleting')
                               AND NOT EXISTS(SELECT 1 FROM oci_claim_pin_blobs pb WHERE pb.digest=d.pack_id))
                           )
                         ORDER BY d.namespace, d.pack_id LIMIT 100",
                        vec![int(auth::now())],
                    );
                    for item in &items {
                        db.run(
                            "UPDATE gc_pending_deletes SET in_flight=1 WHERE namespace=? AND pack_id=?",
                            vec![text(&item.namespace), text(&item.pack_id)],
                        );
                    }
                    Ok(items)
                })
                .map_err(|_| Error::RustError("GC reservation".into()))?;
                if batch.is_empty() {
                    break;
                }
                let keys = batch
                    .iter()
                    .map(|item| match item.namespace.as_str() {
                        "oci" => oci_blob_key_hex(tenant, &item.pack_id),
                        _ => pack_key(tenant, &PackId(item.pack_id.clone())),
                    })
                    .collect();
                self.env.bucket("FILES")?.delete_multiple(keys).await?;
                tx(&self.state, move |db| {
                    for item in batch {
                        match item.namespace.as_str() {
                            "oci" => {
                                db.run(
                                    "DELETE FROM registry_blobs WHERE digest=? AND status='deleting'",
                                    vec![text(&item.pack_id)],
                                );
                            }
                            _ => {
                                db.run(
                                    "DELETE FROM pack_entries WHERE pack_id=?",
                                    vec![text(&item.pack_id)],
                                );
                                db.run(
                                    "DELETE FROM pack_epochs WHERE pack_id=?",
                                    vec![text(&item.pack_id)],
                                );
                                db.run(
                                    "DELETE FROM packs WHERE pack_id=? AND status='deleting'",
                                    vec![text(&item.pack_id)],
                                );
                            }
                        }
                        db.run(
                            "DELETE FROM gc_pending_deletes WHERE namespace=? AND pack_id=? AND in_flight=1",
                            vec![text(&item.namespace), text(&item.pack_id)],
                        );
                    }
                    Ok(())
                })
                .map_err(|_| Error::RustError("GC completion".into()))?;
            }
            loop {
                let tenant_owned = tenant.to_owned();
                let reg_keys = tx(&self.state, move |db| {
                    let keys = strings(
                        db,
                        "SELECT r2_key v FROM registry_pending_deletes
                         WHERE delete_after<=?1
                           AND NOT EXISTS(SELECT 1 FROM registry_upload_chunks c WHERE c.r2_key=registry_pending_deletes.r2_key)
                           AND NOT EXISTS(SELECT 1 FROM registry_manifests rm WHERE ('t/' || ?2 || '/manifests/' || rm.digest) = registry_pending_deletes.r2_key)
                           AND NOT EXISTS(SELECT 1 FROM oci_claim_pins cp WHERE ('t/' || ?2 || '/manifests/' || cp.digest) = registry_pending_deletes.r2_key)
                           AND NOT EXISTS(SELECT 1 FROM oci_claim_unresolved cu WHERE ('t/' || ?2 || '/manifests/' || cu.digest) = registry_pending_deletes.r2_key)
                         ORDER BY r2_key LIMIT 100",
                        vec![int(auth::now()), text(&tenant_owned)],
                    );
                    for k in &keys {
                        db.run(
                            "UPDATE registry_pending_deletes SET in_flight=1 WHERE r2_key=?",
                            vec![text(k)],
                        );
                    }
                    Ok(keys)
                })
                .map_err(|_| Error::RustError("registry GC reservation".into()))?;
                if reg_keys.is_empty() {
                    break;
                }
                self.env
                    .bucket("FILES")?
                    .delete_multiple(reg_keys.clone())
                    .await?;
                tx(&self.state, move |db| {
                    for k in reg_keys {
                        db.run(
                            "DELETE FROM registry_pending_deletes WHERE r2_key=? AND in_flight=1",
                            vec![text(&k)],
                        );
                    }
                    Ok(())
                })
                .map_err(|_| Error::RustError("registry GC completion".into()))?;
            }
            Ok(())
        }
        .await;
        self.draining.set(false);
        result
    }
}
