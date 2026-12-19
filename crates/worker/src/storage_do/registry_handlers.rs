use super::oci_claims::NodePackVerifyBudget;
use super::oci_claims::OCI_ACK_OUTBOX_BATCH_LIMIT;
use super::oci_claims::OCI_BACKFILL_BATCH_LIMIT;
use super::oci_claims::OCI_BACKFILL_MAX_BATCHES_FOR_DELETE_GC;
use super::oci_claims::OCI_NODEPACK_MAX_SHARD_BYTES;
use super::oci_claims::OCI_REFERRER_VERIFY_MAX_CANDIDATES;
use super::oci_claims::OCI_SNAPSHOT_CONFIG_MAX_BYTES;
use super::oci_claims::ParsedOciSnapshotEncryption;
use super::oci_claims::blob_unresolved_claim_holders_db;
use super::oci_claims::check_snapshot_encryption_annotation;
use super::oci_claims::check_snapshot_root_annotation;
use super::oci_claims::manifest_unresolved_claim_holders_db;
use super::oci_claims::parse_and_validate_shard_manifest_header;
use super::oci_claims::parse_sha256_prefixed_hex;
use super::oci_claims::validate_shard_config_bytes;
use super::oci_claims::verify_nodepack_blob_bytes;
use super::oci_reconcile::oci_claim_backfill_state;
use super::oci_reconcile::save_oci_backfill_cursor_db;
use super::reset::fence_volume_generation;
use super::*;
use crate::{
    auth,
    db::{int, text},
};
use abi::{
    Errno,
    auth_v2::RemoteScope,
    remote_volume::{self as w},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cowtree::{VolumeId, digest_from_hex, oci_sha256_from_hex};
use serde::Deserialize;
use std::collections::HashSet;

impl StorageVolume {
    pub(super) async fn handle_registry(&self, mut req: Request) -> Result<Response> {
        let mut cmd: crate::registry_do::RegistryCommand =
            match serde_json::from_str(&req.text().await?) {
                Ok(c) => c,
                Err(_) => return error(Errno::EINVAL),
            };
        let tenant = cmd.grant.tenant.clone();
        if self
            .env
            .durable_object("STORAGE")?
            .id_from_name(&format!("tenant:{tenant}"))?
            != self.state.id()
        {
            return error(Errno::EACCES);
        }
        let guard = self.gate.lock().await;
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let checkpoint_write = cmd.action.writes_checkpoint();
        let gc = matches!(cmd.action, crate::registry_do::RegistryAction::RunGc {});
        let retain = self.retention()?;
        let quota = match self.env.var("VOLUME_QUOTA_BYTES") {
            Ok(v) => v
                .to_string()
                .parse()
                .map_err(|_| Error::RustError("invalid volume quota".into()))?,
            Err(_) => 1024u64 * 1024 * 1024,
        };
        if self.state.storage().get_alarm().await?.is_none() {
            self.state.storage().set_alarm(60_000).await?;
        }
        if !matches!(
            cmd.action,
            crate::registry_do::RegistryAction::AbortUpload { .. }
        ) {
            match crate::registry::revalidate_internal_bearer(&req, &self.env, &cmd).await {
                Ok(live) => cmd.grant = live,
                Err(e) => return error(e),
            }
        }
        // Phase 3 R4 H3 + R5 (R4-H3 + R4-H9): Backfill/reconcile pre-upgrade or restored `ready`
        // digest-only OCI claims in bounded resumable batches before manifest delete, GC, or pull.
        let is_delete_or_gc = matches!(
            cmd.action,
            crate::registry_do::RegistryAction::DeleteManifest {
                is_digest: true,
                ..
            } | crate::registry_do::RegistryAction::RunGc {}
        );
        let mut ran_backfill = false;
        if tenant.starts_with("org-")
            && (is_delete_or_gc
                || matches!(
                    cmd.action,
                    crate::registry_do::RegistryAction::GetManifest { .. }
                        | crate::registry_do::RegistryAction::ListReferrers { .. }
                        | crate::registry_do::RegistryAction::StatBlob { .. }
                        | crate::registry_do::RegistryAction::MountBlob { .. }
                ))
            && tx(&self.state, |db| Ok(oci_claim_has_pending_work(db))).unwrap_or(true)
        {
            if let Err(e) = self
                .backfill_pre_upgrade_oci_claims(&tenant, is_delete_or_gc)
                .await
            {
                return error(e);
            }
            ran_backfill = true;
        }
        // Phase 3 R5 (R4-M5): Revalidate bearer live AFTER awaiting backfill so a grant revoked
        // during migration cannot execute destructive `DeleteManifest` or stale reads.
        if ran_backfill
            && !matches!(
                cmd.action,
                crate::registry_do::RegistryAction::AbortUpload { .. }
            )
        {
            match crate::registry::revalidate_internal_bearer(&req, &self.env, &cmd).await {
                Ok(live) => cmd.grant = live,
                Err(e) => return error(e),
            }
        }
        // Phase 3 R4 H4 + H3 + R5 (R4-H4 + R4-H6 + R4-H7) + R6 (R5-H3 + R5-H4): Digest- and
        // claim-scoped revocation recheck (plus on-demand pin backfill) on org tenant pull/read ops.
        let active_claim_generation = if tenant.starts_with("org-") {
            match self
                .enforce_scoped_registry_digest_claims(&req, &tenant, &cmd.grant.scope, &cmd.action)
                .await
            {
                Ok(gen_opt) => gen_opt,
                Err(e) => return error(e),
            }
        } else {
            None
        };
        let result = tx(&self.state, move |db| {
            if let crate::registry_do::RegistryAction::DeleteManifest {
                ref repo,
                ref reference,
                is_digest: true,
            } = cmd.action
                && is_oci_manifest_pinned(db, repo, reference)
            {
                return Err(Errno::EBUSY);
            }
            let previous = checkpoint_write.then(|| checkpoint(db)).transpose()?;
            let reply = crate::registry_do::dispatch_scoped(
                db,
                cmd,
                quota,
                retain,
                active_claim_generation.as_deref(),
            )?;
            if let Some(previous) = previous {
                advance(db, &previous)?;
            }
            Ok(reply)
        });
        let value = match result {
            Ok(v) => v,
            Err(e) => return error(e),
        };
        if checkpoint_write || gc {
            self.ready.set(false);
            if let Err(e) = self.finish_checkpoint(&tenant).await {
                return error(e);
            }
            self.ready.set(true);
        }
        drop(guard);
        if gc {
            self.drain(&tenant).await?;
        }
        Response::from_json(&value)
    }

    pub(super) fn retention(&self) -> Result<u64> {
        self.env
            .var("VOLUME_GC_RETAIN_SECS")
            .map_or(Ok(w::GC_GRACE_WINDOW_SECS), |v| {
                v.to_string()
                    .parse::<u32>()
                    .map(u64::from)
                    .map_err(|_| Error::RustError("invalid GC retention".into()))
            })
    }
    pub(super) async fn catalog_delete(&self, req: &mut Request) -> Result<Response> {
        let plan: crate::tenancy::CatalogDelete = req.json().await?;
        let (Some(tenant), Some(volume)) = (plan.tenant, plan.volume_id) else {
            return error(Errno::EINVAL);
        };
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
        let result = tx(&self.state, move |db| {
            let before = checkpoint(db)?;
            if fence_volume_generation(db, &VolumeId(volume), Some(&plan.generation), true)? {
                advance(db, &before)?;
            }
            Ok(())
        });
        if let Err(e) = result {
            return error(e);
        }
        self.ready.set(false);
        if let Err(e) = self.finish_checkpoint(&tenant).await {
            return error(e);
        }
        self.ready.set(true);
        Response::ok("")
    }

    pub(super) async fn read_r2_capped(
        bucket: &Bucket,
        key: String,
        max_bytes: usize,
    ) -> std::result::Result<Option<Vec<u8>>, Errno> {
        let Some(obj) = bucket.get(key).execute().await.map_err(|_| Errno::EIO)? else {
            return Ok(None);
        };
        // Phase 3 R6 (R5-L3): Compare R2 object size as `u64` (never `as usize`, which wraps at 4 GiB on wasm32).
        if obj.size() > max_bytes as u64 {
            return Err(Errno::EFBIG);
        }
        let bytes = obj
            .body()
            .ok_or(Errno::EIO)?
            .bytes()
            .await
            .map_err(|_| Errno::EIO)?;
        if bytes.len() > max_bytes {
            return Err(Errno::EFBIG);
        }
        Ok(Some(bytes))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn verify_oci_snapshot_in_storage(
        bucket: &Bucket,
        tenant: &str,
        top_digest: &str,
        root_media_type: &str,
        exp_root: &str,
        allow_public_unencrypted: bool,
        manifest_set: &HashSet<String>,
        blob_set: &HashSet<String>,
    ) -> std::result::Result<OciSnapshotRootCheck, Errno> {
        let top_bytes = match Self::read_r2_capped(
            bucket,
            manifest_key(tenant, top_digest),
            os_oci::REGISTRY_MANIFEST_MAX_BYTES,
        )
        .await
        {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Ok(OciSnapshotRootCheck::NotFound(
                    "OCI manifest object missing in bucket".into(),
                ));
            }
            Err(Errno::EFBIG) => {
                return Ok(OciSnapshotRootCheck::Mismatch(
                    "OCI manifest exceeds maximum size".into(),
                ));
            }
            Err(e) => return Err(e),
        };
        let is_index = matches!(
            root_media_type,
            os_oci::OCI_IMAGE_INDEX_MEDIA_TYPE | os_oci::DOCKER_MANIFEST_LIST_V2_MEDIA_TYPE
        );
        let (shard_digests, top_enc, inline_single): (
            Vec<String>,
            Option<ParsedOciSnapshotEncryption>,
            Option<Vec<u8>>,
        ) = if is_index {
            let Ok(exp_dig) = oci_sha256_from_hex(top_digest) else {
                return Err(Errno::EINVAL);
            };
            if cowtree::oci_sha256(&top_bytes) != exp_dig {
                return Ok(OciSnapshotRootCheck::Mismatch(
                    "OCI index bytes SHA-256 mismatch".into(),
                ));
            }
            let Ok(index) = os_image::parse::<os_oci::OciImageIndex>(&top_bytes) else {
                return Ok(OciSnapshotRootCheck::Mismatch(
                    "Invalid OCI image index JSON".into(),
                ));
            };
            if index.artifact_type.as_deref() != Some(os_oci::COWFS_SNAPSHOT_ARTIFACT_TYPE) {
                return Ok(OciSnapshotRootCheck::Mismatch(
                    "OCI index artifactType is not a cowfs snapshot artifact".into(),
                ));
            }
            let parsed_top_enc = match check_snapshot_encryption_annotation(
                index.annotations.as_ref(),
                allow_public_unencrypted,
            ) {
                Ok(enc) => enc,
                Err(msg) => return Ok(OciSnapshotRootCheck::EncryptionMismatch(msg)),
            };
            if let Err(msg) = check_snapshot_root_annotation(index.annotations.as_ref(), exp_root) {
                return Ok(OciSnapshotRootCheck::Mismatch(msg));
            }
            if index.manifests.is_empty() || index.manifests.len() > 256 {
                return Ok(OciSnapshotRootCheck::Mismatch(
                    "OCI snapshot index has invalid shard count".into(),
                ));
            }
            let mut list = Vec::with_capacity(index.manifests.len());
            for desc in &index.manifests {
                let Some(shard_hex) = parse_sha256_prefixed_hex(&desc.digest) else {
                    return Ok(OciSnapshotRootCheck::Mismatch(
                        "OCI snapshot index shard has invalid digest".into(),
                    ));
                };
                if !manifest_set.contains(shard_hex) {
                    return Ok(OciSnapshotRootCheck::NotFound(
                        "OCI snapshot shard manifest is not present in target repository".into(),
                    ));
                }
                list.push(shard_hex.to_owned());
            }
            (list, Some(parsed_top_enc), None)
        } else {
            (vec![top_digest.to_owned()], None, Some(top_bytes))
        };

        let mut single_bytes = inline_single;
        let expected_root_dig = match digest_from_hex(exp_root) {
            Ok(d) => d,
            Err(_) => {
                return Ok(OciSnapshotRootCheck::Mismatch(
                    "Invalid expected root SHA-384 digest".into(),
                ));
            }
        };
        // Phase 3 R5 (R4-H8 + R4-L1): Stream and drop ONE `NodePack` blob at a time (no unbounded
        // in-memory `HashMap` of raw blob bytes), deduplicate shard manifests and `NodePack` blobs
        // by digest, and enforce aggregate snapshot node (250k) and decoded byte (64 MiB) budgets.
        let mut seen_shards: HashSet<String> = HashSet::new();
        let mut scanned_nodepacks: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        let mut budget = NodePackVerifyBudget::default();
        let mut any_shard_found_root = false;
        for shard_hex in shard_digests {
            if !seen_shards.insert(shard_hex.clone()) {
                continue;
            }
            let shard_bytes = if let Some(b) = single_bytes.take() {
                b
            } else {
                match Self::read_r2_capped(
                    bucket,
                    manifest_key(tenant, &shard_hex),
                    os_oci::REGISTRY_MANIFEST_MAX_BYTES,
                )
                .await
                {
                    Ok(Some(b)) => b,
                    Ok(None) => {
                        return Ok(OciSnapshotRootCheck::NotFound(
                            "OCI snapshot shard manifest missing in bucket".into(),
                        ));
                    }
                    Err(Errno::EFBIG) => {
                        return Ok(OciSnapshotRootCheck::Mismatch(
                            "OCI snapshot shard manifest exceeds size limit".into(),
                        ));
                    }
                    Err(e) => return Err(e),
                }
            };
            let hdr = match parse_and_validate_shard_manifest_header(
                &shard_bytes,
                &shard_hex,
                exp_root,
                allow_public_unencrypted,
                top_enc,
                blob_set,
            ) {
                Ok(h) => h,
                Err(err) => return Ok(err),
            };
            drop(shard_bytes);
            let cfg_bytes = match Self::read_r2_capped(
                bucket,
                oci_blob_key_hex(tenant, &hdr.config_hex),
                OCI_SNAPSHOT_CONFIG_MAX_BYTES,
            )
            .await
            {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return Ok(OciSnapshotRootCheck::NotFound(
                        "OCI snapshot config blob is missing from storage".into(),
                    ));
                }
                Err(Errno::EFBIG) => {
                    return Ok(OciSnapshotRootCheck::Mismatch(
                        "OCI snapshot config blob exceeds size limit".into(),
                    ));
                }
                Err(e) => return Err(e),
            };
            if let Err(err) = validate_shard_config_bytes(&hdr.config_hex, &cfg_bytes, exp_root) {
                return Ok(err);
            }
            drop(cfg_bytes);
            for np_hex in &hdr.nodepack_hexes {
                if let Some(&cached_found) = scanned_nodepacks.get(np_hex) {
                    any_shard_found_root |= cached_found;
                    continue;
                }
                let np_bytes = match Self::read_r2_capped(
                    bucket,
                    oci_blob_key_hex(tenant, np_hex),
                    OCI_NODEPACK_MAX_SHARD_BYTES,
                )
                .await
                {
                    Ok(Some(b)) => b,
                    Ok(None) => {
                        return Ok(OciSnapshotRootCheck::NotFound(
                            "OCI snapshot NodePack layer blob is missing from storage".into(),
                        ));
                    }
                    Err(Errno::EFBIG) => {
                        return Ok(OciSnapshotRootCheck::Mismatch(
                            "OCI snapshot NodePack layer blob exceeds size limit".into(),
                        ));
                    }
                    Err(e) => return Err(e),
                };
                let np_found = match verify_nodepack_blob_bytes(
                    np_hex,
                    &np_bytes,
                    &expected_root_dig,
                    hdr.shard_enc,
                    &mut budget,
                ) {
                    Ok(f) => f,
                    Err(err) => return Ok(err),
                };
                drop(np_bytes);
                scanned_nodepacks.insert(np_hex.clone(), np_found);
                any_shard_found_root |= np_found;
            }
        }
        if !any_shard_found_root {
            return Ok(OciSnapshotRootCheck::Mismatch(
                "OCI snapshot NodePack layers do not contain expected cowtree root_digest object"
                    .into(),
            ));
        }
        Ok(OciSnapshotRootCheck::Matched)
    }

    /// Phase 3 R5 (R4-H2): Verify that at least one non-pending inbound
    /// `application/vnd.os.signature.v4+json` referrer targeting `(repo, top_digest)` carries a
    /// cryptographically verified, release-authorized dual signature (`os.oci.artifact.v4`) over
    /// the exact top-level manifest bytes in R2. Returns `Ok(Some((ref_digest, sig_blob, mldsa_kid, slh_kid)))`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn verify_oci_release_referrer_in_storage(
        &self,
        bucket: &Bucket,
        tenant: &str,
        repo: &str,
        top_digest: &str,
        release_trust_json: &str,
        manifest_set: &HashSet<String>,
        blob_set: &HashSet<String>,
    ) -> VResult<Option<(String, String, String, String)>> {
        let Ok(trust) = os_image::Trust::parse(release_trust_json.as_bytes()) else {
            return Ok(None);
        };
        let Ok(exp_top_dig) = oci_sha256_from_hex(top_digest) else {
            return Ok(None);
        };
        let top_bytes = match Self::read_r2_capped(
            bucket,
            manifest_key(tenant, top_digest),
            os_oci::REGISTRY_MANIFEST_MAX_BYTES,
        )
        .await
        {
            Ok(Some(b)) if cowtree::oci_sha256(&b) == exp_top_dig => b,
            Ok(_) | Err(Errno::EFBIG) => return Ok(None),
            Err(e) => return Err(e),
        };
        let candidates = {
            let r = repo.to_owned();
            let d = top_digest.to_owned();
            let t = tenant.to_owned();
            tx(&self.state, move |db| {
                Ok(strings(
                    db,
                    "SELECT digest v FROM registry_manifests
                     WHERE repo=?1 AND subject_digest=?2 AND artifact_type=?3
                       AND NOT EXISTS(
                         SELECT 1 FROM registry_pending_deletes pd
                         WHERE pd.r2_key = ('t/' || ?4 || '/manifests/' || registry_manifests.digest)
                       )
                     ORDER BY digest LIMIT ?5",
                    vec![
                        text(&r),
                        text(&d),
                        text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
                        text(&t),
                        int(OCI_REFERRER_VERIFY_MAX_CANDIDATES),
                    ],
                ))
            })?
        };
        for ref_dig in candidates {
            if !manifest_set.contains(&ref_dig) {
                continue;
            }
            let ref_bytes = match Self::read_r2_capped(
                bucket,
                manifest_key(tenant, &ref_dig),
                os_oci::REGISTRY_MANIFEST_MAX_BYTES,
            )
            .await
            {
                Ok(Some(b)) => b,
                Ok(None) | Err(Errno::EFBIG) => continue,
                Err(e) => return Err(e),
            };
            let Ok(parsed_ref) = os_image::parse::<os_oci::OciImageManifest>(&ref_bytes) else {
                continue;
            };
            if parsed_ref.effective_artifact_type() != Some(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4) {
                continue;
            }
            let expected_subject = format!("sha256:{top_digest}");
            if parsed_ref.subject.as_ref().map(|s| s.digest.as_str())
                != Some(expected_subject.as_str())
            {
                continue;
            }
            for layer in &parsed_ref.layers {
                if layer.media_type != os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4 {
                    continue;
                }
                let Some(sig_hex) = parse_sha256_prefixed_hex(&layer.digest) else {
                    continue;
                };
                if !blob_set.contains(sig_hex) {
                    continue;
                }
                let sig_bytes = match Self::read_r2_capped(
                    bucket,
                    oci_blob_key_hex(tenant, sig_hex),
                    crate::registry::MAX_V4_SIGNATURE_BLOB_BYTES,
                )
                .await
                {
                    Ok(Some(b)) => b,
                    Ok(None) | Err(Errno::EFBIG) => continue,
                    Err(e) => return Err(e),
                };
                let mut single_blob = Some((sig_hex.to_owned(), sig_bytes));
                let verified = verify_oci_release_signature_referrer_bytes(
                    &trust,
                    top_digest,
                    &top_bytes,
                    &ref_dig,
                    &ref_bytes,
                    blob_set,
                    |wanted| {
                        if let Some((ref h, _)) = single_blob
                            && h == wanted
                        {
                            return Ok(single_blob.take().map(|(_, bytes)| bytes));
                        }
                        Ok(None)
                    },
                )?;
                if let Some((blob_hex, mldsa_kid, slh_kid)) = verified {
                    return Ok(Some((ref_dig, blob_hex, mldsa_kid, slh_kid)));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn decode_verified_bearer_identity(
        req: &Request,
    ) -> Option<(u32, Option<String>, Option<String>)> {
        #[derive(Deserialize)]
        struct JwtPayload {
            uid: u32,
            #[serde(default)]
            ns: Option<String>,
            #[serde(default)]
            cred_hash: Option<String>,
        }
        let hdr = req.headers().get("Authorization").ok().flatten()?;
        let trimmed = hdr.trim();
        let tok = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| {
                if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
                    Some(&trimmed[7..])
                } else {
                    None
                }
            })?
            .trim();
        let mut parts = tok.split('.');
        let _hdr = parts.next()?;
        let payload_b64 = parts.next()?;
        let _sig = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let parsed: JwtPayload = serde_json::from_slice(&raw).ok()?;
        Some((parsed.uid, parsed.ns, parsed.cred_hash))
    }

    pub(super) async fn call_authority_registry_claims(
        &self,
        body: serde_json::Value,
    ) -> VResult<(u16, String)> {
        let headers = Headers::new();
        headers
            .set("Content-Type", "application/json")
            .map_err(|_| Errno::EIO)?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(body.to_string().into()));
        let sub = Request::new_with_init(
            "https://authority/internal/service-auth/verify-registry-bearer",
            &init,
        )
        .map_err(|_| Errno::EIO)?;
        let mut resp = self
            .env
            .durable_object("AUTHORITY")
            .map_err(|_| Errno::EIO)?
            .get_by_name("filesystem")
            .map_err(|_| Errno::EIO)?
            .fetch_with_request(sub)
            .await
            .map_err(|_| Errno::EIO)?;
        let status = resp.status_code();
        let text = resp.text().await.map_err(|_| Errno::EIO)?;
        Ok((status, text))
    }

    /// Phase 3 R6 (R5-H2 + R5-M8): Deliver persisted `oci_claim_ack_outbox` notifications
    /// idempotently to AUTHORITY (`mark_pinned` / `mark_unresolved`), deleting each outbox row
    /// ONLY AFTER AUTHORITY acknowledges HTTP `200` with an exact snapshot match, and locally
    /// quarantining any claim whose release signer pair was revoked mid-backfill.
    pub(super) async fn drain_oci_claim_ack_outbox(&self, tenant: &str) -> VResult<()> {
        #[derive(Deserialize)]
        struct SignerPair {
            mldsa_kid: String,
            slh_kid: String,
        }
        loop {
            let batch = tx(&self.state, |db| {
                Ok(list_oci_claim_ack_outbox_batch_db(
                    db,
                    OCI_ACK_OUTBOX_BATCH_LIMIT,
                ))
            })?;
            if batch.is_empty() {
                return Ok(());
            }
            let mut mark_pinned_with_signers: Vec<(
                String,
                String,
                Option<String>,
                Option<String>,
            )> = Vec::new();
            let mut mark_unresolved: Vec<(String, String, String)> = Vec::new();
            for row in &batch {
                if row.outcome == "pinned" {
                    let parsed = (!row.verified_signer_ids_json.is_empty())
                        .then(|| {
                            serde_json::from_str::<SignerPair>(&row.verified_signer_ids_json).ok()
                        })
                        .flatten();
                    let (dsa, slh) = match parsed {
                        Some(p) => (Some(p.mldsa_kid), Some(p.slh_kid)),
                        None => (None, None),
                    };
                    mark_pinned_with_signers.push((
                        row.sysroot_id.clone(),
                        row.generation.clone(),
                        dsa,
                        slh,
                    ));
                } else {
                    let reason = if row.error_text.is_empty() {
                        "unresolved".to_owned()
                    } else {
                        row.error_text.clone()
                    };
                    mark_unresolved.push((row.sysroot_id.clone(), row.generation.clone(), reason));
                }
            }
            let (st, resp_body) = self
                .call_authority_registry_claims(serde_json::json!({
                    "uid": 0,
                    "tenant": tenant,
                    "backfill_mode": "mark_pinned",
                    "mark_pinned_with_signers": mark_pinned_with_signers,
                    "mark_unresolved": mark_unresolved,
                }))
                .await?;
            if st != 200 {
                return Err(Errno::EIO);
            }
            let rejected_signers = parse_oci_claim_ack_response(&resp_body)?;
            let now = auth::now();
            tx(&self.state, move |db| {
                let before = checkpoint(db)?;
                ack_oci_claim_outbox_batch_db(db, &batch);
                for (sr_id, gen_id) in rejected_signers {
                    #[derive(Deserialize)]
                    struct PinRoot {
                        repo: String,
                        digest: String,
                    }
                    if let Some(root) = db
                        .rows::<PinRoot>(
                            "SELECT repo, digest FROM oci_claim_pins WHERE sysroot_id=? AND generation=? ORDER BY rowid ASC LIMIT 1",
                            vec![text(&sr_id), text(&gen_id)],
                        )
                        .pop()
                    {
                        record_oci_claim_unresolved_db(
                            db,
                            &sr_id,
                            &gen_id,
                            &root.repo,
                            &root.digest,
                            "signature_revoked",
                            now,
                        );
                    }
                }
                advance(db, &before)?;
                Ok(())
            })?;
            self.ready.set(false);
            self.finish_checkpoint(tenant).await?;
            self.ready.set(true);
        }
    }

    /// Phase 3 R6 (R5-M1): After a completed full restore/upgrade scan, confirm any unseen local
    /// `(sysroot_id, generation)` pin holders against AUTHORITY and prune only confirmed orphans.
    pub(super) async fn prune_surplus_restored_oci_claims(&self, tenant: &str) -> VResult<()> {
        for _ in 0..8 {
            if !tx(&self.state, |db| Ok(oci_claim_orphan_prune_pending(db)))? {
                return Ok(());
            }
            let candidates = tx(&self.state, |db| {
                Ok(list_unseen_local_oci_claim_generations_db(db, 256))
            })?;
            if candidates.is_empty() {
                tx(&self.state, |db| {
                    let before = checkpoint(db)?;
                    apply_confirmed_orphan_prune_db(db, &[], &[]);
                    advance(db, &before)?;
                    Ok(())
                })?;
                self.ready.set(false);
                self.finish_checkpoint(tenant).await?;
                self.ready.set(true);
                return Ok(());
            }
            let (st, resp_body) = self
                .call_authority_registry_claims(serde_json::json!({
                    "uid": 0,
                    "tenant": tenant,
                    "backfill_mode": "confirm_orphans",
                    "orphan_candidates": candidates,
                }))
                .await?;
            if st != 200 {
                return Err(Errno::EIO);
            }
            let parsed: serde_json::Value =
                serde_json::from_str(&resp_body).map_err(|_| Errno::EIO)?;
            let orphans: Vec<(String, String)> =
                parsed
                    .get("orphans")
                    .cloned()
                    .ok_or(Errno::EIO)
                    .and_then(|v| serde_json::from_value(v).map_err(|_| Errno::EIO))?;
            tx(&self.state, move |db| {
                let before = checkpoint(db)?;
                let _ = apply_confirmed_orphan_prune_db(db, &candidates, &orphans);
                advance(db, &before)?;
                Ok(())
            })?;
            self.ready.set(false);
            self.finish_checkpoint(tenant).await?;
            self.ready.set(true);
        }
        Ok(())
    }

    pub(super) async fn pin_backfill_claims_locally(
        &self,
        tenant: &str,
        claims: Vec<serde_json::Value>,
        release_trust_json: Option<&str>,
        reconcile_restore: bool,
        strict_fail_on_invalid: bool,
        next_cursor: Option<Option<String>>,
    ) -> VResult<()> {
        #[derive(Deserialize)]
        struct BackfillClaim {
            sysroot_id: String,
            generation: String,
            repo: String,
            digest: String,
            expected_root_sha384: String,
            #[serde(default)]
            allow_public_unencrypted: bool,
            #[serde(default)]
            already_verified: bool,
            #[serde(default)]
            invalid_reason: Option<String>,
        }
        struct PendingPin {
            sysroot_id: String,
            generation: String,
            repo: String,
            digest: String,
            verified_referrers: Vec<(String, String)>,
            verified_signer_ids_json: String,
        }
        let bucket = self.env.bucket("FILES").map_err(|_| Errno::EIO)?;
        let mut to_pin: Vec<PendingPin> = Vec::new();
        let mut to_unresolved: Vec<(String, String, String, String, String)> = Vec::new();
        let mut seen_pairs: Vec<(String, String)> = Vec::new();
        for raw_claim in claims {
            let claim: BackfillClaim = serde_json::from_value(raw_claim).map_err(|_| Errno::EIO)?;
            let _ = claim.already_verified;
            if reconcile_restore {
                seen_pairs.push((claim.sysroot_id.clone(), claim.generation.clone()));
            }
            // Phase 3 R7 (`R6-H2`): Durably quarantine explicit invalid-generation entries emitted
            // by AUTHORITY (NULL/malformed `expected_root_sha384` or malformed `image_ref`) inside
            // the same transaction BEFORE advancing the backfill cursor!
            if let Some(reason) = claim.invalid_reason.filter(|s| !s.is_empty()) {
                if !strict_fail_on_invalid {
                    to_unresolved.push((
                        claim.sysroot_id,
                        claim.generation,
                        claim.repo,
                        claim.digest,
                        reason,
                    ));
                    continue;
                }
                return Err(Errno::EACCES);
            }
            // Phase 3 R6 (R5-H1): NEVER skip rechecking descendants, root hash, or release
            // signature during `reconcile_restore` / versioned upgrade scan just because a local
            // root pin exists!
            let graph = {
                let t = tenant.to_owned();
                let r = claim.repo.clone();
                let d = claim.digest.clone();
                tx(&self.state, move |db| {
                    collect_oci_manifest_graph_db(db, &t, &r, &d)
                })
            };
            let (manifests, blobs, root_mt) = match graph {
                Ok(g) => g,
                Err(Errno::ENOENT) if !strict_fail_on_invalid => {
                    to_unresolved.push((
                        claim.sysroot_id,
                        claim.generation,
                        claim.repo,
                        claim.digest,
                        "not_found".into(),
                    ));
                    continue;
                }
                Err(Errno::EINVAL | Errno::EFBIG) if !strict_fail_on_invalid => {
                    // Phase 3 R5 (R4-H9): Isolate per-claim graph-limit failure while preserving
                    // retention protection in `oci_claim_unresolved` so one oversized legacy claim
                    // never stalls unrelated tenant registry traffic.
                    to_unresolved.push((
                        claim.sysroot_id,
                        claim.generation,
                        claim.repo,
                        claim.digest,
                        "graph_limit_exceeded".into(),
                    ));
                    continue;
                }
                Err(Errno::ENOENT | Errno::EINVAL | Errno::EFBIG) => return Err(Errno::EACCES),
                Err(e) => return Err(e),
            };
            let manifest_set: HashSet<String> = manifests.into_iter().collect();
            let blob_set: HashSet<String> = blobs.into_iter().collect();
            match Self::verify_oci_snapshot_in_storage(
                &bucket,
                tenant,
                &claim.digest,
                &root_mt,
                &claim.expected_root_sha384,
                claim.allow_public_unencrypted,
                &manifest_set,
                &blob_set,
            )
            .await?
            {
                OciSnapshotRootCheck::Matched => {}
                OciSnapshotRootCheck::NotFound(_) if !strict_fail_on_invalid => {
                    to_unresolved.push((
                        claim.sysroot_id,
                        claim.generation,
                        claim.repo,
                        claim.digest,
                        "not_found".into(),
                    ));
                    continue;
                }
                OciSnapshotRootCheck::GraphLimit(_) if !strict_fail_on_invalid => {
                    to_unresolved.push((
                        claim.sysroot_id,
                        claim.generation,
                        claim.repo,
                        claim.digest,
                        "graph_limit_exceeded".into(),
                    ));
                    continue;
                }
                OciSnapshotRootCheck::Mismatch(_) | OciSnapshotRootCheck::EncryptionMismatch(_)
                    if !strict_fail_on_invalid =>
                {
                    to_unresolved.push((
                        claim.sysroot_id,
                        claim.generation,
                        claim.repo,
                        claim.digest,
                        "verification_mismatch".into(),
                    ));
                    continue;
                }
                _ => return Err(Errno::EACCES),
            }
            let mut verified_referrers: Vec<(String, String)> = Vec::new();
            let mut verified_signer_ids_json = String::new();
            if claim.allow_public_unencrypted {
                let verified_sig = match release_trust_json {
                    Some(tj) => {
                        self.verify_oci_release_referrer_in_storage(
                            &bucket,
                            tenant,
                            &claim.repo,
                            &claim.digest,
                            tj,
                            &manifest_set,
                            &blob_set,
                        )
                        .await?
                    }
                    None => None,
                };
                let Some((ref_dig, sig_blob_hex, mldsa_kid, slh_kid)) = verified_sig else {
                    if !strict_fail_on_invalid {
                        to_unresolved.push((
                            claim.sysroot_id,
                            claim.generation,
                            claim.repo,
                            claim.digest,
                            "signature_required".into(),
                        ));
                        continue;
                    }
                    return Err(Errno::EACCES);
                };
                verified_referrers.push((ref_dig, sig_blob_hex));
                verified_signer_ids_json = serde_json::json!({
                    "mldsa_kid": mldsa_kid,
                    "slh_kid": slh_kid,
                })
                .to_string();
            }
            to_pin.push(PendingPin {
                sysroot_id: claim.sysroot_id,
                generation: claim.generation,
                repo: claim.repo,
                digest: claim.digest,
                verified_referrers,
                verified_signer_ids_json,
            });
        }
        let now = auth::now();
        let should_commit = !to_pin.is_empty()
            || !to_unresolved.is_empty()
            || !seen_pairs.is_empty()
            || next_cursor.is_some();
        if should_commit {
            // Phase 3 R5/R6 (R4-M6 + R5-H2): Commit pins, unresolved quarantines, reconcile-seen
            // markers, persistent `oci_claim_ack_outbox` rows, AND cursor/completion under ONE
            // SQLite tx + ONE checkpoint advance + ONE durable R2 `finish_checkpoint`.
            let t = tenant.to_owned();
            tx(&self.state, move |db| {
                let before = checkpoint(db)?;
                for (sr_id, generation) in seen_pairs {
                    record_oci_reconcile_seen_db(db, &sr_id, &generation);
                }
                for item in to_pin {
                    match pin_oci_claim_with_verified_referrers_db(
                        db,
                        &t,
                        &item.sysroot_id,
                        &item.generation,
                        &item.repo,
                        &item.digest,
                        &item.verified_referrers,
                        now,
                    ) {
                        Ok(()) => {
                            enqueue_oci_claim_ack_outbox_db(
                                db,
                                &item.sysroot_id,
                                &item.generation,
                                "pinned",
                                "",
                                &item.verified_signer_ids_json,
                                now,
                            );
                        }
                        Err(Errno::ENOENT) if !strict_fail_on_invalid => {
                            record_oci_claim_unresolved_db(
                                db,
                                &item.sysroot_id,
                                &item.generation,
                                &item.repo,
                                &item.digest,
                                "not_found",
                                now,
                            );
                            enqueue_oci_claim_ack_outbox_db(
                                db,
                                &item.sysroot_id,
                                &item.generation,
                                "unresolved",
                                "not_found",
                                "",
                                now,
                            );
                        }
                        Err(Errno::EINVAL | Errno::EFBIG) if !strict_fail_on_invalid => {
                            record_oci_claim_unresolved_db(
                                db,
                                &item.sysroot_id,
                                &item.generation,
                                &item.repo,
                                &item.digest,
                                "graph_limit_exceeded",
                                now,
                            );
                            enqueue_oci_claim_ack_outbox_db(
                                db,
                                &item.sysroot_id,
                                &item.generation,
                                "unresolved",
                                "graph_limit_exceeded",
                                "",
                                now,
                            );
                        }
                        Err(Errno::ENOENT | Errno::EINVAL | Errno::EFBIG) => {
                            return Err(Errno::EACCES);
                        }
                        Err(e) => return Err(e),
                    }
                }
                for (sr_id, generation, r, d, reason) in to_unresolved {
                    record_oci_claim_unresolved_db(db, &sr_id, &generation, &r, &d, &reason, now);
                    enqueue_oci_claim_ack_outbox_db(
                        db,
                        &sr_id,
                        &generation,
                        "unresolved",
                        &reason,
                        "",
                        now,
                    );
                }
                if let Some(cursor_opt) = next_cursor {
                    match cursor_opt {
                        Some(cur) => save_oci_backfill_cursor_db(db, &cur, reconcile_restore),
                        None => finish_oci_backfill_scan_db(db),
                    }
                }
                advance(db, &before)?;
                Ok(())
            })?;
            self.ready.set(false);
            self.finish_checkpoint(tenant).await?;
            self.ready.set(true);
        }
        self.drain_oci_claim_ack_outbox(tenant).await?;
        Ok(())
    }

    pub(super) async fn backfill_pre_upgrade_oci_claims(
        &self,
        tenant: &str,
        require_complete: bool,
    ) -> VResult<()> {
        // Ensure any stale verifier_version DB starts a full versioned upgrade scan (`R5-H1`).
        let armed_upgrade = tx(&self.state, |db| {
            if oci_claim_needs_verifier_upgrade(db) && !oci_claim_backfill_needs_scan(db) {
                let before = checkpoint(db)?;
                mark_oci_restore_reconcile_pending_db(db);
                advance(db, &before)?;
                return Ok(true);
            }
            Ok(false)
        })?;
        if armed_upgrade {
            self.ready.set(false);
            self.finish_checkpoint(tenant).await?;
            self.ready.set(true);
        }
        // Phase 3 R6 (R5-H2): Always retry undelivered outbox notifications before proceeding.
        self.drain_oci_claim_ack_outbox(tenant).await?;
        let max_batches = if require_complete {
            OCI_BACKFILL_MAX_BATCHES_FOR_DELETE_GC
        } else {
            1
        };
        for _ in 0..max_batches {
            if !tx(&self.state, |db| Ok(oci_claim_backfill_needs_scan(db)))? {
                break;
            }
            let (reconcile_restore, cursor) =
                tx(&self.state, |db| Ok(oci_claim_backfill_state(db)))?;
            let (st, body) = self
                .call_authority_registry_claims(serde_json::json!({
                    "uid": 0,
                    "tenant": tenant,
                    "backfill_mode": "list",
                    "after": (!cursor.is_empty()).then_some(cursor),
                    "limit": OCI_BACKFILL_BATCH_LIMIT,
                    "include_verified": reconcile_restore,
                }))
                .await?;
            if st != 200 {
                return Err(Errno::EIO);
            }
            let (claims, next_cur, release_trust_json) =
                parse_oci_claim_backfill_list_response(&body)?;
            self.pin_backfill_claims_locally(
                tenant,
                claims,
                release_trust_json.as_deref(),
                reconcile_restore,
                false,
                Some(next_cur.clone()),
            )
            .await?;
            if next_cur.is_none() {
                break;
            }
        }
        if tx(&self.state, |db| Ok(oci_claim_orphan_prune_pending(db)))? {
            self.prune_surplus_restored_oci_claims(tenant).await?;
        }
        if require_complete
            && tx(&self.state, |db| {
                Ok(oci_claim_backfill_needs_scan(db)
                    || oci_claim_has_pending_outbox(db)
                    || oci_claim_needs_verifier_upgrade(db))
            })?
        {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }

    pub(super) async fn enforce_scoped_registry_digest_claims(
        &self,
        req: &Request,
        tenant: &str,
        grant_scope: &RemoteScope,
        action: &crate::registry_do::RegistryAction,
    ) -> VResult<Option<String>> {
        // Phase 3 R5/R6 (R4-H6 + R5-H3 + R5-H4):
        // - Claim-scoped bearers (`scope.sysroot_id.is_some()`) query ONLY `readable_by_claim = 1`
        //   so late unverified v4 referrers and ancillary layers are GC-retained without granting
        //   read access to claim-scoped callers.
        // - Unpinned readers NEVER take an empty-holder `skip = true` shortcut while a versioned
        //   backfill/restore scan is incomplete (`migration_incomplete`) or while an unresolved
        //   quarantined claim exists in `repo` without independently verified unpinned reachability.
        type ScopedDigestQuery = (
            String,
            Option<String>,
            Vec<ClaimPinHolder>,
            bool,
            bool,
            bool,
        );
        let is_claim_scoped = grant_scope.sysroot_id.is_some();
        let query_local = || -> VResult<ScopedDigestQuery> {
            match action {
                crate::registry_do::RegistryAction::GetManifest {
                    repo,
                    reference,
                    is_digest,
                } => {
                    let r = repo.clone();
                    let rf = reference.clone();
                    let is_d = *is_digest;
                    tx(&self.state, move |db| {
                        let resolved = if is_d {
                            if oci_sha256_from_hex(&rf).is_err() {
                                return Ok((r, None, Vec::new(), false, false, true));
                            }
                            rf
                        } else {
                            let Some(dig) = string(
                                db,
                                "SELECT digest v FROM registry_tags WHERE repo=? AND tag=?",
                                vec![text(&r), text(&rf)],
                            ) else {
                                if is_claim_scoped {
                                    return Err(Errno::EACCES);
                                }
                                return Ok((r, None, Vec::new(), false, false, true));
                            };
                            dig
                        };
                        let migration_incomplete = oci_claim_migration_incomplete_db(db);
                        let mut holders =
                            query_oci_manifest_claim_holders_db(db, &r, &resolved, is_claim_scoped);
                        let mut require_pinned = migration_incomplete;
                        if !is_claim_scoped {
                            let (unres_holders, limit_hit) =
                                manifest_unresolved_claim_holders_db(db, &r, &resolved);
                            for uh in unres_holders {
                                if let Some(existing) = holders.iter_mut().find(|h| {
                                    h.repo == uh.repo
                                        && h.sysroot_id == uh.sysroot_id
                                        && h.generation == uh.generation
                                }) {
                                    existing.readable = false;
                                } else {
                                    holders.push(uh);
                                }
                            }
                            require_pinned = migration_incomplete || limit_hit;
                        }
                        let used_by_unpinned = !is_claim_scoped
                            && !migration_incomplete
                            && manifest_referenced_by_unpinned_index(db, &r, &resolved);
                        Ok((
                            r,
                            Some(resolved),
                            holders,
                            require_pinned,
                            used_by_unpinned,
                            false,
                        ))
                    })
                }
                crate::registry_do::RegistryAction::ListReferrers {
                    repo,
                    subject_digest,
                    ..
                } => {
                    if oci_sha256_from_hex(subject_digest).is_err() {
                        return Ok((repo.clone(), None, Vec::new(), false, false, true));
                    }
                    let r = repo.clone();
                    let s = subject_digest.clone();
                    tx(&self.state, move |db| {
                        let migration_incomplete = oci_claim_migration_incomplete_db(db);
                        let mut holders =
                            query_oci_manifest_claim_holders_db(db, &r, &s, is_claim_scoped);
                        let mut require_pinned = migration_incomplete;
                        if !is_claim_scoped {
                            let (unres_holders, limit_hit) =
                                manifest_unresolved_claim_holders_db(db, &r, &s);
                            for uh in unres_holders {
                                if let Some(existing) = holders.iter_mut().find(|h| {
                                    h.repo == uh.repo
                                        && h.sysroot_id == uh.sysroot_id
                                        && h.generation == uh.generation
                                }) {
                                    existing.readable = false;
                                } else {
                                    holders.push(uh);
                                }
                            }
                            require_pinned = migration_incomplete || limit_hit;
                        }
                        let used_by_unpinned = !is_claim_scoped
                            && !migration_incomplete
                            && manifest_referenced_by_unpinned_index(db, &r, &s);
                        Ok((r, Some(s), holders, require_pinned, used_by_unpinned, false))
                    })
                }
                crate::registry_do::RegistryAction::StatBlob { repo, digest }
                | crate::registry_do::RegistryAction::MountBlob {
                    from_repo: repo,
                    digest,
                    ..
                } => {
                    if oci_sha256_from_hex(digest).is_err() {
                        return Ok((repo.clone(), None, Vec::new(), true, false, true));
                    }
                    let r = repo.clone();
                    let d = digest.clone();
                    tx(&self.state, move |db| {
                        let migration_incomplete = oci_claim_migration_incomplete_db(db);
                        let has_unresolved_repo = number(
                            db,
                            "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? LIMIT 1",
                            vec![text(&r)],
                        )
                        .is_some();
                        let holders = query_oci_blob_claim_holders_db(db, &r, &d, is_claim_scoped);
                        if !is_claim_scoped {
                            let used_by_unpinned =
                                !migration_incomplete && blob_used_by_unpinned_manifest(db, &r, &d);
                            if used_by_unpinned {
                                return Ok((r, None, holders, true, true, true));
                            }
                            if holders.is_empty() {
                                if !migration_incomplete && !has_unresolved_repo {
                                    return Ok((r, None, Vec::new(), true, false, true));
                                }
                                if !migration_incomplete && has_unresolved_repo {
                                    let (unres_holders, _limit_hit) =
                                        blob_unresolved_claim_holders_db(db, &r, &d);
                                    return Ok((r, None, unres_holders, true, false, false));
                                }
                                // `migration_incomplete`: do NOT shortcut; ask AUTHORITY with
                                // `require_pinned_membership = true, used_by_unpinned = false`.
                                return Ok((r, None, Vec::new(), true, false, false));
                            }
                        }
                        Ok((r, None, holders, true, false, false))
                    })
                }
                _ => Ok((String::new(), None, Vec::new(), false, false, true)),
            }
        };
        let mut attempt = 0u8;
        loop {
            let (
                check_repo,
                target_digest,
                claim_holders,
                require_pinned_membership,
                used_by_unpinned,
                skip,
            ) = query_local()?;
            if skip {
                return Ok(None);
            }
            let Some((uid, ns, cred_hash)) = Self::decode_verified_bearer_identity(req) else {
                return Err(Errno::EACCES);
            };
            let (st, body) = self
                .call_authority_registry_claims(serde_json::json!({
                    "uid": uid,
                    "tenant": tenant,
                    "ns": ns,
                    "cred_hash": cred_hash,
                    "repo": check_repo,
                    "push": false,
                    "digest": target_digest,
                    "claim_holders": claim_holders,
                    "require_pinned_membership": require_pinned_membership,
                    "used_by_unpinned": used_by_unpinned,
                    "backfill_mode": "check_digest",
                }))
                .await?;
            match st {
                200 => {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body).map_err(|_| Errno::EIO)?;
                    let allowed = pull_check_response_allows_read(&parsed, &claim_holders);
                    let claim_generation = parsed
                        .get("claim_generation")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let arr = parsed
                        .get("backfill")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let release_trust_json = parsed
                        .get("release_trust_json")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    if !arr.is_empty() {
                        self.pin_backfill_claims_locally(
                            tenant,
                            arr,
                            release_trust_json.as_deref(),
                            false,
                            true,
                            None,
                        )
                        .await?;
                        // Phase 3 R6 (R5-M8): Always refresh live authorization once after awaiting
                        // on-demand repair so revocations during repair are never missed.
                        if attempt == 0 {
                            attempt = 1;
                            continue;
                        }
                    }
                    if !allowed {
                        return Err(Errno::EACCES);
                    }
                    // Phase 3 R7 (`R6-M3`): Fail closed when `claim_generation` is missing on
                    // scoped `ListReferrers` so stale generations can never be enumerated.
                    if is_claim_scoped
                        && matches!(
                            action,
                            crate::registry_do::RegistryAction::ListReferrers { .. }
                        )
                        && claim_generation.is_none()
                    {
                        return Err(Errno::EACCES);
                    }
                    return Ok(claim_generation);
                }
                401 | 403 => return Err(Errno::EACCES),
                _ => return Err(Errno::EIO),
            }
        }
    }
}
