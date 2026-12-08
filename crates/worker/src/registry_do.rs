//! Synchronous SQLite metadata engine for `Boundary::Registry` (OCI Distribution v1.1)
//! running inside the per-tenant `StorageVolume` Durable Object (`storage_do.rs`, schema v2).

use crate::{
    auth,
    db::{Db, int, text},
    storage_do::{Grant, VResult, manifest_key, number, string, strings, used_quota_bytes},
};
use abi::{Errno, volume::CowfsGcResp};
use os_core::sha256::ResumableSha256;
use os_oci::{REGISTRY_TAGS_MAX_N, REGISTRY_UPLOAD_TTL_SECS, valid_repo_name, valid_tag};
use cowtree::oci_sha256_from_hex;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RegistryCommand {
    pub grant: Grant,
    pub action: RegistryAction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct UploadChunkMeta {
    pub part_idx: u32,
    pub offset: u64,
    pub len: u64,
    pub r2_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ReferrerMeta {
    pub digest: String,
    pub media_type: String,
    pub artifact_type: Option<String>,
    pub size: u64,
    pub annotations_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum RegistryAction {
    StatBlob {
        repo: String,
        digest: String,
    },
    DeleteBlob {
        repo: String,
        digest: String,
    },
    MountBlob {
        repo: String,
        from_repo: String,
        digest: String,
    },
    BeginMonolithic {
        repo: String,
        digest: String,
        size: u64,
    },
    SealBlob {
        repo: String,
        digest: String,
        size: u64,
        etag: String,
        #[serde(default)]
        pin_id: Option<String>,
        #[serde(default)]
        already_sealed: bool,
    },
    StartUpload {
        repo: String,
    },
    GetUpload {
        repo: String,
        upload_id: String,
    },
    AppendUploadChunks {
        repo: String,
        upload_id: String,
        expected_received: u64,
        expected_revision: u64,
        new_sha_state_b64: String,
        chunks: Vec<UploadChunkMeta>,
    },
    PrepareFinalizeUpload {
        repo: String,
        upload_id: String,
        digest: String,
        expected_received: u64,
        expected_revision: u64,
        extra_chunks: Vec<UploadChunkMeta>,
        new_sha_state_b64: String,
        #[serde(default)]
        final_chunk_offset: Option<u64>,
        #[serde(default)]
        final_chunk_len: Option<u64>,
        #[serde(default)]
        final_chunk_sha256: Option<String>,
    },
    CompleteFinalizeUpload {
        revision: u64,
        repo: String,
        upload_id: String,
        digest: String,
        total_size: u64,
        etag: String,
        #[serde(default)]
        already_sealed: bool,
    },
    AbortUpload {
        repo: String,
        upload_id: String,
    },
    CheckManifestRefs {
        repo: String,
        manifest_digest: String,
        refs: Vec<(String, String)>,
    },
    PutManifest {
        repo: String,
        digest: String,
        tag: Option<String>,
        media_type: String,
        artifact_type: Option<String>,
        subject_digest: Option<String>,
        size: u64,
        annotations_json: String,
        refs: Vec<(String, String)>,
    },
    GetManifest {
        repo: String,
        reference: String,
        is_digest: bool,
    },
    DeleteManifest {
        repo: String,
        reference: String,
        is_digest: bool,
    },
    ListTags {
        repo: String,
        n: usize,
        last: Option<String>,
    },
    ListReferrers {
        n: usize,
        last: String,
        repo: String,
        subject_digest: String,
        artifact_type: Option<String>,
    },
    RunGc {},
}

impl RegistryAction {
    pub(crate) fn writes_checkpoint(&self) -> bool {
        matches!(
            self,
            Self::SealBlob { .. }
                | Self::MountBlob { .. }
                | Self::DeleteBlob { .. }
                | Self::CompleteFinalizeUpload { .. }
                | Self::PutManifest { .. }
                | Self::DeleteManifest { .. }
                | Self::RunGc {}
        )
    }

    pub(crate) fn auth_context(&self) -> (Option<&str>, bool, Option<&str>) {
        match self {
            Self::StatBlob { repo, .. }
            | Self::GetManifest { repo, .. }
            | Self::ListTags { repo, .. }
            | Self::ListReferrers { repo, .. } => (Some(repo.as_str()), false, None),
            Self::MountBlob {
                repo, from_repo, ..
            } => (Some(repo.as_str()), true, Some(from_repo.as_str())),
            Self::DeleteBlob { repo, .. }
            | Self::BeginMonolithic { repo, .. }
            | Self::SealBlob { repo, .. }
            | Self::StartUpload { repo }
            | Self::GetUpload { repo, .. }
            | Self::AppendUploadChunks { repo, .. }
            | Self::PrepareFinalizeUpload { repo, .. }
            | Self::CompleteFinalizeUpload { repo, .. }
            | Self::AbortUpload { repo, .. }
            | Self::CheckManifestRefs { repo, .. }
            | Self::PutManifest { repo, .. }
            | Self::DeleteManifest { repo, .. } => (Some(repo.as_str()), true, None),
            Self::RunGc {} => (None, true, None),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum RegistryReply {
    Done,
    BlobStat {
        size: u64,
        etag: String,
    },
    Mounted {
        mounted: bool,
        upload_id: Option<String>,
    },
    MonolithicReady {
        already_sealed: bool,
        etag: Option<String>,
        #[serde(default)]
        pin_id: Option<String>,
    },
    Upload {
        revision: u64,
        upload_id: String,
        received_bytes: u64,
        part_count: u32,
        sha_state_b64: String,
        #[serde(default)]
        state: String,
        #[serde(default)]
        digest: Option<String>,
        #[serde(default)]
        final_chunk_offset: Option<u64>,
        #[serde(default)]
        final_chunk_len: Option<u64>,
        #[serde(default)]
        final_chunk_sha256: Option<String>,
    },
    FinalizePlan {
        revision: u64,
        already_sealed: bool,
        etag: Option<String>,
        total_size: u64,
        parts: Vec<(String, u64)>,
    },
    CleanedKeys(Vec<String>),
    ManifestMeta {
        digest: String,
        media_type: String,
        size: u64,
        artifact_type: Option<String>,
        subject_digest: Option<String>,
    },
    Tags {
        tags: Vec<String>,
        has_more: bool,
    },
    Referrers(Vec<ReferrerMeta>),
    Gc(CowfsGcResp),
}

#[derive(Deserialize)]
struct UploadRow {
    state: String,
    revision: u64,
    digest: Option<String>,
    ordered_parts: Option<String>,
    #[serde(default)]
    final_chunk_offset: Option<u64>,
    #[serde(default)]
    final_chunk_len: Option<u64>,
    #[serde(default)]
    final_chunk_sha256: Option<String>,
    upload_id: String,
    repo: String,
    owner: String,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    received_bytes: u64,
    part_count: u32,
    sha_state_b64: String,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    expires: u64,
}

#[derive(Deserialize)]
struct BlobMetaRow {
    #[serde(deserialize_with = "crate::db::exact_u64")]
    size: u64,
    etag: String,
}

#[derive(Deserialize)]
struct ChunkPartRow {
    r2_key: String,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    len: u64,
}

#[derive(Deserialize)]
struct ManifestRow {
    digest: String,
    media_type: String,
    artifact_type: Option<String>,
    subject_digest: Option<String>,
    #[serde(deserialize_with = "crate::db::exact_u64")]
    size: u64,
    annotations_json: String,
}

fn find_sealed_blob(db: &Db, digest: &str) -> Option<BlobMetaRow> {
    db.rows::<BlobMetaRow>(
        "SELECT CAST(size AS TEXT) size, etag FROM registry_blobs WHERE digest=? AND status='sealed'",
        vec![text(digest)],
    )
    .pop()
}

fn load_upload(db: &Db, repo: &str, upload_id: &str, owner: &str) -> VResult<UploadRow> {
    let row = db
        .rows::<UploadRow>(
            "SELECT upload_id, repo, owner, state, revision, digest, ordered_parts, final_chunk_offset, final_chunk_len, final_chunk_sha256, CAST(received_bytes AS TEXT) received_bytes, part_count, sha_state_b64, CAST(expires AS TEXT) expires FROM registry_uploads WHERE upload_id=?",
            vec![text(upload_id)],
        )
        .pop()
        .ok_or(Errno::ENOENT)?;
    if row.repo != repo || row.expires <= auth::now() {
        return Err(Errno::ENOENT);
    }
    if row.owner != owner {
        return Err(Errno::EACCES);
    }
    Ok(row)
}

fn create_upload_session(db: &mut Db, repo: &str, owner: &str) -> RegistryReply {
    let now = auth::now();
    let upload_id = auth::random_token()[..32].to_string();
    let sha_state_b64 = ResumableSha256::new().to_base64();
    db.run(
        "INSERT INTO registry_uploads(upload_id, repo, owner, received_bytes, part_count, sha_state_b64, created_at, expires) VALUES(?,?,?,0,0,?,?,?)",
        vec![
            text(&upload_id),
            text(repo),
            text(owner),
            text(&sha_state_b64),
            int(now),
            int(now.saturating_add(REGISTRY_UPLOAD_TTL_SECS)),
        ],
    );
    RegistryReply::Upload {
        revision: 0,
        upload_id,
        received_bytes: 0,
        part_count: 0,
        sha_state_b64,
        state: "open".into(),
        digest: None,
        final_chunk_offset: None,
        final_chunk_len: None,
        final_chunk_sha256: None,
    }
}

fn pin_registry_blob(db: &mut Db, pin_id: &str, digest: &str, expires: u64) {
    db.run(
        "INSERT OR REPLACE INTO staging_pins(id, volume, incarnation, fence, pack_id, expires, verified) VALUES(?, '__registry__', 0, 0, ?, ?, 1)",
        vec![text(pin_id), text(digest), int(expires)],
    );
}

fn has_live_registry_pin(db: &Db, pin_id: &str, digest: &str, now: u64) -> bool {
    number(
        db,
        "SELECT 1 n FROM staging_pins WHERE id=? AND pack_id=? AND volume='__registry__' AND expires>?",
        vec![text(pin_id), text(digest), int(now)],
    )
    .is_some()
}

fn has_non_deleting_sealed_blob(db: &Db, digest: &str, expected_size: u64) -> bool {
    if number(
        db,
        "SELECT 1 n FROM registry_blobs WHERE digest=? AND status='deleting'",
        vec![text(digest)],
    )
    .is_some()
    {
        return false;
    }
    find_sealed_blob(db, digest).is_some_and(|b| b.size == expected_size)
}

fn unpin_registry_blob(db: &mut Db, pin_id: &str) {
    db.run("DELETE FROM staging_pins WHERE id=?", vec![text(pin_id)]);
}

fn verify_manifest_refs(db: &Db, repo: &str, refs: &[(String, String)]) -> VResult<()> {
    for (kind, digest) in refs {
        oci_sha256_from_hex(digest)?;
        match kind.as_str() {
            "blob" => {
                let exists = number(
                    db,
                    "SELECT 1 n FROM registry_repo_blobs rb JOIN registry_blobs b ON b.digest=rb.digest WHERE rb.repo=? AND rb.digest=? AND b.status='sealed'",
                    vec![text(repo), text(digest)],
                )
                .is_some();
                if !exists {
                    return Err(Errno::ENOENT);
                }
            }
            "manifest" => {
                let exists = number(
                    db,
                    "SELECT 1 n FROM registry_manifests WHERE repo=? AND digest=?",
                    vec![text(repo), text(digest)],
                )
                .is_some();
                if !exists {
                    return Err(Errno::ENOENT);
                }
            }
            _ => return Err(Errno::EINVAL),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn dispatch(
    db: &mut Db,
    cmd: RegistryCommand,
    quota: u64,
    retain: u64,
) -> VResult<RegistryReply> {
    dispatch_scoped(db, cmd, quota, retain, None)
}

pub(crate) fn dispatch_scoped(
    db: &mut Db,
    cmd: RegistryCommand,
    quota: u64,
    retain: u64,
    active_claim_generation: Option<&str>,
) -> VResult<RegistryReply> {
    let RegistryCommand { grant: g, action } = cmd;
    let (repo_opt, push, from_repo_opt) = action.auth_context();
    if let Some(repo) = repo_opt {
        if !valid_repo_name(repo) {
            return Err(Errno::EINVAL);
        }
        if !g.scope.allows_registry(repo, push) {
            return Err(Errno::EACCES);
        }
    }
    if let Some(from_repo) = from_repo_opt {
        if !valid_repo_name(from_repo) {
            return Err(Errno::EINVAL);
        }
        if !g.scope.allows_registry(from_repo, false) {
            return Err(Errno::EACCES);
        }
    }

    match action {
        RegistryAction::StatBlob { repo, digest } => {
            oci_sha256_from_hex(&digest)?;
            let row = db
                .rows::<BlobMetaRow>(
                    "SELECT CAST(b.size AS TEXT) size, b.etag FROM registry_repo_blobs rb JOIN registry_blobs b ON b.digest=rb.digest WHERE rb.repo=? AND rb.digest=? AND b.status='sealed'",
                    vec![text(&repo), text(&digest)],
                )
                .pop()
                .ok_or(Errno::ENOENT)?;
            Ok(RegistryReply::BlobStat {
                size: row.size,
                etag: row.etag,
            })
        }
        RegistryAction::DeleteBlob { repo, digest } => {
            oci_sha256_from_hex(&digest)?;
            let exists = number(
                db,
                "SELECT 1 n FROM registry_repo_blobs WHERE repo=? AND digest=?",
                vec![text(&repo), text(&digest)],
            )
            .is_some();
            if !exists {
                return Err(Errno::ENOENT);
            }
            let referenced = number(
                db,
                "SELECT 1 n FROM registry_manifest_refs WHERE repo=? AND ref_kind='blob' AND ref_digest=? LIMIT 1",
                vec![text(&repo), text(&digest)],
            )
            .is_some();
            if referenced {
                return Err(Errno::EBUSY);
            }
            db.run(
                "DELETE FROM registry_repo_blobs WHERE repo=? AND digest=?",
                vec![text(&repo), text(&digest)],
            );
            Ok(RegistryReply::Done)
        }
        RegistryAction::MountBlob {
            repo,
            from_repo,
            digest,
        } => {
            oci_sha256_from_hex(&digest)?;
            let exists_in_src = number(
                db,
                "SELECT 1 n FROM registry_repo_blobs rb JOIN registry_blobs b ON b.digest=rb.digest WHERE rb.repo=? AND rb.digest=? AND b.status='sealed'",
                vec![text(&from_repo), text(&digest)],
            )
            .is_some();
            if exists_in_src {
                db.run(
                    "INSERT OR REPLACE INTO registry_repo_blobs(repo, digest, created_at) VALUES(?,?,?)",
                    vec![text(&repo), text(&digest), int(auth::now())],
                );
                Ok(RegistryReply::Mounted {
                    mounted: true,
                    upload_id: None,
                })
            } else {
                let RegistryReply::Upload { upload_id, .. } =
                    create_upload_session(db, &repo, &g.owner)
                else {
                    unreachable!()
                };
                Ok(RegistryReply::Mounted {
                    mounted: false,
                    upload_id: Some(upload_id),
                })
            }
        }
        RegistryAction::BeginMonolithic {
            repo: _,
            digest,
            size,
        } => {
            oci_sha256_from_hex(&digest)?;
            if number(
                db,
                "SELECT in_flight n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
                vec![text(&digest)],
            ) == Some(1)
            {
                return Err(Errno::EAGAIN);
            }
            if let Some(existing) = find_sealed_blob(db, &digest) {
                if existing.size == size {
                    let pin_id = format!("reg-mono:{}", &auth::random_token()[..32]);
                    db.run(
                        "DELETE FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? AND in_flight=0",
                        vec![text(&digest)],
                    );
                    pin_registry_blob(db, &pin_id, &digest, auth::now().saturating_add(300));
                    return Ok(RegistryReply::MonolithicReady {
                        already_sealed: true,
                        etag: Some(existing.etag),
                        pin_id: Some(pin_id),
                    });
                }
                // Do not reveal cross-repo/volume existence or size via 500 EIO.
                // Enforce quota normally and let the edge stream-verify and return 400 DIGEST_INVALID
                // without overwriting the existing R2 object.
                let used = used_quota_bytes(db)?;
                if used.saturating_add(size) > quota {
                    return Err(Errno::EDQUOT);
                }
                return Ok(RegistryReply::MonolithicReady {
                    already_sealed: true,
                    etag: None,
                    pin_id: None,
                });
            }
            let used = used_quota_bytes(db)?;
            if used.saturating_add(size) > quota {
                return Err(Errno::EDQUOT);
            }
            let pin_id = format!("reg-mono:{}", &auth::random_token()[..32]);
            db.run(
                "DELETE FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? AND in_flight=0",
                vec![text(&digest)],
            );
            pin_registry_blob(db, &pin_id, &digest, auth::now().saturating_add(300));
            Ok(RegistryReply::MonolithicReady {
                already_sealed: false,
                etag: None,
                pin_id: Some(pin_id),
            })
        }
        RegistryAction::SealBlob {
            repo,
            digest,
            size,
            etag,
            pin_id,
            already_sealed,
        } => {
            oci_sha256_from_hex(&digest)?;
            if number(
                db,
                "SELECT in_flight n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
                vec![text(&digest)],
            ) == Some(1)
            {
                return Err(Errno::EAGAIN);
            }
            let now = auth::now();
            let Some(pin_id) = pin_id.as_deref() else {
                return Err(Errno::EAGAIN);
            };
            if !has_live_registry_pin(db, pin_id, &digest, now) {
                return Err(Errno::EAGAIN);
            }
            if already_sealed && !has_non_deleting_sealed_blob(db, &digest, size) {
                unpin_registry_blob(db, pin_id);
                return Err(Errno::EAGAIN);
            }
            let already_counted = number(
                db,
                "SELECT 1 n FROM registry_blobs WHERE digest=?1 AND status!='deleting'",
                vec![text(&digest)],
            )
            .is_some();
            if !already_counted && used_quota_bytes(db)?.saturating_add(size) > quota {
                return Err(Errno::EDQUOT);
            }
            db.run(
                "DELETE FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? AND in_flight=0",
                vec![text(&digest)],
            );
            db.run(
                "INSERT INTO registry_blobs(digest, size, etag, status, created_at, retain_until) VALUES(?,?,?,'sealed',?,0)
                 ON CONFLICT(digest) DO UPDATE SET size=excluded.size, etag=excluded.etag, status='sealed', created_at=excluded.created_at",
                vec![text(&digest), int(size), text(&etag), int(now)],
            );
            db.run(
                "INSERT OR REPLACE INTO registry_repo_blobs(repo, digest, created_at) VALUES(?,?,?)",
                vec![text(&repo), text(&digest), int(now)],
            );
            unpin_registry_blob(db, pin_id);
            Ok(RegistryReply::Done)
        }
        RegistryAction::StartUpload { repo } => Ok(create_upload_session(db, &repo, &g.owner)),
        RegistryAction::GetUpload { repo, upload_id } => {
            let row = load_upload(db, &repo, &upload_id, &g.owner)?;
            Ok(RegistryReply::Upload {
                revision: row.revision,
                upload_id: row.upload_id,
                received_bytes: row.received_bytes,
                part_count: row.part_count,
                sha_state_b64: row.sha_state_b64,
                state: row.state,
                digest: row.digest,
                final_chunk_offset: row.final_chunk_offset,
                final_chunk_len: row.final_chunk_len,
                final_chunk_sha256: row.final_chunk_sha256,
            })
        }
        RegistryAction::AppendUploadChunks {
            repo,
            upload_id,
            expected_received,
            expected_revision,
            new_sha_state_b64,
            chunks,
        } => {
            let row = load_upload(db, &repo, &upload_id, &g.owner)?;
            if row.state != "open"
                || row.received_bytes != expected_received
                || row.revision != expected_revision
            {
                return Err(Errno::ERANGE);
            }
            let added: u64 = chunks
                .iter()
                .try_fold(0u64, |acc, c| acc.checked_add(c.len).ok_or(Errno::EFBIG))?;
            let used = used_quota_bytes(db)?;
            if used.saturating_add(added) > quota {
                return Err(Errno::EDQUOT);
            }
            let mut next_off = row.received_bytes;
            let mut next_part = row.part_count;
            for chunk in &chunks {
                if chunk.part_idx != next_part || chunk.offset != next_off {
                    return Err(Errno::ERANGE);
                }
                if number(
                    db,
                    "SELECT in_flight n FROM registry_pending_deletes WHERE r2_key=?",
                    vec![text(&chunk.r2_key)],
                ) == Some(1)
                {
                    return Err(Errno::ERANGE);
                }
                db.run(
                    "DELETE FROM registry_pending_deletes WHERE r2_key=?",
                    vec![text(&chunk.r2_key)],
                );
                db.run(
                    "INSERT INTO registry_upload_chunks(upload_id, part_idx, offset, len, r2_key) VALUES(?,?,?,?,?)",
                    vec![
                        text(&upload_id),
                        int(chunk.part_idx),
                        int(chunk.offset),
                        int(chunk.len),
                        text(&chunk.r2_key),
                    ],
                );
                next_off = next_off.checked_add(chunk.len).ok_or(Errno::EFBIG)?;
                next_part = next_part.checked_add(1).ok_or(Errno::EFBIG)?;
            }
            let now = auth::now();
            db.run(
                "UPDATE registry_uploads SET revision=revision+1, received_bytes=?, part_count=?, sha_state_b64=?, expires=? WHERE upload_id=?",
                vec![
                    int(next_off),
                    int(next_part),
                    text(&new_sha_state_b64),
                    int(now.saturating_add(REGISTRY_UPLOAD_TTL_SECS)),
                    text(&upload_id),
                ],
            );
            Ok(RegistryReply::Upload {
                revision: row.revision + 1,
                upload_id,
                received_bytes: next_off,
                part_count: next_part,
                sha_state_b64: new_sha_state_b64,
                state: "open".into(),
                digest: None,
                final_chunk_offset: None,
                final_chunk_len: None,
                final_chunk_sha256: None,
            })
        }
        RegistryAction::PrepareFinalizeUpload {
            repo,
            upload_id,
            digest,
            expected_received,
            expected_revision,
            extra_chunks,
            new_sha_state_b64,
            final_chunk_offset,
            final_chunk_len,
            final_chunk_sha256,
        } => {
            oci_sha256_from_hex(&digest)?;
            let row = load_upload(db, &repo, &upload_id, &g.owner)?;
            let pin_id = format!("reg-upload:{upload_id}");
            if row.state != "open" {
                if row.digest.as_deref() != Some(&digest)
                    || !extra_chunks.is_empty()
                    || row.revision != expected_revision
                {
                    return Err(Errno::ERANGE);
                }
                if number(
                    db,
                    "SELECT in_flight n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
                    vec![text(&digest)],
                ) == Some(1)
                {
                    return Err(Errno::EAGAIN);
                }
                let blob = find_sealed_blob(db, &digest);
                if let Some(ref b) = blob
                    && b.size != row.received_bytes
                {
                    return Err(Errno::EIO);
                }
                db.run(
                    "DELETE FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? AND in_flight=0",
                    vec![text(&digest)],
                );
                pin_registry_blob(
                    db,
                    &pin_id,
                    &digest,
                    auth::now().saturating_add(REGISTRY_UPLOAD_TTL_SECS),
                );
                let parts = serde_json::from_str(row.ordered_parts.as_deref().ok_or(Errno::EIO)?)
                    .map_err(|_| Errno::EIO)?;
                return Ok(RegistryReply::FinalizePlan {
                    revision: row.revision,
                    total_size: row.received_bytes,
                    parts,
                    already_sealed: blob.is_some(),
                    etag: blob.map(|b| b.etag),
                });
            }
            if row.received_bytes != expected_received || row.revision != expected_revision {
                return Err(Errno::ERANGE);
            }
            if number(
                db,
                "SELECT in_flight n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
                vec![text(&digest)],
            ) == Some(1)
            {
                return Err(Errno::EAGAIN);
            }
            let extra_bytes: u64 = extra_chunks
                .iter()
                .try_fold(0u64, |acc, c| acc.checked_add(c.len).ok_or(Errno::EFBIG))?;
            let total_size = row
                .received_bytes
                .checked_add(extra_bytes)
                .ok_or(Errno::EFBIG)?;
            let existing = find_sealed_blob(db, &digest);
            if let Some(ref ex) = existing
                && ex.size != total_size
            {
                return Err(Errno::EIO);
            }
            if existing.is_none() && used_quota_bytes(db)?.saturating_add(extra_bytes) > quota {
                return Err(Errno::EDQUOT);
            }
            let mut next_off = row.received_bytes;
            let mut next_part = row.part_count;
            for chunk in &extra_chunks {
                if chunk.part_idx != next_part || chunk.offset != next_off {
                    return Err(Errno::ERANGE);
                }
                if number(
                    db,
                    "SELECT in_flight n FROM registry_pending_deletes WHERE r2_key=?",
                    vec![text(&chunk.r2_key)],
                ) == Some(1)
                {
                    return Err(Errno::ERANGE);
                }
                db.run(
                    "DELETE FROM registry_pending_deletes WHERE r2_key=?",
                    vec![text(&chunk.r2_key)],
                );
                db.run(
                    "INSERT INTO registry_upload_chunks(upload_id, part_idx, offset, len, r2_key) VALUES(?,?,?,?,?)",
                    vec![
                        text(&upload_id),
                        int(chunk.part_idx),
                        int(chunk.offset),
                        int(chunk.len),
                        text(&chunk.r2_key),
                    ],
                );
                next_off = next_off.checked_add(chunk.len).ok_or(Errno::EFBIG)?;
                next_part = next_part.checked_add(1).ok_or(Errno::EFBIG)?;
            }
            let parts: Vec<_> = db
                .rows::<ChunkPartRow>(
                    "SELECT r2_key, CAST(len AS TEXT) len FROM registry_upload_chunks WHERE upload_id=? ORDER BY part_idx ASC",
                    vec![text(&upload_id)],
                )
                .into_iter()
                .map(|r| (r.r2_key, r.len))
                .collect();
            db.run(
                "DELETE FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? AND in_flight=0",
                vec![text(&digest)],
            );
            let expires = auth::now().saturating_add(REGISTRY_UPLOAD_TTL_SECS);
            // Always durably reserve the canonical pack digest (including when already_sealed)
            // so concurrent GC cannot sweep or delete the shared R2 object before
            // CompleteFinalizeUpload completes.
            pin_registry_blob(db, &pin_id, &digest, expires);
            let revision = row.revision + 1;
            let ordered = serde_json::to_string(&parts).map_err(|_| Errno::EIO)?;
            let fc_off = final_chunk_offset.unwrap_or(row.received_bytes);
            let fc_len = final_chunk_len.unwrap_or(extra_bytes);
            db.run(
                "UPDATE registry_uploads SET state='finalizing', revision=?, digest=?, received_bytes=?, part_count=?, sha_state_b64=?, ordered_parts=?, final_chunk_offset=?, final_chunk_len=?, final_chunk_sha256=?, expires=? WHERE upload_id=?",
                vec![
                    int(revision),
                    text(&digest),
                    int(next_off),
                    int(next_part),
                    text(&new_sha_state_b64),
                    text(&ordered),
                    int(fc_off),
                    int(fc_len),
                    final_chunk_sha256.as_deref().into(),
                    int(expires),
                    text(&upload_id),
                ],
            );
            Ok(RegistryReply::FinalizePlan {
                revision,
                already_sealed: existing.is_some(),
                etag: existing.map(|e| e.etag),
                total_size,
                parts,
            })
        }
        RegistryAction::CompleteFinalizeUpload {
            revision,
            repo,
            upload_id,
            digest,
            total_size,
            etag,
            already_sealed,
        } => {
            oci_sha256_from_hex(&digest)?;
            let row = load_upload(db, &repo, &upload_id, &g.owner)?;
            let pin_id = format!("reg-upload:{upload_id}");
            if row.revision != revision
                || row.digest.as_deref() != Some(&digest)
                || row.received_bytes != total_size
            {
                return Err(Errno::ESTALE);
            }
            if row.state == "complete" {
                unpin_registry_blob(db, &pin_id);
                return Ok(RegistryReply::CleanedKeys(Vec::new()));
            }
            if row.state != "finalizing" {
                return Err(Errno::ESTALE);
            }
            if number(
                db,
                "SELECT in_flight n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
                vec![text(&digest)],
            ) == Some(1)
            {
                return Err(Errno::EAGAIN);
            }
            let now = auth::now();
            if !has_live_registry_pin(db, &pin_id, &digest, now) {
                return Err(Errno::EAGAIN);
            }
            if already_sealed && !has_non_deleting_sealed_blob(db, &digest, total_size) {
                unpin_registry_blob(db, &pin_id);
                return Err(Errno::EAGAIN);
            }
            let staged_keys = strings(
                db,
                "SELECT r2_key v FROM registry_upload_chunks WHERE upload_id=? ORDER BY part_idx ASC",
                vec![text(&upload_id)],
            );
            db.run(
                "DELETE FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? AND in_flight=0",
                vec![text(&digest)],
            );
            db.run(
                "INSERT INTO registry_blobs(digest, size, etag, status, created_at, retain_until) VALUES(?,?,?,'sealed',?,0)
                 ON CONFLICT(digest) DO UPDATE SET size=excluded.size, etag=excluded.etag, status='sealed', created_at=excluded.created_at",
                vec![text(&digest), int(total_size), text(&etag), int(now)],
            );
            db.run(
                "INSERT OR REPLACE INTO registry_repo_blobs(repo, digest, created_at) VALUES(?,?,?)",
                vec![text(&repo), text(&digest), int(now)],
            );
            unpin_registry_blob(db, &pin_id);
            for k in &staged_keys {
                db.run(
                    "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after) VALUES(?, 0, ?)",
                    vec![text(k), int(now)],
                );
            }
            db.run(
                "DELETE FROM registry_upload_chunks WHERE upload_id=?",
                vec![text(&upload_id)],
            );
            db.run(
                "UPDATE registry_uploads SET state='complete' WHERE upload_id=?",
                vec![text(&upload_id)],
            );
            Ok(RegistryReply::CleanedKeys(staged_keys))
        }
        RegistryAction::AbortUpload { repo, upload_id } => {
            if load_upload(db, &repo, &upload_id, &g.owner)?.state != "open" {
                return Err(Errno::EBUSY);
            }
            let now = auth::now();
            let staged_keys = strings(
                db,
                "SELECT r2_key v FROM registry_upload_chunks WHERE upload_id=? ORDER BY part_idx ASC",
                vec![text(&upload_id)],
            );
            for k in &staged_keys {
                db.run(
                    "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after) VALUES(?, 0, ?)",
                    vec![text(k), int(now)],
                );
            }
            unpin_registry_blob(db, &format!("reg-upload:{upload_id}"));
            db.run(
                "DELETE FROM registry_upload_chunks WHERE upload_id=?",
                vec![text(&upload_id)],
            );
            db.run(
                "DELETE FROM registry_uploads WHERE upload_id=?",
                vec![text(&upload_id)],
            );
            Ok(RegistryReply::CleanedKeys(staged_keys))
        }
        RegistryAction::CheckManifestRefs {
            repo,
            manifest_digest,
            refs,
        } => {
            oci_sha256_from_hex(&manifest_digest)?;
            let mkey = manifest_key(&g.tenant, &manifest_digest);
            if number(
                db,
                "SELECT in_flight n FROM registry_pending_deletes WHERE r2_key=?",
                vec![text(&mkey)],
            ) == Some(1)
            {
                return Err(Errno::EAGAIN);
            }
            verify_manifest_refs(db, &repo, &refs)?;
            Ok(RegistryReply::Done)
        }
        RegistryAction::PutManifest {
            repo,
            digest,
            tag,
            media_type,
            artifact_type,
            subject_digest,
            size,
            annotations_json,
            refs,
        } => {
            oci_sha256_from_hex(&digest)?;
            if let Some(ref t) = tag
                && !valid_tag(t)
            {
                return Err(Errno::EINVAL);
            }
            if let Some(ref s) = subject_digest {
                oci_sha256_from_hex(s)?;
            }
            verify_manifest_refs(db, &repo, &refs)?;
            let now = auth::now();
            let mkey = manifest_key(&g.tenant, &digest);
            if number(
                db,
                "SELECT in_flight n FROM registry_pending_deletes WHERE r2_key=?",
                vec![text(&mkey)],
            ) == Some(1)
            {
                return Err(Errno::EAGAIN);
            }
            db.run(
                "DELETE FROM registry_pending_deletes WHERE r2_key=? AND in_flight=0",
                vec![text(&mkey)],
            );
            db.run(
                "INSERT OR REPLACE INTO registry_manifests(repo, digest, media_type, artifact_type, subject_digest, size, annotations_json, created_at) VALUES(?,?,?,?,?,?,?,?)",
                vec![
                    text(&repo),
                    text(&digest),
                    text(&media_type),
                    artifact_type.as_deref().into(),
                    subject_digest.as_deref().into(),
                    int(size),
                    text(&annotations_json),
                    int(now),
                ],
            );
            db.run(
                "DELETE FROM registry_manifest_refs WHERE repo=? AND manifest_digest=?",
                vec![text(&repo), text(&digest)],
            );
            for (kind, ref_digest) in &refs {
                db.run(
                    "INSERT OR IGNORE INTO registry_manifest_refs(repo, manifest_digest, ref_kind, ref_digest) VALUES(?,?,?,?)",
                    vec![text(&repo), text(&digest), text(kind), text(ref_digest)],
                );
            }
            crate::storage_do::pin_referrer_for_existing_claims_db(
                db,
                &repo,
                &digest,
                subject_digest.as_deref(),
                artifact_type.as_deref(),
                &refs,
                now,
            )?;
            crate::storage_do::note_manifest_uploaded_for_unresolved_claims_db(
                db,
                &repo,
                &digest,
                subject_digest.as_deref(),
                artifact_type.as_deref(),
            );
            if let Some(tag_name) = tag {
                db.run(
                    "INSERT OR REPLACE INTO registry_tags(repo, tag, digest, updated_at) VALUES(?,?,?,?)",
                    vec![text(&repo), text(&tag_name), text(&digest), int(now)],
                );
            }
            Ok(RegistryReply::Done)
        }
        RegistryAction::GetManifest {
            repo,
            reference,
            is_digest,
        } => {
            let digest = if is_digest {
                oci_sha256_from_hex(&reference)?;
                reference
            } else {
                if !valid_tag(&reference) {
                    return Err(Errno::EINVAL);
                }
                string(
                    db,
                    "SELECT digest v FROM registry_tags WHERE repo=? AND tag=?",
                    vec![text(&repo), text(&reference)],
                )
                .ok_or(Errno::ENOENT)?
            };
            let row = db
                .rows::<ManifestRow>(
                    "SELECT digest, media_type, artifact_type, subject_digest, CAST(size AS TEXT) size, annotations_json FROM registry_manifests WHERE repo=? AND digest=?",
                    vec![text(&repo), text(&digest)],
                )
                .pop()
                .ok_or(Errno::ENOENT)?;
            Ok(RegistryReply::ManifestMeta {
                digest: row.digest,
                media_type: row.media_type,
                size: row.size,
                artifact_type: row.artifact_type,
                subject_digest: row.subject_digest,
            })
        }
        RegistryAction::DeleteManifest {
            repo,
            reference,
            is_digest,
        } => {
            if !is_digest {
                if !valid_tag(&reference) {
                    return Err(Errno::EINVAL);
                }
                let deleted = number(
                    db,
                    "DELETE FROM registry_tags WHERE repo=? AND tag=? RETURNING 1 n",
                    vec![text(&repo), text(&reference)],
                );
                if deleted.is_none() {
                    return Err(Errno::ENOENT);
                }
                return Ok(RegistryReply::Done);
            }
            oci_sha256_from_hex(&reference)?;
            if crate::storage_do::is_oci_manifest_pinned(db, &repo, &reference) {
                return Err(Errno::EBUSY);
            }
            let deleted = number(
                db,
                "DELETE FROM registry_manifests WHERE repo=? AND digest=? RETURNING 1 n",
                vec![text(&repo), text(&reference)],
            );
            if deleted.is_none() {
                return Err(Errno::ENOENT);
            }
            db.run(
                "DELETE FROM registry_manifest_refs WHERE repo=? AND manifest_digest=?",
                vec![text(&repo), text(&reference)],
            );
            db.run(
                "DELETE FROM registry_tags WHERE repo=? AND digest=?",
                vec![text(&repo), text(&reference)],
            );
            let still_used = number(
                db,
                "SELECT 1 n FROM registry_manifests WHERE digest=? LIMIT 1",
                vec![text(&reference)],
            )
            .is_some();
            if !still_used {
                let mkey = manifest_key(&g.tenant, &reference);
                db.run(
                    "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after) VALUES(?, 0, ?)",
                    vec![text(&mkey), int(auth::now().saturating_add(retain))],
                );
            }
            Ok(RegistryReply::Done)
        }
        RegistryAction::ListTags { repo, n, last } => {
            // Phase 3 R5 (R4-H6): Claim-scoped bearers (`scope.sysroot_id`) are pinned to a
            // specific digest-only OCI claim and must not enumerate all repository tags.
            if g.scope.sysroot_id.is_some() {
                return Err(Errno::EACCES);
            }
            let cap = n.min(REGISTRY_TAGS_MAX_N);
            let fetch = cap.saturating_add(1);
            let mut tags = if let Some(last_tag) = last {
                strings(
                    db,
                    "SELECT tag v FROM registry_tags WHERE repo=? AND tag > ? ORDER BY tag ASC LIMIT ?",
                    vec![text(&repo), text(&last_tag), int(fetch)],
                )
            } else {
                strings(
                    db,
                    "SELECT tag v FROM registry_tags WHERE repo=? ORDER BY tag ASC LIMIT ?",
                    vec![text(&repo), int(fetch)],
                )
            };
            let has_more = tags.len() > cap;
            if has_more {
                tags.truncate(cap);
            }
            Ok(RegistryReply::Tags { tags, has_more })
        }
        RegistryAction::ListReferrers {
            n,
            last,
            repo,
            subject_digest,
            artifact_type,
        } => {
            oci_sha256_from_hex(&subject_digest)?;
            let limit = n.clamp(1, REGISTRY_TAGS_MAX_N) + 1;
            // Phase 3 R6 (R5-H4): Claim-scoped bearers (`scope.sysroot_id`) see ONLY verified
            // release-signature referrers explicitly marked `readable_by_claim = 1` for their
            // pinned claim (and active generation when known), with unverified manifest
            // annotations stripped so late unverified referrers can never leak content.
            if let Some(pinned_sr) = g.scope.sysroot_id.as_deref() {
                // Phase 3 R7 (`R6-M3`): Fail closed when active claim generation is missing/empty
                // so scoped `ListReferrers` NEVER widens across retired generations.
                let Some(active_gen) = active_claim_generation.filter(|s| !s.is_empty()) else {
                    return Err(Errno::EACCES);
                };
                if let Some(ref want_at) = artifact_type
                    && want_at != os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4
                {
                    return Ok(RegistryReply::Referrers(Vec::new()));
                }
                let cur_restore_epoch = crate::storage_do::current_oci_restore_epoch_db(db);
                let rows = db.rows::<ManifestRow>(
                    "SELECT rm.digest, rm.media_type, rm.artifact_type, rm.subject_digest, CAST(rm.size AS TEXT) size, rm.annotations_json
                     FROM registry_manifests rm
                     WHERE rm.repo=?1 AND rm.subject_digest=?2 AND rm.artifact_type=?3 AND rm.digest>?4
                       AND EXISTS(
                         SELECT 1 FROM oci_claim_pins cp
                         WHERE cp.repo=rm.repo AND cp.digest=rm.digest
                           AND cp.sysroot_id=?5 AND cp.readable_by_claim=1
                           AND cp.generation=?6
                           AND cp.verifier_version>=?7
                           AND cp.restore_epoch=?8
                       )
                     ORDER BY rm.digest LIMIT ?9",
                    vec![
                        text(&repo),
                        text(&subject_digest),
                        text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
                        text(&last),
                        text(pinned_sr),
                        text(active_gen),
                        int(crate::storage_do::OCI_CLAIM_VERIFIER_VERSION),
                        int(cur_restore_epoch),
                        int(limit as u64),
                    ],
                );
                return Ok(RegistryReply::Referrers(
                    rows.into_iter()
                        .map(|r| ReferrerMeta {
                            digest: r.digest,
                            media_type: r.media_type,
                            artifact_type: r.artifact_type,
                            size: r.size,
                            annotations_json: "{}".into(),
                        })
                        .collect(),
                ));
            }
            let rows = db.rows::<ManifestRow>(
                "SELECT digest, media_type, artifact_type, subject_digest, CAST(size AS TEXT) size, annotations_json FROM registry_manifests
                 WHERE repo=?1 AND subject_digest=?2 AND (?3 IS NULL OR artifact_type=?3) AND digest>?4 ORDER BY digest LIMIT ?5",
                vec![text(&repo), text(&subject_digest), artifact_type.as_deref().into(), text(&last), int(limit as u64)]);
            Ok(RegistryReply::Referrers(
                rows.into_iter()
                    .map(|r| ReferrerMeta {
                        digest: r.digest,
                        media_type: r.media_type,
                        artifact_type: r.artifact_type,
                        size: r.size,
                        annotations_json: r.annotations_json,
                    })
                    .collect(),
            ))
        }
        RegistryAction::RunGc {} => {
            if !g.admin || !g.scope.registry_push || !g.scope.registry_repos.is_empty() {
                return Err(Errno::EACCES);
            }
            Ok(RegistryReply::Gc(crate::storage_do::collect(db, retain)?))
        }
    }
}

#[cfg(all(test, unix))]
mod security_tests {
    use super::*;
    use crate::storage_do::{Grant, SCHEMA, upload_chunk_key};
    use abi::auth_v2::RemoteScope;

    fn run(db: &mut Db, action: RegistryAction) -> VResult<RegistryReply> {
        let grant = Grant {
            tenant: "u7".into(),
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
        dispatch(db, RegistryCommand { grant, action }, 1000000, 60)
    }

    #[test]
    fn competing_appends_and_final_put_keep_only_the_winning_order_and_midstate() {
        let mut db = Db::testing(&[SCHEMA]);
        let RegistryReply::Upload { upload_id, .. } =
            create_upload_session(&mut db, "app", "owner")
        else {
            panic!()
        };
        let chunk = |attempt: &str, idx: u32| UploadChunkMeta {
            part_idx: idx,
            offset: u64::from(idx),
            len: 1,
            r2_key: upload_chunk_key("u7", &upload_id, attempt, idx),
        };
        let append = |attempt| RegistryAction::AppendUploadChunks {
            repo: "app".into(),
            upload_id: upload_id.clone(),
            expected_received: 0,
            expected_revision: 0,
            new_sha_state_b64: "state-1".into(),
            chunks: vec![chunk(attempt, 0)],
        };
        assert_ne!(chunk("winner", 0).r2_key, chunk("loser", 0).r2_key);
        run(&mut db, append("winner")).unwrap();
        assert_eq!(run(&mut db, append("loser")).unwrap_err(), Errno::ERANGE);
        let digest = "ab".repeat(32);
        let final_part = chunk("final", 1);
        let plan = run(
            &mut db,
            RegistryAction::PrepareFinalizeUpload {
                repo: "app".into(),
                upload_id: upload_id.clone(),
                digest: digest.clone(),
                expected_received: 1,
                expected_revision: 1,
                extra_chunks: vec![final_part.clone()],
                new_sha_state_b64: "state-2".into(),
                final_chunk_offset: Some(1),
                final_chunk_len: Some(1),
                final_chunk_sha256: Some("cd".repeat(32)),
            },
        )
        .unwrap();
        // Verify durable staging_pin protects the canonical digest from GC before sealing!
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM staging_pins WHERE pack_id=?",
                vec![text(&digest)]
            ),
            Some(1)
        );
        // Verify GetUpload exposes saved final chunk metadata so nonempty finalize PUT retries match.
        let RegistryReply::Upload {
            state,
            final_chunk_offset,
            final_chunk_len,
            final_chunk_sha256,
            ..
        } = run(
            &mut db,
            RegistryAction::GetUpload {
                repo: "app".into(),
                upload_id: upload_id.clone(),
            },
        )
        .unwrap()
        else {
            panic!()
        };
        assert_eq!(state, "finalizing");
        assert_eq!(final_chunk_offset, Some(1));
        assert_eq!(final_chunk_len, Some(1));
        assert_eq!(final_chunk_sha256.as_deref(), Some("cd".repeat(32).as_str()));
        let RegistryReply::FinalizePlan {
            revision,
            parts,
            total_size,
            ..
        } = plan
        else {
            panic!()
        };
        assert_eq!((revision, total_size), (2, 2));
        assert_eq!(
            parts,
            [(chunk("winner", 0).r2_key, 1), (final_part.r2_key, 1)]
        );
        let row = load_upload(&db, "app", &upload_id, "owner").unwrap();
        assert_eq!(row.sha_state_b64, "state-2");
        assert_eq!(row.state, "finalizing");
        assert_eq!(
            run(
                &mut db,
                RegistryAction::AppendUploadChunks {
                    repo: "app".into(),
                    upload_id: upload_id.clone(),
                    expected_received: 2,
                    expected_revision: 2,
                    new_sha_state_b64: "late".into(),
                    chunks: vec![]
                }
            )
            .unwrap_err(),
            Errno::ERANGE
        );
        let complete = |revision| RegistryAction::CompleteFinalizeUpload {
            repo: "app".into(),
            upload_id: upload_id.clone(),
            digest: digest.clone(),
            total_size,
            etag: "etag".into(),
            revision,
            already_sealed: false,
        };
        assert_eq!(run(&mut db, complete(1)).unwrap_err(), Errno::ESTALE);
        assert!(
            matches!(run(&mut db,complete(2)).unwrap(),RegistryReply::CleanedKeys(k) if k.len()==2)
        );
        // Pin must be atomically cleared once sealed.
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM staging_pins WHERE pack_id=?",
                vec![text(&digest)]
            ),
            Some(0)
        );
        assert!(
            matches!(run(&mut db,complete(2)).unwrap(),RegistryReply::CleanedKeys(k) if k.is_empty())
        );
    }

    #[test]
    fn referrers_page_by_digest_with_a_single_lookahead() {
        let mut db = Db::testing(&[SCHEMA]);
        let subject = "ee".repeat(32);
        for i in [2, 4, 3, 1] {
            db.run("INSERT INTO registry_manifests(repo,digest,media_type,size,subject_digest,annotations_json,created_at) VALUES('app',?,'application/json',1,?,'{}',0)",vec![text(&format!("{i:064x}")),text(&subject)]);
        }
        let page = |db: &mut Db, last| {
            let RegistryReply::Referrers(rows) = run(
                db,
                RegistryAction::ListReferrers {
                    repo: "app".into(),
                    subject_digest: subject.clone(),
                    artifact_type: None,
                    n: 2,
                    last,
                },
            )
            .unwrap() else {
                panic!()
            };
            rows.into_iter().map(|r| r.digest).collect::<Vec<_>>()
        };
        let first = page(&mut db, String::new());
        assert_eq!(first.len(), 3);
        assert_eq!(
            page(&mut db, first[1].clone()),
            [format!("{:064x}", 3), format!("{:064x}", 4)]
        );
    }

    #[test]
    fn already_sealed_uploads_pin_against_gc_and_never_resurrect_swept_blobs() {
        let mut db = Db::testing(&[SCHEMA]);
        db.run(
            "INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq) VALUES(4,'u7',1,1,'start',1)",
            vec![],
        );
        let d_mono = "11".repeat(32);
        // Old unreferenced sealed blob past GC grace window (created_at = 0).
        db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at,retain_until) VALUES(?,128,'etag-1','sealed',0,0)",
            vec![text(&d_mono)],
        );

        // 1. Two concurrent monolithic uploads of the same already-sealed digest get distinct pins.
        let RegistryReply::MonolithicReady {
            already_sealed: true,
            etag: Some(etag1),
            pin_id: Some(pin1),
        } = run(
            &mut db,
            RegistryAction::BeginMonolithic {
                repo: "repo-a".into(),
                digest: d_mono.clone(),
                size: 128,
            },
        )
        .unwrap()
        else {
            panic!("expected MonolithicReady with pin1");
        };
        let RegistryReply::MonolithicReady {
            already_sealed: true,
            etag: Some(etag2),
            pin_id: Some(pin2),
        } = run(
            &mut db,
            RegistryAction::BeginMonolithic {
                repo: "repo-b".into(),
                digest: d_mono.clone(),
                size: 128,
            },
        )
        .unwrap()
        else {
            panic!("expected MonolithicReady with pin2");
        };
        assert_ne!(pin1, pin2);
        assert_eq!(etag1, "etag-1");
        assert_eq!(etag2, "etag-1");

        // Concurrent GC MUST NOT sweep or mark deleting while pinned.
        let gc = crate::storage_do::collect(&mut db, 60).unwrap();
        assert!(!gc.swept_packs.contains(&d_mono));
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
                vec![text(&d_mono)]
            ),
            Some(0)
        );
        assert!(find_sealed_blob(&db, &d_mono).is_some());

        // Sealing upload 1 removes ONLY pin1, leaving pin2 alive against a second GC pass.
        run(
            &mut db,
            RegistryAction::SealBlob {
                repo: "repo-a".into(),
                digest: d_mono.clone(),
                size: 128,
                etag: etag1,
                pin_id: Some(pin1),
                already_sealed: true,
            },
        )
        .unwrap();
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM staging_pins WHERE id=?",
                vec![text(&pin2)]
            ),
            Some(1)
        );
        // Age the blob again and run GC: pin2 alone still protects it.
        db.run(
            "UPDATE registry_blobs SET created_at=0 WHERE digest=?",
            vec![text(&d_mono)],
        );
        db.run(
            "DELETE FROM registry_repo_blobs WHERE digest=?",
            vec![text(&d_mono)],
        );
        let gc2 = crate::storage_do::collect(&mut db, 60).unwrap();
        assert!(!gc2.swept_packs.contains(&d_mono));
        run(
            &mut db,
            RegistryAction::SealBlob {
                repo: "repo-b".into(),
                digest: d_mono.clone(),
                size: 128,
                etag: etag2,
                pin_id: Some(pin2),
                already_sealed: true,
            },
        )
        .unwrap();
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM staging_pins WHERE pack_id=?",
                vec![text(&d_mono)]
            ),
            Some(0)
        );

        // 2. If a monolithic pin expires and GC sweeps + drains the blob, SealBlob MUST fail EAGAIN
        //    and MUST NOT resurrect a dangling registry_blobs row!
        let d_race = "22".repeat(32);
        db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at,retain_until) VALUES(?,64,'etag-2','sealed',0,0)",
            vec![text(&d_race)],
        );
        let RegistryReply::MonolithicReady {
            already_sealed: true,
            etag: Some(etag_race),
            pin_id: Some(pin_race),
        } = run(
            &mut db,
            RegistryAction::BeginMonolithic {
                repo: "repo-c".into(),
                digest: d_race.clone(),
                size: 64,
            },
        )
        .unwrap()
        else {
            panic!("expected MonolithicReady");
        };
        // Expire pin, run GC sweep, and simulate drain completing R2 delete.
        db.run(
            "UPDATE staging_pins SET expires=0 WHERE id=?",
            vec![text(&pin_race)],
        );
        let gc_sweep = crate::storage_do::collect(&mut db, 0).unwrap();
        assert!(gc_sweep.swept_packs.contains(&d_race));
        db.run(
            "DELETE FROM registry_blobs WHERE digest=? AND status='deleting'",
            vec![text(&d_race)],
        );
        db.run(
            "DELETE FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=?",
            vec![text(&d_race)],
        );
        assert_eq!(
            run(
                &mut db,
                RegistryAction::SealBlob {
                    repo: "repo-c".into(),
                    digest: d_race.clone(),
                    size: 64,
                    etag: etag_race,
                    pin_id: Some(pin_race),
                    already_sealed: true,
                },
            )
            .unwrap_err(),
            Errno::EAGAIN
        );
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM registry_blobs WHERE digest=?",
                vec![text(&d_race)]
            ),
            Some(0)
        );

        // 3. Chunked/resumable PrepareFinalizeUpload (initial & retry) pins already_sealed blobs
        //    against GC, and CompleteFinalizeUpload refuses to resurrect if swept.
        let d_fin = "33".repeat(32);
        db.run(
            "INSERT INTO registry_blobs(digest,size,etag,status,created_at,retain_until) VALUES(?,1,'etag-3','sealed',0,0)",
            vec![text(&d_fin)],
        );
        let RegistryReply::Upload { upload_id, .. } =
            create_upload_session(&mut db, "repo-d", "owner")
        else {
            panic!()
        };
        let chunk = UploadChunkMeta {
            part_idx: 0,
            offset: 0,
            len: 1,
            r2_key: upload_chunk_key("u7", &upload_id, "a1", 0),
        };
        let RegistryReply::FinalizePlan {
            revision,
            already_sealed: true,
            etag: Some(etag_fin),
            ..
        } = run(
            &mut db,
            RegistryAction::PrepareFinalizeUpload {
                repo: "repo-d".into(),
                upload_id: upload_id.clone(),
                digest: d_fin.clone(),
                expected_received: 0,
                expected_revision: 0,
                extra_chunks: vec![chunk],
                new_sha_state_b64: "s1".into(),
                final_chunk_offset: Some(0),
                final_chunk_len: Some(1),
                final_chunk_sha256: Some("44".repeat(32)),
            },
        )
        .unwrap()
        else {
            panic!("expected already_sealed FinalizePlan");
        };
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM staging_pins WHERE id=? AND pack_id=?",
                vec![text(&format!("reg-upload:{upload_id}")), text(&d_fin)]
            ),
            Some(1)
        );
        let gc3 = crate::storage_do::collect(&mut db, 60).unwrap();
        assert!(!gc3.swept_packs.contains(&d_fin));
        assert!(find_sealed_blob(&db, &d_fin).is_some());

        // Simulate retry of PrepareFinalizeUpload in state='finalizing' after pin expiry (while blob still exists): re-pins!
        db.run(
            "DELETE FROM staging_pins WHERE id=?",
            vec![text(&format!("reg-upload:{upload_id}"))],
        );
        let RegistryReply::FinalizePlan {
            already_sealed: true,
            ..
        } = run(
            &mut db,
            RegistryAction::PrepareFinalizeUpload {
                repo: "repo-d".into(),
                upload_id: upload_id.clone(),
                digest: d_fin.clone(),
                expected_received: 1,
                expected_revision: revision,
                extra_chunks: vec![],
                new_sha_state_b64: "s1".into(),
                final_chunk_offset: None,
                final_chunk_len: None,
                final_chunk_sha256: None,
            },
        )
        .unwrap()
        else {
            panic!("expected retry FinalizePlan");
        };
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM staging_pins WHERE id=? AND pack_id=?",
                vec![text(&format!("reg-upload:{upload_id}")), text(&d_fin)]
            ),
            Some(1)
        );

        // If blob transitions to deleting or disappears despite a pin, CompleteFinalizeUpload with already_sealed=true fails EAGAIN!
        db.run(
            "UPDATE registry_blobs SET status='deleting' WHERE digest=?",
            vec![text(&d_fin)],
        );
        assert_eq!(
            run(
                &mut db,
                RegistryAction::CompleteFinalizeUpload {
                    revision,
                    repo: "repo-d".into(),
                    upload_id: upload_id.clone(),
                    digest: d_fin.clone(),
                    total_size: 1,
                    etag: etag_fin.clone(),
                    already_sealed: true,
                },
            )
            .unwrap_err(),
            Errno::EAGAIN
        );
        assert_eq!(
            number(
                &db,
                "SELECT COUNT(*) n FROM registry_blobs WHERE digest=? AND status='sealed'",
                vec![text(&d_fin)]
            ),
            Some(0)
        );
    }

    #[test]
    fn r5_h6_list_tags_denied_for_claim_scoped_bearer() {
        let mut db = Db::testing(&[SCHEMA]);
        let d = "ab".repeat(32);
        db.run(
            "INSERT INTO registry_tags(repo, tag, digest, updated_at) VALUES('repo-t', 'v1', ?, 1)",
            vec![text(&d)],
        );
        let RegistryReply::Tags { tags, has_more } = run(
            &mut db,
            RegistryAction::ListTags {
                repo: "repo-t".into(),
                n: 10,
                last: None,
            },
        )
        .unwrap() else {
            panic!("expected Tags");
        };
        assert_eq!(tags, vec!["v1".to_owned()]);
        assert!(!has_more);

        let mut scoped = RemoteScope::full();
        scoped.sysroot_id = Some("sr:acme:default:app".into());
        let grant = Grant {
            tenant: "org-acme".into(),
            ns: "session.s".into(),
            owner: "owner".into(),
            scope: scoped,
            admin: false,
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
        assert_eq!(
            dispatch(
                &mut db,
                RegistryCommand {
                    grant,
                    action: RegistryAction::ListTags {
                        repo: "repo-t".into(),
                        n: 10,
                        last: None,
                    },
                },
                1_000_000,
                60,
            )
            .unwrap_err(),
            Errno::EACCES
        );
    }
}
