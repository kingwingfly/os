//! One SQLite metadata authority per authenticated tenant. Only the pack gateway speaks the
//! internal staging protocol. All head, graph, quota and deletion decisions are synchronous.
use crate::{
    auth,
    db::{self, Db, int, text},
};
use abi::{
    Errno,
    auth_v2::{RemoteScope, valid_id},
    fs::Timespec,
    remote_volume::{self as w, Operation as Op, Response as Reply},
    volume::CowfsGcResp,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use cowtree::{
    BlockLoc, CasDigest, Digest, ENVELOPE_EDGE_LEVEL_ANY, ENVELOPE_TAG_BYTES, EnvelopeKind,
    KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED, KEYRING_ENTRY_BYTES, KEYRING_FIXED_HEADER_BYTES,
    KEYRING_MAGIC, KEYRING_MAX_BYTES, KEYRING_VERSION, KeyEpoch, LineageId, MAX_ANCESTOR_LINEAGES,
    MAX_SEALED_KEYRING_BYTES, Node, OciSha256, PACK_FLAG_ENC_AES256GCM, PackId, PackIndexEntry,
    PackMeta, RootObject, SnapshotRecord, VolumeEncryptionMeta, VolumeEncryptionMode, VolumeHead,
    VolumeId, WriterMode, digest_from_hex, digest_to_hex as hex, generate_lineage_id,
    inspect_outer_envelope, inspect_outer_envelope_verified, is_encrypted_envelope,
    lineage_id_from_hex, lineage_id_to_hex, oci_sha256_from_hex, sha384, validate_v2_pack_entry,
};
use futures_util::lock::Mutex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{cell::Cell, collections::HashSet};
use worker::*;

pub(crate) type VResult<T> = std::result::Result<T, Errno>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VolErr(pub w::VolumeError);
pub(crate) type VolResult<T> = std::result::Result<T, VolErr>;

impl VolErr {
    pub(crate) const fn new(errno: Errno) -> Self {
        Self(w::VolumeError::new(errno))
    }

    pub(crate) const fn rekey_required() -> Self {
        Self(w::VolumeError::rekey_required())
    }

    pub(crate) const fn errno(&self) -> Errno {
        self.0.errno
    }
}

impl From<Errno> for VolErr {
    fn from(errno: Errno) -> Self {
        Self::new(errno)
    }
}

impl From<w::VolumeError> for VolErr {
    fn from(err: w::VolumeError) -> Self {
        Self(err)
    }
}

const STORAGE_SCHEMA_VERSION: u32 = 4;
const GENERATIONS: &str = "CREATE TABLE IF NOT EXISTS volume_generations(volume TEXT NOT NULL,generation TEXT NOT NULL,retired INTEGER NOT NULL,PRIMARY KEY(volume,generation))";
const VOLUME_ENCRYPTION_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_encryption(volume_id TEXT PRIMARY KEY,mode TEXT NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,min_write_epoch INTEGER NOT NULL,rekey_required INTEGER NOT NULL DEFAULT 0,ancestor_lineages_json TEXT NOT NULL DEFAULT '[]',wraps_initialized INTEGER NOT NULL DEFAULT 0,active_wrap_lineage TEXT,active_wrap_epoch INTEGER)";
const VOLUME_DEK_WRAPS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_dek_wraps(volume_id TEXT NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,recipient_kid_hex TEXT NOT NULL,granter_kid_hex TEXT NOT NULL,wrap_json TEXT NOT NULL,pending_rotation_handoff INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(volume_id,origin_lineage_id,key_epoch,recipient_kid_hex))";
const VOLUME_DEK_REQUEST_RECEIPTS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_dek_request_receipts(request_id TEXT PRIMARY KEY,volume_id TEXT NOT NULL,volume_incarnation INTEGER NOT NULL DEFAULT 0,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,recipient_kid_hex TEXT NOT NULL,granter_kid_hex TEXT NOT NULL,dek_commit_b64 TEXT NOT NULL,wrap_sha384_hex TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'installed',attempt_seq INTEGER NOT NULL DEFAULT 0,installed_at INTEGER NOT NULL)";
const VOLUME_KEYRINGS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_keyrings(volume_id TEXT NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL,sealed_keyring TEXT NOT NULL,PRIMARY KEY(volume_id,origin_lineage_id,key_epoch))";
const VOLUME_REVOKED_KIDS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_revoked_kids(volume_id TEXT NOT NULL,recipient_kid_hex TEXT NOT NULL,revoked_at INTEGER NOT NULL,had_wrap INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(volume_id,recipient_kid_hex))";
const VOLUME_PENDING_ROTATION_HANDOFFS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_pending_rotation_handoffs(volume_id TEXT NOT NULL,old_recipient_kid_hex TEXT NOT NULL,replacement_recipient_kid_hex TEXT,flagged_at INTEGER NOT NULL,PRIMARY KEY(volume_id,old_recipient_kid_hex))";
const VOLUME_STAGED_ROTATION_HANDOFFS_TABLE: &str = "CREATE TABLE IF NOT EXISTS volume_staged_rotation_handoffs(volume_id TEXT NOT NULL,old_recipient_kid_hex TEXT NOT NULL,update_json TEXT NOT NULL,granter_dsa_pks_json TEXT NOT NULL,staged_at INTEGER NOT NULL,raw_tenant TEXT NOT NULL DEFAULT '',handoff_sha384_hex TEXT NOT NULL DEFAULT '',PRIMARY KEY(volume_id,old_recipient_kid_hex))";
const NODE_ENCRYPTION_TABLE: &str = "CREATE TABLE IF NOT EXISTS node_encryption(digest TEXT PRIMARY KEY,encrypted INTEGER NOT NULL,origin_lineage_id TEXT NOT NULL,key_epoch INTEGER NOT NULL)";
const PACK_EPOCHS_TABLE: &str = "CREATE TABLE IF NOT EXISTS pack_epochs(pack_id TEXT PRIMARY KEY,key_epoch INTEGER NOT NULL,origin_lineage_id TEXT)";
const OCI_CLAIM_PINS_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_pins(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,repo TEXT NOT NULL,digest TEXT NOT NULL,created_at INTEGER NOT NULL,verifier_version INTEGER NOT NULL DEFAULT 0,readable_by_claim INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(sysroot_id,generation,repo,digest))";
const OCI_CLAIM_PINS_INDEX: &str = "CREATE INDEX IF NOT EXISTS oci_claim_pins_manifest ON oci_claim_pins(repo,digest)";
const OCI_CLAIM_PIN_BLOBS_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_pin_blobs(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,repo TEXT NOT NULL,digest TEXT NOT NULL,readable_by_claim INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(sysroot_id,generation,repo,digest))";
const OCI_CLAIM_PIN_BLOBS_REPO_INDEX: &str = "CREATE INDEX IF NOT EXISTS oci_claim_pin_blobs_repo_digest ON oci_claim_pin_blobs(repo,digest)";
const OCI_CLAIM_PIN_BLOBS_INDEX: &str = "CREATE INDEX IF NOT EXISTS oci_claim_pin_blobs_digest ON oci_claim_pin_blobs(digest)";
const OCI_CLAIM_META_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_meta(id INTEGER PRIMARY KEY CHECK(id = 1), backfill_pending INTEGER NOT NULL DEFAULT 0, scan_complete INTEGER NOT NULL DEFAULT 0, reconcile_restore INTEGER NOT NULL DEFAULT 0, backfill_cursor TEXT NOT NULL DEFAULT '', verifier_version INTEGER NOT NULL DEFAULT 0, scan_target_version INTEGER NOT NULL DEFAULT 0, orphan_prune_pending INTEGER NOT NULL DEFAULT 0)";
const OCI_CLAIM_UNRESOLVED_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_unresolved(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,repo TEXT NOT NULL,digest TEXT NOT NULL,reason TEXT NOT NULL,updated_at INTEGER NOT NULL,PRIMARY KEY(sysroot_id,generation))";
const OCI_CLAIM_UNRESOLVED_INDEX: &str = "CREATE INDEX IF NOT EXISTS oci_claim_unresolved_manifest ON oci_claim_unresolved(repo,digest)";
const OCI_CLAIM_ACK_OUTBOX_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_ack_outbox(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,outcome TEXT NOT NULL,error_text TEXT NOT NULL DEFAULT '',verified_signer_ids_json TEXT NOT NULL DEFAULT '',updated_at INTEGER NOT NULL,PRIMARY KEY(sysroot_id,generation))";
const OCI_CLAIM_RECONCILE_SEEN_TABLE: &str = "CREATE TABLE IF NOT EXISTS oci_claim_reconcile_seen(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,PRIMARY KEY(sysroot_id,generation))";
const OCI_CLAIM_SCHEMA: &[&str] = &[
    OCI_CLAIM_PINS_TABLE,
    OCI_CLAIM_PINS_INDEX,
    OCI_CLAIM_PIN_BLOBS_TABLE,
    OCI_CLAIM_PIN_BLOBS_REPO_INDEX,
    OCI_CLAIM_PIN_BLOBS_INDEX,
    OCI_CLAIM_META_TABLE,
    OCI_CLAIM_UNRESOLVED_TABLE,
    OCI_CLAIM_UNRESOLVED_INDEX,
    OCI_CLAIM_ACK_OUTBOX_TABLE,
    OCI_CLAIM_RECONCILE_SEEN_TABLE,
];
const ENCRYPTION_SCHEMA: &[&str] = &[
    VOLUME_ENCRYPTION_TABLE,
    VOLUME_DEK_WRAPS_TABLE,
    VOLUME_DEK_REQUEST_RECEIPTS_TABLE,
    VOLUME_KEYRINGS_TABLE,
    VOLUME_REVOKED_KIDS_TABLE,
    VOLUME_PENDING_ROTATION_HANDOFFS_TABLE,
    VOLUME_STAGED_ROTATION_HANDOFFS_TABLE,
    NODE_ENCRYPTION_TABLE,
    PACK_EPOCHS_TABLE,
];
pub(crate) const SCHEMA: &[&str] = &[
    GENERATIONS,
    VOLUME_ENCRYPTION_TABLE,
    VOLUME_DEK_WRAPS_TABLE,
    VOLUME_DEK_REQUEST_RECEIPTS_TABLE,
    VOLUME_KEYRINGS_TABLE,
    VOLUME_REVOKED_KIDS_TABLE,
    VOLUME_PENDING_ROTATION_HANDOFFS_TABLE,
    VOLUME_STAGED_ROTATION_HANDOFFS_TABLE,
    NODE_ENCRYPTION_TABLE,
    PACK_EPOCHS_TABLE,
    "CREATE TABLE schema_meta(version INTEGER NOT NULL,tenant TEXT NOT NULL,store_incarnation INTEGER NOT NULL,checkpoint_seq INTEGER NOT NULL,checkpoint_nonce TEXT NOT NULL,publication_seq INTEGER NOT NULL,prev_checkpoint TEXT,pending_publish INTEGER NOT NULL DEFAULT 0,verify_restore INTEGER NOT NULL DEFAULT 0,inventory_cursor TEXT)",
    "CREATE TABLE volumes(volume TEXT PRIMARY KEY, format_version INTEGER NOT NULL, incarnation INTEGER NOT NULL, fence INTEGER NOT NULL, epoch INTEGER NOT NULL, root TEXT NOT NULL, parent_volume TEXT, ephemeral INTEGER NOT NULL, modified INTEGER NOT NULL, updated_at INTEGER NOT NULL)",
    "CREATE TABLE writer_leases(volume TEXT PRIMARY KEY,incarnation INTEGER NOT NULL,fence INTEGER NOT NULL,owner TEXT NOT NULL,expires INTEGER NOT NULL)",
    "CREATE TABLE ro_pins(pin_id TEXT PRIMARY KEY,volume TEXT NOT NULL,owner TEXT NOT NULL,root TEXT NOT NULL,expires INTEGER NOT NULL)",
    "CREATE INDEX ro_pins_root ON ro_pins(volume,root,expires)",
    "CREATE TABLE grace_pins(volume TEXT NOT NULL,root TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(volume,root))",
    "CREATE TABLE snapshots(volume TEXT NOT NULL,name TEXT NOT NULL,root TEXT NOT NULL,epoch INTEGER NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(volume,name))",
    "CREATE INDEX snapshots_root ON snapshots(volume,root)",
    "CREATE TABLE receipts(volume TEXT NOT NULL,op_id TEXT NOT NULL,payload_hash TEXT NOT NULL,status TEXT NOT NULL,rekey_required INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(volume,op_id))",
    "CREATE TABLE nodes(digest TEXT PRIMARY KEY,kind INTEGER NOT NULL,data_b64 TEXT NOT NULL,created_at INTEGER NOT NULL)",
    "CREATE TABLE node_edges(parent TEXT NOT NULL,child TEXT NOT NULL,PRIMARY KEY(parent,child))",
    "CREATE TABLE node_blocks(parent TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(parent,digest))",
    "CREATE TABLE packs(pack_id TEXT PRIMARY KEY,size INTEGER NOT NULL,entry_count INTEGER NOT NULL,status TEXT NOT NULL,etag TEXT,created_at INTEGER NOT NULL,retain_until INTEGER NOT NULL DEFAULT 0,owner_volume TEXT)",
    "CREATE TABLE pack_entries(pack_id TEXT NOT NULL,offset INTEGER NOT NULL,end_offset INTEGER NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(pack_id,offset))",
    "CREATE TABLE blocks(digest TEXT PRIMARY KEY,pack_id TEXT NOT NULL,loc TEXT NOT NULL)",
    "CREATE INDEX blocks_pack ON blocks(pack_id)",
    "CREATE TABLE staging_pins(id TEXT PRIMARY KEY,volume TEXT NOT NULL,incarnation INTEGER NOT NULL,fence INTEGER NOT NULL,pack_id TEXT NOT NULL,expires INTEGER NOT NULL,verified INTEGER NOT NULL)",
    "CREATE INDEX staging_pack ON staging_pins(pack_id)",
    "CREATE INDEX staging_writer ON staging_pins(volume,incarnation,fence,expires)",
    "CREATE TABLE staged_pack_entries(pin TEXT NOT NULL,digest TEXT NOT NULL,offset INTEGER NOT NULL,loc TEXT NOT NULL,PRIMARY KEY(pin,digest,offset))",
    "CREATE TABLE staged_nodes(volume TEXT NOT NULL,incarnation INTEGER NOT NULL,fence INTEGER NOT NULL,digest TEXT NOT NULL,data_b64 TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(volume,incarnation,fence,digest))",
    "CREATE TABLE staged_blocks(pin TEXT NOT NULL,digest TEXT NOT NULL,offset INTEGER NOT NULL,PRIMARY KEY(pin,digest,offset))",
    "CREATE TABLE indexed_volumes(volume TEXT PRIMARY KEY)",
    "CREATE TABLE volume_roots(volume TEXT NOT NULL,root TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(volume,root))",
    "CREATE INDEX volume_roots_expiry ON volume_roots(volume,expires)",
    "CREATE TABLE volume_nodes(volume TEXT NOT NULL,digest TEXT NOT NULL,refs INTEGER NOT NULL,PRIMARY KEY(volume,digest))",
    "CREATE TABLE volume_blocks(volume TEXT NOT NULL,digest TEXT NOT NULL,refs INTEGER NOT NULL,PRIMARY KEY(volume,digest))",
    "CREATE TABLE gc_state(singleton INTEGER PRIMARY KEY, last_mark INTEGER NOT NULL)",
    "CREATE TABLE gc_pending_deletes(namespace TEXT NOT NULL DEFAULT 'cas',pack_id TEXT NOT NULL,in_flight INTEGER NOT NULL,delete_after INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(namespace,pack_id))",
    "CREATE TABLE quarantined_volumes(volume TEXT PRIMARY KEY)",
    "CREATE TABLE registry_blobs(digest TEXT PRIMARY KEY,size INTEGER NOT NULL,etag TEXT NOT NULL,status TEXT NOT NULL,created_at INTEGER NOT NULL,retain_until INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE registry_repo_blobs(repo TEXT NOT NULL,digest TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(repo,digest))",
    "CREATE INDEX registry_repo_blobs_digest ON registry_repo_blobs(digest)",
    "CREATE TABLE registry_manifests(repo TEXT NOT NULL,digest TEXT NOT NULL,media_type TEXT NOT NULL,artifact_type TEXT,subject_digest TEXT,size INTEGER NOT NULL,annotations_json TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(repo,digest))",
    "CREATE INDEX registry_manifests_subject ON registry_manifests(repo,subject_digest)",
    "CREATE TABLE registry_tags(repo TEXT NOT NULL,tag TEXT NOT NULL,digest TEXT NOT NULL,updated_at INTEGER NOT NULL,PRIMARY KEY(repo,tag))",
    "CREATE TABLE registry_manifest_refs(repo TEXT NOT NULL,manifest_digest TEXT NOT NULL,ref_kind TEXT NOT NULL,ref_digest TEXT NOT NULL,PRIMARY KEY(repo,manifest_digest,ref_kind,ref_digest))",
    "CREATE INDEX registry_manifest_refs_target ON registry_manifest_refs(ref_kind,ref_digest)",
    "CREATE TABLE catalog_forks(op TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL, revision TEXT NOT NULL)",
    "CREATE TABLE inventory_cursors(prefix TEXT PRIMARY KEY,cursor TEXT)",
    "CREATE TABLE registry_uploads(upload_id TEXT PRIMARY KEY,repo TEXT NOT NULL,owner TEXT NOT NULL,received_bytes INTEGER NOT NULL,part_count INTEGER NOT NULL,sha_state_b64 TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'open',revision INTEGER NOT NULL DEFAULT 0,digest TEXT,ordered_parts TEXT,final_chunk_offset INTEGER,final_chunk_len INTEGER,final_chunk_sha256 TEXT,created_at INTEGER NOT NULL,expires INTEGER NOT NULL)",
    "CREATE TABLE registry_upload_chunks(upload_id TEXT NOT NULL,part_idx INTEGER NOT NULL,offset INTEGER NOT NULL,len INTEGER NOT NULL,r2_key TEXT NOT NULL,PRIMARY KEY(upload_id,part_idx))",
    "CREATE TABLE registry_pending_deletes(r2_key TEXT PRIMARY KEY,in_flight INTEGER NOT NULL,delete_after INTEGER NOT NULL DEFAULT 0)",
    OCI_CLAIM_PINS_TABLE,
    OCI_CLAIM_PINS_INDEX,
    OCI_CLAIM_PIN_BLOBS_TABLE,
    OCI_CLAIM_PIN_BLOBS_REPO_INDEX,
    OCI_CLAIM_PIN_BLOBS_INDEX,
    OCI_CLAIM_META_TABLE,
    OCI_CLAIM_UNRESOLVED_TABLE,
    OCI_CLAIM_UNRESOLVED_INDEX,
    OCI_CLAIM_ACK_OUTBOX_TABLE,
    OCI_CLAIM_RECONCILE_SEEN_TABLE,
];
/// Authenticated active ML-KEM-1024 / ML-DSA-87 public key identity bound to a caller's `Grant`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CallerPqcKey {
    pub kem_kid_hex: String,
    pub dsa_kid_hex: String,
    pub ml_dsa_87_pk_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Grant {
    pub tenant: String,
    pub ns: String,
    pub owner: String,
    pub scope: RemoteScope,
    pub admin: bool,
    pub tenant_admin: bool,
    pub can_read: bool,
    pub can_write: bool,
    pub volume_generation: Option<String>,
    pub fork_generation: Option<String>,
    pub fork_destination: Option<String>,
    /// Primary active `SHA-384(ml_kem_1024_pk)` key ID (96 lowercase hex) for the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_kid_hex: Option<String>,
    /// Primary active `SHA-384(ml_dsa_87_pk)` key ID (96 lowercase hex) for the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsa_kid_hex: Option<String>,
    /// Primary active `ML-DSA-87` public key (unpadded base64url, 2592B) for verifying `DekWrapV2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_87_pk_b64: Option<String>,
    /// All active non-revoked, non-expired PQC keys owned by this exact principal (supports
    /// multi-key Service Accounts without permitting cross-principal wrap access or impersonation).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caller_keys: Vec<CallerPqcKey>,
    /// True when the volume is authorized for explicit opt-in `PublicUnencrypted` initialization
    /// (immutable signed `cowfs:sr` sysroot catalog volumes or authorized public exports).
    #[serde(default)]
    pub allow_public_unencrypted: bool,
}

/// Wire reply returned by `/internal/service-auth/verify-volume` (flattened over [`Grant`] so
/// `Grant` struct literals in `registry.rs`/`registry_do.rs` stay untouched while carrying the
/// live `iam_allowed_kids` snapshot on key-epoch update revalidation).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct VerifiedVolumeGrant {
    #[serde(flatten)]
    pub grant: Grant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iam_allowed_kids: Option<Vec<String>>,
}

/// Why recipient ML-KEM-1024 key IDs are being revoked on a tenant's volumes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RevocationReason {
    /// Explicit member removal / IAM loss / SA revocation: immediately purge wraps.
    #[default]
    MemberRemoved,
    /// User identity rotation (`POST /api/cloud-auth/rotate-identity`): never drop the sole
    /// remaining usable wrap on a populated encrypted volume until a replacement wrap is stored.
    IdentityRotation,
}

/// Optional pre-signed per-volume `KeyEpochUpdate` carried alongside an `IdentityRotation`
/// command to atomically hand off a volume to the user's replacement `ml_kem_1024_pk`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VolumeHandoffCmd {
    pub volume_id: VolumeId,
    pub update: w::KeyEpochUpdate,
    /// Exact client-supplied `tenant` string from `POST /api/cloud-auth/rotation-handoffs`
    /// (`None` when omitted or empty `""`), preserved so `rotate_identity_handoff_item_sha384_hex`
    /// hashes the exact canonical `lp(tenant_or_empty)` preimage signed by the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tenant: Option<String>,
}

/// Per-volume active writer key IDs snapshot captured by `OsAuthority` during `IdentityRotation`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeWriterPolicy {
    /// Whether the rotating user holds write permission on this volume.
    #[serde(default)]
    pub caller_can_write: bool,
    /// Active non-revoked ML-KEM-1024 key IDs belonging to principals with write permission on
    /// this volume (excluding the rotating user's outgoing key ID).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writer_recipient_kids: Vec<String>,
}

/// Per-tenant active writer policy snapshot captured via `principal_can_write_tenant_volume`
/// during `IdentityRotation` so stale/missing handoff fallback retains
/// `pending_rotation_handoff = 1` whenever zero remaining active wraps belong to a writer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RotationWriterPolicy {
    /// Policy for generic (non-sysroot) tenant volumes.
    #[serde(default)]
    pub default_policy: VolumeWriterPolicy,
    /// When `true` (personal tenant `u<uid>`), volumes prefixed with `sr_` inherit
    /// `default_policy` instead of falling back to the org-only empty sysroot policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_applies_to_sysroots: bool,
    /// Explicit overrides for catalog sysroots (`sr_*`) or named volumes.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub per_volume: std::collections::BTreeMap<String, VolumeWriterPolicy>,
}

impl RotationWriterPolicy {
    pub(crate) fn for_volume(&self, volume_id: &str) -> &VolumeWriterPolicy {
        if let Some(p) = self.per_volume.get(volume_id) {
            return p;
        }
        if volume_id.starts_with("sr_") && !self.default_applies_to_sysroots {
            static EMPTY: VolumeWriterPolicy = VolumeWriterPolicy {
                caller_can_write: false,
                writer_recipient_kids: Vec::new(),
            };
            return &EMPTY;
        }
        &self.default_policy
    }
}

/// Internal Authority -> StorageVolume DO command triggered on member removal, SA key revocation,
/// or user identity rotation (`POST /api/cloud-auth/rotate-identity`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RevokeMemberKeysCmd {
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<VolumeId>,
    /// Catalog sysroot volume IDs to skip when `volume_id` is `None` so losing generic org-level
    /// volume access never revokes a member on a sysroot where they retain a direct grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_volume_ids: Vec<VolumeId>,
    /// When `true` alongside `volume_id: None`, skip every volume ID prefixed with `sr_` without
    /// enumerating potentially tens of thousands of catalog sysroots in `exclude_volume_ids`
    /// (any `sr_*` sysroots that actually lost access are emitted as explicit per-volume rows).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclude_sysroot_prefix: bool,
    pub revoked_recipient_kids: Vec<String>,
    #[serde(default)]
    pub reason: RevocationReason,
    /// Replacement `SHA-384(new_ml_kem_1024_pk)` key ID (96 lowercase hex) for `IdentityRotation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_recipient_kid: Option<String>,
    /// Optional pre-signed `KeyEpochUpdate`s targeting `replacement_recipient_kid`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handoffs: Vec<VolumeHandoffCmd>,
    /// Authenticated ML-DSA-87 public keys (unpadded base64url, 2592B) authorized by `OsAuthority`
    /// to verify `handoffs` signatures (the rotating user's previous and/or replacement signing key).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handoff_granter_dsa_pks_b64: Vec<String>,
    /// PoP-bound digests of pre-staged `volume_staged_rotation_handoffs` entries authorized for
    /// this tenant rotation. ONLY staged rows matching an entry here (constant-time SHA-384 over
    /// recomputed canonical bytes) may be applied.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_staged_handoffs: Vec<auth::StagedHandoffDigest>,
    /// Explicit volume IDs where the rotating user is the sole authorized writer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sole_writer_volume_ids: Vec<String>,
    /// Optional per-tenant active writer policy snapshot captured during `IdentityRotation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_policy: Option<RotationWriterPolicy>,
    /// When `true` (leading chunk of a multi-row `expected_staged_handoffs` outbox batch), apply
    /// only this chunk's handoffs without deleting sibling chunks' staged rows or running the
    /// final tenant-wide revocation sweep.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub defer_tenant_sweep: bool,
}

/// Per-volume rotation handoff that failed permanent validation (`EINVAL`/`EACCES`/`ESTALE`)
/// during `/internal/revoke-member-keys` and fell back to `IdentityRotation` revocation so the
/// tenant revocation outbox never deadlocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SkippedRotationHandoff {
    pub volume_id: String,
    pub errno: String,
}

/// HTTP 200 payload returned by `/internal/revoke-member-keys`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RevokeMemberKeysOutcome {
    pub revoked_volumes: usize,
    #[serde(default)]
    pub skipped_handoffs: Vec<SkippedRotationHandoff>,
}

/// Internal Authority -> StorageVolume DO query for `GET /api/cloud-auth/rotation-volumes`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ListRotationVolumesCmd {
    pub tenant: String,
    pub recipient_kid_hex: String,
}

/// Per-volume snapshot returned by `/internal/list-rotation-volumes` so the browser vault worker
/// can unwrap each volume's current DEK and build signed `volume_handoffs` before rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RotationVolumeDoInfo {
    pub volume_id: String,
    pub head_epoch: u64,
    pub populated: bool,
    pub sole_owner: bool,
    pub meta: VolumeEncryptionMeta,
    pub wraps: Vec<w::StoredDekWrap>,
    pub sealed_keyring_b64: Option<String>,
    #[serde(default)]
    pub revoked_kids: Vec<String>,
    /// Distinct non-revoked `pending_rotation_handoff = 0` recipient ML-KEM-1024 key IDs held by
    /// OTHER principals on this volume (used by `OsAuthority` to identify shared org volumes where
    /// the rotating user is the sole remaining writer who can complete recovery).
    #[serde(default)]
    pub other_active_wrap_kids: Vec<String>,
}

/// Internal Authority -> StorageVolume DO query checking whether any
/// `volume_pending_rotation_handoffs` rows remain for `old_recipient_kid_hex`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingRotationHandoffsCmd {
    pub tenant: String,
    pub old_recipient_kid_hex: String,
}

/// Mode for `POST /internal/rotation-handoffs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RotationHandoffsMode {
    /// Validate and durably stage pre-rotation handoffs without bumping `key_epoch` or revoking
    /// existing keys until `POST /api/cloud-auth/rotate-identity` finalizes the rotation.
    Stage,
    /// Immediately apply replacement handoffs targeting `replacement_recipient_kid`, revoking
    /// `old_recipient_kids` and clearing `volume_pending_rotation_handoffs`.
    Apply,
}

/// Internal Authority -> StorageVolume DO batch command for `POST /api/cloud-auth/rotation-handoffs`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RotationHandoffsCmd {
    pub tenant: String,
    pub mode: RotationHandoffsMode,
    #[serde(default)]
    pub old_recipient_kids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_recipient_kid: Option<String>,
    pub handoffs: Vec<VolumeHandoffCmd>,
    pub handoff_granter_dsa_pks_b64: Vec<String>,
}

/// HTTP 200 payload returned by `/internal/rotation-handoffs`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RotationHandoffsOutcome {
    #[serde(default)]
    pub applied: usize,
    #[serde(default)]
    pub already_done: usize,
    #[serde(default)]
    pub staged: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_items: Vec<auth::StagedHandoffDigest>,
    #[serde(default)]
    pub skipped_handoffs: Vec<SkippedRotationHandoff>,
}

/// Returned by `Action::Begin` so `PackGateway` validates `COWP` v2 pack trailers and entry flags
/// before invoking `Action::Seal` (which authoritatively re-checks under the DO SQLite lock).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct BeginReply {
    pub id: String,
    pub encryption: VolumeEncryptionMeta,
    /// True strictly during an initial empty-volume `BeginReceive` restore whose `initial_epoch`
    /// provided a multi-entry `COWK` v2 `sealed_keyring` carrying historical rotated keys.
    #[serde(default)]
    pub allow_historical_restore_epochs: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Command {
    pub grant: Grant,
    pub volume: VolumeId,
    pub action: Action,
}

/// Active wrap holder summary returned by `Action::ActiveWrapHolders` and
/// `/internal/volume-active-wrap-holders` (Phase 2 `#133` approved-only rotation & DEK requests).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveWrapHoldersReply {
    /// Total persisted rows in `volume_dek_wraps` for this volume.
    pub wrap_count: u64,
    /// True once this volume (or its forked ancestor lineage) has ever persisted a DEK wrap,
    /// advanced past initial epoch 1, or recorded a keyring/rekey fence. Distinguishes truly
    /// uninitialized genesis (`wrap_count == 0 && !initialized`) from a volume whose last wrap
    /// holder was revoked (`wrap_count == 0 && initialized`), which MUST fail closed.
    #[serde(default)]
    pub initialized: bool,
    /// True when the volume has persisted metadata (`volume_encryption` or `volumes` row).
    #[serde(default)]
    pub volume_exists: bool,
    /// True when the volume exists and its encryption mode is `Encrypted`.
    #[serde(default)]
    pub is_encrypted: bool,
    /// Distinct active non-revoked `recipient_kid_hex` holding `pending_rotation_handoff = 0`
    /// wraps at the current `(origin_lineage_id, key_epoch)` (or parent's latest epoch for a
    /// freshly forked child with zero own-lineage wraps).
    #[serde(default)]
    pub active_kids: Vec<String>,
    /// Distinct non-revoked `replacement_recipient_kid_hex` entries registered in
    /// `volume_pending_rotation_handoffs` for outgoing active holders.
    #[serde(default)]
    pub pending_replacement_kids: Vec<String>,
    /// Distinct revoked + outgoing pending-rotation `recipient_kid_hex` values.
    #[serde(default)]
    pub revoked_kids: Vec<String>,
    #[serde(default)]
    pub rekey_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_lineage_id_hex: Option<String>,
    #[serde(default)]
    pub key_epoch: u32,
    /// Caller's own active `DekWrapV2` at current `(origin_lineage_id, key_epoch)` when queried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_active_wrap: Option<pqc_auth::DekWrapV2>,
}

impl ActiveWrapHoldersReply {
    /// True strictly before any DEK wrap has ever been installed for this volume (never true
    /// after the last holder is revoked).
    pub(crate) fn is_uninitialized_genesis(&self) -> bool {
        self.wrap_count == 0 && !self.initialized
    }
}

/// Internal Authority -> StorageVolume DO query for `/internal/volume-active-wrap-holders`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ActiveWrapHoldersCmd {
    pub tenant: String,
    pub volume_id: VolumeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_kem_kid_hex: Option<String>,
}

/// Internal Authority -> StorageVolume DO command for `/internal/install-approved-wrap`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct InstallApprovedWrapCmd {
    pub tenant: String,
    pub volume_id: VolumeId,
    pub wrap: pqc_auth::DekWrapV2,
    pub caller_keys: Vec<CallerPqcKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default)]
    pub attempt_seq: u64,
}

/// Durable receipt persisted atomically inside `StorageVolume` DO alongside an approved wrap (H8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApprovedWrapReceipt {
    pub request_id: String,
    pub volume_id: String,
    #[serde(default, deserialize_with = "db::exact_u64")]
    pub volume_incarnation: u64,
    pub origin_lineage_id: String,
    pub key_epoch: u32,
    pub recipient_kid_hex: String,
    pub granter_kid_hex: String,
    pub dek_commit_b64: String,
    #[serde(default)]
    pub wrap_sha384_hex: String,
    #[serde(deserialize_with = "db::exact_u64")]
    pub installed_at: u64,
}

/// Internal Authority -> StorageVolume DO query/fence for `/internal/check-approved-wrap-receipt`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CheckApprovedWrapReceiptCmd {
    pub tenant: String,
    pub volume_id: VolumeId,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_kid_hex: Option<String>,
    #[serde(default)]
    pub fence_if_absent: bool,
    #[serde(default)]
    pub fence_attempt_seq: u64,
}

/// Reply returned by `/internal/check-approved-wrap-receipt` and `Action::CheckApprovedWrapReceipt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CheckApprovedWrapReceiptReply {
    pub installed: bool,
    pub fenced: bool,
    #[serde(default, deserialize_with = "db::exact_u64")]
    pub fenced_attempt_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ApprovedWrapReceipt>,
}

/// Wire wrapper for `/internal/catalog-fork` supporting optional `source_snapshot`, explicit
/// destination `PublicUnencrypted` authorization (fail-closed `false`, Phase 3 R2 H6), and
/// standalone catalog-volume sourcing (Phase 3 R2 B1).
#[derive(Serialize, Deserialize)]
pub(crate) struct CatalogForkRequest {
    #[serde(flatten)]
    pub fork: CatalogFork,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_snapshot: Option<String>,
    /// True ONLY when unlocked human `root` forks/claims a verified `official_public` catalog DDI
    /// with an active cold-root delegation; all `private`/`org` forks MUST pass `false`.
    #[serde(default)]
    pub dst_allow_public_unencrypted: bool,
    /// When `true` and `fork.source_generation` is empty, `fork.source` is a standalone catalog
    /// volume (not a `sysroots` row), verified to have no `volume_generations` fence row.
    #[serde(default)]
    pub source_is_catalog_volume: bool,
}

/// Phase 3 R3 B4: Internal `/internal/oci-claim-pin` request sent to a tenant's `STORAGE` DO
/// Phase 3 R5 (R4-H7): Repo- and generation-scoped claim pin holder tuple exchanged between
/// `STORAGE` DO and `AUTHORITY` DO so blob/manifest authorization never crosses repositories
/// or recreated sysroot generations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClaimPinHolder {
    pub repo: String,
    pub sysroot_id: String,
    pub generation: String,
}

/// Phase 3 R3 B4/H1: Internal `/internal/oci-claim-pin` request sent by `AUTHORITY` to `STORAGE`
/// to verify exact `(repo, digest)` membership in `registry_manifests`, verify snapshot config
/// binds `expected_root_sha384`, verify release-authorized v4 signature referrer for public claims,
/// and record durable GC retention pins in `oci_claim_pins`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OciClaimPinRequest {
    pub tenant: String,
    pub sysroot_id: String,
    pub generation: String,
    pub repo: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_root_sha384: Option<String>,
    #[serde(default)]
    pub allow_public_unencrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_trust_json: Option<String>,
}

/// Wire reply for `/internal/oci-claim-pin`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct OciClaimPinReply {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_mldsa_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_slh_kid: Option<String>,
}

/// Phase 3 R3 B4/H1: Internal `/internal/oci-claim-unpin` request sent during `purge_sysroot`
/// to release GC retention pins held by a digest-only OCI sysroot claim.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OciClaimUnpinRequest {
    pub tenant: String,
    pub sysroot_id: String,
    pub generation: String,
}

/// Phase 3 R4 H6: Read-only `/internal/catalog-verify-backing` request sent before inserting a
/// `catalog_ddis` row so immutable catalog versions cannot reserve missing or mismatched backing.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogVerifyBackingRequest {
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub expected_root_sha384: String,
    #[serde(default)]
    pub allow_public_unencrypted: bool,
}

/// Wire reply for `/internal/catalog-verify-backing`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CatalogVerifyBackingReply {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Versioned verifier schema tag (`#134` R5-H1): bump whenever admission/pinning verification
/// rules tighten so pre-existing databases with `backfill_pending = 0` trigger a full versioned
/// upgrade scan covering every `ready` digest-only OCI claim generation.
pub(crate) const OCI_CLAIM_VERIFIER_VERSION: u64 = 2;
/// Keyset SQL page size for OCI manifest graph and reverse-parent walks (`#134` R5-H9).
const OCI_SQL_PAGE_SIZE: usize = 256;
/// Maximum total parent edges examined in reverse-parent walks to bound dense DAG work (`R5-H9`).
const OCI_REVERSE_WALK_MAX_EDGES: usize = OCI_CLAIM_MAX_MANIFESTS * 8;
/// SHA-256 hex digest of the canonical OCI empty config blob `b"{}"` (`application/vnd.oci.empty.v1+json`).
const OCI_EMPTY_JSON_SHA256_HEX: &str =
    "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
const OCI_ACK_OUTBOX_BATCH_LIMIT: usize = 64;
const OCI_CLAIM_MAX_MANIFESTS: usize = 512;
const OCI_CLAIM_MAX_BLOBS: usize = 65_536;
const OCI_SNAPSHOT_MAX_NODES: usize = 250_000;
const OCI_SNAPSHOT_MAX_NODE_BYTES: usize = 64 * 1024 * 1024;
const OCI_BACKFILL_BATCH_LIMIT: usize = 32;
const OCI_BACKFILL_MAX_BATCHES_FOR_DELETE_GC: usize = 4;
const OCI_REFERRER_VERIFY_MAX_CANDIDATES: usize = 64;
const OCI_SNAPSHOT_CONFIG_MAX_BYTES: usize = 1024 * 1024;
const OCI_NODEPACK_MAGIC: [u8; 8] = *b"COWNP2\0\0";
const OCI_NODEPACK_VERSION: u16 = 2;
const OCI_NODEPACK_MAX_SHARD_BYTES: usize = 4 * 1024 * 1024;
const OCI_SNAPSHOT_ARTIFACT_FORMAT: &str = "os.cowfs.snapshot";
const OCI_SNAPSHOT_ARTIFACT_VERSION: u32 = 2;
const OCI_COWFS_ROOT_ANNOTATION: &str = "org.os.cowfs.root";
/// Canonical encryption mode annotation matching `cowfs::oci_snapshot::COWFS_ENCRYPTION_MODE_ANNOTATION`.
const OCI_COWFS_ENCRYPTION_ANNOTATION: &str = "org.os.cowfs.encryption_mode";
const OCI_COWFS_ORIGIN_LINEAGE_ANNOTATION: &str = "org.os.cowfs.origin_lineage_id";
const OCI_COWFS_KEY_EPOCH_ANNOTATION: &str = "org.os.cowfs.key_epoch";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedOciSnapshotEncryption {
    PublicUnencrypted,
    Encrypted {
        origin_lineage_id: LineageId,
        key_epoch: KeyEpoch,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OciSnapshotRootCheck {
    Matched,
    NotFound(String),
    Mismatch(String),
    EncryptionMismatch(String),
    GraphLimit(String),
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn parse_sha256_prefixed_hex(raw: &str) -> Option<&str> {
    let hex_part = raw.strip_prefix("sha256:")?;
    oci_sha256_from_hex(hex_part).ok()?;
    Some(hex_part)
}

/// Phase 3 R4 H2: Require an explicit canonical `org.os.cowfs.encryption_mode` annotation matching
/// `allow_public_unencrypted` (rejecting missing annotations, mismatched modes, and invalid
/// `origin_lineage_id`/`key_epoch` metadata).
fn check_snapshot_encryption_annotation(
    ann: Option<&std::collections::BTreeMap<String, String>>,
    allow_public_unencrypted: bool,
) -> std::result::Result<ParsedOciSnapshotEncryption, String> {
    let mode = ann
        .and_then(|a| a.get(OCI_COWFS_ENCRYPTION_ANNOTATION))
        .map(String::as_str);
    let lineage_raw = ann
        .and_then(|a| a.get(OCI_COWFS_ORIGIN_LINEAGE_ANNOTATION))
        .map(String::as_str);
    let epoch_raw = ann
        .and_then(|a| a.get(OCI_COWFS_KEY_EPOCH_ANNOTATION))
        .map(String::as_str);
    let Some(mode) = mode else {
        return Err(
            "OCI snapshot manifest is missing required org.os.cowfs.encryption_mode annotation"
                .into(),
        );
    };
    match mode {
        "public_unencrypted" if allow_public_unencrypted => {
            if lineage_raw.is_some() || epoch_raw.is_some() {
                return Err(
                    "OCI snapshot marked public_unencrypted must not carry lineage or key_epoch annotations"
                        .into(),
                );
            }
            Ok(ParsedOciSnapshotEncryption::PublicUnencrypted)
        }
        "encrypted" if !allow_public_unencrypted => {
            let Some(lin_str) = lineage_raw else {
                return Err(
                    "Encrypted OCI snapshot manifest is missing org.os.cowfs.origin_lineage_id annotation"
                        .into(),
                );
            };
            let Ok(origin_lineage_id) = lineage_id_from_hex(lin_str) else {
                return Err(
                    "Encrypted OCI snapshot manifest has invalid org.os.cowfs.origin_lineage_id annotation"
                        .into(),
                );
            };
            if origin_lineage_id.is_zero() {
                return Err(
                    "Encrypted OCI snapshot manifest has zero org.os.cowfs.origin_lineage_id annotation"
                        .into(),
                );
            }
            let Some(ep_str) = epoch_raw else {
                return Err(
                    "Encrypted OCI snapshot manifest is missing org.os.cowfs.key_epoch annotation"
                        .into(),
                );
            };
            let Ok(key_epoch) = ep_str.parse::<KeyEpoch>() else {
                return Err(
                    "Encrypted OCI snapshot manifest has invalid org.os.cowfs.key_epoch annotation"
                        .into(),
                );
            };
            if key_epoch < KEY_EPOCH_INITIAL || key_epoch.to_string() != ep_str {
                return Err(
                    "Encrypted OCI snapshot manifest has non-canonical or zero org.os.cowfs.key_epoch annotation"
                        .into(),
                );
            }
            Ok(ParsedOciSnapshotEncryption::Encrypted {
                origin_lineage_id,
                key_epoch,
            })
        }
        "public_unencrypted" => Err(
            "OCI snapshot manifest is marked public_unencrypted but requires encrypted backing"
                .into(),
        ),
        "encrypted" => Err(
            "OCI snapshot manifest is marked encrypted but requires public_unencrypted backing"
                .into(),
        ),
        _ => Err(
            "OCI snapshot manifest has invalid org.os.cowfs.encryption_mode annotation".into(),
        ),
    }
}

fn check_snapshot_root_annotation(
    ann: Option<&std::collections::BTreeMap<String, String>>,
    expected_root_sha384: &str,
) -> std::result::Result<(), String> {
    if let Some(root_ann) = ann.and_then(|a| a.get(OCI_COWFS_ROOT_ANNOTATION))
        && (digest_from_hex(root_ann).is_err() || !ct_eq_hex(root_ann, expected_root_sha384))
    {
        return Err(
            "OCI snapshot org.os.cowfs.root annotation does not match signed root_digest_sha384"
                .into(),
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct NodePackVerifyBudget {
    total_nodes: usize,
    total_raw_bytes: usize,
    max_nodes: usize,
    max_raw_bytes: usize,
}

impl Default for NodePackVerifyBudget {
    fn default() -> Self {
        Self {
            total_nodes: 0,
            total_raw_bytes: 0,
            max_nodes: OCI_SNAPSHOT_MAX_NODES,
            max_raw_bytes: OCI_SNAPSHOT_MAX_NODE_BYTES,
        }
    }
}

enum NodePackRootScan {
    NotPresent,
    Found,
    Invalid(String),
    EncryptionMismatch(String),
    BudgetExceeded(String),
}

/// Phase 3 R5 (R4-H1 + R4-H8): Validate `COWNP2\0\0` framing, enforce aggregate snapshot node/byte
/// budgets, verify outer SHA-384 and plaintext/encrypted envelope mode on **every** entry (matching
/// `crates/cowfs/src/oci_snapshot.rs:1255-1299`), and report whether `expected_root` is present.
fn scan_nodepack_for_root_budgeted(
    bytes: &[u8],
    expected_root: &Digest,
    expected_enc: ParsedOciSnapshotEncryption,
    budget: &mut NodePackVerifyBudget,
) -> NodePackRootScan {
    if bytes.len() < 14 || bytes[0..8] != OCI_NODEPACK_MAGIC {
        return NodePackRootScan::Invalid(
            "OCI snapshot NodePack layer does not start with COWNP2 magic".into(),
        );
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != OCI_NODEPACK_VERSION {
        return NodePackRootScan::Invalid(
            "OCI snapshot NodePack layer has unsupported format version".into(),
        );
    }
    let count = u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let Some(next_nodes) = budget.total_nodes.checked_add(count) else {
        return NodePackRootScan::BudgetExceeded(
            "OCI snapshot aggregate NodePack node count overflow".into(),
        );
    };
    if next_nodes > budget.max_nodes {
        return NodePackRootScan::BudgetExceeded(format!(
            "OCI snapshot exceeds maximum node budget ({} > {})",
            next_nodes, budget.max_nodes
        ));
    }
    budget.total_nodes = next_nodes;
    let mut cursor = 14usize;
    let mut prev: Option<Digest> = None;
    let mut found_root = false;
    for _ in 0..count {
        let Some(entry_hdr_end) = cursor.checked_add(CasDigest::LEN + 4) else {
            return NodePackRootScan::Invalid("OCI snapshot NodePack entry header overflow".into());
        };
        if entry_hdr_end > bytes.len() {
            return NodePackRootScan::Invalid(
                "OCI snapshot NodePack layer truncated in entry header".into(),
            );
        }
        let Ok(entry_digest) = CasDigest::from_slice(&bytes[cursor..cursor + CasDigest::LEN])
        else {
            return NodePackRootScan::Invalid("OCI snapshot NodePack entry digest invalid".into());
        };
        cursor += CasDigest::LEN;
        if let Some(p) = prev
            && entry_digest <= p
        {
            return NodePackRootScan::Invalid(
                "OCI snapshot NodePack entries are not strictly sorted by digest".into(),
            );
        }
        prev = Some(entry_digest);
        let len = u32::from_be_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]) as usize;
        cursor += 4;
        let Some(data_end) = cursor.checked_add(len) else {
            return NodePackRootScan::Invalid("OCI snapshot NodePack entry length overflow".into());
        };
        if len > cowtree::NODE_MAX_BYTES || data_end > bytes.len() {
            return NodePackRootScan::Invalid(
                "OCI snapshot NodePack entry exceeds bounds or NODE_MAX_BYTES".into(),
            );
        }
        let Some(next_bytes) = budget.total_raw_bytes.checked_add(len) else {
            return NodePackRootScan::BudgetExceeded(
                "OCI snapshot aggregate NodePack byte count overflow".into(),
            );
        };
        if next_bytes > budget.max_raw_bytes {
            return NodePackRootScan::BudgetExceeded(format!(
                "OCI snapshot exceeds maximum decoded node byte budget ({} > {})",
                next_bytes, budget.max_raw_bytes
            ));
        }
        budget.total_raw_bytes = next_bytes;
        let raw = &bytes[cursor..data_end];
        cursor = data_end;
        // R4-H1: Verify outer SHA-384 unconditionally for every entry (root and non-root).
        if sha384(raw) != entry_digest {
            return NodePackRootScan::Invalid(
                "OCI snapshot NodePack entry SHA-384 mismatch".into(),
            );
        }
        if entry_digest == *expected_root {
            match expected_enc {
                ParsedOciSnapshotEncryption::PublicUnencrypted => {
                    if is_encrypted_envelope(raw) {
                        return NodePackRootScan::EncryptionMismatch(
                            "OCI snapshot NodePack root object is encrypted but manifest declares public_unencrypted"
                                .into(),
                        );
                    }
                    if RootObject::decode_verified(expected_root, raw).is_err() {
                        return NodePackRootScan::Invalid(
                            "OCI snapshot NodePack root object failed plaintext RootObject verification"
                                .into(),
                        );
                    }
                }
                ParsedOciSnapshotEncryption::Encrypted {
                    origin_lineage_id,
                    key_epoch,
                } => {
                    if !is_encrypted_envelope(raw) {
                        return NodePackRootScan::EncryptionMismatch(
                            "OCI snapshot NodePack root object is plaintext but manifest declares encrypted"
                                .into(),
                        );
                    }
                    let Ok(meta) = inspect_outer_envelope_verified(expected_root, raw) else {
                        return NodePackRootScan::Invalid(
                            "OCI snapshot NodePack encrypted root envelope failed verification"
                                .into(),
                        );
                    };
                    if meta.kind != EnvelopeKind::RootObject
                        || meta.node_level != cowtree::ENVELOPE_ROOT_NODE_LEVEL
                        || meta.origin_lineage_id != origin_lineage_id
                        || meta.key_epoch != key_epoch
                        || !meta.outer_blocks.is_empty()
                    {
                        return NodePackRootScan::EncryptionMismatch(
                            "OCI snapshot NodePack root envelope metadata does not match manifest encryption annotations"
                                .into(),
                        );
                    }
                }
            }
            found_root = true;
        } else {
            // R4-H1: Enforce plaintext/encrypted envelope mode on every non-root entry.
            match expected_enc {
                ParsedOciSnapshotEncryption::PublicUnencrypted => {
                    if is_encrypted_envelope(raw) {
                        return NodePackRootScan::EncryptionMismatch(
                            "OCI snapshot NodePack non-root object is encrypted but manifest declares public_unencrypted"
                                .into(),
                        );
                    }
                }
                ParsedOciSnapshotEncryption::Encrypted { .. } => {
                    if !is_encrypted_envelope(raw) {
                        return NodePackRootScan::EncryptionMismatch(
                            "OCI snapshot NodePack non-root object is plaintext but manifest declares encrypted"
                                .into(),
                        );
                    }
                    let Ok(meta) = inspect_outer_envelope_verified(&entry_digest, raw) else {
                        return NodePackRootScan::Invalid(
                            "OCI snapshot NodePack encrypted non-root envelope failed verification"
                                .into(),
                        );
                    };
                    if meta.kind != EnvelopeKind::Node
                        || meta.origin_lineage_id.is_zero()
                        || meta.key_epoch < KEY_EPOCH_INITIAL
                    {
                        return NodePackRootScan::EncryptionMismatch(
                            "OCI snapshot NodePack non-root envelope metadata is invalid for encrypted snapshot"
                                .into(),
                        );
                    }
                }
            }
        }
    }
    if cursor != bytes.len() {
        return NodePackRootScan::Invalid(
            "OCI snapshot NodePack layer has unexpected trailing bytes".into(),
        );
    }
    if found_root {
        NodePackRootScan::Found
    } else {
        NodePackRootScan::NotPresent
    }
}

struct ParsedShardHeader {
    shard_enc: ParsedOciSnapshotEncryption,
    config_hex: String,
    nodepack_hexes: Vec<String>,
}

fn parse_and_validate_shard_manifest_header(
    manifest_bytes: &[u8],
    expected_manifest_digest: &str,
    expected_root_sha384: &str,
    allow_public_unencrypted: bool,
    expected_top_enc: Option<ParsedOciSnapshotEncryption>,
    allowed_blobs: &HashSet<String>,
) -> std::result::Result<ParsedShardHeader, OciSnapshotRootCheck> {
    let Ok(expected_dig) = oci_sha256_from_hex(expected_manifest_digest) else {
        return Err(OciSnapshotRootCheck::Mismatch(
            "Invalid manifest SHA-256 digest".into(),
        ));
    };
    if digest_from_hex(expected_root_sha384).is_err() {
        return Err(OciSnapshotRootCheck::Mismatch(
            "Invalid expected root SHA-384 digest".into(),
        ));
    }
    if cowtree::oci_sha256(manifest_bytes) != expected_dig {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI manifest bytes SHA-256 mismatch against pinned digest".into(),
        ));
    }
    let Ok(manifest) = os_image::parse::<os_oci::OciImageManifest>(manifest_bytes) else {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI manifest is not a valid image manifest v1 JSON document".into(),
        ));
    };
    if manifest.layers.len() > OCI_CLAIM_MAX_BLOBS {
        return Err(OciSnapshotRootCheck::GraphLimit(
            "OCI manifest layer count exceeds admission limit".into(),
        ));
    }
    let shard_enc = match check_snapshot_encryption_annotation(
        manifest.annotations.as_ref(),
        allow_public_unencrypted,
    ) {
        Ok(enc) => enc,
        Err(msg) => return Err(OciSnapshotRootCheck::EncryptionMismatch(msg)),
    };
    if let Some(top_enc) = expected_top_enc
        && shard_enc != top_enc
    {
        return Err(OciSnapshotRootCheck::EncryptionMismatch(
            "OCI snapshot shard encryption annotations do not match top-level index".into(),
        ));
    }
    if let Err(msg) =
        check_snapshot_root_annotation(manifest.annotations.as_ref(), expected_root_sha384)
    {
        return Err(OciSnapshotRootCheck::Mismatch(msg));
    }
    if manifest.config.media_type != os_oci::COWFS_SNAPSHOT_CONFIG_MEDIA_TYPE {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI manifest config mediaType is not a cowfs snapshot config".into(),
        ));
    }
    let Some(cfg_hex) = parse_sha256_prefixed_hex(&manifest.config.digest) else {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI snapshot config descriptor has invalid sha256 digest".into(),
        ));
    };
    if !allowed_blobs.contains(cfg_hex) {
        return Err(OciSnapshotRootCheck::NotFound(
            "OCI snapshot config blob is not referenced and sealed in target repository".into(),
        ));
    }
    let mut nodepack_hexes = Vec::new();
    for layer in &manifest.layers {
        if layer.media_type != os_oci::COWFS_NODEPACK_LAYER_MEDIA_TYPE {
            continue;
        }
        let Some(np_hex) = parse_sha256_prefixed_hex(&layer.digest) else {
            return Err(OciSnapshotRootCheck::Mismatch(
                "OCI snapshot NodePack layer descriptor has invalid sha256 digest".into(),
            ));
        };
        if !allowed_blobs.contains(np_hex) {
            return Err(OciSnapshotRootCheck::NotFound(
                "OCI snapshot NodePack layer blob is not referenced and sealed in target repository"
                    .into(),
            ));
        }
        nodepack_hexes.push(np_hex.to_owned());
    }
    Ok(ParsedShardHeader {
        shard_enc,
        config_hex: cfg_hex.to_owned(),
        nodepack_hexes,
    })
}

fn validate_shard_config_bytes(
    cfg_hex: &str,
    cfg_bytes: &[u8],
    expected_root_sha384: &str,
) -> std::result::Result<(), OciSnapshotRootCheck> {
    let Ok(expected_cfg_dig) = oci_sha256_from_hex(cfg_hex) else {
        return Err(OciSnapshotRootCheck::Mismatch(
            "Invalid config blob SHA-256 digest".into(),
        ));
    };
    if cowtree::oci_sha256(cfg_bytes) != expected_cfg_dig {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI snapshot config blob SHA-256 mismatch against manifest descriptor".into(),
        ));
    }
    let Ok(cfg) = os_image::parse::<os_oci::CowfsSnapshotConfig>(cfg_bytes) else {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI snapshot config blob is not a valid CowfsSnapshotConfig JSON document".into(),
        ));
    };
    if cfg.format != OCI_SNAPSHOT_ARTIFACT_FORMAT || cfg.version != OCI_SNAPSHOT_ARTIFACT_VERSION {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI snapshot config format or version is unsupported".into(),
        ));
    }
    if cfg.cowfs_format_version != cowtree::COWFS_FORMAT_VERSION {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI snapshot config cowfs_format_version is unsupported".into(),
        ));
    }
    if digest_from_hex(&cfg.root_digest).is_err()
        || !ct_eq_hex(&cfg.root_digest, expected_root_sha384)
    {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI snapshot config root_digest does not match signed root_digest_sha384".into(),
        ));
    }
    Ok(())
}

fn verify_nodepack_blob_bytes(
    np_hex: &str,
    np_bytes: &[u8],
    expected_root_dig: &Digest,
    shard_enc: ParsedOciSnapshotEncryption,
    budget: &mut NodePackVerifyBudget,
) -> std::result::Result<bool, OciSnapshotRootCheck> {
    let Ok(expected_np_dig) = oci_sha256_from_hex(np_hex) else {
        return Err(OciSnapshotRootCheck::Mismatch(
            "Invalid NodePack SHA-256 digest".into(),
        ));
    };
    if cowtree::oci_sha256(np_bytes) != expected_np_dig {
        return Err(OciSnapshotRootCheck::Mismatch(
            "OCI snapshot NodePack blob SHA-256 mismatch against manifest descriptor".into(),
        ));
    }
    match scan_nodepack_for_root_budgeted(np_bytes, expected_root_dig, shard_enc, budget) {
        NodePackRootScan::Found => Ok(true),
        NodePackRootScan::NotPresent => Ok(false),
        NodePackRootScan::Invalid(msg) => Err(OciSnapshotRootCheck::Mismatch(msg)),
        NodePackRootScan::EncryptionMismatch(msg) => {
            Err(OciSnapshotRootCheck::EncryptionMismatch(msg))
        }
        NodePackRootScan::BudgetExceeded(msg) => Err(OciSnapshotRootCheck::GraphLimit(msg)),
    }
}

/// Phase 3 R5 (R4-H2): Verify one candidate `application/vnd.os.signature.v4+json` referrer
/// manifest and its signature layer blob(s) against a release-authorized `os_image::Trust` bundle
/// over the exact `top_bytes` manifest payload. Returns `Ok(Some((sig_blob_hex, mldsa_kid, slh_kid)))`
/// when a valid non-revoked dual signature passes.
pub(crate) fn verify_oci_release_signature_referrer_bytes<F>(
    trust: &os_image::Trust,
    top_digest_hex: &str,
    top_bytes: &[u8],
    ref_digest_hex: &str,
    ref_bytes: &[u8],
    allowed_blobs: &HashSet<String>,
    mut read_blob: F,
) -> std::result::Result<Option<(String, String, String)>, Errno>
where
    F: FnMut(&str) -> std::result::Result<Option<Vec<u8>>, Errno>,
{
    let Ok(exp_ref_dig) = oci_sha256_from_hex(ref_digest_hex) else {
        return Ok(None);
    };
    if cowtree::oci_sha256(ref_bytes) != exp_ref_dig {
        return Ok(None);
    }
    let Ok(manifest) = os_image::parse::<os_oci::OciImageManifest>(ref_bytes) else {
        return Ok(None);
    };
    if manifest.effective_artifact_type() != Some(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4) {
        return Ok(None);
    }
    let expected_subject = format!("sha256:{top_digest_hex}");
    if manifest.subject.as_ref().map(|s| s.digest.as_str()) != Some(expected_subject.as_str()) {
        return Ok(None);
    }
    for layer in &manifest.layers {
        if layer.media_type != os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4 {
            continue;
        }
        let Some(sig_hex) = parse_sha256_prefixed_hex(&layer.digest) else {
            continue;
        };
        if !allowed_blobs.contains(sig_hex) {
            continue;
        }
        let Ok(exp_sig_dig) = oci_sha256_from_hex(sig_hex) else {
            continue;
        };
        let sig_bytes = match read_blob(sig_hex) {
            Ok(Some(b)) => b,
            Ok(None) | Err(Errno::EFBIG) => continue,
            Err(e) => return Err(e),
        };
        if sig_bytes.len() > crate::registry::MAX_V4_SIGNATURE_BLOB_BYTES
            || cowtree::oci_sha256(&sig_bytes) != exp_sig_dig
        {
            continue;
        }
        if let Ok((mldsa_kid, slh_kid)) = trust.verify_dual(
            os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4,
            top_bytes,
            &sig_bytes,
        ) {
            return Ok(Some((sig_hex.to_owned(), mldsa_kid, slh_kid)));
        }
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn verify_oci_snapshot_shard_manifest_root_with_budget<F>(
    manifest_bytes: &[u8],
    expected_manifest_digest: &str,
    expected_root_sha384: &str,
    allow_public_unencrypted: bool,
    expected_top_enc: Option<ParsedOciSnapshotEncryption>,
    allowed_blobs: &HashSet<String>,
    scanned_nodepacks: &mut std::collections::HashMap<String, bool>,
    budget: &mut NodePackVerifyBudget,
    mut read_blob: F,
) -> std::result::Result<bool, OciSnapshotRootCheck>
where
    F: FnMut(&str) -> std::result::Result<Option<Vec<u8>>, String>,
{
    let hdr = parse_and_validate_shard_manifest_header(
        manifest_bytes,
        expected_manifest_digest,
        expected_root_sha384,
        allow_public_unencrypted,
        expected_top_enc,
        allowed_blobs,
    )?;
    let expected_root_dig = digest_from_hex(expected_root_sha384)
        .map_err(|_| OciSnapshotRootCheck::Mismatch("Invalid expected root SHA-384 digest".into()))?;
    let cfg_bytes = match read_blob(&hdr.config_hex) {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(OciSnapshotRootCheck::NotFound(
                "OCI snapshot config blob is missing from storage".into(),
            ));
        }
        Err(msg) => return Err(OciSnapshotRootCheck::Mismatch(msg)),
    };
    validate_shard_config_bytes(&hdr.config_hex, &cfg_bytes, expected_root_sha384)?;
    drop(cfg_bytes);
    let mut found_root = false;
    for np_hex in &hdr.nodepack_hexes {
        if let Some(&cached_found) = scanned_nodepacks.get(np_hex) {
            found_root |= cached_found;
            continue;
        }
        let np_bytes = match read_blob(np_hex) {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Err(OciSnapshotRootCheck::NotFound(
                    "OCI snapshot NodePack layer blob is missing from storage".into(),
                ));
            }
            Err(msg) => return Err(OciSnapshotRootCheck::Mismatch(msg)),
        };
        let np_found = verify_nodepack_blob_bytes(
            np_hex,
            &np_bytes,
            &expected_root_dig,
            hdr.shard_enc,
            budget,
        )?;
        drop(np_bytes);
        scanned_nodepacks.insert(np_hex.clone(), np_found);
        found_root |= np_found;
    }
    Ok(found_root)
}

/// Verify that a single OCI snapshot manifest's content hash, canonical encryption mode annotation,
/// typed `CowfsSnapshotConfig` blob, and `COWNP2\0\0` `NodePack` layer(s) contain the verified
/// `expected_root_sha384` root object with full per-entry SHA-384/envelope checks and budget caps.
#[cfg(test)]
pub(crate) fn verify_oci_snapshot_single_manifest_root<F>(
    manifest_bytes: &[u8],
    expected_manifest_digest: &str,
    expected_root_sha384: &str,
    allow_public_unencrypted: bool,
    allowed_blobs: &HashSet<String>,
    read_blob: F,
) -> OciSnapshotRootCheck
where
    F: FnMut(&str) -> std::result::Result<Option<Vec<u8>>, String>,
{
    let mut scanned = std::collections::HashMap::new();
    let mut budget = NodePackVerifyBudget::default();
    match verify_oci_snapshot_shard_manifest_root_with_budget(
        manifest_bytes,
        expected_manifest_digest,
        expected_root_sha384,
        allow_public_unencrypted,
        None,
        allowed_blobs,
        &mut scanned,
        &mut budget,
        read_blob,
    ) {
        Ok(true) => OciSnapshotRootCheck::Matched,
        Ok(false) => OciSnapshotRootCheck::Mismatch(
            "OCI snapshot NodePack layers do not contain expected cowtree root_digest object"
                .into(),
        ),
        Err(err) => err,
    }
}

/// Phase 3 R4 H6: Verify a backing CowFS volume's existence, committed head root digest, and
/// explicit Wave E encryption mode against a catalog publish request.
pub(crate) fn verify_volume_backing_db(
    db: &Db,
    volume_id: &str,
    expected_root_sha384: &str,
    allow_public_unencrypted: bool,
) -> OciSnapshotRootCheck {
    let vid = VolumeId(volume_id.to_owned());
    let h = match head(db, &vid) {
        Ok(h) => h,
        Err(Errno::ENOENT) => {
            return OciSnapshotRootCheck::NotFound(
                "Catalog backing volume is not materialized in storage".into(),
            );
        }
        Err(_) => {
            return OciSnapshotRootCheck::Mismatch(
                "Catalog backing volume head has unsupported format or corrupt metadata".into(),
            );
        }
    };
    match h.encryption.as_ref().map(|m| m.mode) {
        Some(VolumeEncryptionMode::PublicUnencrypted) if allow_public_unencrypted => {}
        Some(VolumeEncryptionMode::Encrypted) if !allow_public_unencrypted => {}
        Some(VolumeEncryptionMode::PublicUnencrypted) => {
            return OciSnapshotRootCheck::EncryptionMismatch(
                "Catalog backing volume is public_unencrypted but scope requires encrypted backing"
                    .into(),
            );
        }
        Some(VolumeEncryptionMode::Encrypted) => {
            return OciSnapshotRootCheck::EncryptionMismatch(
                "Catalog backing volume is encrypted but official_public requires public_unencrypted backing"
                    .into(),
            );
        }
        None => {
            return OciSnapshotRootCheck::EncryptionMismatch(
                "Catalog backing volume is missing explicit encryption mode metadata".into(),
            );
        }
    }
    // Phase 3 R6 (R5-H8): `official_public` catalog volumes MUST be sealed immutable (`epoch >= 1`)
    // before preflight/publication can accept them; mutable `epoch == 0` heads are rejected.
    if allow_public_unencrypted && h.epoch < 1 {
        return OciSnapshotRootCheck::Mismatch(
            "Official public catalog backing volume head is unsealed (epoch 0); commit at least once (epoch >= 1) before publishing"
                .into(),
        );
    }
    let actual_root = hex(&h.root);
    if !ct_eq_hex(&actual_root, expected_root_sha384) {
        return OciSnapshotRootCheck::Mismatch(
            "Catalog backing volume committed head root does not match signed root_digest_sha384"
                .into(),
        );
    }
    OciSnapshotRootCheck::Matched
}

/// Phase 3 R6 (R5-H3 + R5-H9): Paged bounded reverse-parent walk collecting any
/// `oci_claim_unresolved` holder tuples `(repo, sysroot_id, generation)` that reach `digest`
/// directly, as an ancestor index, or via a v4 signature referrer (`subject_digest`).
/// Returns `(holders, limit_hit)` where `limit_hit == true` means callers must fail closed.
fn manifest_unresolved_claim_holders_db(
    db: &Db,
    repo: &str,
    digest: &str,
) -> (Vec<ClaimPinHolder>, bool) {
    if number(
        db,
        "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? LIMIT 1",
        vec![text(repo)],
    )
    .is_none()
    {
        return (Vec::new(), false);
    }
    let mut out: Vec<ClaimPinHolder> = Vec::new();
    let mut seen_holders: HashSet<(String, String)> = HashSet::new();
    let mut record_direct = |dig: &str| {
        let rows = db.rows::<ClaimPinHolder>(
            "SELECT repo, sysroot_id, generation FROM oci_claim_unresolved WHERE repo=? AND digest=? LIMIT 64",
            vec![text(repo), text(dig)],
        );
        for h in rows {
            if seen_holders.insert((h.sysroot_id.clone(), h.generation.clone())) {
                out.push(h);
            }
        }
    };
    record_direct(digest);
    let mut queue = std::collections::VecDeque::new();
    let mut visited = HashSet::new();
    let mut edges_scanned: usize = 0;
    queue.push_back(digest.to_owned());
    visited.insert(digest.to_owned());
    while let Some(cur) = queue.pop_front() {
        if let Some(subj) = string(
            db,
            "SELECT subject_digest v FROM registry_manifests
             WHERE repo=?1 AND digest=?2 AND artifact_type=?3 AND subject_digest IS NOT NULL",
            vec![
                text(repo),
                text(&cur),
                text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
            ],
        ) {
            edges_scanned = edges_scanned.saturating_add(1);
            if edges_scanned > OCI_REVERSE_WALK_MAX_EDGES {
                return (out, true);
            }
            record_direct(&subj);
            if visited.insert(subj.clone()) {
                if visited.len() > OCI_CLAIM_MAX_MANIFESTS {
                    return (out, true);
                }
                queue.push_back(subj);
            }
        }
        let mut cursor = String::new();
        loop {
            let page_limit = OCI_SQL_PAGE_SIZE;
            let parents = strings(
                db,
                "SELECT manifest_digest v FROM registry_manifest_refs
                 WHERE repo=?1 AND ref_kind='manifest' AND ref_digest=?2 AND manifest_digest > ?3
                 ORDER BY manifest_digest ASC LIMIT ?4",
                vec![text(repo), text(&cur), text(&cursor), int(page_limit)],
            );
            if parents.is_empty() {
                break;
            }
            let got = parents.len();
            cursor = parents.last().cloned().unwrap_or_default();
            for p in parents {
                edges_scanned = edges_scanned.saturating_add(1);
                if edges_scanned > OCI_REVERSE_WALK_MAX_EDGES {
                    return (out, true);
                }
                record_direct(&p);
                if visited.insert(p.clone()) {
                    if visited.len() > OCI_CLAIM_MAX_MANIFESTS {
                        return (out, true);
                    }
                    queue.push_back(p);
                }
            }
            if got < page_limit {
                break;
            }
        }
    }
    (out, false)
}

fn is_oci_manifest_under_unresolved_db(db: &Db, repo: &str, digest: &str) -> bool {
    let (holders, limit_hit) = manifest_unresolved_claim_holders_db(db, repo, digest);
    limit_hit || !holders.is_empty()
}

/// Returns `true` if `(repo, digest)` is currently pinned by any active digest-only OCI claim
/// (or quarantined/unresolved legacy claim in `oci_claim_unresolved`) directly, as an ancestor's
/// child manifest under an unresolved legacy claim, OR as an inbound
/// `application/vnd.os.signature.v4+json` signature referrer pointing at a pinned/unresolved
/// manifest/index in `repo` (Phase 3 R4 H3 + R5 H3/H9 + R6 R5-H9).
pub(crate) fn is_oci_manifest_pinned(db: &Db, repo: &str, digest: &str) -> bool {
    if number(
        db,
        "SELECT 1 n FROM oci_claim_pins WHERE repo=?1 AND digest=?2
         UNION ALL
         SELECT 1 n FROM registry_manifests rm
         JOIN oci_claim_pins cp ON cp.repo = rm.repo AND cp.digest = rm.subject_digest
         WHERE rm.repo=?1 AND rm.digest=?2 AND rm.artifact_type=?3
         UNION ALL
         SELECT 1 n FROM oci_claim_unresolved WHERE repo=?1 AND digest=?2
         UNION ALL
         SELECT 1 n FROM registry_manifests rm
         JOIN oci_claim_unresolved cu ON cu.repo = rm.repo AND cu.digest = rm.subject_digest
         WHERE rm.repo=?1 AND rm.digest=?2 AND rm.artifact_type=?3
         LIMIT 1",
        vec![
            text(repo),
            text(digest),
            text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
        ],
    )
    .is_some()
    {
        return true;
    }
    is_oci_manifest_under_unresolved_db(db, repo, digest)
}

/// Phase 3 R5/R6 (R4-H4 + R5-H3 + R5-H9): Returns `true` if `digest` in `repo` is a child manifest
/// reachable from at least one ordinary (unpinned and non-unresolved, including not under any
/// `oci_claim_unresolved` ancestor) parent repository index/manifest in `repo`.
/// Uses SQL `LIMIT` keyset pagination and enforces `OCI_CLAIM_MAX_MANIFESTS` on enqueue.
pub(crate) fn manifest_referenced_by_unpinned_index(db: &Db, repo: &str, digest: &str) -> bool {
    let has_unresolved = number(
        db,
        "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? LIMIT 1",
        vec![text(repo)],
    )
    .is_some();
    let mut queue = std::collections::VecDeque::new();
    let mut visited = HashSet::new();
    let mut edges_scanned: usize = 0;
    queue.push_back(digest.to_owned());
    visited.insert(digest.to_owned());
    while let Some(cur) = queue.pop_front() {
        let mut cursor = String::new();
        loop {
            let page_limit = OCI_SQL_PAGE_SIZE;
            let parents = strings(
                db,
                "SELECT manifest_digest v FROM registry_manifest_refs
                 WHERE repo=?1 AND ref_kind='manifest' AND ref_digest=?2 AND manifest_digest > ?3
                 ORDER BY manifest_digest ASC LIMIT ?4",
                vec![text(repo), text(&cur), text(&cursor), int(page_limit)],
            );
            if parents.is_empty() {
                break;
            }
            let got = parents.len();
            cursor = parents.last().cloned().unwrap_or_default();
            for p in parents {
                edges_scanned = edges_scanned.saturating_add(1);
                if edges_scanned > OCI_REVERSE_WALK_MAX_EDGES {
                    return false;
                }
                let exists_and_unpinned = number(
                    db,
                    "SELECT 1 n FROM registry_manifests rm
                     WHERE rm.repo=?1 AND rm.digest=?2
                       AND NOT EXISTS(SELECT 1 FROM oci_claim_pins cp WHERE cp.repo=rm.repo AND cp.digest=rm.digest)
                       AND NOT EXISTS(SELECT 1 FROM oci_claim_unresolved cu WHERE cu.repo=rm.repo AND cu.digest=rm.digest)
                     LIMIT 1",
                    vec![text(repo), text(&p)],
                )
                .is_some()
                    && (!has_unresolved || !is_oci_manifest_under_unresolved_db(db, repo, &p));
                if exists_and_unpinned {
                    return true;
                }
                if visited.insert(p.clone()) {
                    if visited.len() > OCI_CLAIM_MAX_MANIFESTS {
                        return false;
                    }
                    queue.push_back(p);
                }
            }
            if got < page_limit {
                break;
            }
        }
    }
    false
}

/// Phase 3 R5/R6 (R4-H4 + R5-H3 + R5-H9): Returns `true` if `digest` in `repo` is referenced by an
/// ordinary unpinned manifest directly (excluding descendants of `oci_claim_unresolved`), OR via a
/// shared child manifest reachable from an ordinary unpinned index (keyset-paged up to
/// `OCI_CLAIM_MAX_MANIFESTS`).
pub(crate) fn blob_used_by_unpinned_manifest(db: &Db, repo: &str, digest: &str) -> bool {
    let has_unresolved = number(
        db,
        "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? LIMIT 1",
        vec![text(repo)],
    )
    .is_some();
    if !has_unresolved {
        let direct = number(
            db,
            "SELECT 1 n FROM registry_manifest_refs mr
             JOIN registry_manifests rm ON rm.repo=mr.repo AND rm.digest=mr.manifest_digest
             WHERE mr.repo=?1 AND mr.ref_kind='blob' AND mr.ref_digest=?2
               AND NOT EXISTS(
                 SELECT 1 FROM oci_claim_pins cp
                 WHERE cp.repo=mr.repo AND cp.digest=mr.manifest_digest
               )
             LIMIT 1",
            vec![text(repo), text(digest)],
        )
        .is_some();
        if direct {
            return true;
        }
    }
    let mut cursor = String::new();
    let mut examined: usize = 0;
    while examined < OCI_CLAIM_MAX_MANIFESTS {
        let page_limit = OCI_SQL_PAGE_SIZE.min(OCI_CLAIM_MAX_MANIFESTS - examined);
        let manifests = strings(
            db,
            "SELECT DISTINCT mr.manifest_digest v FROM registry_manifest_refs mr
             JOIN registry_manifests rm ON rm.repo=mr.repo AND rm.digest=mr.manifest_digest
             WHERE mr.repo=?1 AND mr.ref_kind='blob' AND mr.ref_digest=?2 AND mr.manifest_digest > ?3
             ORDER BY mr.manifest_digest ASC LIMIT ?4",
            vec![text(repo), text(digest), text(&cursor), int(page_limit)],
        );
        if manifests.is_empty() {
            break;
        }
        let got = manifests.len();
        cursor = manifests.last().cloned().unwrap_or_default();
        for m in manifests {
            examined = examined.saturating_add(1);
            if has_unresolved {
                let not_directly_pinned = number(
                    db,
                    "SELECT 1 n WHERE NOT EXISTS(SELECT 1 FROM oci_claim_pins WHERE repo=?1 AND digest=?2)
                       AND NOT EXISTS(SELECT 1 FROM oci_claim_unresolved WHERE repo=?1 AND digest=?2)",
                    vec![text(repo), text(&m)],
                )
                .is_some();
                if not_directly_pinned && !is_oci_manifest_under_unresolved_db(db, repo, &m) {
                    return true;
                }
            }
            if manifest_referenced_by_unpinned_index(db, repo, &m) {
                return true;
            }
        }
        if got < page_limit {
            break;
        }
    }
    false
}

/// Phase 3 R6 (R5-H3): Collect any `oci_claim_unresolved` holder tuples that reach blob `digest`
/// through `registry_manifest_refs` (paged and bounded). Returns `(holders, limit_hit)`.
fn blob_unresolved_claim_holders_db(
    db: &Db,
    repo: &str,
    digest: &str,
) -> (Vec<ClaimPinHolder>, bool) {
    let mut out: Vec<ClaimPinHolder> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut cursor = String::new();
    let mut examined: usize = 0;
    while examined < OCI_CLAIM_MAX_MANIFESTS {
        let page_limit = OCI_SQL_PAGE_SIZE.min(OCI_CLAIM_MAX_MANIFESTS - examined);
        let manifests = strings(
            db,
            "SELECT DISTINCT manifest_digest v FROM registry_manifest_refs
             WHERE repo=?1 AND ref_kind='blob' AND ref_digest=?2 AND manifest_digest > ?3
             ORDER BY manifest_digest ASC LIMIT ?4",
            vec![text(repo), text(digest), text(&cursor), int(page_limit)],
        );
        if manifests.is_empty() {
            break;
        }
        let got = manifests.len();
        cursor = manifests.last().cloned().unwrap_or_default();
        for m in manifests {
            examined = examined.saturating_add(1);
            let (hs, hit) = manifest_unresolved_claim_holders_db(db, repo, &m);
            for h in hs {
                if seen.insert((h.sysroot_id.clone(), h.generation.clone())) {
                    out.push(h);
                }
            }
            if hit {
                return (out, true);
            }
        }
        if got < page_limit {
            break;
        }
    }
    (out, examined >= OCI_CLAIM_MAX_MANIFESTS)
}

/// Phase 3 R4 H3 + R5 (R4-H7 + R4-M7): When a new `application/vnd.os.signature.v4+json` referrer
/// is uploaded targeting an already-pinned manifest/index digest in `repo`, enforce the
/// `OCI_CLAIM_MAX_MANIFESTS` / `OCI_CLAIM_MAX_BLOBS` admission budget per holder and attach GC
/// retention pins for the referrer and its repo-scoped referenced blobs under every active claim
/// holding that subject.
pub(crate) fn pin_referrer_for_existing_claims_db(
    db: &mut Db,
    repo: &str,
    referrer_digest: &str,
    subject_digest: Option<&str>,
    artifact_type: Option<&str>,
    refs: &[(String, String)],
    now: u64,
) -> VResult<()> {
    if artifact_type != Some(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4) {
        return Ok(());
    }
    let Some(subj) = subject_digest else {
        return Ok(());
    };
    #[derive(Deserialize)]
    struct HolderRow {
        sysroot_id: String,
        generation: String,
    }
    let holders = db.rows::<HolderRow>(
        "SELECT DISTINCT sysroot_id, generation FROM oci_claim_pins WHERE repo=? AND digest=? AND readable_by_claim=1",
        vec![text(repo), text(subj)],
    );
    let mut unique_blob_refs: Vec<&str> = Vec::new();
    for (kind, ref_digest) in refs {
        if kind == "blob" && !unique_blob_refs.contains(&ref_digest.as_str()) {
            unique_blob_refs.push(ref_digest.as_str());
        }
    }
    for h in &holders {
        let already_pinned_manifest = number(
            db,
            "SELECT 1 n FROM oci_claim_pins WHERE sysroot_id=? AND generation=? AND repo=? AND digest=? LIMIT 1",
            vec![text(&h.sysroot_id), text(&h.generation), text(repo), text(referrer_digest)],
        )
        .is_some();
        if !already_pinned_manifest {
            let cur_manifests = number(
                db,
                "SELECT COUNT(*) n FROM oci_claim_pins WHERE sysroot_id=? AND generation=?",
                vec![text(&h.sysroot_id), text(&h.generation)],
            )
            .unwrap_or(0) as usize;
            if cur_manifests >= OCI_CLAIM_MAX_MANIFESTS {
                return Err(Errno::EFBIG);
            }
        }
        let mut cur_blobs = number(
            db,
            "SELECT COUNT(*) n FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=?",
            vec![text(&h.sysroot_id), text(&h.generation)],
        )
        .unwrap_or(0) as usize;
        for bd in &unique_blob_refs {
            let exists = number(
                db,
                "SELECT 1 n FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=? AND repo=? AND digest=? LIMIT 1",
                vec![text(&h.sysroot_id), text(&h.generation), text(repo), text(bd)],
            )
            .is_some();
            if !exists {
                cur_blobs = cur_blobs.saturating_add(1);
                if cur_blobs > OCI_CLAIM_MAX_BLOBS {
                    return Err(Errno::EFBIG);
                }
            }
        }
    }
    for h in holders {
        // Phase 3 R6 (R5-H4): Late structurally-validated v4 referrers are GC-retained with
        // `readable_by_claim = 0` via `INSERT OR IGNORE` so they NEVER grant claim-scoped bearers
        // access to unverified referrers or ancillary layers AND never downgrade an existing
        // `readable_by_claim = 1` row belonging to the verified snapshot DAG!
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pins(sysroot_id, generation, repo, digest, created_at, verifier_version, readable_by_claim) VALUES(?,?,?,?,?,?,0)",
            vec![
                text(&h.sysroot_id),
                text(&h.generation),
                text(repo),
                text(referrer_digest),
                int(now),
                int(OCI_CLAIM_VERIFIER_VERSION),
            ],
        );
        for bd in &unique_blob_refs {
            db.run(
                "INSERT OR IGNORE INTO oci_claim_pin_blobs(sysroot_id, generation, repo, digest, readable_by_claim) VALUES(?,?,?,?,0)",
                vec![text(&h.sysroot_id), text(&h.generation), text(repo), text(bd)],
            );
        }
    }
    Ok(())
}

/// Phase 3 R5 (R4-H3): If a newly uploaded manifest or v4 signature referrer matches an unresolved
/// legacy claim recorded in `oci_claim_unresolved`, reopen `scan_complete = 0` so the next bounded
/// backfill pass verifies and promotes it into `oci_claim_pins` (while `oci_claim_unresolved` keeps
/// protecting it from deletion in the meantime).
pub(crate) fn note_manifest_uploaded_for_unresolved_claims_db(
    db: &mut Db,
    repo: &str,
    digest: &str,
    subject_digest: Option<&str>,
    artifact_type: Option<&str>,
) {
    let direct_match = number(
        db,
        "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? AND digest=? LIMIT 1",
        vec![text(repo), text(digest)],
    )
    .is_some();
    let referrer_match = artifact_type == Some(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4)
        && subject_digest.is_some_and(|subj| {
            number(
                db,
                "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? AND digest=? LIMIT 1",
                vec![text(repo), text(subj)],
            )
            .is_some()
        });
    if direct_match || referrer_match {
        db.run(
            "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor)
             VALUES(1, 1, 0, 0, '')
             ON CONFLICT(id) DO UPDATE SET backfill_pending=1, scan_complete=0, backfill_cursor=''",
            vec![],
        );
    }
}

/// Idempotently create and migrate `STORAGE` DO OCI claim pin tables, including adding `repo` to
/// legacy `oci_claim_pin_blobs` rows (R4-H7) and resumable backfill/restore columns on
/// `oci_claim_meta` (R4-H3 / R4-H9).
pub(crate) fn migrate_oci_claim_schema(db: &mut Db) {
    let had_pin_blobs = number(
        db,
        "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='oci_claim_pin_blobs'",
        vec![],
    )
    .is_some();
    let has_blob_repo = had_pin_blobs
        && number(
            db,
            "SELECT 1 n FROM pragma_table_info('oci_claim_pin_blobs') WHERE name='repo'",
            vec![],
        )
        .is_some();
    if had_pin_blobs && !has_blob_repo {
        db.run(OCI_CLAIM_PINS_TABLE, vec![]);
        db.run(OCI_CLAIM_META_TABLE, vec![]);
        db.run(
            "CREATE TABLE IF NOT EXISTS oci_claim_pin_blobs_v2(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,repo TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(sysroot_id,generation,repo,digest))",
            vec![],
        );
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pin_blobs_v2(sysroot_id, generation, repo, digest)
             SELECT b.sysroot_id, b.generation, COALESCE(p.repo, ''), b.digest
             FROM oci_claim_pin_blobs b
             LEFT JOIN (SELECT DISTINCT sysroot_id, generation, repo FROM oci_claim_pins) p
               ON p.sysroot_id = b.sysroot_id AND p.generation = b.generation",
            vec![],
        );
        db.run("DROP TABLE oci_claim_pin_blobs", vec![]);
        db.run(
            "ALTER TABLE oci_claim_pin_blobs_v2 RENAME TO oci_claim_pin_blobs",
            vec![],
        );
    }
    for sql in OCI_CLAIM_SCHEMA {
        db.run(sql, vec![]);
    }
    for (table, col, ddl) in [
        (
            "oci_claim_pins",
            "verifier_version",
            "ALTER TABLE oci_claim_pins ADD COLUMN verifier_version INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "oci_claim_pins",
            "readable_by_claim",
            "ALTER TABLE oci_claim_pins ADD COLUMN readable_by_claim INTEGER NOT NULL DEFAULT 1",
        ),
        (
            "oci_claim_pin_blobs",
            "readable_by_claim",
            "ALTER TABLE oci_claim_pin_blobs ADD COLUMN readable_by_claim INTEGER NOT NULL DEFAULT 1",
        ),
        (
            "oci_claim_meta",
            "scan_complete",
            "ALTER TABLE oci_claim_meta ADD COLUMN scan_complete INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "oci_claim_meta",
            "reconcile_restore",
            "ALTER TABLE oci_claim_meta ADD COLUMN reconcile_restore INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "oci_claim_meta",
            "backfill_cursor",
            "ALTER TABLE oci_claim_meta ADD COLUMN backfill_cursor TEXT NOT NULL DEFAULT ''",
        ),
        (
            "oci_claim_meta",
            "verifier_version",
            "ALTER TABLE oci_claim_meta ADD COLUMN verifier_version INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "oci_claim_meta",
            "scan_target_version",
            "ALTER TABLE oci_claim_meta ADD COLUMN scan_target_version INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "oci_claim_meta",
            "orphan_prune_pending",
            "ALTER TABLE oci_claim_meta ADD COLUMN orphan_prune_pending INTEGER NOT NULL DEFAULT 0",
        ),
    ] {
        let check_sql = format!("SELECT 1 n FROM pragma_table_info('{table}') WHERE name=?");
        if number(db, &check_sql, vec![text(col)]).is_none() {
            db.run(ddl, vec![]);
        }
    }
    // Phase 3 R6 (R5-H1 + R5-M1): Any pre-R6 / R4 database (even with `backfill_pending = 0` and
    // zero `repo = ''` blobs after skipping an unpinned ready claim!) has `verifier_version < 2`,
    // triggering a full versioned upgrade scan (`reconcile_restore = 1`) covering every `ready`
    // generation. Do NOT wipe `backfill_cursor` on cold start when a full v2 scan is already in
    // progress (`scan_target_version == OCI_CLAIM_VERIFIER_VERSION`, `R5-M1`).
    let has_meta_row = number(db, "SELECT 1 n FROM oci_claim_meta WHERE id=1", vec![]).is_some();
    let has_legacy_empty_repo = number(
        db,
        "SELECT 1 n FROM oci_claim_pin_blobs b
         WHERE b.repo=''
           AND NOT EXISTS(
             SELECT 1 FROM oci_claim_unresolved u
             WHERE u.sysroot_id = b.sysroot_id AND u.generation = b.generation
           )
         LIMIT 1",
        vec![],
    )
    .is_some();
    let has_old_pin_version = number(
        db,
        "SELECT 1 n FROM oci_claim_pins p
         WHERE p.verifier_version < ?1
           AND NOT EXISTS(
             SELECT 1 FROM oci_claim_unresolved u
             WHERE u.sysroot_id = p.sysroot_id AND u.generation = p.generation
           )
         LIMIT 1",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some();
    let meta_needs_upgrade = has_meta_row
        && number(
            db,
            "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND verifier_version < ?",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some();
    let already_scanning_or_pruning = number(
        db,
        "SELECT 1 n FROM oci_claim_meta
         WHERE id=1 AND (
           (backfill_pending=1 AND scan_complete=0 AND reconcile_restore=1 AND scan_target_version >= ?1)
           OR (orphan_prune_pending=1 AND verifier_version >= ?1)
         )",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some();
    if (meta_needs_upgrade || has_legacy_empty_repo || has_old_pin_version)
        && !already_scanning_or_pruning
    {
        db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
        db.run(
            "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
             VALUES(1, 1, 0, 1, '', 0, ?1, 0)
             ON CONFLICT(id) DO UPDATE SET
               backfill_pending=1,
               scan_complete=0,
               reconcile_restore=1,
               backfill_cursor='',
               scan_target_version=?1,
               orphan_prune_pending=0",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        );
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn oci_claim_backfill_pending(db: &Db) -> bool {
    number(
        db,
        "SELECT backfill_pending n FROM oci_claim_meta WHERE id=1",
        vec![],
    ) == Some(1)
}

pub(crate) fn oci_claim_has_pending_outbox(db: &Db) -> bool {
    number(db, "SELECT 1 n FROM oci_claim_ack_outbox LIMIT 1", vec![]).is_some()
}

pub(crate) fn oci_claim_needs_verifier_upgrade(db: &Db) -> bool {
    if oci_claim_orphan_prune_pending(db)
        && number(
            db,
            "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND verifier_version >= ?",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some()
    {
        return false;
    }
    number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND verifier_version < ?",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some()
        || number(
            db,
            "SELECT 1 n FROM oci_claim_pins p
             WHERE p.verifier_version < ?1
               AND NOT EXISTS(
                 SELECT 1 FROM oci_claim_unresolved u
                 WHERE u.sysroot_id = p.sysroot_id AND u.generation = p.generation
               )
             LIMIT 1",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        )
        .is_some()
}

pub(crate) fn oci_claim_orphan_prune_pending(db: &Db) -> bool {
    number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND orphan_prune_pending=1",
        vec![],
    )
    .is_some()
}

pub(crate) fn oci_claim_backfill_needs_scan(db: &Db) -> bool {
    number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND backfill_pending=1 AND scan_complete=0",
        vec![],
    )
    .is_some()
}

pub(crate) fn oci_claim_has_pending_work(db: &Db) -> bool {
    oci_claim_backfill_needs_scan(db)
        || oci_claim_has_pending_outbox(db)
        || oci_claim_needs_verifier_upgrade(db)
        || oci_claim_orphan_prune_pending(db)
}

/// True when local `oci_claim_pins` / `oci_claim_pin_blobs` cannot yet be treated as a complete
/// inventory of the tenant's `ready` digest-only OCI claims under the current verifier version.
pub(crate) fn oci_claim_migration_incomplete_db(db: &Db) -> bool {
    oci_claim_backfill_needs_scan(db) || oci_claim_needs_verifier_upgrade(db)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct OciClaimAckOutboxRow {
    pub sysroot_id: String,
    pub generation: String,
    pub outcome: String,
    pub error_text: String,
    pub verified_signer_ids_json: String,
    pub updated_at: u64,
}

/// Phase 3 R6 (R5-H2): Idempotently persist an AUTHORITY notification (`pinned` or `unresolved`)
/// inside the SAME SQLite transaction as pin/quarantine/cursor updates so crashes before HTTP
/// delivery can never leave STORAGE completed while AUTHORITY holds stale `oci_pin_verified`.
pub(crate) fn enqueue_oci_claim_ack_outbox_db(
    db: &mut Db,
    sysroot_id: &str,
    generation: &str,
    outcome: &str,
    error_text: &str,
    verified_signer_ids_json: &str,
    now: u64,
) {
    db.run(
        "INSERT INTO oci_claim_ack_outbox(sysroot_id, generation, outcome, error_text, verified_signer_ids_json, updated_at)
         VALUES(?,?,?,?,?,?)
         ON CONFLICT(sysroot_id, generation) DO UPDATE SET
           outcome=excluded.outcome,
           error_text=excluded.error_text,
           verified_signer_ids_json=excluded.verified_signer_ids_json,
           updated_at=excluded.updated_at",
        vec![
            text(sysroot_id),
            text(generation),
            text(outcome),
            text(error_text),
            text(verified_signer_ids_json),
            int(now),
        ],
    );
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, 1, 0, 0, '', 0, 0, 0)
         ON CONFLICT(id) DO UPDATE SET backfill_pending=1",
        vec![],
    );
}

pub(crate) fn list_oci_claim_ack_outbox_batch_db(db: &Db, limit: usize) -> Vec<OciClaimAckOutboxRow> {
    let cap = limit.clamp(1, 128);
    db.rows::<OciClaimAckOutboxRow>(
        "SELECT sysroot_id, generation, outcome, error_text, verified_signer_ids_json, updated_at
         FROM oci_claim_ack_outbox
         ORDER BY sysroot_id ASC, generation ASC LIMIT ?",
        vec![int(cap)],
    )
}

/// Delete only outbox entries whose exact snapshot was acknowledged by AUTHORITY `200`, and clear
/// `backfill_pending` ONLY when `scan_complete = 1`, zero unresolved rows remain, and zero outbox
/// rows remain.
pub(crate) fn ack_oci_claim_outbox_batch_db(db: &mut Db, acked: &[OciClaimAckOutboxRow]) {
    for row in acked {
        db.run(
            "DELETE FROM oci_claim_ack_outbox
             WHERE sysroot_id=? AND generation=? AND outcome=? AND error_text=?
               AND verified_signer_ids_json=? AND updated_at=?",
            vec![
                text(&row.sysroot_id),
                text(&row.generation),
                text(&row.outcome),
                text(&row.error_text),
                text(&row.verified_signer_ids_json),
                int(row.updated_at),
            ],
        );
    }
    maybe_clear_oci_backfill_pending_db(db);
}

fn maybe_clear_oci_backfill_pending_db(db: &mut Db) {
    let scan_done = number(
        db,
        "SELECT 1 n FROM oci_claim_meta
         WHERE id=1 AND scan_complete=1 AND orphan_prune_pending=0 AND verifier_version >= ?",
        vec![int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_some();
    if scan_done
        && number(db, "SELECT 1 n FROM oci_claim_unresolved LIMIT 1", vec![]).is_none()
        && number(db, "SELECT 1 n FROM oci_claim_ack_outbox LIMIT 1", vec![]).is_none()
    {
        db.run(
            "UPDATE oci_claim_meta SET backfill_pending=0 WHERE id=1",
            vec![],
        );
    }
}

pub(crate) fn record_oci_reconcile_seen_db(db: &mut Db, sysroot_id: &str, generation: &str) {
    db.run(
        "INSERT OR IGNORE INTO oci_claim_reconcile_seen(sysroot_id, generation) VALUES(?,?)",
        vec![text(sysroot_id), text(generation)],
    );
}

/// Phase 3 R6 (R5-M1): List local `(sysroot_id, generation)` holders present in `oci_claim_pins`
/// or `oci_claim_unresolved` that were NOT seen during the completed full restore/upgrade scan.
pub(crate) fn list_unseen_local_oci_claim_generations_db(
    db: &Db,
    limit: usize,
) -> Vec<(String, String)> {
    #[derive(Deserialize)]
    struct PairRow {
        sysroot_id: String,
        generation: String,
    }
    let cap = limit.clamp(1, 256);
    db.rows::<PairRow>(
        "SELECT DISTINCT u.sysroot_id, u.generation FROM (
           SELECT sysroot_id, generation FROM oci_claim_pins
           UNION
           SELECT sysroot_id, generation FROM oci_claim_unresolved
         ) u
         WHERE NOT EXISTS(
           SELECT 1 FROM oci_claim_reconcile_seen s
           WHERE s.sysroot_id = u.sysroot_id AND s.generation = u.generation
         )
         ORDER BY u.sysroot_id ASC, u.generation ASC LIMIT ?",
        vec![int(cap)],
    )
    .into_iter()
    .map(|r| (r.sysroot_id, r.generation))
    .collect()
}

/// Phase 3 R6 (R5-M1): Release surplus local pin generations confirmed absent by AUTHORITY, mark
/// non-orphan candidates as seen so paging terminates cleanly, and clear `orphan_prune_pending`
/// when no unseen local generations remain.
pub(crate) fn apply_confirmed_orphan_prune_db(
    db: &mut Db,
    candidates: &[(String, String)],
    confirmed_orphans: &[(String, String)],
) -> usize {
    let orphan_set: HashSet<(&str, &str)> = confirmed_orphans
        .iter()
        .map(|(s, g)| (s.as_str(), g.as_str()))
        .collect();
    let mut removed = 0usize;
    for (sr_id, gen_id) in candidates {
        if orphan_set.contains(&(sr_id.as_str(), gen_id.as_str())) {
            if unpin_oci_claim_db(db, sr_id, gen_id) {
                removed += 1;
            }
        } else {
            record_oci_reconcile_seen_db(db, sr_id, gen_id);
        }
    }
    if list_unseen_local_oci_claim_generations_db(db, 1).is_empty() {
        db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
        db.run(
            "UPDATE oci_claim_meta SET orphan_prune_pending=0 WHERE id=1",
            vec![],
        );
        maybe_clear_oci_backfill_pending_db(db);
    }
    removed
}

fn oci_claim_backfill_state(db: &Db) -> (bool, String) {
    #[derive(Deserialize)]
    struct MetaRow {
        reconcile_restore: i64,
        backfill_cursor: String,
    }
    match db
        .rows::<MetaRow>(
            "SELECT reconcile_restore, backfill_cursor FROM oci_claim_meta WHERE id=1",
            vec![],
        )
        .pop()
    {
        Some(r) => (r.reconcile_restore != 0, r.backfill_cursor),
        None => (false, String::new()),
    }
}

pub(crate) fn record_oci_claim_unresolved_db(
    db: &mut Db,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    digest: &str,
    reason: &str,
    now: u64,
) {
    db.run(
        "INSERT OR REPLACE INTO oci_claim_unresolved(sysroot_id, generation, repo, digest, reason, updated_at) VALUES(?,?,?,?,?,?)",
        vec![
            text(sysroot_id),
            text(generation),
            text(repo),
            text(digest),
            text(reason),
            int(now),
        ],
    );
    // Preserve GC retention on any previously pinned rows for this generation while immediately
    // revoking claim-scoped readability until re-verification passes (R5-H1 + R5-H4).
    db.run(
        "UPDATE oci_claim_pins SET readable_by_claim=0 WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    db.run(
        "UPDATE oci_claim_pin_blobs SET readable_by_claim=0 WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, 1, 0, 0, '', 0, 0, 0)
         ON CONFLICT(id) DO UPDATE SET backfill_pending=1",
        vec![],
    );
}

fn save_oci_backfill_cursor_db(db: &mut Db, cursor: &str, reconcile_restore: bool) {
    let target_ver = if reconcile_restore {
        OCI_CLAIM_VERIFIER_VERSION
    } else {
        0
    };
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, 1, 0, ?1, ?2, 0, ?3, 0)
         ON CONFLICT(id) DO UPDATE SET
           backfill_pending=1,
           scan_complete=0,
           reconcile_restore=excluded.reconcile_restore,
           backfill_cursor=excluded.backfill_cursor,
           scan_target_version=CASE WHEN excluded.reconcile_restore=1 THEN excluded.scan_target_version ELSE oci_claim_meta.scan_target_version END",
        vec![int(u8::from(reconcile_restore)), text(cursor), int(target_ver)],
    );
}

/// Phase 3 R5/R6 (R4-H3 + R5-H1 + R5-H2 + R5-M1): Mark the active backfill scan complete.
/// Stamps `verifier_version = OCI_CLAIM_VERIFIER_VERSION` once a full `reconcile_restore` scan
/// has visited every `ready` generation, arms `orphan_prune_pending` if surplus restored local
/// pin generations exist, and clears `backfill_pending` ONLY when zero unresolved claims, zero
/// pending outbox acks, and zero pending orphan prunes remain.
pub(crate) fn finish_oci_backfill_scan_db(db: &mut Db) {
    let was_full_reconcile = number(
        db,
        "SELECT reconcile_restore n FROM oci_claim_meta WHERE id=1",
        vec![],
    ) == Some(1);
    let cur_ver = number(
        db,
        "SELECT verifier_version n FROM oci_claim_meta WHERE id=1",
        vec![],
    )
    .unwrap_or(0);
    let new_ver = if was_full_reconcile {
        OCI_CLAIM_VERIFIER_VERSION
    } else {
        cur_ver
    };
    let prune_pending =
        was_full_reconcile && !list_unseen_local_oci_claim_generations_db(db, 1).is_empty();
    if was_full_reconcile && !prune_pending {
        db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
    }
    let has_unresolved = number(
        db,
        "SELECT 1 n FROM oci_claim_unresolved LIMIT 1",
        vec![],
    )
    .is_some();
    let has_outbox = oci_claim_has_pending_outbox(db);
    let keep_pending =
        has_unresolved || has_outbox || prune_pending || new_ver < OCI_CLAIM_VERIFIER_VERSION;
    db.run(
        "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
         VALUES(1, ?1, 1, 0, '', ?2, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET
           backfill_pending=excluded.backfill_pending,
           scan_complete=1,
           reconcile_restore=0,
           backfill_cursor='',
           verifier_version=excluded.verifier_version,
           scan_target_version=excluded.scan_target_version,
           orphan_prune_pending=excluded.orphan_prune_pending",
        vec![
            int(u8::from(keep_pending)),
            int(new_ver),
            int(u8::from(prune_pending)),
        ],
    );
}

pub(crate) fn mark_oci_restore_reconcile_pending_db(db: &mut Db) {
    if number(
        db,
        "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='oci_claim_meta'",
        vec![],
    )
    .is_some()
    {
        if number(
            db,
            "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='oci_claim_reconcile_seen'",
            vec![],
        )
        .is_some()
        {
            db.run("DELETE FROM oci_claim_reconcile_seen", vec![]);
        }
        // Discard any pre-restore outbox notifications so an obsolete pre-restore `pinned` row
        // cannot be delivered to AUTHORITY before the full `reconcile_restore = 1` scan re-checks
        // every `ready` generation against the restored checkpoint (`R5-H1` + `R5-H2`).
        if number(
            db,
            "SELECT 1 n FROM sqlite_master WHERE type='table' AND name='oci_claim_ack_outbox'",
            vec![],
        )
        .is_some()
        {
            db.run("DELETE FROM oci_claim_ack_outbox", vec![]);
        }
        db.run(
            "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending)
             VALUES(1, 1, 0, 1, '', 0, ?1, 0)
             ON CONFLICT(id) DO UPDATE SET
               backfill_pending=1,
               scan_complete=0,
               reconcile_restore=1,
               backfill_cursor='',
               verifier_version=0,
               scan_target_version=?1,
               orphan_prune_pending=0",
            vec![int(OCI_CLAIM_VERIFIER_VERSION)],
        );
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn has_local_oci_claim_pin_db(
    db: &Db,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    root_digest: &str,
) -> bool {
    let has_root = number(
        db,
        "SELECT 1 n FROM oci_claim_pins
         WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?
           AND verifier_version >= ? AND readable_by_claim=1
         LIMIT 1",
        vec![
            text(sysroot_id),
            text(generation),
            text(repo),
            text(root_digest),
            int(OCI_CLAIM_VERIFIER_VERSION),
        ],
    )
    .is_some();
    if !has_root {
        return false;
    }
    number(
        db,
        "SELECT 1 n FROM oci_claim_pins WHERE sysroot_id=? AND generation=? AND verifier_version < ? LIMIT 1",
        vec![text(sysroot_id), text(generation), int(OCI_CLAIM_VERIFIER_VERSION)],
    )
    .is_none()
        && number(
            db,
            "SELECT 1 n FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=? AND repo='' LIMIT 1",
            vec![text(sysroot_id), text(generation)],
        )
        .is_none()
}

/// Separated OCI claim graph (`#134` R5-H4 + R5-H9):
/// - `snapshot_manifests` / `snapshot_blobs`: strictly reachable via outgoing `registry_manifest_refs`
///   edges from `root_digest` (`readable_by_claim = 1`).
/// - `referrer_manifests` / `referrer_blobs`: inbound `application/vnd.os.signature.v4+json`
///   referrers and their outgoing objects (`readable_by_claim = 0` for GC retention unless
///   individually promoted after cryptographic dual-signature verification against release trust!).
pub(crate) struct OciManifestGraph {
    pub snapshot_manifests: Vec<String>,
    pub snapshot_blobs: Vec<String>,
    pub referrer_manifests: Vec<String>,
    pub referrer_blobs: Vec<String>,
    pub root_media_type: String,
}

/// Phase 3 R6 (R5-H4 + R5-H9): Collect exact `(repo, root_digest)` manifest DAG and inbound v4
/// signature referrers using keyset SQL `LIMIT` pagination (`OCI_SQL_PAGE_SIZE`), enforcing
/// `OCI_CLAIM_MAX_MANIFESTS` (512) and `OCI_CLAIM_MAX_BLOBS` (65,536) **on enqueue** so huge
/// fan-out fails immediately with `Errno::EINVAL` before exhausting request memory.
pub(crate) fn collect_oci_manifest_graph_split_db(
    db: &Db,
    tenant: &str,
    repo: &str,
    root_digest: &str,
) -> VResult<OciManifestGraph> {
    if !os_oci::valid_repo_name(repo) {
        return Err(Errno::EINVAL);
    }
    oci_sha256_from_hex(root_digest)?;
    let root_media_type = string(
        db,
        "SELECT media_type v FROM registry_manifests WHERE repo=? AND digest=?",
        vec![text(repo), text(root_digest)],
    )
    .ok_or(Errno::ENOENT)?;

    #[derive(Deserialize)]
    struct RefRow {
        ref_kind: String,
        ref_digest: String,
    }

    let mut seen_manifests: HashSet<String> = HashSet::new();
    let mut seen_blobs: HashSet<String> = HashSet::new();
    let mut snapshot_manifests: Vec<String> = Vec::new();
    let mut snapshot_blobs: Vec<String> = Vec::new();
    let mut referrer_manifests: Vec<String> = Vec::new();
    let mut referrer_blobs: Vec<String> = Vec::new();
    let mut snap_queue = std::collections::VecDeque::new();
    let mut ref_queue = std::collections::VecDeque::new();

    seen_manifests.insert(root_digest.to_owned());
    snap_queue.push_back(root_digest.to_owned());

    let check_manifest_live = |md: &str| -> VResult<()> {
        if number(
            db,
            "SELECT 1 n FROM registry_manifests WHERE repo=? AND digest=?",
            vec![text(repo), text(md)],
        )
        .is_none()
        {
            return Err(Errno::ENOENT);
        }
        let mkey = manifest_key(tenant, md);
        if number(
            db,
            "SELECT 1 n FROM registry_pending_deletes WHERE r2_key=? LIMIT 1",
            vec![text(&mkey)],
        )
        .is_some()
        {
            return Err(Errno::ENOENT);
        }
        Ok(())
    };

    // Pass 1: Strictly outgoing snapshot DAG (`readable_by_claim = 1`).
    while let Some(md) = snap_queue.pop_front() {
        check_manifest_live(&md)?;
        snapshot_manifests.push(md.clone());
        let mut last_kind = String::new();
        let mut last_dig = String::new();
        loop {
            let refs = db.rows::<RefRow>(
                "SELECT ref_kind, ref_digest FROM registry_manifest_refs
                 WHERE repo=?1 AND manifest_digest=?2
                   AND (ref_kind > ?3 OR (ref_kind = ?3 AND ref_digest > ?4))
                 ORDER BY ref_kind ASC, ref_digest ASC LIMIT ?5",
                vec![
                    text(repo),
                    text(&md),
                    text(&last_kind),
                    text(&last_dig),
                    int(OCI_SQL_PAGE_SIZE),
                ],
            );
            if refs.is_empty() {
                break;
            }
            let got = refs.len();
            if let Some(last) = refs.last() {
                last_kind = last.ref_kind.clone();
                last_dig = last.ref_digest.clone();
            }
            for r in refs {
                oci_sha256_from_hex(&r.ref_digest)?;
                match r.ref_kind.as_str() {
                    "manifest" => {
                        if !seen_manifests.contains(&r.ref_digest) {
                            if seen_manifests.len() >= OCI_CLAIM_MAX_MANIFESTS {
                                return Err(Errno::EINVAL);
                            }
                            seen_manifests.insert(r.ref_digest.clone());
                            snap_queue.push_back(r.ref_digest);
                        }
                    }
                    "blob" => {
                        if !seen_blobs.contains(&r.ref_digest) {
                            if seen_blobs.len() >= OCI_CLAIM_MAX_BLOBS {
                                return Err(Errno::EINVAL);
                            }
                            seen_blobs.insert(r.ref_digest.clone());
                            snapshot_blobs.push(r.ref_digest);
                        }
                    }
                    _ => return Err(Errno::EINVAL),
                }
            }
            if got < OCI_SQL_PAGE_SIZE {
                break;
            }
        }
    }

    // Pass 2: Inbound `application/vnd.os.signature.v4+json` referrers targeting any snapshot
    // manifest, plus their outgoing refs (GC-retained with `readable_by_claim = 0` by default).
    for sm in &snapshot_manifests {
        let mut last_ref_dig = String::new();
        loop {
            let referrers = strings(
                db,
                "SELECT digest v FROM registry_manifests
                 WHERE repo=?1 AND subject_digest=?2 AND artifact_type=?3
                   AND digest > ?4
                   AND NOT EXISTS(
                     SELECT 1 FROM registry_pending_deletes pd
                     WHERE pd.r2_key = ('t/' || ?5 || '/manifests/' || registry_manifests.digest)
                   )
                 ORDER BY digest ASC LIMIT ?6",
                vec![
                    text(repo),
                    text(sm),
                    text(os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4),
                    text(&last_ref_dig),
                    text(tenant),
                    int(OCI_SQL_PAGE_SIZE),
                ],
            );
            if referrers.is_empty() {
                break;
            }
            let got = referrers.len();
            last_ref_dig = referrers.last().cloned().unwrap_or_default();
            for rdig in referrers {
                oci_sha256_from_hex(&rdig)?;
                if !seen_manifests.contains(&rdig) {
                    if seen_manifests.len() >= OCI_CLAIM_MAX_MANIFESTS {
                        return Err(Errno::EINVAL);
                    }
                    seen_manifests.insert(rdig.clone());
                    ref_queue.push_back(rdig);
                }
            }
            if got < OCI_SQL_PAGE_SIZE {
                break;
            }
        }
    }

    while let Some(rmd) = ref_queue.pop_front() {
        check_manifest_live(&rmd)?;
        referrer_manifests.push(rmd.clone());
        let mut last_kind = String::new();
        let mut last_dig = String::new();
        loop {
            let refs = db.rows::<RefRow>(
                "SELECT ref_kind, ref_digest FROM registry_manifest_refs
                 WHERE repo=?1 AND manifest_digest=?2
                   AND (ref_kind > ?3 OR (ref_kind = ?3 AND ref_digest > ?4))
                 ORDER BY ref_kind ASC, ref_digest ASC LIMIT ?5",
                vec![
                    text(repo),
                    text(&rmd),
                    text(&last_kind),
                    text(&last_dig),
                    int(OCI_SQL_PAGE_SIZE),
                ],
            );
            if refs.is_empty() {
                break;
            }
            let got = refs.len();
            if let Some(last) = refs.last() {
                last_kind = last.ref_kind.clone();
                last_dig = last.ref_digest.clone();
            }
            for r in refs {
                oci_sha256_from_hex(&r.ref_digest)?;
                match r.ref_kind.as_str() {
                    "manifest" => {
                        if !seen_manifests.contains(&r.ref_digest) {
                            if seen_manifests.len() >= OCI_CLAIM_MAX_MANIFESTS {
                                return Err(Errno::EINVAL);
                            }
                            seen_manifests.insert(r.ref_digest.clone());
                            ref_queue.push_back(r.ref_digest);
                        }
                    }
                    "blob" => {
                        if !seen_blobs.contains(&r.ref_digest) {
                            if seen_blobs.len() >= OCI_CLAIM_MAX_BLOBS {
                                return Err(Errno::EINVAL);
                            }
                            seen_blobs.insert(r.ref_digest.clone());
                            referrer_blobs.push(r.ref_digest);
                        }
                    }
                    _ => return Err(Errno::EINVAL),
                }
            }
            if got < OCI_SQL_PAGE_SIZE {
                break;
            }
        }
    }

    for bd in snapshot_blobs.iter().chain(referrer_blobs.iter()) {
        if number(
            db,
            "SELECT 1 n FROM registry_blobs WHERE digest=? AND status='sealed' LIMIT 1",
            vec![text(bd)],
        )
        .is_none()
        {
            return Err(Errno::ENOENT);
        }
        if number(
            db,
            "SELECT 1 n FROM gc_pending_deletes WHERE namespace='oci' AND pack_id=? LIMIT 1",
            vec![text(bd)],
        )
        .is_some()
        {
            return Err(Errno::ENOENT);
        }
    }
    Ok(OciManifestGraph {
        snapshot_manifests,
        snapshot_blobs,
        referrer_manifests,
        referrer_blobs,
        root_media_type,
    })
}

/// Verify exact `(repo, root_digest)` membership inside `registry_manifests`, ensure no manifest
/// or referenced blob in the DAG (including inbound OCI v4 signature referrers via
/// `subject_digest`, Phase 3 R4 H3) is missing or pending GC, and return `(manifests, blobs, mt)`.
pub(crate) fn collect_oci_manifest_graph_db(
    db: &Db,
    tenant: &str,
    repo: &str,
    root_digest: &str,
) -> VResult<(Vec<String>, Vec<String>, String)> {
    let g = collect_oci_manifest_graph_split_db(db, tenant, repo, root_digest)?;
    let mut manifests = g.snapshot_manifests;
    manifests.extend(g.referrer_manifests);
    let mut blobs = g.snapshot_blobs;
    blobs.extend(g.referrer_blobs);
    Ok((manifests, blobs, g.root_media_type))
}

/// Phase 3 R6 (R5-H1 + R5-H4): Record durable GC retention pins and claim-scoped readability flags
/// (`readable_by_claim = 1` ONLY for outgoing snapshot DAG objects and explicitly supplied
/// cryptographically verified `(referrer_digest, verified_sig_blob_hex)` pairs + empty `{}` config;
/// unverified referrers & ancillary blobs remain GC-retained with `readable_by_claim = 0`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn pin_oci_claim_with_verified_referrers_db(
    db: &mut Db,
    tenant: &str,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    root_digest: &str,
    verified_referrers: &[(String, String)],
    now: u64,
) -> VResult<()> {
    if sysroot_id.is_empty() || generation.is_empty() {
        return Err(Errno::EINVAL);
    }
    let g = collect_oci_manifest_graph_split_db(db, tenant, repo, root_digest)?;
    db.run(
        "DELETE FROM oci_claim_pins WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    db.run(
        "DELETE FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    for md in &g.snapshot_manifests {
        db.run(
            "INSERT OR REPLACE INTO oci_claim_pins(sysroot_id, generation, repo, digest, created_at, verifier_version, readable_by_claim) VALUES(?,?,?,?,?,?,1)",
            vec![
                text(sysroot_id),
                text(generation),
                text(repo),
                text(md),
                int(now),
                int(OCI_CLAIM_VERIFIER_VERSION),
            ],
        );
    }
    for md in &g.referrer_manifests {
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pins(sysroot_id, generation, repo, digest, created_at, verifier_version, readable_by_claim) VALUES(?,?,?,?,?,?,0)",
            vec![
                text(sysroot_id),
                text(generation),
                text(repo),
                text(md),
                int(now),
                int(OCI_CLAIM_VERIFIER_VERSION),
            ],
        );
    }
    for bd in &g.snapshot_blobs {
        db.run(
            "INSERT OR REPLACE INTO oci_claim_pin_blobs(sysroot_id, generation, repo, digest, readable_by_claim) VALUES(?,?,?,?,1)",
            vec![text(sysroot_id), text(generation), text(repo), text(bd)],
        );
    }
    for bd in &g.referrer_blobs {
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pin_blobs(sysroot_id, generation, repo, digest, readable_by_claim) VALUES(?,?,?,?,0)",
            vec![text(sysroot_id), text(generation), text(repo), text(bd)],
        );
    }
    if !verified_referrers.is_empty() {
        let mut promoted_any = false;
        for (ref_dig, sig_blob_hex) in verified_referrers {
            let ref_in_graph =
                g.referrer_manifests.iter().any(|m| m == ref_dig)
                    || g.snapshot_manifests.iter().any(|m| m == ref_dig);
            let sig_in_graph =
                g.referrer_blobs.iter().any(|b| b == sig_blob_hex)
                    || g.snapshot_blobs.iter().any(|b| b == sig_blob_hex);
            if ref_in_graph && sig_in_graph {
                db.run(
                    "UPDATE oci_claim_pins SET readable_by_claim=1 WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?",
                    vec![text(sysroot_id), text(generation), text(repo), text(ref_dig)],
                );
                db.run(
                    "UPDATE oci_claim_pin_blobs SET readable_by_claim=1 WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?",
                    vec![text(sysroot_id), text(generation), text(repo), text(sig_blob_hex)],
                );
                promoted_any = true;
            }
        }
        if promoted_any {
            // Allow reading the universal constant empty config `{}` if referenced by the referrer.
            db.run(
                "UPDATE oci_claim_pin_blobs SET readable_by_claim=1 WHERE sysroot_id=? AND generation=? AND repo=? AND digest=?",
                vec![
                    text(sysroot_id),
                    text(generation),
                    text(repo),
                    text(OCI_EMPTY_JSON_SHA256_HEX),
                ],
            );
        }
    }
    db.run(
        "DELETE FROM oci_claim_unresolved WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    if number(
        db,
        "SELECT 1 n FROM oci_claim_meta WHERE id=1 AND (reconcile_restore=1 OR orphan_prune_pending=1)",
        vec![],
    )
    .is_some()
    {
        record_oci_reconcile_seen_db(db, sysroot_id, generation);
    }
    maybe_clear_oci_backfill_pending_db(db);
    Ok(())
}

/// Record durable GC retention pins for a verified digest-only OCI sysroot claim in
/// `oci_claim_pins` and `oci_claim_pin_blobs` (idempotent on `(sysroot_id, generation)`).
#[cfg(test)]
pub(crate) fn pin_oci_claim_db(
    db: &mut Db,
    tenant: &str,
    sysroot_id: &str,
    generation: &str,
    repo: &str,
    root_digest: &str,
    now: u64,
) -> VResult<()> {
    pin_oci_claim_with_verified_referrers_db(
        db,
        tenant,
        sysroot_id,
        generation,
        repo,
        root_digest,
        &[],
        now,
    )
}

/// Release all GC retention pins (and any unresolved tracking row) held by `(sysroot_id, generation)`.
/// Returns `true` if any pin or unresolved row was removed.
pub(crate) fn unpin_oci_claim_db(db: &mut Db, sysroot_id: &str, generation: &str) -> bool {
    let had_manifest = number(
        db,
        "DELETE FROM oci_claim_pins WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    let had_blob = number(
        db,
        "DELETE FROM oci_claim_pin_blobs WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    let had_unresolved = number(
        db,
        "DELETE FROM oci_claim_unresolved WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    let had_outbox = number(
        db,
        "DELETE FROM oci_claim_ack_outbox WHERE sysroot_id=? AND generation=? RETURNING 1 n",
        vec![text(sysroot_id), text(generation)],
    )
    .is_some();
    db.run(
        "DELETE FROM oci_claim_reconcile_seen WHERE sysroot_id=? AND generation=?",
        vec![text(sysroot_id), text(generation)],
    );
    if had_unresolved || had_outbox {
        maybe_clear_oci_backfill_pending_db(db);
    }
    had_manifest || had_blob || had_unresolved
}

/// Wire wrapper for `/internal/rotation-handoffs` allowing optional per-volume IAM-allowed
/// `ML-KEM-1024` key IDs without breaking existing `RotationHandoffsCmd` literals.
#[derive(Deserialize)]
struct RotationHandoffsWire {
    #[serde(flatten)]
    cmd: RotationHandoffsCmd,
    #[serde(default)]
    iam_allowed_kids_by_volume: Option<std::collections::BTreeMap<String, Vec<String>>>,
}

/// Wire wrapper for `/internal/revoke-member-keys` allowing optional per-volume IAM-allowed
/// `ML-KEM-1024` key IDs without breaking existing `RevokeMemberKeysCmd` literals.
#[derive(Deserialize)]
struct RevokeMemberKeysWire {
    #[serde(flatten)]
    cmd: RevokeMemberKeysCmd,
    #[serde(default)]
    iam_allowed_kids_by_volume: Option<std::collections::BTreeMap<String, Vec<String>>>,
}

/// Structured error returned by [`install_approved_wrap_db`] so HTTP handlers map `rekey_required`
/// to `412`, stale epoch/lineage to `409`, bad framing/commit to `400`, auth failures to `403`,
/// and unknown volumes to `404`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstallWrapErr {
    NotFound,
    NotEncrypted,
    RekeyRequired,
    StaleEpochOrLineage,
    Conflict(&'static str),
    InvalidWrap(&'static str),
    Forbidden(&'static str),
    Internal,
}

impl InstallWrapErr {
    pub(crate) fn status_and_code(self) -> (u16, &'static str) {
        match self {
            Self::NotFound => (404, "volume_not_found"),
            Self::NotEncrypted => (400, "volume_not_encrypted"),
            Self::RekeyRequired => (412, "rekey_required"),
            Self::StaleEpochOrLineage => (409, "stale_key_epoch"),
            Self::Conflict(code) => (409, code),
            Self::InvalidWrap(code) => (400, code),
            Self::Forbidden(code) => (403, code),
            Self::Internal => (500, "internal_error"),
        }
    }

    fn to_vol_err(self) -> VolErr {
        match self {
            Self::NotFound => VolErr::new(Errno::ENOENT),
            Self::NotEncrypted | Self::InvalidWrap(_) => VolErr::new(Errno::EINVAL),
            Self::RekeyRequired => VolErr::rekey_required(),
            Self::StaleEpochOrLineage | Self::Conflict(_) => VolErr::new(Errno::ESTALE),
            Self::Forbidden(_) => VolErr::new(Errno::EACCES),
            Self::Internal => VolErr::new(Errno::EIO),
        }
    }
}

/// The Authority is the sole caller of this binding. It reserves a catalog row before
/// submitting its immutable fork operation and expected source head.
#[derive(Serialize, Deserialize)]
pub(crate) struct CatalogFork {
    pub tenant: String,
    pub source: VolumeId,
    pub source_generation: String,
    pub commit: Option<ForkReservation>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ForkReservation {
    pub op: String,
    pub target: VolumeId,
    pub target_generation: String,
    pub source_head: Option<VolumeHead>,
}

/// These operations are reachable only through the STORAGE binding.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize)]
pub(crate) enum Action {
    Rpc(Op),
    Begin {
        pack_id: PackId,
        size: u32,
        lease: w::Fence,
    },
    Seal {
        pack_id: PackId,
        id: String,
        lease: w::Fence,
        etag: String,
        #[serde(default)]
        key_epoch: cowtree::KeyEpoch,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin_lineage_id: Option<LineageId>,
        entries: Vec<PackIndexEntry>,
    },
    Abandon {
        pack_id: PackId,
        id: String,
    },
    Stat {
        pack_id: PackId,
        read: bool,
        range: Option<String>,
    },
    /// Return revoked `recipient_kid_hex` identifiers for `volume` (used by `PackGateway` to
    /// filter `GET /api/volumes/members-keys?volume=<id>`).
    RevokedKids,
    /// Return active non-revoked wrap holders, pending rotation handoff replacement kids, total
    /// wrap count, revoked kids, and encryption epoch summary (Phase 2 `#133`).
    ActiveWrapHolders,
    /// Persist one keyholder-signed `DekWrapV2` approving an explicit `volume_dek_requests` entry
    /// at the volume's current `(origin_lineage_id, key_epoch)` (rejected when `rekey_required`),
    /// atomically recording a durable receipt in `volume_dek_request_receipts` when `request_id`
    /// is supplied (H8).
    InstallApprovedWrap {
        wrap: pqc_auth::DekWrapV2,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(default)]
        attempt_seq: u64,
    },
    /// Query (and optionally fence against delayed in-flight installs) a durable DEK approval
    /// receipt inside `StorageVolume` DO for ambiguous timeout recovery (H8).
    CheckApprovedWrapReceipt {
        request_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipient_kid_hex: Option<String>,
        #[serde(default)]
        fence_if_absent: bool,
        #[serde(default)]
        fence_attempt_seq: u64,
    },
}

#[derive(Deserialize)]
struct StrRow {
    v: String,
}
pub(crate) fn strings(db: &Db, sql: &str, args: Vec<SqlStorageValue>) -> Vec<String> {
    db.rows::<StrRow>(sql, args)
        .into_iter()
        .map(|r| r.v)
        .collect()
}
pub(crate) fn string(db: &Db, sql: &str, args: Vec<SqlStorageValue>) -> Option<String> {
    strings(db, sql, args).pop()
}
#[derive(Deserialize)]
struct NumRow {
    #[serde(deserialize_with = "db::exact_u64")]
    n: u64,
}
pub(crate) fn number(db: &Db, sql: &str, args: Vec<SqlStorageValue>) -> Option<u64> {
    db.rows::<NumRow>(sql, args).pop().map(|r| r.n)
}
fn json<T: Serialize>(v: &T) -> VResult<String> {
    serde_json::to_string(v).map_err(|_| Errno::EIO)
}
fn parse<T: DeserializeOwned>(s: &str) -> VResult<T> {
    serde_json::from_str(s).map_err(|_| Errno::EIO)
}
fn tx<T: 'static>(state: &State, f: impl FnOnce(&mut Db) -> VResult<T> + 'static) -> VResult<T> {
    db::transact(state, move |db| {
        let r = f(db);
        let commit = r.is_ok();
        (r, commit)
    })
    .map_err(|_| Errno::EIO)?
}
fn tx_vol<T: 'static>(
    state: &State,
    f: impl FnOnce(&mut Db) -> VolResult<T> + 'static,
) -> VolResult<T> {
    db::transact(state, move |db| {
        let r = f(db);
        let commit = r.is_ok();
        (r, commit)
    })
    .map_err(|_| VolErr::new(Errno::EIO))?
}
fn now() -> Timespec {
    Timespec {
        sec: auth::now(),
        nsec: 0,
    }
}
fn next(n: u64) -> VResult<u64> {
    n.checked_add(1)
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or(Errno::ENOSPC)
}
pub(crate) fn pack_key(tenant: &str, id: &PackId) -> String {
    format!("t/{tenant}/cas/{}", id.0)
}
#[allow(dead_code)]
pub(crate) fn oci_blob_key(tenant: &str, digest: &OciSha256) -> String {
    format!("t/{tenant}/oci/sha256/{}", digest.to_hex())
}
pub(crate) fn oci_blob_key_hex(tenant: &str, digest_hex: &str) -> String {
    format!("t/{tenant}/oci/sha256/{digest_hex}")
}
pub(crate) fn manifest_key(tenant: &str, digest_hex: &str) -> String {
    format!("t/{tenant}/manifests/{digest_hex}")
}
pub(crate) fn upload_chunk_key(
    tenant: &str,
    upload_id: &str,
    attempt: &str,
    part_idx: u32,
) -> String {
    format!("t/{tenant}/uploads/{upload_id}/{attempt}/{part_idx:06}")
}
/// Total tenant bytes counted against shared `VOLUME_QUOTA_BYTES` across physically separate
/// `Boundary::Volume` CAS packs (`t/{tenant}/cas/{sha384}`) and `Boundary::Registry` OCI blobs
/// (`t/{tenant}/oci/sha256/{sha256}`), plus active upload chunks.
pub(crate) fn used_quota_bytes(db: &Db) -> VResult<u64> {
    number(
        db,
        "SELECT CAST(
           COALESCE((SELECT SUM(sz) FROM (
             SELECT ns, id, MAX(sz) AS sz FROM (
               SELECT 'cas' AS ns, pack_id AS id, size AS sz FROM packs WHERE status != 'deleting'
               UNION ALL
               SELECT 'oci' AS ns, digest AS id, size AS sz FROM registry_blobs WHERE status != 'deleting'
             ) GROUP BY ns, id
           )), 0)
           + COALESCE((SELECT SUM(len) FROM registry_upload_chunks), 0)
         AS TEXT) n",
        vec![],
    )
    .ok_or(Errno::EIO)
}
pub(crate) fn volume_error(err: w::VolumeError) -> Result<Response> {
    let errno = err.errno;
    let status = match errno {
        Errno::EACCES | Errno::EPERM | Errno::EROFS => 403,
        Errno::ENOENT => 404,
        Errno::ESTALE => 412,
        Errno::EBUSY | Errno::EAGAIN | Errno::EEXIST => 409,
        Errno::EFBIG => 413,
        Errno::EDQUOT => 507,
        Errno::EIO => 500,
        _ => 400,
    };
    let mut resp = Response::from_json(&err)?.with_status(status);
    resp.headers_mut()
        .set("X-OS-Errno", &format!("{errno:?}"))?;
    Ok(resp)
}

pub(crate) fn error(errno: Errno) -> Result<Response> {
    volume_error(w::VolumeError::new(errno))
}

/// Deliver one idempotent [`RevokeMemberKeysCmd`] to the tenant's `StorageVolume` DO.
/// Returns `Ok(outcome)` **strictly** on confirmed HTTP `200`; callers MUST retain any durable
/// outbox row on any error or non-200 status.
pub(crate) async fn deliver_revoke_member_keys_cmd(
    env: &Env,
    cmd: &RevokeMemberKeysCmd,
    iam_allowed_kids_by_volume: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> Result<RevokeMemberKeysOutcome> {
    #[derive(Serialize)]
    struct Wire<'a> {
        #[serde(flatten)]
        cmd: &'a RevokeMemberKeysCmd,
        #[serde(skip_serializing_if = "Option::is_none")]
        iam_allowed_kids_by_volume: Option<&'a std::collections::BTreeMap<String, Vec<String>>>,
    }
    let ns = env.durable_object("STORAGE")?;
    let stub = ns.get_by_name(&format!("tenant:{}", cmd.tenant))?;
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    let body = serde_json::to_string(&Wire {
        cmd,
        iam_allowed_kids_by_volume,
    })?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/revoke-member-keys", &init)?;
    let mut resp = stub.fetch_with_request(req).await?;
    if resp.status_code() != 200 {
        return Err(Error::RustError(format!(
            "storage_do revoke-member-keys for tenant={} status={}",
            cmd.tenant,
            resp.status_code()
        )));
    }
    let text = resp.text().await?;
    let outcome: RevokeMemberKeysOutcome = if text.trim().is_empty() {
        RevokeMemberKeysOutcome::default()
    } else {
        serde_json::from_str(&text)
            .map_err(|e| Error::RustError(format!("invalid revoke-member-keys response: {e}")))?
    };
    if !outcome.skipped_handoffs.is_empty() {
        console_error!(
            "storage_do revoke-member-keys for tenant={} skipped {} handoff(s) (fallback revocation applied): {:?}",
            cmd.tenant,
            outcome.skipped_handoffs.len(),
            outcome.skipped_handoffs
        );
    }
    Ok(outcome)
}

/// Query a tenant's `StorageVolume` DO for any remaining `volume_pending_rotation_handoffs`
/// targeting `old_recipient_kid_hex`. Uninitialized tenants return `Ok(vec![])` without creating a
/// checkpoint; transient DO/R2 errors fail closed.
pub(crate) async fn fetch_pending_rotation_handoffs(
    env: &Env,
    tenant: &str,
    old_recipient_kid_hex: &str,
) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct PendingResp {
        volume_ids: Vec<String>,
    }
    let ns = env.durable_object("STORAGE")?;
    let stub = ns.get_by_name(&format!("tenant:{tenant}"))?;
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    let cmd = PendingRotationHandoffsCmd {
        tenant: tenant.to_owned(),
        old_recipient_kid_hex: old_recipient_kid_hex.to_owned(),
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(serde_json::to_string(&cmd)?.into()));
    let req = Request::new_with_init("https://storage/internal/pending-rotation-handoffs", &init)?;
    let mut resp = stub.fetch_with_request(req).await?;
    if resp.status_code() != 200 {
        return Err(Error::RustError(format!(
            "storage_do pending-rotation-handoffs for tenant={} status={}",
            tenant,
            resp.status_code()
        )));
    }
    let parsed: PendingResp = serde_json::from_str(&resp.text().await?).map_err(|e| {
        Error::RustError(format!("invalid pending-rotation-handoffs response: {e}"))
    })?;
    Ok(parsed.volume_ids)
}

/// Deliver a bounded batch [`RotationHandoffsCmd`] (`Stage` pre-rotation or `Apply` post-rotation
/// retry) to a tenant's `StorageVolume` DO.
pub(crate) async fn deliver_rotation_handoffs_cmd(
    env: &Env,
    cmd: &RotationHandoffsCmd,
    iam_allowed_kids_by_volume: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> std::result::Result<RotationHandoffsOutcome, (u16, String)> {
    #[derive(Serialize)]
    struct Wire<'a> {
        #[serde(flatten)]
        cmd: &'a RotationHandoffsCmd,
        #[serde(skip_serializing_if = "Option::is_none")]
        iam_allowed_kids_by_volume: Option<&'a std::collections::BTreeMap<String, Vec<String>>>,
    }
    let ns = env
        .durable_object("STORAGE")
        .map_err(|e| (503, format!("storage binding unavailable: {e}")))?;
    let stub = ns
        .get_by_name(&format!("tenant:{}", cmd.tenant))
        .map_err(|e| (503, format!("storage stub error: {e}")))?;
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/json")
        .map_err(|e| (500, format!("header error: {e}")))?;
    let body = serde_json::to_string(&Wire {
        cmd,
        iam_allowed_kids_by_volume,
    })
    .map_err(|e| (500, format!("serialize error: {e}")))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/rotation-handoffs", &init)
        .map_err(|e| (500, format!("request build error: {e}")))?;
    let mut resp = stub
        .fetch_with_request(req)
        .await
        .map_err(|e| (503, format!("storage_do rotation-handoffs fetch failed: {e}")))?;
    let status = resp.status_code();
    let text = resp
        .text()
        .await
        .map_err(|e| (503, format!("storage_do rotation-handoffs read failed: {e}")))?;
    if status != 200 {
        return Err((
            if status >= 500 { 503 } else { status },
            format!("storage_do rotation-handoffs rejected (status={status}): {text}"),
        ));
    }
    serde_json::from_str::<RotationHandoffsOutcome>(&text)
        .map_err(|e| (503, format!("invalid rotation-handoffs response: {e}")))
}

/// Query a tenant's `StorageVolume` DO for encrypted volumes holding a non-revoked DEK wrap for
/// `recipient_kid_hex`. Uninitialized tenants (no SQLite tables and no R2 checkpoint anchor)
/// return `Ok(vec![])` without bootstrapping a checkpoint; transient DO/R2 errors fail closed.
pub(crate) async fn fetch_rotation_volumes(
    env: &Env,
    tenant: &str,
    recipient_kid_hex: &str,
) -> Result<Vec<RotationVolumeDoInfo>> {
    #[derive(Deserialize)]
    struct ListResp {
        volumes: Vec<RotationVolumeDoInfo>,
    }
    let ns = env.durable_object("STORAGE")?;
    let stub = ns.get_by_name(&format!("tenant:{tenant}"))?;
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    let cmd = ListRotationVolumesCmd {
        tenant: tenant.to_owned(),
        recipient_kid_hex: recipient_kid_hex.to_owned(),
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(serde_json::to_string(&cmd)?.into()));
    let req = Request::new_with_init("https://storage/internal/list-rotation-volumes", &init)?;
    let mut resp = stub.fetch_with_request(req).await?;
    if resp.status_code() != 200 {
        return Err(Error::RustError(format!(
            "storage_do list-rotation-volumes for tenant={} status={}",
            tenant,
            resp.status_code()
        )));
    }
    let parsed: ListResp = serde_json::from_str(&resp.text().await?)
        .map_err(|e| Error::RustError(format!("invalid list-rotation-volumes response: {e}")))?;
    Ok(parsed.volumes)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    #[serde(deserialize_with = "db::exact_u64")]
    store_incarnation: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    checkpoint_seq: u64,
    checkpoint_nonce: String,
}
fn checkpoint(db: &Db) -> VResult<Checkpoint> {
    let sql = "SELECT CAST(store_incarnation AS TEXT) store_incarnation, CAST(checkpoint_seq AS TEXT) checkpoint_seq,checkpoint_nonce FROM schema_meta";
    db.rows(sql, vec![]).pop().ok_or(Errno::EIO)
}
fn advance(db: &mut Db, previous: &Checkpoint) -> VResult<()> {
    db.run(
        "UPDATE schema_meta SET prev_checkpoint=?,pending_publish=1,checkpoint_seq=?,checkpoint_nonce=?",
        vec![text(&json(previous)?), int(next(previous.checkpoint_seq)?), text(&auth::random_token())],
    );
    Ok(())
}
fn rotate(db: &mut Db, anchor: &Checkpoint) -> VResult<()> {
    let local = checkpoint(db)?;
    let inc = next(local.store_incarnation.max(anchor.store_incarnation))?;
    db.run(
        "UPDATE schema_meta SET store_incarnation=?,checkpoint_seq=?,checkpoint_nonce=?,prev_checkpoint=?,pending_publish=1,verify_restore=1",
        vec![int(inc), int(next(local.checkpoint_seq.max(anchor.checkpoint_seq))?), text(&auth::random_token()), text(&json(anchor)?)],
    );
    db.run("UPDATE volumes SET incarnation=?", vec![int(inc)]);
    db.run(
        "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after)
         SELECT r2_key, 0, ?1 FROM registry_upload_chunks",
        vec![int(auth::now())],
    );
    // Phase 3 R5 (R4-H3): Force full bounded reconciliation of local `oci_claim_pins` against
    // AUTHORITY's `ready` digest-only OCI claims after any STORAGE restore/checkpoint rotation so
    // `oci_pin_verified = 1` cannot drift from local pins.
    mark_oci_restore_reconcile_pending_db(db);
    for t in [
        "writer_leases",
        "staged_pack_entries",
        "staged_nodes",
        "staged_blocks",
        "staging_pins",
        "registry_upload_chunks",
        "registry_uploads",
    ] {
        db.run(&format!("DELETE FROM {t}"), vec![]);
    }
    Ok(())
}

#[durable_object]
pub struct StorageVolume {
    state: State,
    env: Env,
    ready: Cell<bool>,
    gate: Mutex<()>,
    draining: Cell<bool>,
}

impl DurableObject for StorageVolume {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            ready: Cell::new(false),
            gate: Mutex::new(()),
            draining: Cell::new(false),
        }
    }
    async fn fetch(&self, mut req: Request) -> Result<Response> {
        if req.method() != Method::Post {
            return Response::error("Not found", 404);
        }
        if req.path() == "/internal/catalog-delete" {
            return self.catalog_delete(&mut req).await;
        }
        if req.path() == "/internal/catalog-fork" {
            return self.catalog_fork(&mut req).await;
        }
        if req.path() == "/internal/oci-claim-pin" {
            return self.oci_claim_pin(&mut req).await;
        }
        if req.path() == "/internal/oci-claim-unpin" {
            return self.oci_claim_unpin(&mut req).await;
        }
        if req.path() == "/internal/catalog-verify-backing" {
            return self.catalog_verify_backing(&mut req).await;
        }
        if req.path() == "/internal/revoke-member-keys" {
            return self.revoke_member_keys(&mut req).await;
        }
        if req.path() == "/internal/list-rotation-volumes" {
            return self.list_rotation_volumes(&mut req).await;
        }
        if req.path() == "/internal/pending-rotation-handoffs" {
            return self.pending_rotation_handoffs(&mut req).await;
        }
        if req.path() == "/internal/rotation-handoffs" {
            return self.rotation_handoffs(&mut req).await;
        }
        if req.path() == "/internal/volume-active-wrap-holders" {
            return self.volume_active_wrap_holders(&mut req).await;
        }
        if req.path() == "/internal/install-approved-wrap" {
            return self.install_approved_wrap(&mut req).await;
        }
        if req.path() == "/internal/check-approved-wrap-receipt" {
            return self.check_approved_wrap_receipt(&mut req).await;
        }
        if req.path() == "/internal/registry" {
            return self.handle_registry(req).await;
        }
        if req.path() != "/internal/volume" {
            return Response::error("Not found", 404);
        }
        let mut cmd: Command = match serde_json::from_str(&req.text().await?) {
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
        let mut guard = self.gate.lock().await;
        if let Err(e) = self.ensure_ready(&tenant).await {
            return error(e);
        }
        let checkpoint_write = matches!(
            &cmd.action,
            Action::InstallApprovedWrap { .. }
                | Action::CheckApprovedWrapReceipt {
                    fence_if_absent: true,
                    ..
                }
        ) || matches!(&cmd.action, Action::Rpc(op) if op.writes() &&
            !matches!(op, Op::Renew {..} | Op::StageObjects {..} | Op::RunGc {} | Op::RotateIncarnation {}));
        let needs_iam_kids = matches!(
            &cmd.action,
            Action::Rpc(
                Op::RotateKeyEpoch { .. }
                    | Op::CreateVolume {
                        initial_epoch: Some(_),
                        ..
                    }
                    | Op::InitVolumeMode {
                        initial_epoch: Some(_),
                        ..
                    }
                    | Op::ReformatVolume {
                        initial_epoch: Some(_),
                        ..
                    }
            )
        );
        let rotate_request = matches!(cmd.action, Action::Rpc(Op::RotateIncarnation {}));
        let gc = matches!(cmd.action, Action::Rpc(Op::RunGc {}));
        let retain = self.retention()?;
        let quota = match self.env.var("VOLUME_QUOTA_BYTES") {
            Ok(v) => v
                .to_string()
                .parse()
                .map_err(|_| Error::RustError("invalid volume quota".into()))?,
            Err(_) => 1024u64 * 1024 * 1024,
        };
        // Persist the wakeup before accepting work which may outlive this instance.
        if self.state.storage().get_alarm().await?.is_none() {
            self.state.storage().set_alarm(60_000).await?;
        }
        // Revalidate after asynchronous readiness/alarm work, immediately before the SQL transaction.
        // Abandon only releases the reservation identified by the gateway's random upload ID.
        // Use non-draining verification while holding `self.gate` to prevent re-entrant DO deadlock
        // if a new IAM revocation outbox row arrived; if one is pending, release `self.gate` once,
        // let Authority drain into this DO, then re-acquire and revalidate (failing closed).
        let mut fork_allow_public = false;
        let mut live_iam_allowed_kids: Option<Vec<String>> = None;
        if !matches!(cmd.action, Action::Abandon { .. }) {
            let mut drained_once = false;
            loop {
                let live_res = crate::pack_gateway::verify_for_storage_revalidate_opts(
                    &req,
                    &self.env,
                    None,
                    needs_iam_kids,
                )
                .await;
                let (mut live, iam_kids) = match live_res {
                    Ok(vg) if vg.grant.tenant == tenant && vg.grant.owner == cmd.grant.owner => {
                        (vg.grant, vg.iam_allowed_kids)
                    }
                    Ok(_) => return error(Errno::EACCES),
                    Err(crate::pack_gateway::RevalidateErr::DrainRequired) if !drained_once => {
                        drained_once = true;
                        drop(guard);
                        if let Err(e) = crate::pack_gateway::verify(&req, &self.env).await {
                            return error(e);
                        }
                        guard = self.gate.lock().await;
                        if let Err(e) = self.ensure_ready(&tenant).await {
                            return error(e);
                        }
                        continue;
                    }
                    Err(crate::pack_gateway::RevalidateErr::DrainRequired) => {
                        return error(Errno::EIO);
                    }
                    Err(crate::pack_gateway::RevalidateErr::SessionChanged) => {
                        return Ok(Response::from_json(&serde_json::json!({
                            "error": "cloud_session_changed",
                            "message": "Signed-in cloud account changed",
                        }))?
                        .with_status(409));
                    }
                    Err(crate::pack_gateway::RevalidateErr::Errno(e)) => return error(e),
                };
                if live.volume_generation != cmd.grant.volume_generation {
                    return error(Errno::ESTALE);
                }
                live_iam_allowed_kids = iam_kids;
                if let Some(dest) = cmd.grant.fork_destination.clone() {
                    match crate::pack_gateway::verify_for_storage_revalidate(
                        &req,
                        &self.env,
                        Some(&dest),
                    )
                    .await
                    {
                        Ok(other)
                            if live.can_read
                                && other.can_write
                                && other.tenant == tenant
                                && other.owner == live.owner
                                && other.scope.allows_volume(&dest, true) =>
                        {
                            if other.volume_generation != cmd.grant.fork_generation {
                                return error(Errno::ESTALE);
                            }
                            fork_allow_public = other.allow_public_unencrypted;
                            live.fork_generation = other.volume_generation;
                            live.fork_destination = Some(dest);
                        }
                        Err(crate::pack_gateway::RevalidateErr::DrainRequired)
                            if !drained_once =>
                        {
                            drained_once = true;
                            drop(guard);
                            if let Err(e) = crate::pack_gateway::verify_with_volume(
                                &req,
                                &self.env,
                                Some(&dest),
                            )
                            .await
                            {
                                return error(e);
                            }
                            guard = self.gate.lock().await;
                            if let Err(e) = self.ensure_ready(&tenant).await {
                                return error(e);
                            }
                            continue;
                        }
                        Err(crate::pack_gateway::RevalidateErr::DrainRequired) => {
                            return error(Errno::EIO);
                        }
                        Err(crate::pack_gateway::RevalidateErr::SessionChanged) => {
                            return Ok(Response::from_json(&serde_json::json!({
                                "error": "cloud_session_changed",
                                "message": "Signed-in cloud account changed",
                            }))?
                            .with_status(409));
                        }
                        Err(crate::pack_gateway::RevalidateErr::Errno(e))
                            if e != Errno::EACCES =>
                        {
                            return error(e);
                        }
                        _ => return error(Errno::EACCES),
                    }
                }
                cmd.grant = live;
                break;
            }
        }
        if !cmd.grant.permits(&cmd.volume, &cmd.action) {
            return error(Errno::EACCES);
        }
        let v = cmd.volume.clone();
        let generation = cmd.grant.volume_generation.clone();
        let abandon = matches!(cmd.action, Action::Abandon { .. });
        if let Err(e) = tx(&self.state, move |db| {
            fence_action_generation(db, &v, generation.as_deref(), abandon)
        }) {
            return error(e);
        }
        let aborted = match &cmd.action {
            Action::Rpc(Op::Commit { request } | Op::Receive { request, .. })
                if cmd.grant.can_write
                    && cmd.grant.scope.allows_volume(&cmd.volume.0, true)
                    && request.volume == cmd.volume =>
            {
                Some((
                    cmd.volume.clone(),
                    request.op_id,
                    publication_hash(
                        request,
                        match &cmd.action {
                            Action::Rpc(Op::Receive { snapshot, .. }) => snapshot.as_deref(),
                            _ => None,
                        },
                    )
                    .map_err(|_| Error::RustError("invalid commit".into()))?,
                ))
            }
            _ => None,
        };
        let result = tx_vol(&self.state, move |db| {
            let replay = match &cmd.action {
                Action::Rpc(Op::Commit { request } | Op::Receive { request, .. }) => {
                    !matches!(status(db, &cmd.volume, &request.op_id)?, w::Status::Pending)
                }
                _ => false,
            };
            let previous = (checkpoint_write && !replay)
                .then(|| checkpoint(db))
                .transpose()?;
            let value = dispatch_with_fork_policy(
                db,
                cmd,
                quota,
                retain,
                fork_allow_public,
                live_iam_allowed_kids.as_deref(),
            )?;
            if let Some(previous) = previous {
                advance(db, &previous)?;
            }
            Ok(value)
        });
        let value = match result {
            Err(e) => {
                let errno = e.errno();
                let rekey_required = e.0.rekey_required;
                if let Some((v, id, hash)) = aborted
                    && matches!(errno, Errno::ESTALE | Errno::EAGAIN | Errno::EIO)
                {
                    tx(&self.state, move |db| {
                        save_status_with_rekey(
                            db,
                            &v,
                            &id,
                            &hash,
                            &w::Status::Aborted { errno },
                            rekey_required,
                        )
                    })
                    .map_err(|_| Error::RustError("receipt storage".into()))?;
                }
                return volume_error(e.0);
            }
            Ok(v) => v,
        };
        if checkpoint_write || rotate_request || gc {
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
    async fn alarm(&self) -> Result<Response> {
        let guard = self.gate.lock().await;
        let tenant = tx(&self.state, |db| {
            string(db, "SELECT tenant v FROM schema_meta", vec![]).ok_or(Errno::EIO)
        })
        .map_err(|_| Error::RustError("missing storage tenant".into()))?;
        self.ensure_ready(&tenant)
            .await
            .map_err(|e| Error::RustError(format!("{e:?}")))?;
        let retain = self.retention()?;
        if tenant.starts_with("org-")
            && tx(&self.state, |db| Ok(oci_claim_has_pending_work(db)))
                .map_err(|e| Error::RustError(format!("backfill probe: {e:?}")))?
        {
            match self.backfill_pre_upgrade_oci_claims(&tenant, true).await {
                Ok(()) => {}
                Err(Errno::EBUSY) => {
                    self.state.storage().set_alarm(5_000).await?;
                    return Response::ok("backfill continuing");
                }
                Err(e) => return Err(Error::RustError(format!("OCI claim backfill: {e:?}"))),
            }
        }
        tx(&self.state, move |db| collect(db, retain))
            .map_err(|e| Error::RustError(format!("GC mark: {e:?}")))?;
        self.ready.set(false);
        self.finish_checkpoint(&tenant)
            .await
            .map_err(|e| Error::RustError(format!("GC checkpoint: {e:?}")))?;
        self.ready.set(true);
        drop(guard);
        self.inventory(&tenant, retain).await?;
        self.drain(&tenant).await?;
        self.state.storage().set_alarm(60_000).await?;
        Response::ok("")
    }
}
impl StorageVolume {
    async fn handle_registry(&self, mut req: Request) -> Result<Response> {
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

    fn retention(&self) -> Result<u64> {
        self.env
            .var("VOLUME_GC_RETAIN_SECS")
            .map_or(Ok(w::GC_GRACE_WINDOW_SECS), |v| {
                v.to_string()
                    .parse::<u32>()
                    .map(u64::from)
                    .map_err(|_| Error::RustError("invalid GC retention".into()))
            })
    }
    async fn catalog_delete(&self, req: &mut Request) -> Result<Response> {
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

    async fn read_r2_capped(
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
    async fn verify_oci_snapshot_in_storage(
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
    async fn verify_oci_release_referrer_in_storage(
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

    fn decode_verified_bearer_identity(req: &Request) -> Option<(u32, Option<String>, Option<String>)> {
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

    async fn call_authority_registry_claims(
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
    async fn drain_oci_claim_ack_outbox(&self, tenant: &str) -> VResult<()> {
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
                        .then(|| serde_json::from_str::<SignerPair>(&row.verified_signer_ids_json).ok())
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
            let rejected_signers: Vec<(String, String)> = serde_json::from_str::<serde_json::Value>(
                &resp_body,
            )
            .ok()
            .and_then(|v| v.get("rejected_signers").cloned())
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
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
    async fn prune_surplus_restored_oci_claims(&self, tenant: &str) -> VResult<()> {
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
            let orphans: Vec<(String, String)> = parsed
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

    async fn pin_backfill_claims_locally(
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
            // Phase 3 R6 (R5-H1): NEVER skip rechecking descendants, root hash, or release
            // signature during `reconcile_restore` / versioned upgrade scan just because a local
            // root pin exists!
            let graph = {
                let t = tenant.to_owned();
                let r = claim.repo.clone();
                let d = claim.digest.clone();
                tx(&self.state, move |db| collect_oci_manifest_graph_db(db, &t, &r, &d))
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

    async fn backfill_pre_upgrade_oci_claims(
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
            let parsed: serde_json::Value =
                serde_json::from_str(&body).map_err(|_| Errno::EIO)?;
            let claims = parsed
                .get("backfill")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let has_more = parsed
                .get("has_more")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let next_cur = if has_more {
                parsed
                    .get("next_cursor")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            } else {
                None
            };
            let release_trust_json = parsed
                .get("release_trust_json")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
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

    async fn enforce_scoped_registry_digest_claims(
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
        type ScopedDigestQuery = (String, Option<String>, Vec<ClaimPinHolder>, bool, bool, bool);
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
                        let mut holders = if is_claim_scoped {
                            db.rows::<ClaimPinHolder>(
                                "SELECT DISTINCT repo, sysroot_id, generation FROM oci_claim_pins WHERE repo=? AND digest=? AND readable_by_claim=1",
                                vec![text(&r), text(&resolved)],
                            )
                        } else {
                            db.rows::<ClaimPinHolder>(
                                "SELECT DISTINCT repo, sysroot_id, generation FROM oci_claim_pins WHERE repo=? AND digest=?",
                                vec![text(&r), text(&resolved)],
                            )
                        };
                        let mut require_pinned = false;
                        if !is_claim_scoped {
                            let (unres_holders, limit_hit) =
                                manifest_unresolved_claim_holders_db(db, &r, &resolved);
                            for uh in unres_holders {
                                if !holders.iter().any(|h| {
                                    h.repo == uh.repo
                                        && h.sysroot_id == uh.sysroot_id
                                        && h.generation == uh.generation
                                }) {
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
                        let mut holders = if is_claim_scoped {
                            db.rows::<ClaimPinHolder>(
                                "SELECT DISTINCT repo, sysroot_id, generation FROM oci_claim_pins WHERE repo=? AND digest=? AND readable_by_claim=1",
                                vec![text(&r), text(&s)],
                            )
                        } else {
                            db.rows::<ClaimPinHolder>(
                                "SELECT DISTINCT repo, sysroot_id, generation FROM oci_claim_pins WHERE repo=? AND digest=?",
                                vec![text(&r), text(&s)],
                            )
                        };
                        let mut require_pinned = false;
                        if !is_claim_scoped {
                            let (unres_holders, limit_hit) =
                                manifest_unresolved_claim_holders_db(db, &r, &s);
                            for uh in unres_holders {
                                if !holders.iter().any(|h| {
                                    h.repo == uh.repo
                                        && h.sysroot_id == uh.sysroot_id
                                        && h.generation == uh.generation
                                }) {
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
                        let holders = if is_claim_scoped {
                            db.rows::<ClaimPinHolder>(
                                "SELECT DISTINCT repo, sysroot_id, generation FROM oci_claim_pin_blobs WHERE repo=? AND digest=? AND readable_by_claim=1",
                                vec![text(&r), text(&d)],
                            )
                        } else {
                            db.rows::<ClaimPinHolder>(
                                "SELECT DISTINCT repo, sysroot_id, generation FROM oci_claim_pin_blobs WHERE repo=? AND digest=?",
                                vec![text(&r), text(&d)],
                            )
                        };
                        if !is_claim_scoped {
                            let used_by_unpinned = !migration_incomplete
                                && blob_used_by_unpinned_manifest(db, &r, &d);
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
                    let allowed = parsed.get("allowed").and_then(|v| v.as_bool()) == Some(true);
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
                    return Ok(claim_generation);
                }
                401 | 403 => return Err(Errno::EACCES),
                _ => return Err(Errno::EIO),
            }
        }
    }

    async fn catalog_verify_backing(&self, req: &mut Request) -> Result<Response> {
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

    async fn oci_claim_pin(&self, req: &mut Request) -> Result<Response> {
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

    async fn oci_claim_unpin(&self, req: &mut Request) -> Result<Response> {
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

    async fn catalog_fork(&self, req: &mut Request) -> Result<Response> {
        let wire: CatalogForkRequest = serde_json::from_str(&req.text().await?)?;
        let cmd = wire.fork;
        let source_snapshot = wire.source_snapshot;
        let dst_allow_public_unencrypted = wire.dst_allow_public_unencrypted;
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

    async fn revoke_member_keys(&self, req: &mut Request) -> Result<Response> {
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
            let outcome =
                apply_revoke_member_keys_cmd_with_iam(db, &cmd, iam_by_vol.as_ref())?;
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

    async fn volume_active_wrap_holders(&self, req: &mut Request) -> Result<Response> {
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

    async fn install_approved_wrap(&self, req: &mut Request) -> Result<Response> {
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

    async fn check_approved_wrap_receipt(&self, req: &mut Request) -> Result<Response> {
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

    async fn list_rotation_volumes(&self, req: &mut Request) -> Result<Response> {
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

    async fn pending_rotation_handoffs(&self, req: &mut Request) -> Result<Response> {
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
                return Response::from_json(&serde_json::json!({ "volume_ids": Vec::<String>::new() }));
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

    async fn rotation_handoffs(&self, req: &mut Request) -> Result<Response> {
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
            let outcome =
                apply_rotation_handoffs_cmd_with_iam(db, &cmd, iam_by_vol.as_ref())?;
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

    async fn ensure_ready(&self, tenant: &str) -> VResult<()> {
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
                db.run(
                    "INSERT OR REPLACE INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor, verifier_version, scan_target_version, orphan_prune_pending) VALUES(1, 1, 0, 1, '', 0, ?1, 0)",
                    vec![int(OCI_CLAIM_VERIFIER_VERSION)],
                );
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
    async fn finish_checkpoint(&self, tenant: &str) -> VResult<()> {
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
    async fn inventory(&self, tenant: &str, retain: u64) -> Result<()> {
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
    async fn drain(&self, tenant: &str) -> Result<()> {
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

#[derive(Deserialize)]
struct HeadRow {
    volume: VolumeId,
    format_version: u32,
    #[serde(deserialize_with = "db::exact_u64")]
    incarnation: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    fence: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    epoch: u64,
    root: String,
    parent_volume: Option<VolumeId>,
    ephemeral: u8,
    modified: u8,
    #[serde(deserialize_with = "db::exact_u64")]
    updated_at: u64,
}
fn inventory_cursor(db: &Db, prefix: &str) -> Option<String> {
    string(
        db,
        "SELECT cursor v FROM inventory_cursors WHERE prefix=? AND cursor IS NOT NULL",
        vec![text(prefix)],
    )
}
fn save_inventory_cursor(db: &mut Db, prefix: &str, cursor: Option<&str>) {
    db.run(
        "INSERT OR REPLACE INTO inventory_cursors(prefix,cursor) VALUES(?,?)",
        vec![text(prefix), cursor.into()],
    );
}

#[allow(dead_code)]
fn apply_catalog_fork(db: &mut Db, cmd: CatalogFork) -> VResult<Option<VolumeHead>> {
    apply_catalog_fork_with_options(db, cmd, None, false, false)
}

#[allow(dead_code)]
fn apply_catalog_fork_with_snapshot(
    db: &mut Db,
    cmd: CatalogFork,
    source_snapshot: Option<&str>,
) -> VResult<Option<VolumeHead>> {
    apply_catalog_fork_with_options(db, cmd, source_snapshot, false, false)
}

fn apply_catalog_fork_with_options(
    db: &mut Db,
    cmd: CatalogFork,
    source_snapshot: Option<&str>,
    dst_allow_public_unencrypted: bool,
    source_is_catalog_volume: bool,
) -> VResult<Option<VolumeHead>> {
    if let Some(snap) = source_snapshot
        && (snap.is_empty() || snap.len() > 255 || snap.contains('\0'))
    {
        return Err(Errno::EINVAL);
    }
    let src_gen = if source_is_catalog_volume && cmd.source_generation.is_empty() {
        None
    } else {
        Some(cmd.source_generation.as_str())
    };
    fence_volume_generation(db, &cmd.source, src_gen, false)?;
    if let Some(res) = &cmd.commit {
        fence_volume_generation(db, &res.target, Some(&res.target_generation), false)?;
        let revision = serde_json::json!(res.source_head).to_string();
        if number(
            db,
            "SELECT 1 n FROM catalog_forks WHERE op=? AND source=? AND target=? AND revision=?",
            vec![
                text(&res.op),
                text(&cmd.source.0),
                text(&res.target.0),
                text(&revision),
            ],
        )
        .is_some()
        {
            return Ok(res.source_head.clone());
        }
    }
    let has_writer = |v: &VolumeId| {
        number(
            db,
            "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
            vec![text(&v.0), int(auth::now())],
        )
        .is_some()
    };
    let current = if let Some(snap_name) = source_snapshot {
        let snap = snapshot(db, &cmd.source, snap_name)?;
        let mut h = head(db, &cmd.source)?;
        // Pin strictly to the immutable snapshot root/epoch/timestamp while leaving incarnation
        // and fence normalized so concurrent HEAD writer lease renewals do not spuriously fail
        // snapshot-clone forks with ESTALE.
        h.incarnation = 0;
        h.fence = 0;
        h.root = snap.root;
        h.epoch = snap.epoch;
        h.updated_at = snap.created_at;
        Some(h)
    } else {
        match head(db, &cmd.source) {
            Ok(h) => Some(h),
            Err(Errno::ENOENT) if has_writer(&cmd.source) => return Err(Errno::EBUSY),
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(e),
        }
    };
    let Some(res) = cmd.commit else {
        return Ok(current);
    };
    if current != res.source_head {
        return Err(Errno::ESTALE);
    }
    if has_writer(&res.target) {
        return Err(Errno::EBUSY);
    }
    let revision = serde_json::json!(res.source_head).to_string();
    let before = checkpoint(db)?;
    if let Some(h) = current.as_ref() {
        let mut fork = fresh(db, &res.target, h.root)?;
        fork.parent_volume = Some(cmd.source.clone());
        copy_volume_encryption_for_fork(
            db,
            &cmd.source,
            &res.target,
            &mut fork,
            dst_allow_public_unencrypted,
        )?;
        // Phase 3 R2 H6: Forked `PublicUnencrypted` catalog children start sealed at `epoch >= 1`
        // (never `0`) so the immutable `EROFS` guard in `Op::AttachRw` applies immediately.
        if fork.encryption.as_ref().is_some_and(|m| !m.mode.is_encrypted()) {
            fork.epoch = h.epoch.max(1);
        }
        save(db, &fork);
    } else if !matches!(head(db, &res.target), Err(Errno::ENOENT)) {
        return Err(Errno::EEXIST);
    } else if let Some(dst_meta) = load_encryption_meta(db, &res.target)?
        && dst_meta.mode.is_encrypted()
        && load_encryption_meta(db, &cmd.source)?.is_some_and(|sm| !sm.mode.is_encrypted())
    {
        return Err(Errno::EACCES);
    }
    db.run(
        "INSERT INTO catalog_forks(op,source,target,revision) VALUES(?,?,?,?)",
        vec![
            text(&res.op),
            text(&cmd.source.0),
            text(&res.target.0),
            text(&revision),
        ],
    );
    advance(db, &before)?;
    Ok(current)
}

fn head(db: &Db, v: &VolumeId) -> VResult<VolumeHead> {
    let sql = "SELECT volume,format_version,CAST(incarnation AS TEXT) incarnation,CAST(fence AS TEXT) fence,CAST(epoch AS TEXT) epoch,root,parent_volume,ephemeral,modified,CAST(updated_at AS TEXT) updated_at FROM volumes WHERE volume=?";
    let h = db
        .rows::<HeadRow>(sql, vec![text(&v.0)])
        .pop()
        .ok_or(Errno::ENOENT)?;
    if h.format_version != cowtree::COWFS_FORMAT_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    Ok(VolumeHead {
        volume: h.volume,
        format_version: h.format_version,
        incarnation: h.incarnation,
        fence: h.fence,
        epoch: h.epoch,
        root: digest_from_hex(&h.root)?,
        parent_volume: h.parent_volume,
        ephemeral_if_unmodified: h.ephemeral != 0,
        modified: h.modified != 0,
        updated_at: Timespec {
            sec: h.updated_at,
            nsec: 0,
        },
        encryption: load_encryption_meta(db, v)?,
    })
}

/// Idempotently add Wave E columns to pre-existing schema-version-4 StorageVolume SQLite tables.
fn migrate_wave_e_columns(db: &mut Db) {
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('volume_encryption') WHERE name='wraps_initialized'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE volume_encryption ADD COLUMN wraps_initialized INTEGER NOT NULL DEFAULT 0",
            vec![],
        );
    }
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('volume_encryption') WHERE name='active_wrap_lineage'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE volume_encryption ADD COLUMN active_wrap_lineage TEXT",
            vec![],
        );
    }
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('volume_encryption') WHERE name='active_wrap_epoch'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE volume_encryption ADD COLUMN active_wrap_epoch INTEGER",
            vec![],
        );
    }
    // R5 M1: Distinguish non-holder revocation tombstones (`had_wrap = 0`) on fresh never-wrapped
    // volumes from revoked wrap holders (`had_wrap = 1`). Pre-upgrade rows default to `1`
    // (fail-closed for R4 H4 / R5 H3).
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('volume_revoked_kids') WHERE name='had_wrap'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE volume_revoked_kids ADD COLUMN had_wrap INTEGER NOT NULL DEFAULT 1",
            vec![],
        );
    }
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 1 \
         WHERE wraps_initialized = 0 AND (\
             volume_id IN (SELECT DISTINCT volume_id FROM volume_dek_wraps) \
             OR volume_id IN (SELECT DISTINCT volume_id FROM volume_keyrings) \
             OR volume_id IN (SELECT DISTINCT volume_id FROM volume_dek_request_receipts) \
             OR volume_id IN (SELECT DISTINCT volume_id FROM volume_revoked_kids WHERE had_wrap != 0) \
             OR key_epoch > 1 \
             OR (rekey_required != 0 AND ancestor_lineages_json = '[]')\
         )",
        vec![],
    );
    // Backfill authoritative `(active_wrap_lineage, active_wrap_epoch)` for volumes whose own
    // lineage has already been wrapped or carries own-lineage evidence (R5 H3: never reverting
    // to ancestor epochs after deletion).
    db.run(
        "UPDATE volume_encryption \
         SET active_wrap_lineage = origin_lineage_id, active_wrap_epoch = key_epoch \
         WHERE active_wrap_lineage IS NULL \
           AND mode = 'encrypted' \
           AND (\
               EXISTS(SELECT 1 FROM volume_dek_wraps w WHERE w.volume_id = volume_encryption.volume_id AND w.origin_lineage_id = volume_encryption.origin_lineage_id) \
               OR EXISTS(SELECT 1 FROM volume_keyrings k WHERE k.volume_id = volume_encryption.volume_id AND k.origin_lineage_id = volume_encryption.origin_lineage_id) \
               OR EXISTS(SELECT 1 FROM volume_dek_request_receipts r WHERE r.volume_id = volume_encryption.volume_id AND r.origin_lineage_id = volume_encryption.origin_lineage_id) \
               OR EXISTS(SELECT 1 FROM node_encryption ne WHERE ne.origin_lineage_id = volume_encryption.origin_lineage_id \
                   AND (ne.digest IN (SELECT root FROM volumes WHERE volume = volume_encryption.volume_id) \
                     OR ne.digest IN (SELECT digest FROM volume_nodes WHERE volume = volume_encryption.volume_id) \
                     OR ne.digest IN (SELECT root FROM snapshots WHERE volume = volume_encryption.volume_id))) \
               OR key_epoch > 1 \
               OR (wraps_initialized != 0 AND ancestor_lineages_json = '[]')\
           )",
        vec![],
    );
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('volume_dek_wraps') WHERE name='pending_rotation_handoff'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE volume_dek_wraps ADD COLUMN pending_rotation_handoff INTEGER NOT NULL DEFAULT 0",
            vec![],
        );
    }
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('receipts') WHERE name='rekey_required'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE receipts ADD COLUMN rekey_required INTEGER NOT NULL DEFAULT 0",
            vec![],
        );
    }
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('packs') WHERE name='owner_volume'",
        vec![],
    )
    .is_none()
    {
        db.run("ALTER TABLE packs ADD COLUMN owner_volume TEXT", vec![]);
    }
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('pack_epochs') WHERE name='origin_lineage_id'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE pack_epochs ADD COLUMN origin_lineage_id TEXT",
            vec![],
        );
    }
    // H4: Backfill `(active_wrap_lineage, active_wrap_epoch)` for upgraded `affdd96` epoch-1
    // inherited encrypted volume forks (run after `pack_epochs.origin_lineage_id` exists) so
    // `active_wrap_lineage` is never left NULL on an initialized fork to promote superseded
    // historical ancestor holders after current wraps are removed or revoked.
    let unpinned_forks = strings(
        db,
        "SELECT volume_id v FROM volume_encryption \
         WHERE active_wrap_lineage IS NULL \
           AND mode = 'encrypted' \
           AND ancestor_lineages_json != '[]'",
        vec![],
    );
    for vid in unpinned_forks {
        let v = VolumeId(vid);
        let Ok(Some(meta)) = load_encryption_meta(db, &v) else {
            continue;
        };
        match infer_inherited_active_wrap_epoch(db, &v, &meta) {
            InheritedWrapInference::Pinned(lin, ep) => {
                mark_volume_wraps_initialized(db, &v);
                set_active_wrap_epoch(db, &v, &lin, ep);
            }
            InheritedWrapInference::Ambiguous => {
                // Fail closed: pin to the fork's own un-wrapped `(origin_lineage_id, key_epoch)`
                // so `resolve_active_wrap_epoch` returns `None` and requires explicit recovery.
                mark_volume_wraps_initialized(db, &v);
                set_active_wrap_epoch(
                    db,
                    &v,
                    &lineage_id_to_hex(&meta.origin_lineage_id),
                    meta.key_epoch,
                );
            }
            InheritedWrapInference::None => {}
        }
    }
    db.run(VOLUME_STAGED_ROTATION_HANDOFFS_TABLE, vec![]);
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('volume_staged_rotation_handoffs') WHERE name='raw_tenant'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE volume_staged_rotation_handoffs ADD COLUMN raw_tenant TEXT NOT NULL DEFAULT ''",
            vec![],
        );
    }
    if number(
        db,
        "SELECT 1 n FROM pragma_table_info('volume_staged_rotation_handoffs') WHERE name='handoff_sha384_hex'",
        vec![],
    )
    .is_none()
    {
        db.run(
            "ALTER TABLE volume_staged_rotation_handoffs ADD COLUMN handoff_sha384_hex TEXT NOT NULL DEFAULT ''",
            vec![],
        );
    }
    backfill_pack_owner_volumes(db);
}

/// H7: Stamp legacy/unclassified `packs.owner_volume IS NULL` rows with the sticky shared
/// sentinel `''` (NEVER promoting single-survivor `NULL` packs to exclusive ownership, because a
/// previously shared pack whose other volume already expired could otherwise expose foreign
/// unreachable entries to the sole surviving volume).
fn backfill_pack_owner_volumes(db: &mut Db) {
    db.run(
        "UPDATE packs SET owner_volume = '' WHERE owner_volume IS NULL AND status != 'deleting'",
        vec![],
    );
}

/// Sentinel 64-bit `min_write_epoch` stored in SQLite when a volume at `key_epoch == u32::MAX`
/// is revoked (`u64::from(u32::MAX) + 1 = 4_294_967_296`), permanently write-fencing the
/// exhausted volume without returning `ENOSPC` during tenant-wide revocations.
const EPOCH_EXHAUSTED_MIN_WRITE: u64 = (u32::MAX as u64) + 1;

#[derive(Deserialize)]
struct EncryptionRow {
    mode: String,
    origin_lineage_id: String,
    key_epoch: u32,
    #[serde(deserialize_with = "db::exact_u64")]
    min_write_epoch: u64,
    rekey_required: u8,
    ancestor_lineages_json: String,
}

fn validate_encryption_meta_u64(meta: &VolumeEncryptionMeta, min_write_epoch_u64: u64) -> VResult<()> {
    if min_write_epoch_u64 <= u64::from(u32::MAX) {
        if u64::from(meta.min_write_epoch) != min_write_epoch_u64 {
            return Err(Errno::EINVAL);
        }
        if meta.mode == VolumeEncryptionMode::Encrypted
            && meta.rekey_required
            && min_write_epoch_u64 <= u64::from(meta.key_epoch)
        {
            return Err(Errno::EINVAL);
        }
        return meta.validate();
    }
    if min_write_epoch_u64 != EPOCH_EXHAUSTED_MIN_WRITE
        || meta.mode != VolumeEncryptionMode::Encrypted
        || meta.origin_lineage_id.is_zero()
        || meta.key_epoch != u32::MAX
        || meta.min_write_epoch != u32::MAX
        || !meta.rekey_required
        || meta.ancestor_lineages.len() > MAX_ANCESTOR_LINEAGES
    {
        return Err(Errno::EINVAL);
    }
    let mut seen = HashSet::with_capacity(meta.ancestor_lineages.len());
    for &anc in &meta.ancestor_lineages {
        if anc.is_zero() || anc == meta.origin_lineage_id || !seen.insert(anc) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

fn mode_to_str(mode: VolumeEncryptionMode) -> &'static str {
    match mode {
        VolumeEncryptionMode::Encrypted => "encrypted",
        VolumeEncryptionMode::PublicUnencrypted => "public_unencrypted",
    }
}

fn mode_from_str(s: &str) -> VResult<VolumeEncryptionMode> {
    match s {
        "encrypted" => Ok(VolumeEncryptionMode::Encrypted),
        "public_unencrypted" => Ok(VolumeEncryptionMode::PublicUnencrypted),
        _ => Err(Errno::EIO),
    }
}

fn load_encryption_meta_u64(db: &Db, v: &VolumeId) -> VResult<Option<(VolumeEncryptionMeta, u64)>> {
    let Some(row) = db
        .rows::<EncryptionRow>(
            "SELECT mode, origin_lineage_id, key_epoch, CAST(min_write_epoch AS TEXT) min_write_epoch, rekey_required, ancestor_lineages_json \
             FROM volume_encryption WHERE volume_id = ?",
            vec![text(&v.0)],
        )
        .pop()
    else {
        return Ok(None);
    };
    let mode = mode_from_str(&row.mode)?;
    let origin_lineage_id = lineage_id_from_hex(&row.origin_lineage_id).map_err(|_| Errno::EIO)?;
    let ancestor_hexes: Vec<String> = parse(&row.ancestor_lineages_json)?;
    if ancestor_hexes.len() > MAX_ANCESTOR_LINEAGES {
        return Err(Errno::EIO);
    }
    let mut ancestor_lineages = Vec::with_capacity(ancestor_hexes.len());
    for h in ancestor_hexes {
        ancestor_lineages.push(lineage_id_from_hex(&h).map_err(|_| Errno::EIO)?);
    }
    let wire_min_write = u32::try_from(row.min_write_epoch).unwrap_or(u32::MAX);
    let meta = VolumeEncryptionMeta {
        mode,
        origin_lineage_id,
        key_epoch: row.key_epoch,
        min_write_epoch: wire_min_write,
        rekey_required: row.rekey_required != 0,
        ancestor_lineages,
    };
    validate_encryption_meta_u64(&meta, row.min_write_epoch).map_err(|_| Errno::EIO)?;
    Ok(Some((meta, row.min_write_epoch)))
}

fn load_encryption_meta(db: &Db, v: &VolumeId) -> VResult<Option<VolumeEncryptionMeta>> {
    Ok(load_encryption_meta_u64(db, v)?.map(|(m, _)| m))
}

fn save_encryption_meta_u64(
    db: &mut Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
    min_write_epoch_u64: u64,
) -> VResult<()> {
    validate_encryption_meta_u64(meta, min_write_epoch_u64)?;
    let ancestor_hexes: Vec<String> = meta
        .ancestor_lineages
        .iter()
        .map(lineage_id_to_hex)
        .collect();
    db.run(
        "INSERT INTO volume_encryption(\
            volume_id, mode, origin_lineage_id, key_epoch, min_write_epoch, rekey_required, ancestor_lineages_json, wraps_initialized, active_wrap_lineage, active_wrap_epoch\
         ) VALUES(\
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, \
            COALESCE((SELECT wraps_initialized FROM volume_encryption WHERE volume_id = ?1), 0), \
            (SELECT active_wrap_lineage FROM volume_encryption WHERE volume_id = ?1), \
            (SELECT active_wrap_epoch FROM volume_encryption WHERE volume_id = ?1)\
         ) \
         ON CONFLICT(volume_id) DO UPDATE SET \
            mode = excluded.mode, \
            origin_lineage_id = excluded.origin_lineage_id, \
            key_epoch = excluded.key_epoch, \
            min_write_epoch = excluded.min_write_epoch, \
            rekey_required = excluded.rekey_required, \
            ancestor_lineages_json = excluded.ancestor_lineages_json",
        vec![
            text(&v.0),
            text(mode_to_str(meta.mode)),
            text(&lineage_id_to_hex(&meta.origin_lineage_id)),
            int(meta.key_epoch),
            int(min_write_epoch_u64),
            int(u8::from(meta.rekey_required)),
            text(&json(&ancestor_hexes)?),
        ],
    );
    Ok(())
}

fn save_encryption_meta(db: &mut Db, v: &VolumeId, meta: &VolumeEncryptionMeta) -> VResult<()> {
    save_encryption_meta_u64(db, v, meta, u64::from(meta.min_write_epoch))
}

fn ensure_volume_encryption_u64(db: &mut Db, v: &VolumeId) -> VResult<(VolumeEncryptionMeta, u64)> {
    if let Some(pair) = load_encryption_meta_u64(db, v)? {
        return Ok(pair);
    }
    let lineage = generate_lineage_id()?;
    let meta = VolumeEncryptionMeta::encrypted(lineage, KEY_EPOCH_INITIAL)?;
    let min_u64 = u64::from(meta.min_write_epoch);
    save_encryption_meta_u64(db, v, &meta, min_u64)?;
    Ok((meta, min_u64))
}

/// Default every private tenant/user volume strictly to `VolumeEncryptionMode::Encrypted`
/// (`key_epoch = 1`, `min_write_epoch = 1`, fresh CSPRNG `origin_lineage_id`) when no explicit
/// `volume_encryption` row has been initialized yet.
fn ensure_volume_encryption(db: &mut Db, v: &VolumeId) -> VResult<VolumeEncryptionMeta> {
    Ok(ensure_volume_encryption_u64(db, v)?.0)
}

fn head_with_encryption(db: &mut Db, v: &VolumeId) -> VResult<VolumeHead> {
    let mut h = head(db, v)?;
    if h.encryption.is_none() {
        h.encryption = Some(ensure_volume_encryption(db, v)?);
    }
    Ok(h)
}

/// Cheap O(1) `Op::Fork` / `ForkOnBusy` / catalog-fork lineage preservation & key isolation.
///
/// Security invariants:
/// 1. NEVER overwrites an already-initialized `Encrypted` destination row with `PublicUnencrypted`
///    (or uninitialized plaintext), returning `Errno::EACCES`.
/// 2. When `src` is `PublicUnencrypted`, requires `dst_allow_public_unencrypted` (`Errno::EACCES`)
///    so non-catalog private destinations cannot silently inherit plaintext mode.
/// 3. When `src` is `Encrypted`, mints a fresh CSPRNG `origin_lineage_id` for the child, preserves
///    `src.origin_lineage_id` (plus `src.ancestor_lineages`, up to `MAX_ANCESTOR_LINEAGES`) in
///    `child.ancestor_lineages`, copies non-revoked historical wraps + `sealed_keyring` +
///    `volume_revoked_kids` + pending rotation handoffs (so inherited reads work immediately),
///    AND sets `rekey_required = true`, `min_write_epoch = key_epoch + 1` so the first post-fork
///    write on the child MUST rotate to a fresh write DEK wrapped strictly to the child volume's
///    own authorized `members-keys` set (preventing parent-only recipients from decrypting child
///    post-fork writes).
fn copy_volume_encryption_for_fork(
    db: &mut Db,
    src: &VolumeId,
    dst: &VolumeId,
    dst_head: &mut VolumeHead,
    dst_allow_public_unencrypted: bool,
) -> VResult<()> {
    let src_meta = load_encryption_meta(db, src)?;
    if let Some(dst_meta) = load_encryption_meta(db, dst)?
        && dst_meta.mode.is_encrypted()
        && src_meta.as_ref().is_none_or(|sm| !sm.mode.is_encrypted())
    {
        return Err(Errno::EACCES);
    }
    let Some(meta) = src_meta else {
        return Ok(());
    };
    let child_meta = match meta.mode {
        VolumeEncryptionMode::PublicUnencrypted => {
            if !dst_allow_public_unencrypted {
                return Err(Errno::EACCES);
            }
            // Phase 3 R2 H6: Initialize every `PublicUnencrypted` forked child at `epoch >= 1`
            // so `Op::AttachRw` immediately enforces `EROFS` across all fork paths.
            if dst_head.epoch < 1 {
                dst_head.epoch = 1;
            }
            meta.clone()
        }
        VolumeEncryptionMode::Encrypted => {
            let mut ancestor_lineages = Vec::with_capacity(meta.ancestor_lineages.len() + 1);
            ancestor_lineages.push(meta.origin_lineage_id);
            for &anc in &meta.ancestor_lineages {
                if !ancestor_lineages.contains(&anc) {
                    ancestor_lineages.push(anc);
                }
            }
            if ancestor_lineages.len() > MAX_ANCESTOR_LINEAGES {
                return Err(Errno::ENOSPC);
            }
            let mut child_lineage = generate_lineage_id()?;
            while child_lineage == meta.origin_lineage_id
                || ancestor_lineages.contains(&child_lineage)
            {
                child_lineage = generate_lineage_id()?;
            }
            VolumeEncryptionMeta {
                mode: VolumeEncryptionMode::Encrypted,
                origin_lineage_id: child_lineage,
                key_epoch: KEY_EPOCH_INITIAL,
                min_write_epoch: KEY_EPOCH_INITIAL + 1,
                rekey_required: true,
                ancestor_lineages,
            }
        }
    };
    let src_initialized = volume_ever_initialized_wraps(db, src);
    let src_active_epoch = if meta.mode.is_encrypted() {
        load_persisted_active_wrap_epoch(db, src)
            .or_else(|| resolve_active_wrap_epoch(db, src, &meta))
            .or_else(|| {
                src_initialized.then(|| (lineage_id_to_hex(&meta.origin_lineage_id), meta.key_epoch))
            })
    } else {
        None
    };
    save_encryption_meta(db, dst, &child_meta)?;
    if child_meta.mode.is_encrypted() {
        if src_initialized {
            mark_volume_wraps_initialized(db, dst);
        }
        if let Some((ref lin, ep)) = src_active_epoch {
            set_active_wrap_epoch(db, dst, lin, ep);
        }
        db.run(
            "INSERT OR REPLACE INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at, had_wrap) \
             SELECT ?1, recipient_kid_hex, revoked_at, had_wrap FROM volume_revoked_kids WHERE volume_id = ?2",
            vec![text(&dst.0), text(&src.0)],
        );
        db.run(
            "INSERT OR REPLACE INTO volume_pending_rotation_handoffs(volume_id, old_recipient_kid_hex, replacement_recipient_kid_hex, flagged_at) \
             SELECT ?1, h.old_recipient_kid_hex, h.replacement_recipient_kid_hex, h.flagged_at \
             FROM volume_pending_rotation_handoffs h \
             WHERE h.volume_id = ?2 \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = h.old_recipient_kid_hex)",
            vec![text(&dst.0), text(&src.0)],
        );
        db.run(
            "INSERT OR REPLACE INTO volume_dek_wraps(volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff) \
             SELECT ?1, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff \
             FROM volume_dek_wraps w \
             WHERE w.volume_id = ?2 \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex)",
            vec![text(&dst.0), text(&src.0)],
        );
        db.run(
            "INSERT OR REPLACE INTO volume_keyrings(volume_id, origin_lineage_id, key_epoch, sealed_keyring) \
             SELECT ?1, origin_lineage_id, key_epoch, sealed_keyring FROM volume_keyrings WHERE volume_id = ?2",
            vec![text(&dst.0), text(&src.0)],
        );
    }
    dst_head.encryption = Some(child_meta);
    if dst_head.root != CasDigest::ZERO
        && number(
            db,
            "SELECT 1 n FROM packs WHERE owner_volume = ? OR owner_volume IS NULL LIMIT 1",
            vec![text(&src.0)],
        )
        .is_some()
        && let Ok(marks) = mark(db, vec![hex(&dst_head.root)])
    {
        for pid in marks.packs {
            db.run(
                "UPDATE packs SET owner_volume = '' WHERE pack_id = ? AND (owner_volume IS NULL OR owner_volume != '')",
                vec![text(&pid)],
            );
        }
    }
    Ok(())
}

fn is_kid_revoked(db: &Db, v: &VolumeId, recipient_kid_hex: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_revoked_kids WHERE volume_id = ? AND recipient_kid_hex = ?",
        vec![text(&v.0), text(recipient_kid_hex)],
    )
    .is_some()
}

fn is_kid_pending_rotation(db: &Db, v: &VolumeId, recipient_kid_hex: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
        vec![text(&v.0), text(recipient_kid_hex)],
    )
    .is_some()
}

fn is_authorized_pending_rotation_handoff(
    db: &Db,
    g: &Grant,
    v: &VolumeId,
    recipient_kid_hex: &str,
) -> bool {
    #[derive(Deserialize)]
    struct HandoffRow {
        replacement_recipient_kid_hex: Option<String>,
    }
    let Some(row) = db
        .rows::<HandoffRow>(
            "SELECT replacement_recipient_kid_hex FROM volume_pending_rotation_handoffs \
             WHERE volume_id = ? AND old_recipient_kid_hex = ?",
            vec![text(&v.0), text(recipient_kid_hex)],
        )
        .pop()
    else {
        return false;
    };
    if let Some(repl) = row.replacement_recipient_kid_hex.as_deref()
        && g.has_caller_kem_kid(repl)
    {
        return true;
    }
    !g.tenant.starts_with("org-") && (g.can_read || g.can_write)
}

fn record_revoked_kid(db: &mut Db, v: &VolumeId, kid: &str, ts: u64, had_wrap: bool) {
    db.run(
        "INSERT INTO volume_revoked_kids(volume_id, recipient_kid_hex, revoked_at, had_wrap) \
         VALUES(?1, ?2, ?3, ?4) \
         ON CONFLICT(volume_id, recipient_kid_hex) DO UPDATE SET \
             revoked_at = excluded.revoked_at, \
             had_wrap = MAX(volume_revoked_kids.had_wrap, excluded.had_wrap)",
        vec![text(&v.0), text(kid), int(ts), int(u8::from(had_wrap))],
    );
}

fn kid_has_wrap_or_handoff(db: &Db, v: &VolumeId, kid: &str) -> bool {
    number(
        db,
        "SELECT 1 n WHERE \
         EXISTS(SELECT 1 FROM volume_dek_wraps WHERE volume_id = ?1 AND recipient_kid_hex = ?2) \
         OR EXISTS(SELECT 1 FROM volume_pending_rotation_handoffs WHERE volume_id = ?1 AND (old_recipient_kid_hex = ?2 OR replacement_recipient_kid_hex = ?2)) \
         OR EXISTS(SELECT 1 FROM volume_staged_rotation_handoffs WHERE volume_id = ?1 AND old_recipient_kid_hex = ?2)",
        vec![text(&v.0), text(kid)],
    )
    .is_some()
}

fn purge_pending_rotation_handoffs(db: &mut Db, v: &VolumeId) {
    let old_kids = strings(
        db,
        "SELECT old_recipient_kid_hex v FROM volume_pending_rotation_handoffs WHERE volume_id = ?",
        vec![text(&v.0)],
    );
    if old_kids.is_empty() {
        return;
    }
    let ts = auth::now();
    for kid in old_kids {
        db.run(
            "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&v.0), text(&kid)],
        );
        record_revoked_kid(db, v, &kid, ts, true);
    }
    db.run(
        "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ?",
        vec![text(&v.0)],
    );
}

fn list_revoked_kids(db: &Db, v: &VolumeId) -> Vec<String> {
    strings(
        db,
        "SELECT recipient_kid_hex v FROM volume_revoked_kids WHERE volume_id = ?1 \
         UNION SELECT old_recipient_kid_hex v FROM volume_pending_rotation_handoffs WHERE volume_id = ?1 \
         ORDER BY v",
        vec![text(&v.0)],
    )
}

fn load_persisted_active_wrap_epoch(db: &Db, v: &VolumeId) -> Option<(String, u32)> {
    #[derive(Deserialize)]
    struct Row {
        active_wrap_lineage: Option<String>,
        #[serde(default)]
        active_wrap_epoch: Option<String>,
    }
    let row = db
        .rows::<Row>(
            "SELECT active_wrap_lineage, CAST(active_wrap_epoch AS TEXT) AS active_wrap_epoch \
             FROM volume_encryption WHERE volume_id = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .pop()?;
    let lin = row.active_wrap_lineage.filter(|s| !s.is_empty())?;
    let ep = row
        .active_wrap_epoch
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&e| e >= KEY_EPOCH_INITIAL)?;
    Some((lin, ep))
}

fn set_active_wrap_epoch(db: &mut Db, v: &VolumeId, lineage_hex: &str, key_epoch: u32) {
    if lineage_hex.is_empty() || key_epoch < KEY_EPOCH_INITIAL {
        return;
    }
    db.run(
        "UPDATE volume_encryption SET active_wrap_lineage = ?1, active_wrap_epoch = ?2 WHERE volume_id = ?3",
        vec![text(lineage_hex), int(key_epoch), text(&v.0)],
    );
}

fn epoch_has_any_wrap(db: &Db, v: &VolumeId, lineage_hex: &str, key_epoch: u32) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 LIMIT 1",
        vec![text(&v.0), text(lineage_hex), int(key_epoch)],
    )
    .is_some()
}

enum InheritedWrapInference {
    /// Authoritatively determined `(origin_lineage_id_hex, key_epoch)` for an inherited fork.
    /// May have zero surviving wraps when keyrings/receipts/nodes/packs witness a higher epoch
    /// whose wraps were deleted pre-upgrade.
    Pinned(String, u32),
    /// Initialized legacy fork whose active inherited epoch cannot be proven unambiguously (e.g.,
    /// pre-upgrade revocation without a confirming ancestor `key_epoch <= wrap_epoch`); callers
    /// must fail closed and require explicit recovery rather than promoting a historical holder.
    Ambiguous,
    /// No inherited wrap or encryption metadata exists for any ancestor lineage.
    None,
}

/// Infer the authoritative inherited `(origin_lineage_id_hex, key_epoch)` for a legacy unpinned
/// (`active_wrap_lineage IS NULL`) epoch-1 encrypted fork (H4).
///
/// Inspects `meta.ancestor_lineages` from closest immediate parent to oldest root ancestor across
/// wraps, keyrings, approved-wrap receipts, referenced `node_encryption`, and referenced
/// `pack_epochs`, stopping at the closest ancestor with any evidence.
fn infer_inherited_active_wrap_epoch(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
) -> InheritedWrapInference {
    // R5 H3 & M1: Inspect the child's OWN lineage evidence and wrap-bearing revocation tombstones
    // (`had_wrap != 0`) BEFORE considering any ancestor lineage. On pre-pin `dev` forks, a child
    // could have seeded its own epoch-1 wrap via `fork_initial_seed` without a sealed keyring and
    // later revoked its sole own-lineage holder while leaving an inherited parent wrap behind;
    // failing closed to `Ambiguous` guarantees historical parent holders are never promoted.
    let has_revoked = number(
        db,
        "SELECT 1 n FROM volume_revoked_kids WHERE volume_id = ? AND had_wrap != 0 LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some();
    if has_revoked {
        return InheritedWrapInference::Ambiguous;
    }
    let own_hex = lineage_id_to_hex(&meta.origin_lineage_id);
    let has_own_evidence = number(
        db,
        "SELECT 1 n WHERE \
         EXISTS(SELECT 1 FROM volume_dek_wraps WHERE volume_id = ?1 AND origin_lineage_id = ?2) \
         OR EXISTS(SELECT 1 FROM volume_keyrings WHERE volume_id = ?1 AND origin_lineage_id = ?2) \
         OR EXISTS(SELECT 1 FROM volume_dek_request_receipts WHERE volume_id = ?1 AND origin_lineage_id = ?2) \
         OR EXISTS(SELECT 1 FROM node_encryption ne WHERE ne.origin_lineage_id = ?2 \
             AND (ne.digest IN (SELECT root FROM volumes WHERE volume = ?1) \
               OR ne.digest IN (SELECT digest FROM volume_nodes WHERE volume = ?1) \
               OR ne.digest IN (SELECT root FROM snapshots WHERE volume = ?1))) \
         OR EXISTS(SELECT 1 FROM pack_epochs pe \
             JOIN blocks b ON b.pack_id = pe.pack_id \
             JOIN volume_blocks vb ON vb.digest = b.digest \
             WHERE vb.volume = ?1 AND pe.origin_lineage_id = ?2)",
        vec![text(&v.0), text(&own_hex)],
    )
    .is_some();
    if has_own_evidence {
        return InheritedWrapInference::Ambiguous;
    }
    for (idx, anc) in meta.ancestor_lineages.iter().enumerate() {
        let anc_hex = lineage_id_to_hex(anc);
        let wrap_best = number(
            db,
            "SELECT key_epoch n FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 \
             ORDER BY key_epoch DESC LIMIT 1",
            vec![text(&v.0), text(&anc_hex)],
        )
        .unwrap_or(0);
        let mut non_wrap_best: u64 = 0;
        for sql in [
            "SELECT key_epoch n FROM volume_keyrings \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 \
             ORDER BY key_epoch DESC LIMIT 1",
            "SELECT key_epoch n FROM volume_dek_request_receipts \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 \
             ORDER BY key_epoch DESC LIMIT 1",
            "SELECT ne.key_epoch n FROM node_encryption ne \
             WHERE ne.origin_lineage_id = ?2 \
               AND (ne.digest IN (SELECT root FROM volumes WHERE volume = ?1) \
                 OR ne.digest IN (SELECT digest FROM volume_nodes WHERE volume = ?1) \
                 OR ne.digest IN (SELECT root FROM snapshots WHERE volume = ?1)) \
             ORDER BY ne.key_epoch DESC LIMIT 1",
            "SELECT pe.key_epoch n FROM pack_epochs pe \
             JOIN blocks b ON b.pack_id = pe.pack_id \
             JOIN volume_blocks vb ON vb.digest = b.digest \
             WHERE vb.volume = ?1 AND pe.origin_lineage_id = ?2 \
             ORDER BY pe.key_epoch DESC LIMIT 1",
        ] {
            if let Some(ep) = number(db, sql, vec![text(&v.0), text(&anc_hex)]) {
                non_wrap_best = non_wrap_best.max(ep);
            }
        }
        let best = wrap_best.max(non_wrap_best);
        if best == 0 {
            continue;
        }
        let Ok(best_u32) = u32::try_from(best) else {
            return InheritedWrapInference::Ambiguous;
        };
        // R4 H3: Never skip past an intermediate ancestor that exhibits evidence of its own
        // epoch-1 wrap (`fork_initial_seed`), revocation tombstone, pin to a different lineage,
        // unpinned `wraps_initialized`, receipt, or own-lineage encrypted data — even when
        // `has_revoked == false` on `v` or when `non_wrap_best > wrap_best`.
        for skipped in &meta.ancestor_lineages[..idx] {
            let skipped_hex = lineage_id_to_hex(skipped);
            let skipped_dirty = number(
                db,
                "SELECT 1 n WHERE \
                 EXISTS(SELECT 1 FROM volume_dek_wraps WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM volume_keyrings WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM volume_dek_request_receipts WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM node_encryption WHERE origin_lineage_id = ?1) \
                 OR EXISTS(SELECT 1 FROM pack_epochs WHERE origin_lineage_id = ?1) \
                 OR EXISTS(\
                     SELECT 1 FROM volume_encryption ve \
                      WHERE ve.origin_lineage_id = ?1 \
                        AND (ve.key_epoch != ?2 \
                             OR (ve.active_wrap_lineage IS NOT NULL AND ve.active_wrap_lineage != ?3) \
                             OR EXISTS(SELECT 1 FROM volume_revoked_kids rk WHERE rk.volume_id = ve.volume_id AND rk.had_wrap != 0) \
                             OR (ve.wraps_initialized != 0 \
                                 AND (ve.active_wrap_lineage IS NULL \
                                      OR ve.active_wrap_lineage != ?3 \
                                      OR NOT EXISTS(SELECT 1 FROM volume_dek_wraps w WHERE w.volume_id = ve.volume_id AND w.origin_lineage_id = ?3))))\
                 )",
                vec![text(&skipped_hex), int(KEY_EPOCH_INITIAL), text(&anc_hex)],
            )
            .is_some();
            if skipped_dirty {
                return InheritedWrapInference::Ambiguous;
            }
        }
        return InheritedWrapInference::Pinned(anc_hex, best_u32);
    }
    if volume_ever_initialized_wraps(db, v) {
        InheritedWrapInference::Ambiguous
    } else {
        InheritedWrapInference::None
    }
}

/// Resolve the single authoritative `(origin_lineage_id_hex, key_epoch)` carrying active wraps
/// for `v` (H9):
/// - Once an effective `(active_wrap_lineage, active_wrap_epoch)` has been recorded (at wrap
///   installation, rotation, fork, or pre-revocation), NEVER fall back to an earlier epoch or
///   ancestor lineage when its wraps are deleted/revoked — return `None` instead!
/// - When unpinned (pre-migration inherited fork), infer the effective ancestor epoch across all
///   authoritative per-volume metadata (H4) and fail closed (`None`) if that epoch has no
///   surviving wraps or is ambiguous after pre-upgrade revocation.
fn resolve_active_wrap_epoch(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
) -> Option<(String, u32)> {
    let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
    if let Some((pinned_lin, pinned_ep)) = load_persisted_active_wrap_epoch(db, v) {
        let (eff_lin, eff_ep) = if pinned_lin == cur_lineage_hex && meta.key_epoch > pinned_ep {
            (cur_lineage_hex, meta.key_epoch)
        } else {
            (pinned_lin, pinned_ep)
        };
        return epoch_has_any_wrap(db, v, &eff_lin, eff_ep).then_some((eff_lin, eff_ep));
    }
    let current_lineage_ever_wrapped = own_lineage_wrap_count(db, v, &meta.origin_lineage_id) > 0
        || meta.key_epoch > KEY_EPOCH_INITIAL
        || number(
            db,
            "SELECT 1 n FROM volume_keyrings WHERE volume_id = ?1 AND origin_lineage_id = ?2 LIMIT 1",
            vec![text(&v.0), text(&cur_lineage_hex)],
        )
        .is_some()
        || (meta.ancestor_lineages.is_empty() && volume_ever_initialized_wraps(db, v));
    if current_lineage_ever_wrapped {
        return epoch_has_any_wrap(db, v, &cur_lineage_hex, meta.key_epoch)
            .then_some((cur_lineage_hex, meta.key_epoch));
    }
    match infer_inherited_active_wrap_epoch(db, v, meta) {
        InheritedWrapInference::Pinned(anc_hex, anc_ep) => {
            epoch_has_any_wrap(db, v, &anc_hex, anc_ep).then_some((anc_hex, anc_ep))
        }
        InheritedWrapInference::Ambiguous | InheritedWrapInference::None => None,
    }
}

fn mark_volume_wraps_initialized(db: &mut Db, v: &VolumeId) {
    db.run(
        "UPDATE volume_encryption SET wraps_initialized = 1 WHERE volume_id = ?",
        vec![text(&v.0)],
    );
}

/// True once `v` has ever been initialized with a DEK wrap (even if every holder was later
/// revoked and `volume_dek_wraps` is now empty).
fn volume_ever_initialized_wraps(db: &Db, v: &VolumeId) -> bool {
    if wrap_count(db, v) > 0 {
        return true;
    }
    if number(
        db,
        "SELECT 1 n FROM volume_encryption \
         WHERE volume_id = ?1 \
           AND (wraps_initialized != 0 \
                OR key_epoch > ?2 \
                OR (rekey_required != 0 AND ancestor_lineages_json = '[]')) \
         LIMIT 1",
        vec![text(&v.0), int(KEY_EPOCH_INITIAL)],
    )
    .is_some()
    {
        return true;
    }
    if number(
        db,
        "SELECT 1 n FROM volume_keyrings WHERE volume_id = ? LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some()
    {
        return true;
    }
    if number(
        db,
        "SELECT 1 n FROM volume_revoked_kids WHERE volume_id = ? AND had_wrap != 0 LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some()
    {
        return true;
    }
    number(
        db,
        "SELECT 1 n FROM volume_dek_request_receipts WHERE volume_id = ? LIMIT 1",
        vec![text(&v.0)],
    )
    .is_some()
}

/// Verify that at least one non-revoked outgoing key in `revoked_kids` actually holds a current
/// wrap (active or `pending_rotation_handoff = 1`) at the authoritative epoch for `v`, or is a
/// registered non-revoked pending rotation replacement key (for chained identity rotations).
fn outgoing_kid_holds_current_wrap(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
    holders: &ActiveWrapHoldersReply,
    revoked_kids: &[String],
) -> bool {
    let live_outgoing: Vec<&str> = revoked_kids
        .iter()
        .map(String::as_str)
        .filter(|kid| !is_kid_revoked(db, v, kid))
        .collect();
    if live_outgoing.is_empty() {
        return false;
    }
    if live_outgoing
        .iter()
        .any(|kid| holders.pending_replacement_kids.iter().any(|r| r == kid))
    {
        return true;
    }
    let Some((target_lin, target_ep)) = resolve_active_wrap_epoch(db, v, meta) else {
        return false;
    };
    live_outgoing.iter().any(|kid| {
        number(
            db,
            "SELECT 1 n FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 \
               AND recipient_kid_hex = ?4 LIMIT 1",
            vec![text(&v.0), text(&target_lin), int(target_ep), text(kid)],
        )
        .is_some()
    })
}

/// Query active non-revoked wrap holders, pending rotation handoff replacement kids, total wrap
/// count, initialization state, revoked kids, and current encryption epoch metadata for `v`.
pub(crate) fn active_wrap_holders_db(
    db: &Db,
    v: &VolumeId,
    caller_kem_kid: Option<&str>,
) -> VResult<ActiveWrapHoldersReply> {
    let total_wraps = wrap_count(db, v);
    let initialized = volume_ever_initialized_wraps(db, v);
    let revoked_kids = list_revoked_kids(db, v);
    let meta_opt = load_encryption_meta_u64(db, v)?;
    let volume_exists = meta_opt.is_some()
        || number(
            db,
            "SELECT 1 n FROM volumes WHERE volume = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .is_some();
    let is_encrypted = meta_opt.as_ref().is_some_and(|(m, _)| m.mode.is_encrypted());
    let mut target_epoch: Option<(String, u32)> = None;
    let (rekey_required, origin_lineage_id_hex, key_epoch, active_kids, caller_active_wrap) =
        if let Some((meta, min_write_u64)) = meta_opt {
            if !meta.mode.is_encrypted() {
                (false, None, 0, Vec::new(), None)
            } else {
                let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
                target_epoch = resolve_active_wrap_epoch(db, v, &meta);
                let active = if let Some((ref t_lin, t_ep)) = target_epoch {
                    strings(
                        db,
                        "SELECT DISTINCT w.recipient_kid_hex v \
                         FROM volume_dek_wraps w \
                         WHERE w.volume_id = ?1 \
                           AND w.origin_lineage_id = ?2 \
                           AND w.key_epoch = ?3 \
                           AND w.pending_rotation_handoff = 0 \
                           AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex) \
                           AND NOT EXISTS(SELECT 1 FROM volume_pending_rotation_handoffs p WHERE p.volume_id = ?1 AND p.old_recipient_kid_hex = w.recipient_kid_hex) \
                         ORDER BY v",
                        vec![text(&v.0), text(t_lin), int(t_ep)],
                    )
                } else {
                    Vec::new()
                };
                let caller_wrap = if let Some(ck) = caller_kem_kid
                    && !is_kid_revoked(db, v, ck)
                    && !is_kid_pending_rotation(db, v, ck)
                {
                    string(
                        db,
                        "SELECT wrap_json v FROM volume_dek_wraps \
                         WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 \
                           AND recipient_kid_hex = ?4 AND pending_rotation_handoff = 0 \
                         LIMIT 1",
                        vec![
                            text(&v.0),
                            text(&cur_lineage_hex),
                            int(meta.key_epoch),
                            text(ck),
                        ],
                    )
                    .and_then(|raw| serde_json::from_str::<pqc_auth::DekWrapV2>(&raw).ok())
                } else {
                    None
                };
                let fenced = meta.rekey_required || min_write_u64 > u64::from(meta.key_epoch);
                (
                    fenced,
                    Some(cur_lineage_hex),
                    meta.key_epoch,
                    active,
                    caller_wrap,
                )
            }
        } else {
            (false, None, 0, Vec::new(), None)
        };
    let pending_replacement_kids = if let Some((ref t_lin, t_ep)) = target_epoch {
        strings(
            db,
            "SELECT DISTINCT p.replacement_recipient_kid_hex v \
             FROM volume_pending_rotation_handoffs p \
             WHERE p.volume_id = ?1 \
               AND p.replacement_recipient_kid_hex IS NOT NULL \
               AND EXISTS(SELECT 1 FROM volume_dek_wraps w WHERE w.volume_id = ?1 AND w.origin_lineage_id = ?2 AND w.key_epoch = ?3 AND w.recipient_kid_hex = p.old_recipient_kid_hex) \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = p.old_recipient_kid_hex) \
               AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r2 WHERE r2.volume_id = ?1 AND r2.recipient_kid_hex = p.replacement_recipient_kid_hex) \
               AND NOT EXISTS(SELECT 1 FROM volume_pending_rotation_handoffs p2 WHERE p2.volume_id = ?1 AND p2.old_recipient_kid_hex = p.replacement_recipient_kid_hex) \
             ORDER BY v",
            vec![text(&v.0), text(t_lin), int(t_ep)],
        )
    } else {
        Vec::new()
    };
    Ok(ActiveWrapHoldersReply {
        wrap_count: total_wraps,
        initialized,
        volume_exists,
        is_encrypted,
        active_kids,
        pending_replacement_kids,
        revoked_kids,
        rekey_required,
        origin_lineage_id_hex,
        key_epoch,
        caller_active_wrap,
    })
}

fn valid_receipt_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

#[derive(Deserialize)]
struct ReceiptRow {
    request_id: String,
    volume_id: String,
    #[serde(default, deserialize_with = "db::exact_u64")]
    volume_incarnation: u64,
    origin_lineage_id: String,
    key_epoch: u32,
    recipient_kid_hex: String,
    granter_kid_hex: String,
    dek_commit_b64: String,
    #[serde(default)]
    wrap_sha384_hex: String,
    status: String,
    #[serde(default, deserialize_with = "db::exact_u64")]
    attempt_seq: u64,
    #[serde(deserialize_with = "db::exact_u64")]
    installed_at: u64,
}

fn load_wrap_receipt(db: &Db, request_id: &str) -> Option<ReceiptRow> {
    db.rows::<ReceiptRow>(
        "SELECT request_id, volume_id, CAST(volume_incarnation AS TEXT) AS volume_incarnation, \
                origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, \
                dek_commit_b64, wrap_sha384_hex, status, \
                CAST(attempt_seq AS TEXT) AS attempt_seq, \
                CAST(installed_at AS TEXT) AS installed_at \
         FROM volume_dek_request_receipts WHERE request_id = ? LIMIT 1",
        vec![text(request_id)],
    )
    .pop()
}

/// Query `volume_dek_request_receipts` for `request_id` (H8). When `fence_if_absent` is `true`
/// and no `'installed'` receipt exists, atomically writes/advances a `'fenced'` tombstone with
/// `attempt_seq = MAX(attempt_seq, fence_attempt_seq.max(1))` so any delayed in-flight install
/// from an earlier timed-out attempt is permanently rejected with `409 approval_attempt_fenced`.
pub(crate) fn check_approved_wrap_receipt_db(
    db: &mut Db,
    v: &VolumeId,
    request_id: &str,
    recipient_kid_hex: Option<&str>,
    fence_if_absent: bool,
    fence_attempt_seq: u64,
) -> VResult<(CheckApprovedWrapReceiptReply, bool)> {
    validate_volume(v)?;
    if !valid_receipt_request_id(request_id) {
        return Err(Errno::EINVAL);
    }
    if let Some(rk) = recipient_kid_hex
        && !w::is_valid_key_id_hex(rk)
    {
        return Err(Errno::EINVAL);
    }
    db.run(VOLUME_DEK_REQUEST_RECEIPTS_TABLE, vec![]);
    if let Some(row) = load_wrap_receipt(db, request_id) {
        if row.volume_id != v.0 {
            return Err(Errno::EACCES);
        }
        if row.status == "installed" {
            if let Some(expected_rk) = recipient_kid_hex
                && row.recipient_kid_hex != expected_rk
            {
                return Err(Errno::EACCES);
            }
            return Ok((
                CheckApprovedWrapReceiptReply {
                    installed: true,
                    fenced: false,
                    fenced_attempt_seq: row.attempt_seq,
                    receipt: Some(ApprovedWrapReceipt {
                        request_id: row.request_id,
                        volume_id: row.volume_id,
                        volume_incarnation: row.volume_incarnation,
                        origin_lineage_id: row.origin_lineage_id,
                        key_epoch: row.key_epoch,
                        recipient_kid_hex: row.recipient_kid_hex,
                        granter_kid_hex: row.granter_kid_hex,
                        dek_commit_b64: row.dek_commit_b64,
                        wrap_sha384_hex: row.wrap_sha384_hex,
                        installed_at: row.installed_at,
                    }),
                },
                false,
            ));
        }
        let target_seq = row.attempt_seq.max(fence_attempt_seq.max(1));
        if fence_if_absent && target_seq > row.attempt_seq {
            let now = auth::now();
            db.run(
                "UPDATE volume_dek_request_receipts \
                 SET attempt_seq = ?1, installed_at = ?2 \
                 WHERE request_id = ?3 AND status = 'fenced'",
                vec![int(target_seq), int(now), text(request_id)],
            );
            return Ok((
                CheckApprovedWrapReceiptReply {
                    installed: false,
                    fenced: true,
                    fenced_attempt_seq: target_seq,
                    receipt: None,
                },
                true,
            ));
        }
        return Ok((
            CheckApprovedWrapReceiptReply {
                installed: false,
                fenced: true,
                fenced_attempt_seq: row.attempt_seq,
                receipt: None,
            },
            false,
        ));
    }
    if fence_if_absent {
        let now = auth::now();
        let vol_inc = number(
            db,
            "SELECT incarnation n FROM volumes WHERE volume = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .unwrap_or(0);
        let fence_seq = fence_attempt_seq.max(1);
        db.run(
            "INSERT INTO volume_dek_request_receipts(\
                request_id, volume_id, volume_incarnation, origin_lineage_id, key_epoch, \
                recipient_kid_hex, granter_kid_hex, dek_commit_b64, wrap_sha384_hex, \
                status, attempt_seq, installed_at\
             ) VALUES(?, ?, ?, '', 0, ?, '', '', '', 'fenced', ?, ?)",
            vec![
                text(request_id),
                text(&v.0),
                int(vol_inc),
                text(recipient_kid_hex.unwrap_or("")),
                int(fence_seq),
                int(now),
            ],
        );
        return Ok((
            CheckApprovedWrapReceiptReply {
                installed: false,
                fenced: true,
                fenced_attempt_seq: fence_seq,
                receipt: None,
            },
            true,
        ));
    }
    Ok((
        CheckApprovedWrapReceiptReply {
            installed: false,
            fenced: false,
            fenced_attempt_seq: 0,
            receipt: None,
        },
        false,
    ))
}

/// Verify and persist one approved `DekWrapV2` for an existing volume at its current
/// `(origin_lineage_id, key_epoch)`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn install_approved_wrap_db(
    db: &mut Db,
    v: &VolumeId,
    wrap: &pqc_auth::DekWrapV2,
    caller_keys: &[CallerPqcKey],
) -> std::result::Result<(), InstallWrapErr> {
    install_approved_wrap_with_receipt_db(db, v, wrap, caller_keys, None, 0)
}

/// Verify and persist one approved `DekWrapV2` and (when `request_id` is provided) atomically
/// record its durable receipt in `volume_dek_request_receipts`, enforcing monotonic `attempt_seq`
/// fencing against delayed earlier attempts that were already reverted (H8).
pub(crate) fn install_approved_wrap_with_receipt_db(
    db: &mut Db,
    v: &VolumeId,
    wrap: &pqc_auth::DekWrapV2,
    caller_keys: &[CallerPqcKey],
    request_id: Option<&str>,
    attempt_seq: u64,
) -> std::result::Result<(), InstallWrapErr> {
    if validate_volume(v).is_err() {
        return Err(InstallWrapErr::InvalidWrap("invalid_volume_id"));
    }
    if let Some(rid) = request_id
        && !valid_receipt_request_id(rid)
    {
        return Err(InstallWrapErr::InvalidWrap("invalid_request_id"));
    }
    if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION || wrap.key_epoch < KEY_EPOCH_INITIAL {
        return Err(InstallWrapErr::InvalidWrap("invalid_wrap_version_or_epoch"));
    }
    let Ok(lineage) = lineage_id_from_hex(&wrap.origin_lineage_id_hex) else {
        return Err(InstallWrapErr::InvalidWrap("invalid_lineage_id"));
    };
    if lineage.is_zero()
        || !w::is_valid_key_id_hex(&wrap.recipient_kid_hex)
        || !w::is_valid_key_id_hex(&wrap.granter_kid_hex)
    {
        return Err(InstallWrapErr::InvalidWrap("invalid_wrap_key_ids"));
    }
    let wrap_json = serde_json::to_string(wrap).map_err(|_| InstallWrapErr::Internal)?;
    let stored = w::StoredDekWrap {
        recipient_kid_hex: wrap.recipient_kid_hex.clone(),
        granter_kid_hex: wrap.granter_kid_hex.clone(),
        origin_lineage_id: lineage,
        key_epoch: wrap.key_epoch,
        wrap_json: wrap_json.clone(),
    };
    if stored.validate().is_err() {
        return Err(InstallWrapErr::InvalidWrap("invalid_wrap_framing"));
    }
    let Some(granter_key) = caller_keys
        .iter()
        .find(|k| k.dsa_kid_hex == wrap.granter_kid_hex)
    else {
        return Err(InstallWrapErr::Forbidden("granter_key_mismatch"));
    };
    let Ok(caller_vk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &granter_key.ml_dsa_87_pk_b64,
        "ml_dsa_87_pk_b64",
    ) else {
        return Err(InstallWrapErr::Forbidden("invalid_granter_key"));
    };
    if pqc_auth::volume_key_id_hex(&caller_vk) != wrap.granter_kid_hex {
        return Err(InstallWrapErr::Forbidden("granter_key_mismatch"));
    }
    if is_kid_revoked(db, v, &granter_key.kem_kid_hex)
        || is_kid_pending_rotation(db, v, &granter_key.kem_kid_hex)
    {
        return Err(InstallWrapErr::Forbidden("caller_key_revoked"));
    }
    pqc_auth::verify_volume_dek_wrap_v2_signature(wrap, &caller_vk)
        .map_err(|_| InstallWrapErr::Forbidden("invalid_wrap_signature"))?;

    if let Some(rid) = request_id {
        db.run(VOLUME_DEK_REQUEST_RECEIPTS_TABLE, vec![]);
        if let Some(prior) = load_wrap_receipt(db, rid) {
            if prior.status == "installed" {
                if prior.volume_id == v.0 && prior.recipient_kid_hex == wrap.recipient_kid_hex {
                    return Ok(());
                }
                return Err(InstallWrapErr::Conflict("request_id_conflict"));
            }
            if prior.volume_id != v.0 {
                return Err(InstallWrapErr::Conflict("request_id_conflict"));
            }
            if attempt_seq == 0 || attempt_seq <= prior.attempt_seq {
                return Err(InstallWrapErr::Conflict("approval_attempt_fenced"));
            }
        }
    }

    let Some((meta, min_write_u64)) =
        load_encryption_meta_u64(db, v).map_err(|_| InstallWrapErr::Internal)?
    else {
        return Err(InstallWrapErr::NotFound);
    };
    if !meta.mode.is_encrypted() {
        return Err(InstallWrapErr::NotEncrypted);
    }
    if meta.rekey_required || min_write_u64 > u64::from(meta.key_epoch) {
        return Err(InstallWrapErr::RekeyRequired);
    }
    let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
    if wrap.origin_lineage_id_hex != cur_lineage_hex || wrap.key_epoch != meta.key_epoch {
        return Err(InstallWrapErr::StaleEpochOrLineage);
    }
    if is_kid_revoked(db, v, &wrap.recipient_kid_hex)
        || is_kid_pending_rotation(db, v, &wrap.recipient_kid_hex)
    {
        return Err(InstallWrapErr::Forbidden("recipient_key_revoked"));
    }
    let mut caller_wrap_json: Option<String> = None;
    for ck in caller_keys {
        if is_kid_revoked(db, v, &ck.kem_kid_hex) || is_kid_pending_rotation(db, v, &ck.kem_kid_hex)
        {
            continue;
        }
        if let Some(raw) = string(
            db,
            "SELECT wrap_json v FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND origin_lineage_id = ?2 AND key_epoch = ?3 \
               AND recipient_kid_hex = ?4 AND pending_rotation_handoff = 0 \
             LIMIT 1",
            vec![
                text(&v.0),
                text(&cur_lineage_hex),
                int(meta.key_epoch),
                text(&ck.kem_kid_hex),
            ],
        ) {
            caller_wrap_json = Some(raw);
            break;
        }
    }
    let Some(caller_raw) = caller_wrap_json else {
        return Err(InstallWrapErr::Forbidden("caller_has_no_active_wrap"));
    };
    let caller_wrap: pqc_auth::DekWrapV2 =
        serde_json::from_str(&caller_raw).map_err(|_| InstallWrapErr::Internal)?;
    if !auth::ct_eq_secret(
        wrap.dek_commit_b64.as_bytes(),
        caller_wrap.dek_commit_b64.as_bytes(),
    ) {
        return Err(InstallWrapErr::InvalidWrap("dek_commit_mismatch"));
    }
    db.run(
        "INSERT OR REPLACE INTO volume_dek_wraps(\
            volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff\
         ) VALUES(?, ?, ?, ?, ?, ?, 0)",
        vec![
            text(&v.0),
            text(&cur_lineage_hex),
            int(meta.key_epoch),
            text(&wrap.recipient_kid_hex),
            text(&wrap.granter_kid_hex),
            text(&wrap_json),
        ],
    );
    if let Some(rid) = request_id {
        let vol_inc = number(
            db,
            "SELECT incarnation n FROM volumes WHERE volume = ? LIMIT 1",
            vec![text(&v.0)],
        )
        .unwrap_or(0);
        let wrap_digest = os_image::digest(wrap_json.as_bytes());
        db.run(
            "INSERT OR REPLACE INTO volume_dek_request_receipts(\
                request_id, volume_id, volume_incarnation, origin_lineage_id, key_epoch, \
                recipient_kid_hex, granter_kid_hex, dek_commit_b64, wrap_sha384_hex, \
                status, attempt_seq, installed_at\
             ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'installed', ?, ?)",
            vec![
                text(rid),
                text(&v.0),
                int(vol_inc),
                text(&cur_lineage_hex),
                int(meta.key_epoch),
                text(&wrap.recipient_kid_hex),
                text(&wrap.granter_kid_hex),
                text(&wrap.dek_commit_b64),
                text(&wrap_digest),
                int(attempt_seq),
                int(auth::now()),
            ],
        );
    }
    mark_volume_wraps_initialized(db, v);
    set_active_wrap_epoch(db, v, &cur_lineage_hex, meta.key_epoch);
    Ok(())
}

/// Authority-side helper querying `/internal/volume-active-wrap-holders` on the tenant's
/// `StorageVolume` DO.
pub(crate) async fn fetch_active_wrap_holders(
    env: &Env,
    tenant: &str,
    volume: &VolumeId,
    caller_kem_kid_hex: Option<&str>,
) -> VResult<ActiveWrapHoldersReply> {
    let cmd = ActiveWrapHoldersCmd {
        tenant: tenant.to_owned(),
        volume_id: volume.clone(),
        caller_kem_kid_hex: caller_kem_kid_hex.map(str::to_owned),
    };
    let body = serde_json::to_string(&cmd).map_err(|_| Errno::EINVAL)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/volume-active-wrap-holders", &init)
        .map_err(|_| Errno::EIO)?;
    let mut resp = env
        .durable_object("STORAGE")
        .and_then(|ns| ns.get_by_name(&format!("tenant:{tenant}")))
        .map_err(|_| Errno::EIO)?
        .fetch_with_request(req)
        .await
        .map_err(|_| Errno::EIO)?;
    if resp.status_code() == 403 {
        return Err(Errno::EACCES);
    }
    if resp.status_code() == 400 {
        return Err(Errno::EINVAL);
    }
    if resp.status_code() != 200 {
        return Err(Errno::EIO);
    }
    resp.json().await.map_err(|_| Errno::EIO)
}

/// Authority-side helper delivering `/internal/install-approved-wrap` to the tenant's
/// `StorageVolume` DO. Returns `Ok(())` or `Err((http_status, error_code))`.
pub(crate) async fn send_install_approved_wrap(
    env: &Env,
    tenant: &str,
    volume: &VolumeId,
    wrap: &pqc_auth::DekWrapV2,
    caller_keys: &[CallerPqcKey],
    request_id: &str,
    attempt_seq: u64,
) -> std::result::Result<(), (u16, String)> {
    let cmd = InstallApprovedWrapCmd {
        tenant: tenant.to_owned(),
        volume_id: volume.clone(),
        wrap: wrap.clone(),
        caller_keys: caller_keys.to_vec(),
        request_id: Some(request_id.to_owned()),
        attempt_seq,
    };
    let body = serde_json::to_string(&cmd).map_err(|_| (400, "invalid_request".to_owned()))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/install-approved-wrap", &init)
        .map_err(|_| (500, "internal_error".to_owned()))?;
    let mut resp = env
        .durable_object("STORAGE")
        .and_then(|ns| ns.get_by_name(&format!("tenant:{tenant}")))
        .map_err(|_| (500, "internal_error".to_owned()))?
        .fetch_with_request(req)
        .await
        .map_err(|_| (500, "internal_error".to_owned()))?;
    let status = resp.status_code();
    if status == 200 {
        return Ok(());
    }
    let code = resp
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|v| v.get("error").and_then(|s| s.as_str()).map(str::to_owned))
        .unwrap_or_else(|| "storage_error".to_owned());
    Err((status, code))
}

/// Authority-side helper querying (and optionally fencing) `/internal/check-approved-wrap-receipt`
/// on the tenant's `StorageVolume` DO during ambiguous DEK approval recovery (H8).
pub(crate) async fn fetch_approved_wrap_receipt(
    env: &Env,
    tenant: &str,
    volume: &VolumeId,
    request_id: &str,
    recipient_kid_hex: Option<&str>,
    fence_if_absent: bool,
    fence_attempt_seq: u64,
) -> VResult<CheckApprovedWrapReceiptReply> {
    let cmd = CheckApprovedWrapReceiptCmd {
        tenant: tenant.to_owned(),
        volume_id: volume.clone(),
        request_id: request_id.to_owned(),
        recipient_kid_hex: recipient_kid_hex.map(str::to_owned),
        fence_if_absent,
        fence_attempt_seq,
    };
    let body = serde_json::to_string(&cmd).map_err(|_| Errno::EINVAL)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(body.into()));
    let req = Request::new_with_init(
        "https://storage/internal/check-approved-wrap-receipt",
        &init,
    )
    .map_err(|_| Errno::EIO)?;
    let mut resp = env
        .durable_object("STORAGE")
        .and_then(|ns| ns.get_by_name(&format!("tenant:{tenant}")))
        .map_err(|_| Errno::EIO)?
        .fetch_with_request(req)
        .await
        .map_err(|_| Errno::EIO)?;
    if resp.status_code() == 403 {
        return Err(Errno::EACCES);
    }
    if resp.status_code() == 400 {
        return Err(Errno::EINVAL);
    }
    if resp.status_code() != 200 {
        return Err(Errno::EIO);
    }
    resp.json().await.map_err(|_| Errno::EIO)
}

fn wrap_count(db: &Db, v: &VolumeId) -> u64 {
    number(
        db,
        "SELECT COUNT(*) n FROM volume_dek_wraps WHERE volume_id = ?",
        vec![text(&v.0)],
    )
    .unwrap_or(0)
}

fn own_lineage_wrap_count(db: &Db, v: &VolumeId, lineage: &LineageId) -> u64 {
    number(
        db,
        "SELECT COUNT(*) n FROM volume_dek_wraps WHERE volume_id = ? AND origin_lineage_id = ?",
        vec![text(&v.0), text(&lineage_id_to_hex(lineage))],
    )
    .unwrap_or(0)
}

fn validate_revoke_member_keys_cmd(cmd: &RevokeMemberKeysCmd) -> VResult<()> {
    w::validate_revoked_recipient_kids(&cmd.revoked_recipient_kids)?;
    if let Some(ref v) = cmd.volume_id {
        validate_volume(v)?;
    }
    for v in &cmd.exclude_volume_ids {
        validate_volume(v)?;
    }
    if let Some(ref repl) = cmd.replacement_recipient_kid
        && !w::is_valid_key_id_hex(repl)
    {
        return Err(Errno::EINVAL);
    }
    if cmd.handoffs.len() > 256 {
        return Err(Errno::EINVAL);
    }
    if (!cmd.handoffs.is_empty()
        || !cmd.expected_staged_handoffs.is_empty()
        || !cmd.sole_writer_volume_ids.is_empty()
        || cmd.writer_policy.is_some()
        || cmd.defer_tenant_sweep)
        && cmd.reason != RevocationReason::IdentityRotation
    {
        return Err(Errno::EINVAL);
    }
    let mut seen_vols: HashSet<&str> =
        HashSet::with_capacity(cmd.handoffs.len() + cmd.expected_staged_handoffs.len());
    for h in &cmd.handoffs {
        validate_volume(&h.volume_id)?;
        if !seen_vols.insert(h.volume_id.0.as_str()) {
            return Err(Errno::EINVAL);
        }
    }
    for d in &cmd.expected_staged_handoffs {
        if !abi::auth_v2::valid_id(&d.volume_id)
            || !auth::is_valid_sha384_hex(&d.handoff_sha384_hex)
            || !seen_vols.insert(d.volume_id.as_str())
        {
            return Err(Errno::EINVAL);
        }
        if let Some(ref t) = d.tenant
            && !t.is_empty()
            && !abi::cluster_state::valid_tenant_name(t)
        {
            return Err(Errno::EINVAL);
        }
    }
    for vid in &cmd.sole_writer_volume_ids {
        if !abi::auth_v2::valid_id(vid) {
            return Err(Errno::EINVAL);
        }
    }
    if let Some(ref wp) = cmd.writer_policy {
        for kid in &wp.default_policy.writer_recipient_kids {
            if !w::is_valid_key_id_hex(kid) {
                return Err(Errno::EINVAL);
            }
        }
        for (vid, vp) in &wp.per_volume {
            if !abi::auth_v2::valid_id(vid) {
                return Err(Errno::EINVAL);
            }
            for kid in &vp.writer_recipient_kids {
                if !w::is_valid_key_id_hex(kid) {
                    return Err(Errno::EINVAL);
                }
            }
        }
    }
    Ok(())
}

/// Inspect all encrypted volumes in this tenant DO and return snapshots for those holding a
/// non-revoked DEK wrap targeting `recipient_kid_hex`.
fn list_rotation_volumes_db(
    db: &Db,
    recipient_kid_hex: &str,
) -> VResult<Vec<RotationVolumeDoInfo>> {
    if !w::is_valid_key_id_hex(recipient_kid_hex) {
        return Err(Errno::EINVAL);
    }
    #[derive(Deserialize)]
    struct WrapRow {
        recipient_kid_hex: String,
        granter_kid_hex: String,
        origin_lineage_id: String,
        key_epoch: u32,
        wrap_json: String,
    }
    #[derive(Deserialize)]
    struct ActiveWrapInfo {
        recipient_kid_hex: String,
        pending_rotation_handoff: u8,
    }
    let vol_ids = strings(
        db,
        "SELECT volume_id v FROM volume_encryption WHERE mode = 'encrypted' ORDER BY volume_id",
        vec![],
    );
    let mut out = Vec::new();
    for vid in vol_ids {
        let v = VolumeId(vid);
        if is_kid_revoked(db, &v, recipient_kid_hex) {
            continue;
        }
        let Some(meta) = load_encryption_meta(db, &v)? else {
            continue;
        };
        if !meta.mode.is_encrypted() {
            continue;
        }
        let cur_lineage_hex = lineage_id_to_hex(&meta.origin_lineage_id);
        let rows = db.rows::<WrapRow>(
            "SELECT recipient_kid_hex, granter_kid_hex, origin_lineage_id, key_epoch, wrap_json \
             FROM volume_dek_wraps \
             WHERE volume_id = ?1 AND recipient_kid_hex = ?2 \
             ORDER BY CASE WHEN origin_lineage_id = ?3 THEN 0 ELSE 1 END, key_epoch DESC",
            vec![text(&v.0), text(recipient_kid_hex), text(&cur_lineage_hex)],
        );
        if rows.is_empty() {
            continue;
        }
        let mut wraps = Vec::with_capacity(rows.len());
        for row in rows {
            wraps.push(w::StoredDekWrap {
                recipient_kid_hex: row.recipient_kid_hex,
                granter_kid_hex: row.granter_kid_hex,
                origin_lineage_id: lineage_id_from_hex(&row.origin_lineage_id)
                    .map_err(|_| Errno::EIO)?,
                key_epoch: row.key_epoch,
                wrap_json: row.wrap_json,
            });
        }
        let target_epoch = resolve_active_wrap_epoch(db, &v, &meta);
        let holders = active_wrap_holders_db(db, &v, None)?;
        let mut has_target_rev = false;
        let mut rem_target_active = 0usize;
        let mut other_set = std::collections::BTreeSet::new();
        if let Some((ref t_lin, t_ep)) = target_epoch {
            let target_wraps = db.rows::<ActiveWrapInfo>(
                "SELECT recipient_kid_hex, pending_rotation_handoff \
                 FROM volume_dek_wraps w \
                 WHERE w.volume_id = ?1 \
                   AND w.origin_lineage_id = ?2 \
                   AND w.key_epoch = ?3 \
                   AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex)",
                vec![text(&v.0), text(t_lin), int(t_ep)],
            );
            for wrow in &target_wraps {
                if wrow.recipient_kid_hex == recipient_kid_hex {
                    has_target_rev = true;
                } else if wrow.pending_rotation_handoff == 0
                    && !is_kid_pending_rotation(db, &v, &wrow.recipient_kid_hex)
                {
                    rem_target_active += 1;
                    other_set.insert(wrow.recipient_kid_hex.clone());
                }
            }
        }
        for repl in &holders.pending_replacement_kids {
            if repl != recipient_kid_hex {
                other_set.insert(repl.clone());
            }
        }
        let sole_owner = has_target_rev && rem_target_active == 0;
        let other_active_wrap_kids: Vec<String> = other_set.into_iter().collect();
        let load_keyring = |lineage: &LineageId, ep: KeyEpoch| -> VResult<Option<String>> {
            string(
                db,
                "SELECT sealed_keyring v FROM volume_keyrings \
                 WHERE volume_id = ? AND origin_lineage_id = ? AND key_epoch = ?",
                vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(ep)],
            )
            .map(|b64| {
                STANDARD
                    .decode(b64)
                    .map(|raw| URL_SAFE_NO_PAD.encode(raw))
                    .map_err(|_| Errno::EIO)
            })
            .transpose()
        };
        let mut sealed_keyring_b64 = load_keyring(&meta.origin_lineage_id, meta.key_epoch)?;
        if sealed_keyring_b64.is_none()
            && let Some(first) = wraps.first()
            && (first.origin_lineage_id != meta.origin_lineage_id
                || first.key_epoch != meta.key_epoch)
        {
            sealed_keyring_b64 = load_keyring(&first.origin_lineage_id, first.key_epoch)?;
        }
        // Fail closed on any head-read error OTHER than `ENOENT` — never treat I/O or corrupt head
        // rows as an empty volume during identity rotation inventory!
        let h_opt = match head(db, &v) {
            Ok(h) => Some(h),
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(e),
        };
        let head_epoch = h_opt.as_ref().map(|h| h.epoch).unwrap_or(0);
        let populated = h_opt.is_some_and(|h| h.root != CasDigest::ZERO);
        let revoked_kids = list_revoked_kids(db, &v);
        out.push(RotationVolumeDoInfo {
            volume_id: v.0,
            head_epoch,
            populated,
            sole_owner,
            meta,
            wraps,
            sealed_keyring_b64,
            revoked_kids,
            other_active_wrap_kids,
        });
    }
    Ok(out)
}

/// Return sorted volume IDs still holding an unresolved `volume_pending_rotation_handoffs` row for
/// `old_recipient_kid_hex`.
fn pending_rotation_handoff_volumes_db(
    db: &Db,
    old_recipient_kid_hex: &str,
) -> VResult<Vec<String>> {
    if !w::is_valid_key_id_hex(old_recipient_kid_hex) {
        return Err(Errno::EINVAL);
    }
    Ok(strings(
        db,
        "SELECT volume_id v FROM volume_pending_rotation_handoffs \
         WHERE old_recipient_kid_hex = ? ORDER BY volume_id",
        vec![text(old_recipient_kid_hex)],
    ))
}

/// Apply revocation to one encrypted volume. Returns `Ok((meta, changed))`.
///
/// For `RevocationReason::MemberRemoved`, matching wraps are ALWAYS deleted immediately and recorded
/// in `volume_revoked_kids`.
/// For `RevocationReason::IdentityRotation`, if deleting `revoked_recipient_kids` would leave a
/// populated encrypted volume with **zero** remaining active (`pending_rotation_handoff = 0`,
/// non-revoked) wraps at the current epoch (or across the entire volume), those wraps are retained
/// flagged `pending_rotation_handoff = 1` instead of dropped, while immediately setting
/// `rekey_required = true` and bumping `min_write_epoch = max(min_write_epoch, key_epoch + 1)` so
/// stale-epoch writes are blocked until `RotateKeyEpoch` durably stores replacement wrap(s) and
/// atomically purges the old key ID into `volume_revoked_kids`.
#[allow(clippy::too_many_arguments)]
fn apply_revoke_on_volume_with_reason(
    db: &mut Db,
    v: &VolumeId,
    revoked_recipient_kids: &[String],
    reason: RevocationReason,
    replacement_recipient_kid: Option<&str>,
    idempotent_skip: bool,
    writer_policy: Option<&VolumeWriterPolicy>,
    force_sole_writer: bool,
) -> VResult<(VolumeEncryptionMeta, bool)> {
    w::validate_revoked_recipient_kids(revoked_recipient_kids)?;
    let (mut meta, cur_min_write_u64) = ensure_volume_encryption_u64(db, v)?;
    if !meta.mode.is_encrypted() {
        return Err(Errno::EINVAL);
    }
    // Use 64-bit arithmetic so revoking a volume imported at `key_epoch == u32::MAX` records
    // `min_write_epoch = 4_294_967_296` (`EPOCH_EXHAUSTED_MIN_WRITE`), permanently write-fencing
    // the exhausted volume without ever failing tenant-wide revocation with `ENOSPC`.
    let next_epoch_u64 = u64::from(meta.key_epoch) + 1;
    let new_min_write_u64 = cur_min_write_u64.max(next_epoch_u64);
    let ts = auth::now();
    let rev_set: HashSet<&str> = revoked_recipient_kids.iter().map(String::as_str).collect();

    if reason == RevocationReason::MemberRemoved {
        if idempotent_skip {
            let all_done = revoked_recipient_kids.iter().all(|kid| {
                is_kid_revoked(db, v, kid)
                    && !is_kid_pending_rotation(db, v, kid)
                    && number(
                        db,
                        "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                        vec![text(&v.0), text(kid)],
                    )
                    .is_none()
                    && number(
                        db,
                        "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND replacement_recipient_kid_hex = ? LIMIT 1",
                        vec![text(&v.0), text(kid)],
                    )
                    .is_none()
            });
            if all_done {
                return Ok((meta, false));
            }
        }
        // Phase 2 (#133): only fence writes (`rekey_required = true`) when a revoked key actually
        // holds an active wrap (or pending rotation handoff wrap) on this volume. Removing an
        // unapproved org member still records the revocation tombstone without blocking writers.
        let had_active_wrap = revoked_recipient_kids.iter().any(|kid| {
            number(
                db,
                "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                vec![text(&v.0), text(kid)],
            )
            .is_some()
                || number(
                    db,
                    "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND (old_recipient_kid_hex = ? OR replacement_recipient_kid_hex = ?) LIMIT 1",
                    vec![text(&v.0), text(kid), text(kid)],
                )
                .is_some()
        });
        let any_new_revocation = revoked_recipient_kids
            .iter()
            .any(|kid| !is_kid_revoked(db, v, kid));
        if had_active_wrap || wrap_count(db, v) > 0 {
            if let Some((lin, ep)) = resolve_active_wrap_epoch(db, v, &meta) {
                set_active_wrap_epoch(db, v, &lin, ep);
            }
            mark_volume_wraps_initialized(db, v);
        }
        for kid in revoked_recipient_kids {
            let kid_had = kid_has_wrap_or_handoff(db, v, kid);
            record_revoked_kid(db, v, kid, ts, kid_had);
            db.run(
                "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "UPDATE volume_pending_rotation_handoffs SET replacement_recipient_kid_hex = NULL WHERE volume_id = ? AND replacement_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
        }
        if had_active_wrap {
            meta.rekey_required = true;
            meta.min_write_epoch = u32::try_from(new_min_write_u64).unwrap_or(u32::MAX);
            save_encryption_meta_u64(db, v, &meta, new_min_write_u64)?;
        }
        return Ok((meta, had_active_wrap || any_new_revocation));
    }

    // `RevocationReason::IdentityRotation`: update any chained pending handoff replacement pointer.
    let mut chained_updated = false;
    if let Some(repl) = replacement_recipient_kid {
        for old_kid in revoked_recipient_kids {
            if number(
                db,
                "SELECT 1 n FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND replacement_recipient_kid_hex = ? LIMIT 1",
                vec![text(&v.0), text(old_kid)],
            )
            .is_some()
            {
                db.run(
                    "UPDATE volume_pending_rotation_handoffs SET replacement_recipient_kid_hex = ? \
                     WHERE volume_id = ? AND replacement_recipient_kid_hex = ?",
                    vec![text(repl), text(&v.0), text(old_kid)],
                );
                chained_updated = true;
            }
        }
    }

    if idempotent_skip && !chained_updated {
        let all_done = revoked_recipient_kids.iter().all(|kid| {
            let revoked_clean = is_kid_revoked(db, v, kid)
                && !is_kid_pending_rotation(db, v, kid)
                && number(
                    db,
                    "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                    vec![text(&v.0), text(kid)],
                )
                .is_none();
            let pending_clean = meta.rekey_required
                && is_kid_pending_rotation(db, v, kid)
                && string(
                    db,
                    "SELECT replacement_recipient_kid_hex v FROM volume_pending_rotation_handoffs \
                     WHERE volume_id = ? AND old_recipient_kid_hex = ? AND replacement_recipient_kid_hex IS NOT NULL",
                    vec![text(&v.0), text(kid)],
                )
                .as_deref()
                    == replacement_recipient_kid;
            revoked_clean || pending_clean
        });
        if all_done {
            return Ok((meta, false));
        }
    }

    #[derive(Deserialize)]
    struct ActiveWrapInfo {
        origin_lineage_id: String,
        key_epoch: u32,
        recipient_kid_hex: String,
        pending_rotation_handoff: u8,
    }
    let all_wraps = db.rows::<ActiveWrapInfo>(
        "SELECT origin_lineage_id, key_epoch, recipient_kid_hex, pending_rotation_handoff \
         FROM volume_dek_wraps w \
         WHERE w.volume_id = ?1 \
           AND NOT EXISTS(SELECT 1 FROM volume_revoked_kids r WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex)",
        vec![text(&v.0)],
    );
    // H9: Pin and evaluate active holders/writers strictly against the single authoritative
    // `(origin_lineage_id, key_epoch)` (current lineage epoch, or inherited fork epoch before
    // first child rotation) — NEVER counting historical-epoch writers as active remaining writers!
    let active_epoch = resolve_active_wrap_epoch(db, v, &meta);
    if let Some((ref lin, ep)) = active_epoch {
        set_active_wrap_epoch(db, v, lin, ep);
    }
    let writer_set: Option<HashSet<&str>> = writer_policy
        .filter(|wp| wp.caller_can_write)
        .map(|wp| wp.writer_recipient_kids.iter().map(String::as_str).collect());
    let mut has_cur_rev = false;
    let mut rem_cur_active = 0usize;
    let mut rem_cur_active_writers = 0usize;
    let mut has_any_rev = false;
    let mut has_repl_cur = false;
    for wrow in &all_wraps {
        let in_rev = rev_set.contains(wrow.recipient_kid_hex.as_str());
        let is_cur = active_epoch
            .as_ref()
            .is_some_and(|(lin, ep)| wrow.origin_lineage_id == *lin && wrow.key_epoch == *ep);
        if in_rev {
            has_any_rev = true;
            if is_cur {
                has_cur_rev = true;
            }
        } else if wrow.pending_rotation_handoff == 0 && is_cur {
            rem_cur_active += 1;
            if replacement_recipient_kid == Some(wrow.recipient_kid_hex.as_str()) {
                has_repl_cur = true;
            }
            if writer_set
                .as_ref()
                .is_some_and(|ws| ws.contains(wrow.recipient_kid_hex.as_str()))
            {
                rem_cur_active_writers += 1;
            }
        }
    }
    let no_remaining_wraps = has_cur_rev && rem_cur_active == 0;
    // Handoff completeness: never delete the rotating sole current-epoch writer's old wrap just
    // because a read-only viewer or a historical-epoch writer holds a wrap — retain
    // `pending_rotation_handoff = 1` whenever zero remaining active current-epoch non-revoked
    // wraps belong to a principal with write permission.
    let no_remaining_writer_wraps = if force_sole_writer {
        has_cur_rev && !has_repl_cur
    } else if writer_set.is_some() {
        has_cur_rev && rem_cur_active_writers == 0
    } else {
        false
    };
    let would_strand = no_remaining_wraps || no_remaining_writer_wraps;

    let any_new_revocation = revoked_recipient_kids
        .iter()
        .any(|kid| !is_kid_revoked(db, v, kid));
    if has_any_rev || !all_wraps.is_empty() {
        mark_volume_wraps_initialized(db, v);
    }
    for kid in revoked_recipient_kids {
        let kid_has_wrap = all_wraps.iter().any(|wrow| wrow.recipient_kid_hex == *kid);
        if would_strand && kid_has_wrap {
            db.run(
                "UPDATE volume_dek_wraps SET pending_rotation_handoff = 1 \
                 WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "INSERT OR REPLACE INTO volume_pending_rotation_handoffs(volume_id, old_recipient_kid_hex, replacement_recipient_kid_hex, flagged_at) \
                 VALUES(?, ?, ?, ?)",
                vec![
                    text(&v.0),
                    text(kid),
                    replacement_recipient_kid.into(),
                    int(ts),
                ],
            );
        } else {
            let kid_had = kid_has_wrap || kid_has_wrap_or_handoff(db, v, kid);
            record_revoked_kid(db, v, kid, ts, kid_had);
            db.run(
                "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
            db.run(
                "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&v.0), text(kid)],
            );
        }
    }
    if has_any_rev || chained_updated {
        meta.rekey_required = true;
        meta.min_write_epoch = u32::try_from(new_min_write_u64).unwrap_or(u32::MAX);
        save_encryption_meta_u64(db, v, &meta, new_min_write_u64)?;
    }
    Ok((meta, has_any_rev || chained_updated || any_new_revocation))
}

fn apply_revoke_on_volume(
    db: &mut Db,
    v: &VolumeId,
    revoked_recipient_kids: &[String],
) -> VResult<VolumeEncryptionMeta> {
    apply_revoke_on_volume_with_reason(
        db,
        v,
        revoked_recipient_kids,
        RevocationReason::MemberRemoved,
        None,
        false,
        None,
        false,
    )
    .map(|(m, _)| m)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandoffApply {
    Applied,
    AlreadyDone,
    NotApplicable,
}

enum HandoffCheck {
    Ready(VolumeEncryptionMeta),
    AlreadyDone,
    NotApplicable,
}

fn validate_rotation_handoff_for_volume(
    db: &Db,
    handoff: &VolumeHandoffCmd,
    revoked_kids: &[String],
    replacement_kid: Option<&str>,
    granter_dsa_pks_b64: &[String],
    iam_allowed_kids: Option<&[String]>,
) -> VResult<HandoffCheck> {
    let v = &handoff.volume_id;
    validate_volume(v)?;
    let update = &handoff.update;
    let Some((meta, min_write_epoch_u64)) = load_encryption_meta_u64(db, v)? else {
        return Ok(HandoffCheck::NotApplicable);
    };
    if !meta.mode.is_encrypted() {
        return Ok(HandoffCheck::NotApplicable);
    }
    if meta.origin_lineage_id != update.origin_lineage_id {
        return Err(Errno::ESTALE);
    }
    let all_revoked = !revoked_kids.is_empty()
        && revoked_kids.iter().all(|k| {
            is_kid_revoked(db, v, k)
                && number(
                    db,
                    "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                    vec![text(&v.0), text(k)],
                )
                .is_none()
        });
    if all_revoked && meta.key_epoch >= update.new_key_epoch {
        return Ok(HandoffCheck::AlreadyDone);
    }
    let has_own_wraps = own_lineage_wrap_count(db, v, &meta.origin_lineage_id) > 0;
    let head_opt = match head(db, v) {
        Ok(h) => Some(h),
        Err(Errno::ENOENT) => None,
        Err(e) => return Err(e),
    };
    let head_epoch = head_opt.as_ref().map(|h| h.epoch).unwrap_or(0);
    let populated = head_opt.as_ref().is_some_and(|h| h.root != CasDigest::ZERO);
    let fork_seed = !has_own_wraps
        && head_epoch == 0
        && !meta.ancestor_lineages.is_empty()
        && meta.rekey_required
        && meta.key_epoch == KEY_EPOCH_INITIAL
        && min_write_epoch_u64 == u64::from(KEY_EPOCH_INITIAL) + 1
        && update.new_key_epoch == KEY_EPOCH_INITIAL;
    let Some(expected_next) = meta.key_epoch.checked_add(1) else {
        return Err(Errno::ESTALE);
    };
    if !fork_seed
        && (u64::from(update.new_key_epoch) < min_write_epoch_u64
            || update.new_key_epoch != expected_next)
    {
        return Err(Errno::ESTALE);
    }

    update.validate()?;
    if populated {
        validate_populated_handoff_keyring(&update.sealed_keyring)?;
    } else {
        validate_sealed_keyring_bytes(&update.sealed_keyring)?;
    }
    let mut allowed_vks = Vec::with_capacity(granter_dsa_pks_b64.len());
    for pk_b64 in granter_dsa_pks_b64 {
        if let Ok(pk) = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
            pk_b64,
            "handoff_granter_dsa_pk_b64",
        ) {
            allowed_vks.push((pqc_auth::volume_key_id_hex(&pk), pk));
        }
    }
    if allowed_vks.is_empty() {
        return Err(Errno::EACCES);
    }
    let rev_set: HashSet<&str> = revoked_kids.iter().map(String::as_str).collect();
    let expected_lineage_hex = lineage_id_to_hex(&update.origin_lineage_id);
    let mut expected_commit: Option<String> = None;
    let mut expected_granter_kid: Option<String> = None;
    let mut saw_replacement = replacement_kid.is_none();
    for stored in &update.wraps {
        if rev_set.contains(stored.recipient_kid_hex.as_str())
            || is_kid_revoked(db, v, &stored.recipient_kid_hex)
            || is_kid_pending_rotation(db, v, &stored.recipient_kid_hex)
        {
            return Err(Errno::EACCES);
        }
        if replacement_kid == Some(stored.recipient_kid_hex.as_str()) {
            saw_replacement = true;
        }
        let wrap: pqc_auth::DekWrapV2 =
            serde_json::from_str(&stored.wrap_json).map_err(|_| Errno::EINVAL)?;
        if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION
            || wrap.origin_lineage_id_hex != expected_lineage_hex
            || wrap.key_epoch != stored.key_epoch
            || wrap.recipient_kid_hex != stored.recipient_kid_hex
            || wrap.granter_kid_hex != stored.granter_kid_hex
        {
            return Err(Errno::EINVAL);
        }
        match &expected_granter_kid {
            None => expected_granter_kid = Some(wrap.granter_kid_hex.clone()),
            Some(gk) if gk != &wrap.granter_kid_hex => return Err(Errno::EINVAL),
            Some(_) => {}
        }
        let (_, vk) = allowed_vks
            .iter()
            .find(|(kid, _)| kid == &wrap.granter_kid_hex)
            .ok_or(Errno::EACCES)?;
        pqc_auth::verify_volume_dek_wrap_v2_signature(&wrap, vk).map_err(|_| Errno::EACCES)?;
        match &expected_commit {
            None => expected_commit = Some(wrap.dek_commit_b64.clone()),
            Some(commit) if commit != &wrap.dek_commit_b64 => return Err(Errno::EINVAL),
            Some(_) => {}
        }
    }
    if !saw_replacement {
        return Err(Errno::EINVAL);
    }
    // Phase 2 (#133) approved-only rotation invariant:
    // 1. At least one non-revoked outgoing `revoked_kid` MUST hold an active wrap (or pending
    //    rotation handoff wrap / chained replacement) at the authoritative epoch on this volume
    //    before a handoff may rotate the DEK or admit `replacement_kid`.
    // 2. Fail closed when `iam_allowed_kids` is absent (`None`) on any initialized volume.
    // 3. Every submitted recipient wrap must be either in `(existing_approved ∩ iam_allowed)` or
    //    the rotating user's own `replacement_kid` (in `iam_allowed` on `Apply`; at most 1 staged
    //    replacement kid on pre-rotation `Stage`).
    // 4. Strict-subset check: every holder in `(existing_approved ∩ iam_allowed)` MUST receive a
    //    wrap so approved co-holders are never silently dropped (`ESTALE`).
    let holders = active_wrap_holders_db(db, v, None)?;
    if !outgoing_kid_holds_current_wrap(db, v, &meta, &holders, revoked_kids) {
        return Err(Errno::EACCES);
    }
    let Some(iam_slice) = iam_allowed_kids else {
        return Err(Errno::EACCES);
    };
    let iam_set: HashSet<&str> = iam_slice.iter().map(String::as_str).collect();
    let existing_approved: HashSet<&str> = holders
        .active_kids
        .iter()
        .chain(holders.pending_replacement_kids.iter())
        .map(String::as_str)
        .filter(|kid| !rev_set.contains(kid))
        .collect();
    let mut submitted_recipients: HashSet<&str> = HashSet::with_capacity(update.wraps.len());
    let mut staged_new_count = 0usize;
    for stored in &update.wraps {
        let kid = stored.recipient_kid_hex.as_str();
        submitted_recipients.insert(kid);
        if existing_approved.contains(kid) {
            if !iam_set.contains(kid) {
                return Err(Errno::EACCES);
            }
            continue;
        }
        match replacement_kid {
            Some(repl) if repl == kid => {
                if !iam_set.contains(kid) {
                    return Err(Errno::EACCES);
                }
            }
            Some(_) => return Err(Errno::EACCES),
            None => {
                // During pre-rotation `Stage`, the rotating user's future replacement key is not
                // yet committed to `user_pqc_keys` (so it is absent from `iam_set`); allow at most
                // one such staged key and verify it matches `replacement_kid` (and `iam_set`) on
                // final `Apply`.
                staged_new_count += 1;
                if staged_new_count > 1 {
                    return Err(Errno::EACCES);
                }
            }
        }
    }
    for req_kid in &existing_approved {
        if iam_set.contains(req_kid) && !submitted_recipients.contains(req_kid) {
            return Err(Errno::ESTALE);
        }
    }
    Ok(HandoffCheck::Ready(meta))
}

/// Apply one pre-signed identity-rotation `KeyEpochUpdate` handoff targeting `replacement_kid`.
/// Returns `Ok(HandoffApply::Applied)` when the handoff mutated the volume, `AlreadyDone` if it
/// was already applied idempotently (no checkpoint bump needed), `NotApplicable` if the volume was
/// absent or unencrypted, and `Err(EINVAL | EACCES | ESTALE)` when the handoff fails permanent
/// validation (incompatible epoch/lineage, revoked co-recipient, bad signature, empty keyring on a
/// populated volume, or malformed wrap/keyring) so the caller records it in `skipped_handoffs` and
/// still applies the volume's non-stranding `IdentityRotation` revocation without deadlocking the
/// tenant outbox.
fn apply_rotation_handoff(
    db: &mut Db,
    handoff: &VolumeHandoffCmd,
    revoked_kids: &[String],
    replacement_kid: Option<&str>,
    granter_dsa_pks_b64: &[String],
    iam_allowed_kids: Option<&[String]>,
) -> VResult<HandoffApply> {
    let mut meta = match validate_rotation_handoff_for_volume(
        db,
        handoff,
        revoked_kids,
        replacement_kid,
        granter_dsa_pks_b64,
        iam_allowed_kids,
    )? {
        HandoffCheck::Ready(m) => m,
        HandoffCheck::AlreadyDone => return Ok(HandoffApply::AlreadyDone),
        HandoffCheck::NotApplicable => return Ok(HandoffApply::NotApplicable),
    };
    let v = &handoff.volume_id;
    let update = &handoff.update;
    save_key_epoch_update(db, v, update);
    let ts = auth::now();
    for kid in revoked_kids {
        db.run(
            "DELETE FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
            vec![text(&v.0), text(kid)],
        );
        record_revoked_kid(db, v, kid, ts, true);
        db.run(
            "DELETE FROM volume_pending_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
            vec![text(&v.0), text(kid)],
        );
        db.run(
            "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
            vec![text(&v.0), text(kid)],
        );
    }
    // B2: Only clear the rotating user's own `revoked_kids` (deleted above). Never call
    // `purge_pending_rotation_handoffs` here so other recipients' `pending_rotation_handoff = 1`
    // recovery wraps remain intact until they complete their own rotation recovery!
    meta.key_epoch = update.new_key_epoch;
    meta.min_write_epoch = update.new_key_epoch;
    meta.rekey_required = false;
    meta.validate()?;
    save_encryption_meta(db, v, &meta)?;
    Ok(HandoffApply::Applied)
}

fn validate_rotation_handoffs_cmd(cmd: &RotationHandoffsCmd) -> VResult<()> {
    if cmd.handoffs.len() > 256 {
        return Err(Errno::EINVAL);
    }
    if cmd.handoff_granter_dsa_pks_b64.is_empty() {
        return Err(Errno::EINVAL);
    }
    for kid in &cmd.old_recipient_kids {
        if !w::is_valid_key_id_hex(kid) {
            return Err(Errno::EINVAL);
        }
    }
    if let Some(ref repl) = cmd.replacement_recipient_kid
        && !w::is_valid_key_id_hex(repl)
    {
        return Err(Errno::EINVAL);
    }
    match cmd.mode {
        RotationHandoffsMode::Stage => {
            if cmd.old_recipient_kids.len() != 1 || cmd.replacement_recipient_kid.is_some() {
                return Err(Errno::EINVAL);
            }
        }
        RotationHandoffsMode::Apply => {
            if cmd.old_recipient_kids.is_empty() {
                return Err(Errno::EACCES);
            }
            if cmd.replacement_recipient_kid.is_none() {
                return Err(Errno::EINVAL);
            }
        }
    }
    let mut seen = HashSet::with_capacity(cmd.handoffs.len());
    for h in &cmd.handoffs {
        validate_volume(&h.volume_id)?;
        if let Some(ref rt) = h.raw_tenant
            && (rt.is_empty() || rt != &cmd.tenant)
        {
            return Err(Errno::EINVAL);
        }
        if !seen.insert(h.volume_id.0.as_str()) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

fn is_rotation_already_completed_for_volume(
    db: &Db,
    v: &VolumeId,
    old_kids: &[String],
    repl_kid: &str,
    expected_lineage: Option<&LineageId>,
    min_key_epoch: Option<u32>,
) -> VResult<bool> {
    if old_kids.is_empty() {
        return Ok(false);
    }
    let Some(meta) = load_encryption_meta(db, v)? else {
        return Ok(false);
    };
    if !meta.mode.is_encrypted() {
        return Ok(false);
    }
    if let Some(lin) = expected_lineage
        && &meta.origin_lineage_id != lin
    {
        return Ok(false);
    }
    if let Some(ep) = min_key_epoch
        && meta.key_epoch < ep
    {
        return Ok(false);
    }
    let any_old_revoked_clean = old_kids.iter().any(|k| {
        is_kid_revoked(db, v, k)
            && !is_kid_pending_rotation(db, v, k)
            && number(
                db,
                "SELECT 1 n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ? LIMIT 1",
                vec![text(&v.0), text(k)],
            )
            .is_none()
    });
    if !any_old_revoked_clean {
        return Ok(false);
    }
    let has_active_repl = number(
        db,
        "SELECT 1 n FROM volume_dek_wraps \
         WHERE volume_id = ? AND recipient_kid_hex = ? AND pending_rotation_handoff = 0 LIMIT 1",
        vec![text(&v.0), text(repl_kid)],
    )
    .is_some();
    Ok(has_active_repl)
}

#[allow(dead_code)]
fn apply_rotation_handoffs_cmd(
    db: &mut Db,
    cmd: &RotationHandoffsCmd,
) -> VResult<RotationHandoffsOutcome> {
    apply_rotation_handoffs_cmd_with_iam(db, cmd, None)
}

fn apply_rotation_handoffs_cmd_with_iam(
    db: &mut Db,
    cmd: &RotationHandoffsCmd,
    iam_by_vol: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> VResult<RotationHandoffsOutcome> {
    validate_rotation_handoffs_cmd(cmd)?;
    let mut outcome = RotationHandoffsOutcome::default();
    match cmd.mode {
        RotationHandoffsMode::Stage => {
            let old_kid = &cmd.old_recipient_kids[0];
            let granters_json = json(&cmd.handoff_granter_dsa_pks_b64)?;
            let ts = auth::now();
            for h in &cmd.handoffs {
                let vol_iam = iam_by_vol.and_then(|m| m.get(&h.volume_id.0).map(Vec::as_slice));
                match validate_rotation_handoff_for_volume(
                    db,
                    h,
                    &cmd.old_recipient_kids,
                    None,
                    &cmd.handoff_granter_dsa_pks_b64,
                    vol_iam,
                )? {
                    HandoffCheck::Ready(_) => {
                        let upd_json = json(&h.update)?;
                        let raw_tenant = h.raw_tenant.as_deref().unwrap_or("");
                        let digest_hex = auth::rotate_identity_handoff_item_sha384_hex(
                            &auth::RotateHandoffDigestItem {
                                tenant: h.raw_tenant.as_deref(),
                                volume_id: &h.volume_id.0,
                                update: &h.update,
                            },
                        )
                        .map_err(|_| Errno::EINVAL)?;
                        db.run(
                            "INSERT OR REPLACE INTO volume_staged_rotation_handoffs(\
                                volume_id, old_recipient_kid_hex, update_json, granter_dsa_pks_json, \
                                staged_at, raw_tenant, handoff_sha384_hex\
                             ) VALUES(?, ?, ?, ?, ?, ?, ?)",
                            vec![
                                text(&h.volume_id.0),
                                text(old_kid),
                                text(&upd_json),
                                text(&granters_json),
                                int(ts),
                                text(raw_tenant),
                                text(&digest_hex),
                            ],
                        );
                        outcome.staged += 1;
                        outcome.staged_items.push(auth::StagedHandoffDigest {
                            tenant: h.raw_tenant.clone(),
                            volume_id: h.volume_id.0.clone(),
                            handoff_sha384_hex: digest_hex,
                        });
                    }
                    HandoffCheck::AlreadyDone => outcome.already_done += 1,
                    HandoffCheck::NotApplicable => {}
                }
            }
        }
        RotationHandoffsMode::Apply => {
            let Some(repl_kid) = cmd.replacement_recipient_kid.as_deref() else {
                return Err(Errno::EINVAL);
            };
            for h in &cmd.handoffs {
                // B2: Require an active matching `volume_pending_rotation_handoffs` row so an
                // ordinary writer with no pending rotation can NEVER advance epochs without a
                // writer lease (still permitting idempotent replay of an already-applied handoff).
                let matching_old_kids: Vec<String> = cmd
                    .old_recipient_kids
                    .iter()
                    .filter(|old_kid| {
                        number(
                            db,
                            "SELECT 1 n FROM volume_pending_rotation_handoffs \
                             WHERE volume_id = ? AND old_recipient_kid_hex = ? \
                               AND replacement_recipient_kid_hex = ? LIMIT 1",
                            vec![text(&h.volume_id.0), text(old_kid), text(repl_kid)],
                        )
                        .is_some()
                    })
                    .cloned()
                    .collect();
                if matching_old_kids.is_empty() {
                    if is_rotation_already_completed_for_volume(
                        db,
                        &h.volume_id,
                        &cmd.old_recipient_kids,
                        repl_kid,
                        Some(&h.update.origin_lineage_id),
                        Some(h.update.new_key_epoch),
                    )? {
                        outcome.already_done += 1;
                        continue;
                    }
                    return Err(Errno::EACCES);
                }
                let vol_iam = iam_by_vol.and_then(|m| m.get(&h.volume_id.0).map(Vec::as_slice));
                match apply_rotation_handoff(
                    db,
                    h,
                    &matching_old_kids,
                    Some(repl_kid),
                    &cmd.handoff_granter_dsa_pks_b64,
                    vol_iam,
                ) {
                    Ok(HandoffApply::Applied) => outcome.applied += 1,
                    Ok(HandoffApply::AlreadyDone) => outcome.already_done += 1,
                    Ok(HandoffApply::NotApplicable) => {}
                    Err(e @ (Errno::EINVAL | Errno::EACCES | Errno::ESTALE | Errno::ENOSPC)) => {
                        outcome.skipped_handoffs.push(SkippedRotationHandoff {
                            volume_id: h.volume_id.0.clone(),
                            errno: format!("{e:?}"),
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok(outcome)
}

#[allow(dead_code)]
fn apply_revoke_member_keys_cmd(
    db: &mut Db,
    cmd: &RevokeMemberKeysCmd,
) -> VResult<RevokeMemberKeysOutcome> {
    apply_revoke_member_keys_cmd_with_iam(db, cmd, None)
}

fn apply_revoke_member_keys_cmd_with_iam(
    db: &mut Db,
    cmd: &RevokeMemberKeysCmd,
    iam_by_vol: Option<&std::collections::BTreeMap<String, Vec<String>>>,
) -> VResult<RevokeMemberKeysOutcome> {
    validate_revoke_member_keys_cmd(cmd)?;
    let excluded: HashSet<&str> = cmd
        .exclude_volume_ids
        .iter()
        .map(|v| v.0.as_str())
        .collect();
    let is_excluded = |vid: &str| {
        excluded.contains(vid) || (cmd.exclude_sysroot_prefix && vid.starts_with("sr_"))
    };
    let mut handled_vols: HashSet<String> = HashSet::new();
    let mut outcome = RevokeMemberKeysOutcome::default();
    if cmd.reason == RevocationReason::IdentityRotation {
        for h in &cmd.handoffs {
            if let Some(ref target) = cmd.volume_id
                && target != &h.volume_id
            {
                continue;
            }
            if is_excluded(h.volume_id.0.as_str()) {
                continue;
            }
            for old_kid in &cmd.revoked_recipient_kids {
                db.run(
                    "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                    vec![text(&h.volume_id.0), text(old_kid)],
                );
            }
            let vol_iam = iam_by_vol.and_then(|m| m.get(&h.volume_id.0).map(Vec::as_slice));
            match apply_rotation_handoff(
                db,
                h,
                &cmd.revoked_recipient_kids,
                cmd.replacement_recipient_kid.as_deref(),
                &cmd.handoff_granter_dsa_pks_b64,
                vol_iam,
            ) {
                Ok(HandoffApply::Applied) => {
                    handled_vols.insert(h.volume_id.0.clone());
                    outcome.revoked_volumes += 1;
                }
                Ok(HandoffApply::AlreadyDone) => {
                    handled_vols.insert(h.volume_id.0.clone());
                }
                Ok(HandoffApply::NotApplicable) => {}
                Err(e @ (Errno::EINVAL | Errno::EACCES | Errno::ESTALE | Errno::ENOSPC)) => {
                    // Permanent per-volume handoff rejection: skip applying this handoff, record
                    // it in `skipped_handoffs`, and fall through so this volume STILL receives
                    // `IdentityRotation` revocation (keeping `pending_rotation_handoff = 1` for
                    // sole-owner/sole-writer populated volumes) without aborting unrelated volumes
                    // or sticking the tenant revocation outbox.
                    outcome.skipped_handoffs.push(SkippedRotationHandoff {
                        volume_id: h.volume_id.0.clone(),
                        errno: format!("{e:?}"),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        // Apply ONLY pre-staged rotation handoffs explicitly authorized in
        // `cmd.expected_staged_handoffs` whose recomputed canonical SHA-384 matches in constant
        // time (blocking replaced/injected/tampered staged keyrings).
        #[derive(Deserialize)]
        struct StagedRow {
            old_recipient_kid_hex: String,
            update_json: String,
            granter_dsa_pks_json: String,
            #[serde(default)]
            raw_tenant: String,
            #[serde(default)]
            handoff_sha384_hex: String,
        }
        let rev_set: HashSet<&str> = cmd
            .revoked_recipient_kids
            .iter()
            .map(String::as_str)
            .collect();
        for expected in &cmd.expected_staged_handoffs {
            if let Some(ref target) = cmd.volume_id
                && target.0 != expected.volume_id
            {
                continue;
            }
            if is_excluded(expected.volume_id.as_str()) {
                continue;
            }
            let matching_rows: Vec<StagedRow> = db
                .rows::<StagedRow>(
                    "SELECT old_recipient_kid_hex, update_json, granter_dsa_pks_json, raw_tenant, handoff_sha384_hex \
                     FROM volume_staged_rotation_handoffs \
                     WHERE volume_id = ? ORDER BY old_recipient_kid_hex",
                    vec![text(&expected.volume_id)],
                )
                .into_iter()
                .filter(|r| rev_set.contains(r.old_recipient_kid_hex.as_str()))
                .collect();
            for r in &matching_rows {
                db.run(
                    "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                    vec![text(&expected.volume_id), text(&r.old_recipient_kid_hex)],
                );
            }
            if handled_vols.contains(&expected.volume_id) {
                continue;
            }
            let Some(repl_kid) = cmd.replacement_recipient_kid.as_deref() else {
                outcome.skipped_handoffs.push(SkippedRotationHandoff {
                    volume_id: expected.volume_id.clone(),
                    errno: "EINVAL".into(),
                });
                continue;
            };
            let vol_id = VolumeId(expected.volume_id.clone());
            if matching_rows.is_empty() {
                if is_rotation_already_completed_for_volume(
                    db,
                    &vol_id,
                    &cmd.revoked_recipient_kids,
                    repl_kid,
                    None,
                    None,
                )? {
                    handled_vols.insert(expected.volume_id.clone());
                } else {
                    outcome.skipped_handoffs.push(SkippedRotationHandoff {
                        volume_id: expected.volume_id.clone(),
                        errno: "ENOENT".into(),
                    });
                }
                continue;
            }
            let expected_raw_tenant = expected.tenant.as_deref().unwrap_or("");
            let mut verified_pair: Option<(w::KeyEpochUpdate, Vec<String>)> = None;
            let mut mismatch_errno = "EACCES";
            for row in matching_rows {
                let (Ok(update), Ok(granters)) = (
                    serde_json::from_str::<w::KeyEpochUpdate>(&row.update_json),
                    serde_json::from_str::<Vec<String>>(&row.granter_dsa_pks_json),
                ) else {
                    mismatch_errno = "EINVAL";
                    continue;
                };
                if row.raw_tenant != expected_raw_tenant {
                    mismatch_errno = "EACCES";
                    continue;
                }
                let Ok(recomputed) = auth::rotate_identity_handoff_item_sha384_hex(
                    &auth::RotateHandoffDigestItem {
                        tenant: expected.tenant.as_deref(),
                        volume_id: &expected.volume_id,
                        update: &update,
                    },
                ) else {
                    mismatch_errno = "EINVAL";
                    continue;
                };
                if !auth::ct_eq_secret(recomputed.as_bytes(), expected.handoff_sha384_hex.as_bytes())
                {
                    mismatch_errno = "EACCES";
                    continue;
                }
                if !row.handoff_sha384_hex.is_empty()
                    && !auth::ct_eq_secret(recomputed.as_bytes(), row.handoff_sha384_hex.as_bytes())
                {
                    mismatch_errno = "EACCES";
                    continue;
                }
                if !update.wraps.iter().any(|w| w.recipient_kid_hex == repl_kid) {
                    mismatch_errno = "EINVAL";
                    continue;
                }
                verified_pair = Some((update, granters));
                break;
            }
            let Some((update, mut granters)) = verified_pair else {
                outcome.skipped_handoffs.push(SkippedRotationHandoff {
                    volume_id: expected.volume_id.clone(),
                    errno: mismatch_errno.into(),
                });
                continue;
            };
            for pk in &cmd.handoff_granter_dsa_pks_b64 {
                if !granters.contains(pk) {
                    granters.push(pk.clone());
                }
            }
            let staged_cmd = VolumeHandoffCmd {
                volume_id: vol_id,
                update,
                raw_tenant: expected.tenant.clone().filter(|t| !t.is_empty()),
            };
            let vol_iam =
                iam_by_vol.and_then(|m| m.get(&staged_cmd.volume_id.0).map(Vec::as_slice));
            match apply_rotation_handoff(
                db,
                &staged_cmd,
                &cmd.revoked_recipient_kids,
                Some(repl_kid),
                &granters,
                vol_iam,
            ) {
                Ok(HandoffApply::Applied) => {
                    handled_vols.insert(expected.volume_id.clone());
                    outcome.revoked_volumes += 1;
                }
                Ok(HandoffApply::AlreadyDone) => {
                    handled_vols.insert(expected.volume_id.clone());
                }
                Ok(HandoffApply::NotApplicable) => {}
                Err(e @ (Errno::EINVAL | Errno::EACCES | Errno::ESTALE | Errno::ENOSPC)) => {
                    outcome.skipped_handoffs.push(SkippedRotationHandoff {
                        volume_id: expected.volume_id.clone(),
                        errno: format!("{e:?}"),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        if cmd.defer_tenant_sweep {
            return Ok(outcome);
        }
        // Discard any remaining unreferenced/leftover staged handoffs for `revoked_recipient_kids`
        // WITHOUT applying them (only PoP-bound `expected_staged_handoffs` may be applied).
        #[derive(Deserialize)]
        struct StagedKeyRow {
            volume_id: String,
            old_recipient_kid_hex: String,
        }
        let leftover = db.rows::<StagedKeyRow>(
            "SELECT volume_id, old_recipient_kid_hex FROM volume_staged_rotation_handoffs \
             ORDER BY volume_id, old_recipient_kid_hex",
            vec![],
        );
        for row in leftover {
            if !rev_set.contains(row.old_recipient_kid_hex.as_str()) {
                continue;
            }
            if let Some(ref target) = cmd.volume_id
                && target.0 != row.volume_id
            {
                continue;
            }
            if is_excluded(row.volume_id.as_str()) {
                continue;
            }
            db.run(
                "DELETE FROM volume_staged_rotation_handoffs WHERE volume_id = ? AND old_recipient_kid_hex = ?",
                vec![text(&row.volume_id), text(&row.old_recipient_kid_hex)],
            );
        }
    }
    let sole_writer_set: HashSet<&str> = cmd
        .sole_writer_volume_ids
        .iter()
        .map(String::as_str)
        .collect();
    let targets = if let Some(v) = cmd.volume_id.as_ref() {
        let exists = load_encryption_meta(db, v)?.is_some() || head(db, v).is_ok();
        if exists { vec![v.0.clone()] } else { Vec::new() }
    } else {
        strings(
            db,
            "SELECT volume_id v FROM volume_encryption WHERE mode = 'encrypted' \
             UNION SELECT volume v FROM volumes WHERE volume NOT IN (SELECT volume_id FROM volume_encryption)",
            vec![],
        )
    };
    for id in targets {
        if handled_vols.contains(&id) || is_excluded(id.as_str()) {
            continue;
        }
        let vol = VolumeId(id);
        let meta = match load_encryption_meta(db, &vol)? {
            Some(m) if !m.mode.is_encrypted() => continue,
            Some(m) => m,
            None => ensure_volume_encryption(db, &vol)?,
        };
        let has_data_or_wraps = wrap_count(db, &vol) > 0
            || number(
                db,
                "SELECT 1 n FROM volumes WHERE volume = ?",
                vec![text(&vol.0)],
            )
            .is_some();
        if has_data_or_wraps || cmd.volume_id.is_some() {
            let vol_writer_policy = cmd.writer_policy.as_ref().map(|p| p.for_volume(&vol.0));
            let force_sole_writer = sole_writer_set.contains(vol.0.as_str());
            let (_, changed) = apply_revoke_on_volume_with_reason(
                db,
                &vol,
                &cmd.revoked_recipient_kids,
                cmd.reason,
                cmd.replacement_recipient_kid.as_deref(),
                true,
                vol_writer_policy,
                force_sole_writer,
            )?;
            if changed {
                outcome.revoked_volumes += 1;
            }
        } else if meta.mode.is_encrypted() {
            // Fresh pre-initialized volume with no data/wraps yet: still record revoked kids so
            // epoch-1 initialization cannot wrap DEKs to a removed/rotated key.
            let ts = auth::now();
            let mut any_new = false;
            for kid in &cmd.revoked_recipient_kids {
                if !is_kid_revoked(db, &vol, kid) {
                    record_revoked_kid(db, &vol, kid, ts, false);
                    any_new = true;
                }
            }
            if any_new {
                outcome.revoked_volumes += 1;
            }
        }
    }
    Ok(outcome)
}

#[cfg(test)]
fn apply_tenant_key_revocation(
    db: &mut Db,
    volume_id: Option<&VolumeId>,
    revoked_recipient_kids: &[String],
) -> VResult<usize> {
    apply_revoke_member_keys_cmd(
        db,
        &RevokeMemberKeysCmd {
            tenant: String::new(),
            volume_id: volume_id.cloned(),
            exclude_volume_ids: Vec::new(),
            exclude_sysroot_prefix: false,
            revoked_recipient_kids: revoked_recipient_kids.to_vec(),
            reason: RevocationReason::MemberRemoved,
            replacement_recipient_kid: None,
            handoffs: Vec::new(),
            handoff_granter_dsa_pks_b64: Vec::new(),
            expected_staged_handoffs: Vec::new(),
            sole_writer_volume_ids: Vec::new(),
            writer_policy: None,
            defer_tenant_sweep: false,
        },
    )
    .map(|o| o.revoked_volumes)
}

/// Zero-knowledge structural check of a canonical `COWK` v2 sealed `LineageKeyring` header.
/// Returns the declared number of `(lineage_id, key_epoch, dek)` entries (`0` when empty).
pub(crate) fn validate_sealed_keyring_bytes(bytes: &[u8]) -> VResult<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let max_len = KEYRING_MAX_BYTES.min(MAX_SEALED_KEYRING_BYTES);
    let min_len = KEYRING_FIXED_HEADER_BYTES + 4 + ENVELOPE_TAG_BYTES;
    if bytes.len() < min_len || bytes.len() > max_len {
        return Err(Errno::EINVAL);
    }
    if bytes[0..4] != KEYRING_MAGIC {
        return Err(Errno::EINVAL);
    }
    if bytes[4] != KEYRING_VERSION {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let enc_len = u32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]) as usize;
    if KEYRING_FIXED_HEADER_BYTES.checked_add(enc_len) != Some(bytes.len()) {
        return Err(Errno::EINVAL);
    }
    let entries_bytes = enc_len
        .checked_sub(4 + ENVELOPE_TAG_BYTES)
        .ok_or(Errno::EINVAL)?;
    if !entries_bytes.is_multiple_of(KEYRING_ENTRY_BYTES) {
        return Err(Errno::EINVAL);
    }
    Ok(entries_bytes / KEYRING_ENTRY_BYTES)
}

/// Reject empty (or zero-entry) `sealed_keyring` payloads on populated encrypted volume rotation
/// handoffs (`Errno::EINVAL`) so rotating a key epoch never orphans historical ciphertext DEKs.
pub(crate) fn validate_populated_handoff_keyring(bytes: &[u8]) -> VResult<usize> {
    if bytes.is_empty() {
        return Err(Errno::EINVAL);
    }
    let count = validate_sealed_keyring_bytes(bytes)?;
    if count == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(count)
}

fn sealed_keyring_entry_count(
    db: &Db,
    v: &VolumeId,
    lineage: &LineageId,
    epoch: KeyEpoch,
) -> usize {
    let Some(b64) = string(
        db,
        "SELECT sealed_keyring v FROM volume_keyrings \
         WHERE volume_id = ? AND origin_lineage_id = ? AND key_epoch = ?",
        vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(epoch)],
    ) else {
        return 0;
    };
    let Ok(bytes) = STANDARD.decode(b64) else {
        return 0;
    };
    validate_sealed_keyring_bytes(&bytes).unwrap_or(0)
}

/// Returns `Some(entry_count)` strictly during an initial empty-volume `BeginReceive` restore
/// (no committed `volumes` row yet, `!meta.rekey_required`) whose `initial_epoch` registered a
/// multi-entry (`>= 2`) `COWK` v2 `sealed_keyring` carrying historical epochs / ancestor lineages.
fn initial_receive_historical_cap(
    db: &Db,
    v: &VolumeId,
    meta: &VolumeEncryptionMeta,
) -> Option<usize> {
    if !meta.mode.is_encrypted() || meta.rekey_required || head(db, v).is_ok() {
        return None;
    }
    let count = sealed_keyring_entry_count(db, v, &meta.origin_lineage_id, meta.key_epoch);
    (count >= 2).then_some(count)
}

/// Verify every `StoredDekWrap` inside a `KeyEpochUpdate`:
/// - structural bounds & unique recipients (`update.validate()`),
/// - optional `COWK` v2 `sealed_keyring` outer framing,
/// - zero revoked `recipient_kid_hex` targets (`EACCES`),
/// - canonical `pqc_auth::DekWrapV2` JSON with exact `(origin_lineage_id, key_epoch,
///   recipient_kid_hex, granter_kid_hex)` parity,
/// - authenticated caller `ML-DSA-87` signature via `verify_volume_dek_wrap_v2_signature`
///   (rejecting keyless callers or mismatched/forged granter keys with `EACCES`),
/// - identical `dek_commit_b64` across all wraps in the update (anti-split-brain).
fn verify_key_epoch_update(
    db: &Db,
    g: &Grant,
    v: &VolumeId,
    update: &w::KeyEpochUpdate,
    iam_allowed_kids: Option<&[String]>,
) -> VResult<()> {
    update.validate()?;
    validate_sealed_keyring_bytes(&update.sealed_keyring)?;
    let expected_lineage_hex = lineage_id_to_hex(&update.origin_lineage_id);
    let mut expected_commit: Option<String> = None;
    let mut expected_granter_kid: Option<String> = None;
    let mut granter_kem_kid: Option<String> = None;
    for stored in &update.wraps {
        if is_kid_revoked(db, v, &stored.recipient_kid_hex)
            || is_kid_pending_rotation(db, v, &stored.recipient_kid_hex)
        {
            return Err(Errno::EACCES);
        }
        let wrap: pqc_auth::DekWrapV2 =
            serde_json::from_str(&stored.wrap_json).map_err(|_| Errno::EINVAL)?;
        if wrap.version != pqc_auth::DEK_WRAP_V2_VERSION
            || wrap.origin_lineage_id_hex != expected_lineage_hex
            || wrap.key_epoch != stored.key_epoch
            || wrap.recipient_kid_hex != stored.recipient_kid_hex
            || wrap.granter_kid_hex != stored.granter_kid_hex
        {
            return Err(Errno::EINVAL);
        }
        match &expected_granter_kid {
            None => expected_granter_kid = Some(wrap.granter_kid_hex.clone()),
            Some(gk) if gk != &wrap.granter_kid_hex => return Err(Errno::EINVAL),
            Some(_) => {}
        }
        let (caller_kem_kid, caller_vk) = g
            .caller_key_for_dsa(&wrap.granter_kid_hex)
            .ok_or(Errno::EACCES)?;
        if let Some(ref c_kem) = caller_kem_kid
            && is_kid_revoked(db, v, c_kem)
        {
            return Err(Errno::EACCES);
        }
        if granter_kem_kid.is_none() {
            granter_kem_kid = caller_kem_kid;
        }
        pqc_auth::verify_volume_dek_wrap_v2_signature(&wrap, &caller_vk)
            .map_err(|_| Errno::EACCES)?;
        match &expected_commit {
            None => expected_commit = Some(wrap.dek_commit_b64.clone()),
            Some(commit) if commit != &wrap.dek_commit_b64 => return Err(Errno::EINVAL),
            Some(_) => {}
        }
    }
    // Phase 2 (#133) approved-only recipient & caller-wrap enforcement:
    // - On truly uninitialized genesis (`wrap_count == 0 && !initialized`): caller-only
    //   (`g.has_caller_kem_kid`), intersected with `iam_allowed_kids` if supplied.
    // - Once initialized (including when the last holder was revoked and `wrap_count == 0`, and
    //   including forked children inheriting parent wraps):
    //   1. Fail closed if `iam_allowed_kids` is `None`.
    //   2. Require the signing caller (`granter_kid_hex`'s paired KEM key) to hold an active
    //      non-revoked wrap (or registered pending-rotation handoff replacement) at the current
    //      authoritative epoch (closest populated ancestor epoch on a freshly forked child).
    //   3. Require submitted recipients to match `(approved_existing ∩ iam_allowed)` EXACTLY:
    //      reject unapproved/non-IAM recipients (`EACCES`) and reject strict subsets that omit
    //      an approved remaining IAM-allowed holder (`ESTALE`).
    let holders = active_wrap_holders_db(db, v, None)?;
    if holders.is_uninitialized_genesis() {
        let iam_set: Option<HashSet<&str>> =
            iam_allowed_kids.map(|kids| kids.iter().map(String::as_str).collect());
        for stored in &update.wraps {
            let kid = stored.recipient_kid_hex.as_str();
            if let Some(ref iam) = iam_set
                && !iam.contains(kid)
            {
                return Err(Errno::EACCES);
            }
            if !g.has_caller_kem_kid(kid) {
                return Err(Errno::EACCES);
            }
        }
        return Ok(());
    }
    let Some(iam_slice) = iam_allowed_kids else {
        return Err(Errno::EACCES);
    };
    let iam_set: HashSet<&str> = iam_slice.iter().map(String::as_str).collect();
    let approved_existing: HashSet<&str> = holders
        .active_kids
        .iter()
        .chain(holders.pending_replacement_kids.iter())
        .map(String::as_str)
        .collect();
    if approved_existing.is_empty() {
        return Err(Errno::EACCES);
    }
    let Some(ref signer_kem_kid) = granter_kem_kid else {
        return Err(Errno::EACCES);
    };
    if !approved_existing.contains(signer_kem_kid.as_str()) {
        return Err(Errno::EACCES);
    }
    let required_recipients: HashSet<&str> = approved_existing
        .iter()
        .copied()
        .filter(|kid| iam_set.contains(kid))
        .collect();
    let mut submitted_recipients: HashSet<&str> = HashSet::with_capacity(update.wraps.len());
    for stored in &update.wraps {
        let kid = stored.recipient_kid_hex.as_str();
        if !required_recipients.contains(kid) {
            return Err(Errno::EACCES);
        }
        submitted_recipients.insert(kid);
    }
    if required_recipients
        .iter()
        .any(|kid| !submitted_recipients.contains(kid))
    {
        return Err(Errno::ESTALE);
    }
    Ok(())
}

fn save_key_epoch_update(db: &mut Db, v: &VolumeId, update: &w::KeyEpochUpdate) {
    let lineage_hex = lineage_id_to_hex(&update.origin_lineage_id);
    for stored in &update.wraps {
        db.run(
            "INSERT OR REPLACE INTO volume_dek_wraps(volume_id, origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff) \
             VALUES(?, ?, ?, ?, ?, ?, 0)",
            vec![
                text(&v.0),
                text(&lineage_hex),
                int(stored.key_epoch),
                text(&stored.recipient_kid_hex),
                text(&stored.granter_kid_hex),
                text(&stored.wrap_json),
            ],
        );
    }
    if !update.wraps.is_empty() {
        mark_volume_wraps_initialized(db, v);
        set_active_wrap_epoch(db, v, &lineage_hex, update.new_key_epoch);
    }
    if !update.sealed_keyring.is_empty() {
        db.run(
            "INSERT OR REPLACE INTO volume_keyrings(volume_id, origin_lineage_id, key_epoch, sealed_keyring) \
             VALUES(?, ?, ?, ?)",
            vec![
                text(&v.0),
                text(&lineage_hex),
                int(update.new_key_epoch),
                text(&STANDARD.encode(&update.sealed_keyring)),
            ],
        );
    }
}

/// Validate `COWP` v2 pack `key_epoch` and entries against a volume's encryption policy.
/// Shared between `PackGateway` upload verification and `StorageVolume` DO `Action::Seal`.
#[cfg(test)]
pub(crate) fn validate_pack_for_encryption(
    meta: &VolumeEncryptionMeta,
    key_epoch: KeyEpoch,
    entries: &[PackIndexEntry],
) -> VolResult<()> {
    validate_pack_for_encryption_with_restore(meta, key_epoch, entries, false)
}

#[cfg(test)]
pub(crate) fn validate_pack_for_encryption_with_restore(
    meta: &VolumeEncryptionMeta,
    key_epoch: KeyEpoch,
    entries: &[PackIndexEntry],
    allow_historical_restore: bool,
) -> VolResult<()> {
    validate_pack_for_encryption_with_lineage(meta, key_epoch, None, entries, allow_historical_restore)
}

/// Validate `COWP` v2 pack `key_epoch`, optional declared `origin_lineage_id`, and entries against
/// a volume's encryption policy. Outside `allow_historical_restore` empty-volume receive, any
/// supplied `origin_lineage_id` MUST match `meta.origin_lineage_id` (H5-remote).
///
/// Note: `COWP` v2's 30-byte trailer header (`magic[4] || version[2] || key_epoch[4] ||
/// origin_lineage_id[16] || count[4]`, `crates/cowtree/src/pack.rs`) carries both `key_epoch` and
/// the authoritative `origin_lineage_id` (which is also bound inside AES-256-GCM AAD / HKDF), and
/// `Action::Seal` requires & records per-pack `origin_lineage_id` in `pack_epochs` to block
/// cross-lineage pack admission and re-sealing.
pub(crate) fn validate_pack_for_encryption_with_lineage(
    meta: &VolumeEncryptionMeta,
    key_epoch: KeyEpoch,
    origin_lineage_id: Option<LineageId>,
    entries: &[PackIndexEntry],
    allow_historical_restore: bool,
) -> VolResult<()> {
    match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            if key_epoch < KEY_EPOCH_INITIAL {
                return Err(Errno::EINVAL.into());
            }
            if let Some(lin) = origin_lineage_id {
                if lin.is_zero() {
                    return Err(Errno::EINVAL.into());
                }
                if !allow_historical_restore && lin != meta.origin_lineage_id {
                    return Err(Errno::EINVAL.into());
                }
            }
            for e in entries {
                validate_v2_pack_entry(e, key_epoch, Errno::EFBIG, Errno::EINVAL)?;
                if e.flags != PACK_FLAG_ENC_AES256GCM || e.raw_len != 0 {
                    return Err(Errno::EINVAL.into());
                }
            }
            let epoch_ok = if allow_historical_restore {
                // During initial empty-volume encrypted snapshot restore with a multi-entry
                // `sealed_keyring`, inherited ancestor-lineage packs carry the parent lineage's
                // independent `key_epoch >= 1` (which may exceed the child's `meta.key_epoch`).
                !meta.rekey_required
            } else {
                meta.allows_write_epoch(key_epoch)
            };
            if !epoch_ok {
                return Err(VolErr::rekey_required());
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if key_epoch != KEY_EPOCH_UNENCRYPTED || origin_lineage_id.is_some() {
                return Err(Errno::EINVAL.into());
            }
            for e in entries {
                validate_v2_pack_entry(e, key_epoch, Errno::EFBIG, Errno::EINVAL)?;
                if (e.flags & PACK_FLAG_ENC_AES256GCM) != 0 || e.flags != 0 || e.raw_len != e.len {
                    return Err(Errno::EINVAL.into());
                }
            }
        }
    }
    Ok(())
}

fn validate_block_loc_for_mode(mode: VolumeEncryptionMode, loc: &BlockLoc) -> VResult<()> {
    loc.validate()?;
    match mode {
        VolumeEncryptionMode::Encrypted => {
            if loc.flags != PACK_FLAG_ENC_AES256GCM || loc.raw_len != 0 {
                return Err(Errno::EINVAL);
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if (loc.flags & PACK_FLAG_ENC_AES256GCM) != 0 || loc.flags != 0 || loc.raw_len != loc.len
            {
                return Err(Errno::EINVAL);
            }
        }
    }
    Ok(())
}

fn load_pack_epoch_and_lineage(
    db: &Db,
    pack_id: &str,
) -> VResult<Option<(KeyEpoch, Option<LineageId>)>> {
    #[derive(Deserialize)]
    struct PackEpochRow {
        #[serde(deserialize_with = "db::exact_u64")]
        key_epoch: u64,
        origin_lineage_id: Option<String>,
    }
    let Some(row) = db
        .rows::<PackEpochRow>(
            "SELECT CAST(key_epoch AS TEXT) key_epoch, origin_lineage_id FROM pack_epochs WHERE pack_id = ?",
            vec![text(pack_id)],
        )
        .pop()
    else {
        return Ok(None);
    };
    let ep = u32::try_from(row.key_epoch).map_err(|_| Errno::EIO)?;
    let lin = match row.origin_lineage_id.as_deref().filter(|s| !s.is_empty()) {
        Some(hex_str) => Some(lineage_id_from_hex(hex_str).map_err(|_| Errno::EIO)?),
        None => None,
    };
    Ok(Some((ep, lin)))
}

fn verify_pack_epoch_for_commit(
    db: &Db,
    pack_id: &str,
    meta: &VolumeEncryptionMeta,
    newly_staged: bool,
    allow_historical_restore: bool,
) -> VolResult<()> {
    let recorded = load_pack_epoch_and_lineage(db, pack_id)?;
    let (pack_epoch, pack_lineage) = match recorded {
        Some(pair) => pair,
        None if newly_staged => return Err(Errno::EIO.into()),
        None => (KEY_EPOCH_UNENCRYPTED, None),
    };
    match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            if pack_epoch < KEY_EPOCH_INITIAL {
                return Err(Errno::EINVAL.into());
            }
            if !allow_historical_restore
                && let Some(lin) = pack_lineage
            {
                if newly_staged && lin != meta.origin_lineage_id {
                    return Err(Errno::EINVAL.into());
                }
                if !newly_staged && !meta.allows_lineage(&lin) {
                    return Err(Errno::EINVAL.into());
                }
            }
            let epoch_ok = if allow_historical_restore {
                !meta.rekey_required
            } else {
                meta.allows_write_epoch(pack_epoch)
            };
            if newly_staged && !epoch_ok {
                return Err(VolErr::rekey_required());
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if pack_epoch != KEY_EPOCH_UNENCRYPTED {
                return Err(Errno::EINVAL.into());
            }
        }
    }
    Ok(())
}

fn load_node_encryption_info(
    db: &Db,
    digest_hex: &str,
) -> VResult<(bool, LineageId, KeyEpoch)> {
    #[derive(Deserialize)]
    struct NodeEncRow {
        encrypted: u8,
        origin_lineage_id: String,
        key_epoch: u32,
    }
    if let Some(row) = db
        .rows::<NodeEncRow>(
            "SELECT encrypted, origin_lineage_id, key_epoch FROM node_encryption WHERE digest = ?",
            vec![text(digest_hex)],
        )
        .pop()
    {
        return Ok((
            row.encrypted != 0,
            lineage_id_from_hex(&row.origin_lineage_id).map_err(|_| Errno::EIO)?,
            row.key_epoch,
        ));
    }
    let data = string(
        db,
        "SELECT data_b64 v FROM nodes WHERE digest = ?",
        vec![text(digest_hex)],
    )
    .ok_or(Errno::EIO)?;
    let bytes = STANDARD.decode(data).map_err(|_| Errno::EIO)?;
    if is_encrypted_envelope(&bytes) {
        let env = inspect_outer_envelope(&bytes)?;
        Ok((true, env.origin_lineage_id, env.key_epoch))
    } else {
        Ok((false, LineageId::ZERO, KEY_EPOCH_UNENCRYPTED))
    }
}

fn verify_existing_node_encryption(
    db: &Db,
    digest_hex: &str,
    meta: &VolumeEncryptionMeta,
) -> VResult<()> {
    let (encrypted, lineage, _) = load_node_encryption_info(db, digest_hex)?;
    match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            if !encrypted || !meta.allows_lineage(&lineage) {
                return Err(Errno::EINVAL);
            }
        }
        VolumeEncryptionMode::PublicUnencrypted => {
            if encrypted {
                return Err(Errno::EINVAL);
            }
        }
    }
    Ok(())
}

/// During initial empty-volume encrypted restore (`restore_keyring_entries.is_some()`), when the
/// caller reuses an existing visible node by digest without resubmitting it in `put_nodes`, verify
/// the node and its entire reachable `node_edges` subtree are encrypted with non-zero lineages,
/// clear foreign `packs.owner_volume` on any shared `node_blocks`, enforce exact root
/// `(origin_lineage_id, key_epoch)` when `is_root`, and register any distinct non-root ancestor
/// lineages into `meta.ancestor_lineages` up to `max_ancestors`.
fn verify_and_adopt_existing_subtree_for_restore(
    db: &mut Db,
    v: &VolumeId,
    start_digest_hex: &str,
    is_root: bool,
    meta: &mut VolumeEncryptionMeta,
    max_ancestors: usize,
    visited: &mut HashSet<String>,
) -> VolResult<()> {
    let mut stack = vec![(start_digest_hex.to_owned(), is_root)];
    while let Some((cur, cur_is_root)) = stack.pop() {
        let (encrypted, lineage, epoch) = load_node_encryption_info(db, &cur)?;
        if !encrypted || lineage.is_zero() {
            return Err(Errno::EINVAL.into());
        }
        let is_own_lineage = lineage == meta.origin_lineage_id;
        if cur_is_root {
            if !is_own_lineage {
                return Err(Errno::EINVAL.into());
            }
            if meta.rekey_required || epoch != meta.key_epoch {
                return Err(VolErr::rekey_required());
            }
        } else {
            if !is_own_lineage && !meta.ancestor_lineages.contains(&lineage) {
                if meta.ancestor_lineages.len() >= max_ancestors {
                    return Err(Errno::EINVAL.into());
                }
                meta.ancestor_lineages.push(lineage);
            }
            let epoch_ok = !meta.rekey_required
                && if is_own_lineage {
                    epoch >= KEY_EPOCH_INITIAL && epoch <= meta.key_epoch
                } else {
                    epoch >= KEY_EPOCH_INITIAL
                };
            if !epoch_ok {
                return Err(VolErr::rekey_required());
            }
        }
        if !visited.insert(cur.clone()) {
            continue;
        }
        for bd in strings(
            db,
            "SELECT digest v FROM node_blocks WHERE parent = ?",
            vec![text(&cur)],
        ) {
            let loc = block(db, &bd)?.ok_or(Errno::EIO)?;
            validate_block_loc_for_mode(VolumeEncryptionMode::Encrypted, &loc)?;
            clear_foreign_pack_owner(db, &loc.pack_id.0, v);
        }
        for child in strings(
            db,
            "SELECT child v FROM node_edges WHERE parent = ?",
            vec![text(&cur)],
        ) {
            if !visited.contains(&child) {
                stack.push((child, false));
            }
        }
    }
    Ok(())
}

/// Returns `true` iff volume `v` holds at least one active (non-revoked, not
/// `pending_rotation_handoff`) `volume_dek_wraps` row matching exact `(lineage, epoch)` (M4).
fn has_active_wrap_for_epoch(
    db: &Db,
    v: &VolumeId,
    lineage: &LineageId,
    epoch: KeyEpoch,
) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_dek_wraps w \
         WHERE w.volume_id = ?1 \
           AND w.origin_lineage_id = ?2 \
           AND w.key_epoch = ?3 \
           AND w.pending_rotation_handoff = 0 \
           AND NOT EXISTS( \
             SELECT 1 FROM volume_revoked_kids r \
             WHERE r.volume_id = ?1 AND r.recipient_kid_hex = w.recipient_kid_hex \
           ) \
         LIMIT 1",
        vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(epoch)],
    )
    .is_some()
}

/// Check whether `v` is already initialized in `Encrypted` mode with the **exact same**
/// `(origin_lineage_id, new_key_epoch, sealed_keyring, canonical wrap set)` as `upd` so
/// `adopt_receive_initial_epoch` retries cleanly after a lost reply or interrupted pull before
/// head publication, while rejecting any conflicting manifest with `Errno::EEXIST`.
fn matches_initialized_epoch_manifest(
    db: &Db,
    v: &VolumeId,
    em: &VolumeEncryptionMeta,
    min_write_epoch_u64: u64,
    upd: &w::KeyEpochUpdate,
) -> VResult<bool> {
    if em.mode != VolumeEncryptionMode::Encrypted
        || em.rekey_required
        || em.origin_lineage_id != upd.origin_lineage_id
        || em.key_epoch != upd.new_key_epoch
        || min_write_epoch_u64 != u64::from(upd.new_key_epoch)
        || !em.ancestor_lineages.is_empty()
    {
        return Ok(false);
    }
    #[derive(Deserialize)]
    struct KeyringRow {
        origin_lineage_id: String,
        key_epoch: u32,
        sealed_keyring: String,
    }
    let lineage_hex = lineage_id_to_hex(&upd.origin_lineage_id);
    let keyrings = db.rows::<KeyringRow>(
        "SELECT origin_lineage_id, key_epoch, sealed_keyring FROM volume_keyrings WHERE volume_id = ?",
        vec![text(&v.0)],
    );
    if upd.sealed_keyring.is_empty() {
        if !keyrings.is_empty() {
            return Ok(false);
        }
    } else {
        if keyrings.len() != 1 {
            return Ok(false);
        }
        let kr = &keyrings[0];
        if kr.origin_lineage_id != lineage_hex || kr.key_epoch != upd.new_key_epoch {
            return Ok(false);
        }
        let stored_raw = STANDARD.decode(&kr.sealed_keyring).map_err(|_| Errno::EIO)?;
        if stored_raw != upd.sealed_keyring {
            return Ok(false);
        }
    }
    #[derive(Deserialize)]
    struct StoredWrapRow {
        origin_lineage_id: String,
        key_epoch: u32,
        recipient_kid_hex: String,
        granter_kid_hex: String,
        wrap_json: String,
        pending_rotation_handoff: u8,
    }
    let stored_rows = db.rows::<StoredWrapRow>(
        "SELECT origin_lineage_id, key_epoch, recipient_kid_hex, granter_kid_hex, wrap_json, pending_rotation_handoff \
         FROM volume_dek_wraps WHERE volume_id = ?",
        vec![text(&v.0)],
    );
    if stored_rows.len() != upd.wraps.len()
        || stored_rows.iter().any(|r| r.pending_rotation_handoff != 0)
    {
        return Ok(false);
    }
    let mut stored_set: Vec<(String, u32, String, String, String)> = stored_rows
        .into_iter()
        .map(|r| {
            (
                r.origin_lineage_id,
                r.key_epoch,
                r.recipient_kid_hex,
                r.granter_kid_hex,
                r.wrap_json,
            )
        })
        .collect();
    let mut incoming_set: Vec<(String, u32, String, String, String)> = upd
        .wraps
        .iter()
        .map(|w| {
            (
                lineage_id_to_hex(&w.origin_lineage_id),
                w.key_epoch,
                w.recipient_kid_hex.clone(),
                w.granter_kid_hex.clone(),
                w.wrap_json.clone(),
            )
        })
        .collect();
    stored_set.sort_unstable();
    incoming_set.sort_unstable();
    Ok(stored_set == incoming_set)
}

fn save(db: &mut Db, h: &VolumeHead) {
    db.run(
        "INSERT OR REPLACE INTO volumes VALUES(?,?,?,?,?,?,?,?,?,?)",
        vec![
            text(&h.volume.0),
            int(h.format_version),
            int(h.incarnation),
            int(h.fence),
            int(h.epoch),
            text(&hex(&h.root)),
            h.parent_volume.as_ref().map(|v| v.0.as_str()).into(),
            int(h.ephemeral_if_unmodified as u8),
            int(h.modified as u8),
            int(h.updated_at.sec),
        ],
    );
    sync_root(db, &h.volume, &hex(&h.root));
}
fn verify_lease(db: &Db, h: &VolumeHead, l: w::Fence, g: &Grant) -> VResult<()> {
    let sql = "SELECT 1 n FROM writer_leases WHERE volume=? AND incarnation=? AND fence=? AND owner=? AND expires>?";
    let args = vec![
        text(&h.volume.0),
        int(l.incarnation),
        int(l.fence),
        text(&g.owner),
        int(auth::now()),
    ];
    if w::Fence::from(h) != l || number(db, sql, args).is_none() {
        return Err(Errno::ESTALE);
    }
    Ok(())
}
fn compare(db: &Db, h: &VolumeHead, expected: &VolumeHead, g: &Grant) -> VResult<()> {
    verify_lease(db, h, expected.into(), g)?;
    if h.volume != expected.volume || h.epoch != expected.epoch || h.root != expected.root {
        Err(Errno::EAGAIN)
    } else {
        Ok(())
    }
}
fn validate_volume(v: &VolumeId) -> VResult<()> {
    let id = &v.0;
    if id.starts_with('/')
        || ["hostfs:", "opfs:", "helperfs:", "sharefs:", "cloud:"]
            .iter()
            .any(|prefix| id.starts_with(prefix))
    {
        Err(Errno::ENOTBLK)
    } else if !valid_id(id) {
        Err(Errno::EINVAL)
    } else {
        Ok(())
    }
}
fn fresh(db: &mut Db, v: &VolumeId, root: Digest) -> VResult<VolumeHead> {
    validate_volume(v)?;
    if number(
        db,
        "SELECT 1 n FROM volumes WHERE volume=?",
        vec![text(&v.0)],
    )
    .is_some()
    {
        return Err(Errno::EEXIST);
    }
    if number(
        db,
        "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
        vec![text(&v.0), int(auth::now())],
    )
    .is_some()
    {
        return Err(Errno::EBUSY);
    }
    let incarnation = next(checkpoint(db)?.store_incarnation)?;
    db.run(
        "UPDATE schema_meta SET store_incarnation=?",
        vec![int(incarnation)],
    );
    Ok(empty_head(v, root, incarnation))
}

fn empty_head(v: &VolumeId, root: Digest, incarnation: u64) -> VolumeHead {
    VolumeHead {
        volume: v.clone(),
        format_version: cowtree::COWFS_FORMAT_VERSION,
        incarnation,
        fence: 0,
        epoch: 0,
        root,
        parent_volume: None,
        ephemeral_if_unmodified: false,
        modified: false,
        updated_at: now(),
        encryption: None,
    }
}
/// A receive reservation grants exclusive staging rights without publishing a volume.
fn writer_head(db: &Db, v: &VolumeId, g: &Grant) -> VResult<VolumeHead> {
    match head(db, v) {
        Err(Errno::ENOENT) => {
            let incarnation = number(db, "SELECT CAST(incarnation AS TEXT) n FROM writer_leases WHERE volume=? AND owner=? AND expires>?", vec![text(&v.0), text(&g.owner),int(auth::now())]).ok_or(Errno::ENOENT)?;
            let mut h = empty_head(v, CasDigest::ZERO, incarnation);
            h.fence = 1;
            h.encryption = load_encryption_meta(db, v)?;
            Ok(h)
        }
        result => result,
    }
}
fn grant_writer(db: &mut Db, g: &Grant, h: VolumeHead, forked_from: Option<VolumeId>) -> Reply {
    let expires = auth::now() + w::WRITER_LEASE_TTL_SECS;
    db.run(
        "INSERT OR REPLACE INTO writer_leases VALUES(?,?,?,?,?)",
        vec![
            text(&h.volume.0),
            int(h.incarnation),
            int(h.fence),
            text(&g.owner),
            int(expires),
        ],
    );
    Reply::Attached {
        head: h,
        forked_from,
        expires,
    }
}
fn authorized_root(db: &Db, v: &VolumeId, root: &Digest) -> bool {
    number(
        db,
        "SELECT 1 n WHERE EXISTS(SELECT 1 FROM volumes WHERE volume=?1 AND root=?2)
         OR EXISTS(SELECT 1 FROM snapshots WHERE volume=?1 AND root=?2)
         OR EXISTS(SELECT 1 FROM ro_pins WHERE volume=?1 AND root=?2 AND expires>?3)
         OR EXISTS(SELECT 1 FROM grace_pins WHERE volume=?1 AND root=?2 AND expires>?3)",
        vec![text(&v.0), text(&hex(root)), int(auth::now())],
    )
    .is_some()
}
fn snapshot(db: &Db, v: &VolumeId, name: &str) -> VResult<SnapshotRecord> {
    #[derive(Deserialize)]
    struct Row {
        root: String,
        #[serde(deserialize_with = "db::exact_u64")]
        epoch: u64,
        #[serde(deserialize_with = "db::exact_u64")]
        created_at: u64,
    }
    let sql = "SELECT root,CAST(epoch AS TEXT) epoch,CAST(created_at AS TEXT) created_at FROM snapshots WHERE volume=? AND name=?";
    let s = db
        .rows::<Row>(sql, vec![text(&v.0), text(name)])
        .pop()
        .ok_or(Errno::ENOENT)?;
    Ok(SnapshotRecord {
        volume: v.clone(),
        name: name.into(),
        root: digest_from_hex(&s.root)?,
        epoch: s.epoch,
        created_at: Timespec {
            sec: s.created_at,
            nsec: 0,
        },
    })
}
fn readers(db: &Db, v: &VolumeId) -> VResult<()> {
    if number(
        db,
        "SELECT 1 n FROM ro_pins WHERE volume=? AND expires>? LIMIT 1",
        vec![text(&v.0), int(auth::now())],
    )
    .is_some()
    {
        Err(Errno::EBUSY)
    } else {
        Ok(())
    }
}
fn grace(db: &mut Db, h: &VolumeHead) {
    db.run(
        "INSERT OR REPLACE INTO grace_pins VALUES(?,?,?)",
        vec![
            text(&h.volume.0),
            text(&hex(&h.root)),
            int(auth::now() + w::GC_GRACE_WINDOW_SECS),
        ],
    );
}
fn clear_volume_keep_revoked(db: &mut Db, v: &VolumeId) {
    for table in [
        "indexed_volumes",
        "volume_roots",
        "volume_nodes",
        "volume_blocks",
        "writer_leases",
        "staging_pins",
        "receipts",
        "ro_pins",
        "snapshots",
        "volumes",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume=?"),
            vec![text(&v.0)],
        );
    }
    for table in [
        "volume_dek_wraps",
        "volume_keyrings",
        "volume_encryption",
        "volume_pending_rotation_handoffs",
        "volume_staged_rotation_handoffs",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume_id=?"),
            vec![text(&v.0)],
        );
    }
    db.run(
        "DELETE FROM staged_pack_entries WHERE pin NOT IN (SELECT id FROM staging_pins)",
        vec![],
    );
    db.run(
        "UPDATE packs SET owner_volume = '' WHERE owner_volume = ?",
        vec![text(&v.0)],
    );
}
fn clear_volume(db: &mut Db, v: &VolumeId) {
    clear_volume_keep_revoked(db, v);
    db.run(
        "DELETE FROM volume_revoked_kids WHERE volume_id=?",
        vec![text(&v.0)],
    );
}
fn purge_volume(db: &mut Db, v: &VolumeId) {
    clear_volume(db, v);
    for table in ["staged_nodes", "grace_pins", "quarantined_volumes"] {
        db.run(
            &format!("DELETE FROM {table} WHERE volume=?"),
            vec![text(&v.0)],
        );
    }
    db.run(
        "DELETE FROM staged_blocks WHERE pin NOT IN (SELECT id FROM staging_pins)",
        vec![],
    );
    db.run(
        "DELETE FROM catalog_forks WHERE source=?1 OR target=?1",
        vec![text(&v.0)],
    );
}

/// A retired generation is permanently fenced, even after another generation is retired.
/// Legacy catalog entries may adopt their original data once during the schema upgrade.
fn fence_volume_generation(
    db: &mut Db,
    v: &VolumeId,
    generation: Option<&str>,
    deleting: bool,
) -> VResult<bool> {
    let Some(generation) = generation else {
        if number(
            db,
            "SELECT 1 n FROM volume_generations WHERE volume=? LIMIT 1",
            vec![text(&v.0)],
        )
        .is_some()
        {
            return Err(Errno::ESTALE);
        }
        return Ok(false);
    };
    if !crate::tenancy::valid_generation(generation) {
        return Err(Errno::ESTALE);
    }
    let state = number(
        db,
        "SELECT retired n FROM volume_generations WHERE volume=? AND generation=?",
        vec![text(&v.0), text(generation)],
    );
    if state == Some(1) {
        return if deleting {
            Ok(false)
        } else {
            Err(Errno::ESTALE)
        };
    }
    if !deleting && state == Some(0) {
        return Ok(false);
    }
    let live = string(
        db,
        "SELECT generation v FROM volume_generations WHERE volume=? AND retired=0",
        vec![text(&v.0)],
    );
    if deleting && live.as_deref().is_some_and(|g| g != generation) {
        return Err(Errno::ESTALE);
    }
    if deleting || live.is_some() || !generation.starts_with("legacy-") {
        purge_volume(db, v);
    }
    db.run(
        "UPDATE volume_generations SET retired=1 WHERE volume=? AND retired=0",
        vec![text(&v.0)],
    );
    db.run(
        "INSERT OR REPLACE INTO volume_generations VALUES(?,?,?)",
        vec![text(&v.0), text(generation), int(u8::from(deleting))],
    );
    Ok(true)
}

fn fence_action_generation(
    db: &mut Db,
    volume: &VolumeId,
    generation: Option<&str>,
    abandon: bool,
) -> VResult<()> {
    // Abandon carries an existing upload capability. It may release its reservation after
    // credentials expire, but only a freshly authorized request can activate a generation.
    if abandon && let Some(generation) = generation {
        if number(
            db,
            "SELECT 1 n FROM volume_generations WHERE volume=? AND generation=? AND retired=0",
            vec![text(&volume.0), text(generation)],
        )
        .is_none()
        {
            return Err(Errno::ESTALE);
        }
        return Ok(());
    }
    fence_volume_generation(db, volume, generation, false).map(|_| ())
}

fn save_status_with_rekey(
    db: &mut Db,
    v: &VolumeId,
    id: &[u8; 16],
    hash: &Digest,
    status: &w::Status,
    rekey_required: bool,
) -> VResult<()> {
    db.run(
        "INSERT OR IGNORE INTO receipts(volume,op_id,payload_hash,status,rekey_required) VALUES(?,?,?,?,?)",
        vec![
            text(&v.0),
            text(&STANDARD.encode(id)),
            text(&hex(hash)),
            text(&json(status)?),
            int(u8::from(rekey_required)),
        ],
    );
    Ok(())
}
fn save_status(
    db: &mut Db,
    v: &VolumeId,
    id: &[u8; 16],
    hash: &Digest,
    status: &w::Status,
) -> VResult<()> {
    save_status_with_rekey(db, v, id, hash, status, false)
}
fn status_with_rekey(db: &Db, v: &VolumeId, id: &[u8; 16]) -> VResult<(w::Status, bool)> {
    #[derive(Deserialize)]
    struct ReceiptRow {
        status: String,
        #[serde(default)]
        rekey_required: u8,
    }
    let Some(row) = db
        .rows::<ReceiptRow>(
            "SELECT status, rekey_required FROM receipts WHERE volume=? AND op_id=?",
            vec![text(&v.0), text(&STANDARD.encode(id))],
        )
        .pop()
    else {
        return Ok((w::Status::Pending, false));
    };
    Ok((parse(&row.status)?, row.rekey_required != 0))
}
fn status(db: &Db, v: &VolumeId, id: &[u8; 16]) -> VResult<w::Status> {
    status_with_rekey(db, v, id).map(|(s, _)| s)
}
/// Return `true` iff `v` has at least one non-aborted (committed or unrecognized/legacy) receipt.
/// Aborted `Commit`/`Receive` receipts (`Status::Aborted`) never publish a volume head and must
/// not block idempotent `InitVolumeMode` retries during `adopt_receive_initial_epoch`.
fn has_committed_receipt(db: &Db, v: &VolumeId) -> bool {
    let statuses = strings(
        db,
        "SELECT DISTINCT status v FROM receipts WHERE volume = ?",
        vec![text(&v.0)],
    );
    statuses.into_iter().any(|raw| match parse::<w::Status>(&raw) {
        Ok(w::Status::Aborted { .. } | w::Status::Pending) => false,
        Ok(w::Status::Committed(_)) | Err(_) => true,
    })
}

impl Grant {
    pub(crate) fn has_caller_kem_kid(&self, kid: &str) -> bool {
        self.kem_kid_hex.as_deref() == Some(kid)
            || self.caller_keys.iter().any(|k| k.kem_kid_hex == kid)
    }

    pub(crate) fn caller_key_for_dsa(
        &self,
        dsa_kid_hex: &str,
    ) -> Option<(Option<String>, [u8; pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN])> {
        let decode_and_check = |pk_b64: &str| {
            let pk = auth::decode_b64url_exact::<{ pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN }>(
                pk_b64,
                "ml_dsa_87_pk_b64",
            )
            .ok()?;
            (pqc_auth::volume_key_id_hex(&pk) == dsa_kid_hex).then_some(pk)
        };
        if self.dsa_kid_hex.as_deref() == Some(dsa_kid_hex)
            && let Some(pk_b64) = self.ml_dsa_87_pk_b64.as_deref()
            && let Some(pk) = decode_and_check(pk_b64)
        {
            return Some((self.kem_kid_hex.clone(), pk));
        }
        for key in &self.caller_keys {
            if key.dsa_kid_hex == dsa_kid_hex
                && let Some(pk) = decode_and_check(&key.ml_dsa_87_pk_b64)
            {
                return Some((Some(key.kem_kid_hex.clone()), pk));
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn caller_dsa_pk_for(
        &self,
        dsa_kid_hex: &str,
    ) -> Option<[u8; pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN]> {
        self.caller_key_for_dsa(dsa_kid_hex).map(|(_, pk)| pk)
    }

    pub(crate) fn can_use_public_unencrypted(&self, _volume: &VolumeId) -> bool {
        self.allow_public_unencrypted
    }

    pub(crate) fn can_revoke_members(&self) -> bool {
        self.can_write && (self.admin || self.tenant_admin || !self.tenant.starts_with("org-"))
    }

    pub(crate) fn permits(&self, volume: &VolumeId, action: &Action) -> bool {
        let (needs_read, needs_write) = match action {
            Action::Stat { .. } => (true, false),
            Action::RevokedKids | Action::ActiveWrapHolders => (false, false),
            Action::InstallApprovedWrap { .. } => (false, true),
            Action::CheckApprovedWrapReceipt {
                fence_if_absent, ..
            } => (false, *fence_if_absent),
            Action::Begin { .. } | Action::Seal { .. } | Action::Abandon { .. } => (false, true),
            Action::Rpc(Op::Hello { .. } | Op::FormatVersion {}) => (false, false),
            Action::Rpc(Op::Fork { .. }) => (true, true),
            Action::Rpc(op) => (!op.writes(), op.writes()),
        };
        (self.can_read || self.can_write)
            && (!needs_read || self.can_read)
            && (!needs_write || self.can_write)
            && self.scope.allows_volume(&volume.0, needs_write)
    }
}

#[cfg(all(test, unix))]
pub(crate) fn test_storage_db(tenant: &str) -> Db {
    let mut db = Db::testing(&[SCHEMA]);
    db.run(
        "INSERT INTO schema_meta(version,tenant,store_incarnation,checkpoint_seq,checkpoint_nonce,publication_seq) VALUES(4,?,1,1,'start',1)",
        vec![text(tenant)],
    );
    db
}

#[cfg(test)]
fn dispatch(db: &mut Db, cmd: Command, quota: u64, retain: u64) -> VolResult<serde_json::Value> {
    let fork_allow_public = cmd.grant.allow_public_unencrypted;
    dispatch_with_fork_policy(db, cmd, quota, retain, fork_allow_public, None)
}

fn dispatch_with_fork_policy(
    db: &mut Db,
    cmd: Command,
    quota: u64,
    retain: u64,
    fork_allow_public: bool,
    iam_allowed_kids: Option<&[String]>,
) -> VolResult<serde_json::Value> {
    let Command {
        grant: g,
        volume: v,
        action,
    } = cmd;
    validate_volume(&v)?;
    if !g.permits(&v, &action) {
        return Err(Errno::EACCES.into());
    }
    fence_action_generation(
        db,
        &v,
        g.volume_generation.as_deref(),
        matches!(action, Action::Abandon { .. }),
    )?;
    if number(
        db,
        "SELECT 1 n FROM quarantined_volumes WHERE volume=?",
        vec![text(&v.0)],
    )
    .is_some()
        && !matches!(
            action,
            Action::Rpc(Op::Hello { .. } | Op::FormatVersion {} | Op::RunGc {} | Op::Status { .. })
                | Action::RevokedKids
                | Action::ActiveWrapHolders
        )
    {
        return Err(Errno::EIO.into());
    }
    let scoped = !g.scope.volume_ids.is_empty();
    if scoped {
        ensure_volume_index(db, &v);
    }
    let value = match action {
        Action::Rpc(Op::RunGc {}) if g.tenant_admin => {
            serde_json::to_value(Reply::Gc(collect(db, retain)?))
        }
        Action::Rpc(op) => serde_json::to_value(rpc_with_fork_policy(
            db,
            &g,
            &v,
            op,
            fork_allow_public,
            iam_allowed_kids,
        )?),
        Action::Begin {
            pack_id,
            size,
            lease,
        } => serde_json::to_value(begin(db, &g, &v, lease, &pack_id, size, quota)?),
        Action::Seal {
            pack_id,
            id,
            lease,
            key_epoch,
            origin_lineage_id,
            entries,
            etag,
        } => serde_json::to_value(seal_with_lineage(
            db,
            &g,
            &v,
            lease,
            &pack_id,
            &id,
            key_epoch,
            origin_lineage_id,
            (etag, entries),
        )?),
        Action::Abandon { pack_id, id } => {
            abandon(db, &v, &pack_id, &id);
            Ok(serde_json::Value::Null)
        }
        Action::RevokedKids => serde_json::to_value(list_revoked_kids(db, &v)),
        Action::ActiveWrapHolders => serde_json::to_value(active_wrap_holders_db(
            db,
            &v,
            g.kem_kid_hex.as_deref(),
        )?),
        Action::InstallApprovedWrap {
            wrap,
            request_id,
            attempt_seq,
        } => {
            if !g.can_revoke_members() {
                return Err(Errno::EACCES.into());
            }
            let mut keys = g.caller_keys.clone();
            if let (Some(kem), Some(dsa), Some(pk)) = (
                g.kem_kid_hex.clone(),
                g.dsa_kid_hex.clone(),
                g.ml_dsa_87_pk_b64.clone(),
            ) && !keys.iter().any(|k| k.dsa_kid_hex == dsa && k.kem_kid_hex == kem)
            {
                keys.push(CallerPqcKey {
                    kem_kid_hex: kem,
                    dsa_kid_hex: dsa,
                    ml_dsa_87_pk_b64: pk,
                });
            }
            install_approved_wrap_with_receipt_db(
                db,
                &v,
                &wrap,
                &keys,
                request_id.as_deref(),
                attempt_seq,
            )
            .map_err(InstallWrapErr::to_vol_err)?;
            Ok(serde_json::json!({ "ok": true }))
        }
        Action::CheckApprovedWrapReceipt {
            request_id,
            recipient_kid_hex,
            fence_if_absent,
            fence_attempt_seq,
        } => {
            if fence_if_absent && !g.can_revoke_members() {
                return Err(Errno::EACCES.into());
            }
            let (reply, _) = check_approved_wrap_receipt_db(
                db,
                &v,
                &request_id,
                recipient_kid_hex.as_deref(),
                fence_if_absent,
                fence_attempt_seq,
            )?;
            Ok(serde_json::to_value(&reply).map_err(|_| Errno::EIO)?)
        }
        Action::Stat {
            pack_id,
            read,
            range,
        } => {
            writer_head(db, &v, &g)?;
            let uploading = number(db, "SELECT p.size n FROM packs p JOIN staging_pins s USING(pack_id) JOIN writer_leases l USING(volume,incarnation,fence)
                   WHERE p.pack_id=? AND s.volume=? AND l.owner=? AND s.verified=1 AND s.expires>?4 AND l.expires>?4
                   AND EXISTS(SELECT 1 FROM staged_blocks WHERE pin=s.id)",vec![text(&pack_id.0),text(&v.0),text(&g.owner),int(auth::now())]);
            if scoped && uploading.is_none() && !visible_pack(db, &v, &pack_id.0) {
                return Err(Errno::ENOENT.into());
            }
            let size = uploading
                .or_else(|| {
                    number(
                        db,
                        "SELECT size n FROM packs WHERE pack_id=? AND status='sealed'",
                        vec![text(&pack_id.0)],
                    )
                })
                .ok_or(Errno::ENOENT)?;
            if read && scoped {
                let (first, last) = range
                    .as_deref()
                    .and_then(|r| os_core::byte_range(r, size))
                    .ok_or(Errno::EACCES)?;
                let range_end = last.checked_add(1).ok_or(Errno::EACCES)?;
                let now_ts = auth::now();
                let expected_entries = number(
                    db,
                    "SELECT entry_count n FROM packs WHERE pack_id = ?",
                    vec![text(&pack_id.0)],
                );
                let total_entries = number(
                    db,
                    "SELECT COUNT(*) n FROM pack_entries WHERE pack_id = ?",
                    vec![text(&pack_id.0)],
                );
                let valid_index = expected_entries.is_some()
                    && total_entries == expected_entries
                    && total_entries != Some(0);
                // H7: A pack created/sealed exclusively by `v` with zero foreign volume references
                // keeps ownership even after individual unreachable entries expire from `v`'s
                // `volume_blocks` while another live entry stays visible (so `cowfsck` trailer
                // checks and full-pack OCI export continue to succeed without leaking foreign
                // volumes' packs).
                let exclusive_owner =
                    valid_index && is_exclusive_pack_owner(db, &pack_id.0, &v, now_ts);
                if !exclusive_owner {
                    let payload_bytes = number(
                        db,
                        "SELECT COALESCE(MAX(end_offset), 0) n FROM pack_entries WHERE pack_id = ?",
                        vec![text(&pack_id.0)],
                    )
                    .unwrap_or(0);
                    // Sealing validates contiguous, disjoint payload entries in `[0, payload_bytes)`.
                    // Count authorized bytes covering the requested payload intersection, including
                    // entries staged by this live writer.
                    let payload_req_end = range_end.min(payload_bytes);
                    let payload_req_len = payload_req_end.saturating_sub(first);
                    let covered = if payload_req_len > 0 {
                        number(
                            db,
                            "SELECT COALESCE(SUM(MIN(e.end_offset,?3)-MAX(e.offset,?2)),0) n
                             FROM pack_entries e WHERE e.pack_id=?1 AND e.offset<?3 AND e.end_offset>?2 AND
                             (EXISTS(SELECT 1 FROM volume_blocks b WHERE b.volume=?4 AND b.digest=e.digest)
                              OR EXISTS(SELECT 1 FROM staging_pins s JOIN writer_leases l USING(volume,incarnation,fence)
                                JOIN staged_blocks b ON b.pin=s.id WHERE s.volume=?4 AND s.pack_id=?1 AND s.verified=1
                                AND l.owner=?5 AND s.expires>?6 AND l.expires>?6 AND b.digest=e.digest AND b.offset=e.offset))",
                            vec![
                                text(&pack_id.0),
                                int(first),
                                int(payload_req_end),
                                text(&v.0),
                                text(&g.owner),
                                int(now_ts),
                            ],
                        )
                    } else {
                        Some(0)
                    };
                    if covered != Some(payload_req_len) {
                        return Err(Errno::EACCES.into());
                    }
                    // Trailer + footer bytes `[payload_bytes, size)` summarize every entry in the
                    // pack. For shared or legacy (`owner_volume IS NULL`) packs, allow reading them
                    // ONLY when EVERY `pack_entries` row belongs to volume `v`.
                    if range_end > payload_bytes {
                        let foreign_entries = number(
                            db,
                            "SELECT COUNT(*) n FROM pack_entries e
                             WHERE e.pack_id = ?1
                               AND NOT (
                                 EXISTS(SELECT 1 FROM volume_blocks b WHERE b.volume = ?2 AND b.digest = e.digest)
                                 OR EXISTS(
                                   SELECT 1 FROM staging_pins s JOIN writer_leases l USING(volume,incarnation,fence)
                                   JOIN staged_blocks b ON b.pin = s.id
                                   WHERE s.volume = ?2 AND s.pack_id = ?1 AND s.verified = 1
                                     AND l.owner = ?3 AND s.expires > ?4 AND l.expires > ?4
                                     AND b.digest = e.digest AND b.offset = e.offset
                                 )
                               )",
                            vec![
                                text(&pack_id.0),
                                text(&v.0),
                                text(&g.owner),
                                int(now_ts),
                            ],
                        );
                        if !valid_index || foreign_entries != Some(0) {
                            return Err(Errno::EACCES.into());
                        }
                    }
                }
            }
            serde_json::to_value(size)
        }
    };
    value.map_err(|_| Errno::EIO.into())
}
fn rpc(db: &mut Db, g: &Grant, v: &VolumeId, op: Op) -> VolResult<Reply> {
    rpc_with_fork_policy(db, g, v, op, g.allow_public_unencrypted, None)
}

fn rpc_with_fork_policy(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    op: Op,
    fork_allow_public: bool,
    iam_allowed_kids: Option<&[String]>,
) -> VolResult<Reply> {
    let scoped = !g.scope.volume_ids.is_empty();
    match op {
        Op::Hello { versions } => {
            use abi::contract::{Boundary, Hello, negotiate};
            let boundary = Boundary::Volume;
            let ours = Hello {
                boundary,
                versions: vec![boundary.version()],
            };
            let version =
                negotiate(&ours, &Hello { boundary, versions }).ok_or(Errno::EPROTONOSUPPORT)?;
            Ok(Reply::Version {
                version,
                tenant: g.tenant.clone(),
            })
        }
        Op::FormatVersion {} => Ok(Reply::Version {
            version: cowtree::COWFS_FORMAT_VERSION,
            tenant: g.tenant.clone(),
        }),
        Op::CreateVolume {
            head: h,
            nodes,
            encryption_mode,
            initial_epoch,
        } => {
            if h.volume != *v {
                return Err(Errno::EINVAL.into());
            }
            if h.format_version != cowtree::COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT.into());
            }
            if let (Some(explicit), Some(he)) = (encryption_mode, h.encryption.as_ref())
                && explicit != he.mode
            {
                return Err(Errno::EINVAL.into());
            }
            let requested_mode = encryption_mode.or_else(|| h.encryption.as_ref().map(|e| e.mode));
            let mut new = fresh(db, v, h.root)?;
            let meta = if let Some(existing) = load_encryption_meta(db, v)? {
                if let Some(req_mode) = requested_mode
                    && req_mode != existing.mode
                {
                    if existing.mode.is_encrypted() && !req_mode.is_encrypted() {
                        return Err(Errno::EACCES.into());
                    }
                    return Err(Errno::EINVAL.into());
                }
                match existing.mode {
                    VolumeEncryptionMode::PublicUnencrypted => {
                        if initial_epoch.is_some() {
                            return Err(Errno::EINVAL.into());
                        }
                        // Phase 3 R6 (R5-H8): Never trust previously persisted `InitVolumeMode`
                        // `PublicUnencrypted` past staging expiry — re-verify active authorization!
                        if !g.can_use_public_unencrypted(v) {
                            return Err(Errno::EACCES.into());
                        }
                    }
                    VolumeEncryptionMode::Encrypted => {
                        let populated_genesis = h.root != CasDigest::ZERO || !nodes.is_empty();
                        if populated_genesis && initial_epoch.is_none() {
                            return Err(Errno::EINVAL.into());
                        }
                        if let Some(ref he) = h.encryption
                            && !he.origin_lineage_id.is_zero()
                            && he.origin_lineage_id != existing.origin_lineage_id
                        {
                            return Err(Errno::EINVAL.into());
                        }
                        if let Some(ref upd) = initial_epoch {
                            if wrap_count(db, v) > 0 || volume_ever_initialized_wraps(db, v) {
                                return Err(Errno::EEXIST.into());
                            }
                            if upd.new_key_epoch != existing.key_epoch
                                || upd.origin_lineage_id != existing.origin_lineage_id
                            {
                                return Err(Errno::EINVAL.into());
                            }
                            verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                        }
                    }
                }
                existing
            } else {
                let mode = requested_mode.unwrap_or(VolumeEncryptionMode::Encrypted);
                match mode {
                    VolumeEncryptionMode::PublicUnencrypted => {
                        if initial_epoch.is_some() {
                            return Err(Errno::EINVAL.into());
                        }
                        if !g.can_use_public_unencrypted(v) {
                            return Err(Errno::EACCES.into());
                        }
                        VolumeEncryptionMeta::public_unencrypted()
                    }
                    VolumeEncryptionMode::Encrypted => {
                        let populated_genesis = h.root != CasDigest::ZERO || !nodes.is_empty();
                        if populated_genesis && initial_epoch.is_none() {
                            return Err(Errno::EINVAL.into());
                        }
                        let lineage = if let Some(ref upd) = initial_epoch {
                            if upd.new_key_epoch != KEY_EPOCH_INITIAL {
                                return Err(Errno::EINVAL.into());
                            }
                            if let Some(ref he) = h.encryption
                                && !he.origin_lineage_id.is_zero()
                                && he.origin_lineage_id != upd.origin_lineage_id
                            {
                                return Err(Errno::EINVAL.into());
                            }
                            verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                            upd.origin_lineage_id
                        } else if let Some(ref he) = h.encryption
                            && !he.origin_lineage_id.is_zero()
                        {
                            he.origin_lineage_id
                        } else {
                            generate_lineage_id()?
                        };
                        VolumeEncryptionMeta::encrypted(lineage, KEY_EPOCH_INITIAL)?
                    }
                }
            };
            verify_nodes(
                db,
                v,
                h.root,
                &nodes,
                NodeScope::SuppliedOnly,
                &HashSet::new(),
                &meta,
            )?;
            save_encryption_meta(db, v, &meta)?;
            if let Some(ref upd) = initial_epoch {
                save_key_epoch_update(db, v, upd);
            }
            new.encryption = Some(meta);
            save(db, &new);
            Ok(Reply::Head(new))
        }
        Op::ReadHead {} => Ok(Reply::Head(head_with_encryption(db, v)?)),
        Op::ListVolumes {} => Ok(Reply::Heads(
            strings(db, "SELECT volume v FROM volumes ORDER BY volume", vec![])
                .into_iter()
                .filter(|id| g.scope.allows_volume(id, false))
                .map(|id| head_with_encryption(db, &VolumeId(id)))
                .collect::<VResult<_>>()?,
        )),
        Op::AttachRw { mode } => {
            let mut h = head_with_encryption(db, v)?;
            // Once a `PublicUnencrypted` catalog sysroot has been committed or forked
            // (`epoch >= 1`), it is permanently immutable — refuse further RW writer leases
            // (`EROFS`). Initial publish at `epoch == 0` requires explicit `allow_public_unencrypted`.
            if h.encryption.as_ref().is_some_and(|m| !m.mode.is_encrypted()) {
                if h.epoch >= 1 {
                    return Err(Errno::EROFS.into());
                }
                if !g.can_use_public_unencrypted(v) {
                    return Err(Errno::EACCES.into());
                }
            }
            let busy = number(
                db,
                "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
                vec![text(&v.0), int(auth::now())],
            )
            .is_some();
            let mut forked_from = None;
            if mode == WriterMode::ForceTakeover && !g.admin {
                return Err(Errno::EACCES.into());
            }
            if busy {
                match mode {
                    WriterMode::Exclusive => return Err(Errno::EBUSY.into()),
                    WriterMode::ForkOnBusy => {
                        if !g.can_read {
                            return Err(Errno::EACCES.into());
                        }
                        let dest = VolumeId(g.fork_destination.clone().ok_or(Errno::EACCES)?);
                        fence_volume_generation(db, &dest, g.fork_generation.as_deref(), false)?;
                        h = fresh(db, &dest, h.root)?;
                        h.parent_volume = Some(v.clone());
                        h.ephemeral_if_unmodified = true;
                        copy_volume_encryption_for_fork(
                            db,
                            v,
                            &dest,
                            &mut h,
                            fork_allow_public,
                        )?;
                        if h.encryption.as_ref().is_some_and(|m| !m.mode.is_encrypted())
                            && h.epoch >= 1
                        {
                            return Err(Errno::EROFS.into());
                        }
                        forked_from = Some(v.clone());
                    }
                    WriterMode::ForceTakeover => {}
                }
            }
            h.fence = next(h.fence)?;
            save(db, &h);
            Ok(grant_writer(db, g, h, forked_from))
        }
        Op::BeginReceive {} => {
            let mut h = fresh(db, v, CasDigest::ZERO)?;
            h.fence = 1;
            h.encryption = Some(ensure_volume_encryption(db, v)?);
            Ok(grant_writer(db, g, h, None))
        }
        Op::Renew { lease } => {
            verify_lease(db, &writer_head(db, v, g)?, lease, g)?;
            let expires = auth::now() + w::WRITER_LEASE_TTL_SECS;
            db.run(
                "UPDATE writer_leases SET expires=? WHERE volume=?",
                vec![int(expires), text(&v.0)],
            );
            let time = auth::now();
            for table in ["staging_pins", "staged_nodes"] {
                db.run(
                    &format!("UPDATE {table} SET expires=? WHERE volume=? AND incarnation=? AND fence=? AND expires>?"),
                    vec![int(time + w::STAGING_PIN_TTL_SECS), text(&v.0), int(lease.incarnation), int(lease.fence), int(time)],
                );
            }
            Ok(Reply::Renewed { expires })
        }
        Op::DetachRw { lease } => {
            verify_lease(db, &writer_head(db, v, g)?, lease, g)?;
            db.run("DELETE FROM writer_leases WHERE volume=?", vec![text(&v.0)]);
            Ok(Reply::Done)
        }
        Op::PinRo {
            snapshot: name,
            root,
        } => {
            let mut h = head_with_encryption(db, v)?;
            if let Some(s) = name {
                let snap = snapshot(db, v, &s)?;
                h.root = snap.root;
                h.epoch = snap.epoch;
            }
            if let Some(root) = root {
                let prior_pin = number(
                    db,
                    "SELECT 1 n FROM ro_pins WHERE volume=? AND root=? AND owner=? LIMIT 1",
                    vec![text(&v.0), text(&hex(&root)), text(&g.owner)],
                )
                .is_some();
                if !(authorized_root(db, v, &root) || prior_pin)
                    || node_kind(db, &root, -1).is_err()
                {
                    return Err(Errno::ESTALE.into());
                }
                h.root = root;
            }
            node_kind(db, &h.root, -1)?;
            let pin_id = auth::random_token();
            db.run(
                "INSERT INTO ro_pins VALUES(?,?,?,?,?)",
                vec![
                    text(&pin_id),
                    text(&v.0),
                    text(&g.owner),
                    text(&hex(&h.root)),
                    int(auth::now() + w::RO_PIN_TTL_SECS),
                ],
            );
            sync_root(db, v, &hex(&h.root));
            Ok(Reply::Pinned {
                head: h,
                pin_id,
                expires: auth::now() + w::RO_PIN_TTL_SECS,
            })
        }
        Op::RenewRo { pin_id } => {
            let sql = "UPDATE ro_pins SET expires=? WHERE pin_id=? AND volume=? AND owner=? AND expires>? RETURNING 1 n";
            let args = vec![
                int(auth::now() + w::RO_PIN_TTL_SECS),
                text(&pin_id),
                text(&v.0),
                text(&g.owner),
                int(auth::now()),
            ];
            if number(db, sql, args).is_none() {
                return Err(Errno::ESTALE.into());
            }
            Ok(Reply::Renewed {
                expires: auth::now() + w::RO_PIN_TTL_SECS,
            })
        }
        Op::UnpinRo { pin_id } => {
            if let Some(root) = string(
                db,
                "DELETE FROM ro_pins WHERE pin_id=? AND volume=? AND owner=? RETURNING root v",
                vec![text(&pin_id), text(&v.0), text(&g.owner)],
            ) {
                sync_root(db, v, &root);
            }
            Ok(Reply::Done)
        }
        Op::GetNode { digest } => {
            writer_head(db, v, g)?;
            let key = hex(&digest);
            if let Some(bytes) = staged_node(db, g, v, &key) {
                return Ok(Reply::Node(STANDARD.decode(bytes).map_err(|_| Errno::EIO)?));
            }
            if scoped && !visible_node(db, v, &key) {
                return Err(Errno::ENOENT.into());
            }
            let data = string(
                db,
                "SELECT data_b64 v FROM nodes WHERE digest=?",
                vec![text(&key)],
            )
            .ok_or(Errno::ENOENT)?;
            Ok(Reply::Node(STANDARD.decode(data).map_err(|_| Errno::EIO)?))
        }
        Op::LookupBlock { digest } => {
            writer_head(db, v, g)?;
            let key = hex(&digest);
            if let Some(loc) = staged_loc(db, g, v, &key)? {
                return Ok(Reply::Block(Some(loc)));
            }
            if scoped && !visible_block(db, v, &key) {
                return Ok(Reply::Block(None));
            }
            Ok(Reply::Block(block(db, &key)?))
        }
        Op::Commit { request } => commit(db, g, v, request, None, false),
        Op::Receive { request, snapshot } => commit(db, g, v, request, snapshot, true),
        Op::StageObjects {
            lease,
            nodes,
            packs,
            blocks,
        } => stage_objects(db, g, v, lease, nodes, packs, blocks),
        Op::Status { op_id, lease } => {
            let (mut outcome, saved_rekey) = status_with_rekey(db, v, &op_id)?;
            if matches!(
                outcome,
                w::Status::Aborted {
                    errno: Errno::ESTALE
                }
            ) && saved_rekey
            {
                return Err(VolErr::rekey_required());
            }
            if matches!(outcome, w::Status::Pending)
                && let Some(f) = lease
                && number(db, "SELECT 1 n FROM writer_leases WHERE volume=? AND incarnation=? AND fence=? AND expires>?",
                    vec![text(&v.0),int(f.incarnation),int(f.fence),int(auth::now())]).is_none()
            {
                outcome = w::Status::Aborted { errno: Errno::ESTALE };
            }
            Ok(Reply::Status(outcome))
        }
        Op::CreateSnapshot {
            name,
            head: expected,
        } => {
            let h = head(db, v)?;
            compare(db, &h, &expected, g)?;
            if !valid_id(&name) {
                return Err(Errno::EINVAL.into());
            }
            if snapshot(db, v, &name).is_ok() {
                return Err(Errno::EEXIST.into());
            }
            db.run(
                "INSERT INTO snapshots VALUES(?,?,?,?,?)",
                vec![
                    text(&v.0),
                    text(&name),
                    text(&hex(&h.root)),
                    int(h.epoch),
                    int(auth::now()),
                ],
            );
            sync_root(db, v, &hex(&h.root));
            Ok(Reply::Snapshot(snapshot(db, v, &name)?))
        }
        Op::GetSnapshot { name } => Ok(Reply::Snapshot(snapshot(db, v, &name)?)),
        Op::ListSnapshots {} => Ok(Reply::Snapshots(
            strings(
                db,
                "SELECT name v FROM snapshots WHERE volume=? ORDER BY name",
                vec![text(&v.0)],
            )
            .iter()
            .map(|n| snapshot(db, v, n))
            .collect::<VResult<_>>()?,
        )),
        Op::DeleteSnapshot {
            name,
            head: expected,
        } => {
            compare(db, &head(db, v)?, &expected, g)?;
            let old = snapshot(db, v, &name)?;
            db.run(
                "DELETE FROM snapshots WHERE volume=? AND name=?",
                vec![text(&v.0), text(&name)],
            );
            sync_root(db, v, &hex(&old.root));
            Ok(Reply::Done)
        }
        Op::Fork { request: r } => {
            if r.source_volume != *v || g.fork_destination.as_deref() != Some(&r.new_volume.0) {
                return Err(Errno::EACCES.into());
            }
            let root = r.source_root;
            let authorized = if let Some(n) = r.source_snapshot {
                snapshot(db, v, &n)?.root == root
            } else {
                authorized_root(db, v, &root)
            };
            if !authorized {
                return Err(Errno::ESTALE.into());
            }
            ensure_volume_encryption(db, v)?;
            fence_volume_generation(db, &r.new_volume, g.fork_generation.as_deref(), false)?;
            // R4 H5: Never let `Op::Fork` overwrite a deleted encrypted destination's
            // initialization marker / revoked-holder set inside the same catalog generation.
            if volume_ever_initialized_wraps(db, &r.new_volume) {
                return Err(Errno::EEXIST.into());
            }
            let mut h = fresh(db, &r.new_volume, root)?;
            h.parent_volume = Some(v.clone());
            h.ephemeral_if_unmodified = r.ephemeral_if_unmodified;
            copy_volume_encryption_for_fork(
                db,
                v,
                &r.new_volume,
                &mut h,
                fork_allow_public,
            )?;
            save(db, &h);
            Ok(Reply::Head(h))
        }
        Op::CheckNoReaders {} => {
            readers(db, v)?;
            Ok(Reply::Done)
        }
        Op::DeleteVolume {
            expected,
            only_unmodified,
        } => {
            let h = head(db, v)?;
            if let Some(e) = expected {
                compare(db, &h, &e, g)?;
            } else if number(
                db,
                "SELECT 1 n FROM writer_leases WHERE volume=? AND expires>?",
                vec![text(&v.0), int(auth::now())],
            )
            .is_some()
            {
                return Err(Errno::EBUSY.into());
            }
            let enc_meta = load_encryption_meta(db, v)?;
            // B3: A committed `PublicUnencrypted` catalog sysroot (`epoch >= 1`) is permanently
            // protected against deletion by ordinary writers so pinned boot cannot be broken;
            // retirement requires `/internal/catalog-delete` or explicit `tenant_admin` scope.
            if enc_meta.as_ref().is_some_and(|m| !m.mode.is_encrypted())
                && h.epoch >= 1
                && !g.tenant_admin
            {
                return Err(Errno::EROFS.into());
            }
            // H5: Deleting an initialized encrypted volume while its catalog generation remains
            // live MUST require an active non-revoked wrap holder (matching `ReformatVolume` H10),
            // so an unapproved writer cannot wipe the volume and reopen caller-only genesis.
            // Internal catalog/sysroot deletion uses `/internal/catalog-delete` (`purge_volume`).
            let initialized_enc_pin = if let Some(meta) =
                enc_meta.as_ref().filter(|m| m.mode.is_encrypted())
                && volume_ever_initialized_wraps(db, v)
            {
                let holders = active_wrap_holders_db(db, v, None)?;
                let caller_approved = holders
                    .active_kids
                    .iter()
                    .chain(holders.pending_replacement_kids.iter())
                    .any(|kid| g.has_caller_kem_kid(kid) && !is_kid_revoked(db, v, kid));
                if !caller_approved {
                    return Err(Errno::EACCES.into());
                }
                Some(
                    load_persisted_active_wrap_epoch(db, v)
                        .or_else(|| resolve_active_wrap_epoch(db, v, meta))
                        .unwrap_or_else(|| {
                            (lineage_id_to_hex(&meta.origin_lineage_id), meta.key_epoch)
                        }),
                )
            } else {
                None
            };
            if only_unmodified && (!h.ephemeral_if_unmodified || h.modified) {
                return Ok(Reply::Deleted(false));
            }
            readers(db, v)?;
            grace(db, &h);
            if let (Some(meta), Some((pin_lin, pin_ep))) = (enc_meta.as_ref(), initialized_enc_pin)
            {
                clear_volume_keep_revoked(db, v);
                // Retain initialization/pinned-epoch marker until `/internal/catalog-delete`
                // retires or advances `volume_generations`, preventing same-generation genesis
                // takeover after deletion.
                save_encryption_meta(db, v, meta)?;
                mark_volume_wraps_initialized(db, v);
                set_active_wrap_epoch(db, v, &pin_lin, pin_ep);
            } else {
                clear_volume(db, v);
            }
            Ok(Reply::Deleted(true))
        }
        Op::ReformatVolume {
            expected,
            head: new,
            nodes,
            encryption_mode,
            initial_epoch,
        } => {
            let h = head(db, v)?;
            compare(db, &h, &expected, g)?;
            let existing = ensure_volume_encryption(db, v)?;
            // B3: Once a `PublicUnencrypted` catalog sysroot has committed (`epoch >= 1`), it is
            // permanently immutable — refuse `ReformatVolume` even while the initial writer lease
            // is live and zero readers are pinned.
            if !existing.mode.is_encrypted() && h.epoch >= 1 {
                return Err(Errno::EROFS.into());
            }
            readers(db, v)?;
            if new.volume != *v {
                return Err(Errno::EINVAL.into());
            }
            if new.format_version != cowtree::COWFS_FORMAT_VERSION {
                return Err(Errno::EPROTONOSUPPORT.into());
            }
            if let (Some(explicit), Some(ne)) = (encryption_mode, new.encryption.as_ref())
                && explicit != ne.mode
            {
                return Err(Errno::EINVAL.into());
            }
            let target_mode = encryption_mode
                .or_else(|| new.encryption.as_ref().map(|e| e.mode))
                .unwrap_or(existing.mode);
            // NEVER allow downgrading an already-initialized `Encrypted` volume to `PublicUnencrypted`.
            if existing.mode.is_encrypted() && !target_mode.is_encrypted() {
                return Err(Errno::EACCES.into());
            }
            let was_initialized = volume_ever_initialized_wraps(db, v);
            let prev_holders = if was_initialized {
                Some(active_wrap_holders_db(db, v, None)?)
            } else {
                None
            };
            let meta = match target_mode {
                VolumeEncryptionMode::PublicUnencrypted => {
                    if initial_epoch.is_some() {
                        return Err(Errno::EINVAL.into());
                    }
                    if !g.can_use_public_unencrypted(v) {
                        return Err(Errno::EACCES.into());
                    }
                    VolumeEncryptionMeta::public_unencrypted()
                }
                VolumeEncryptionMode::Encrypted => {
                    let populated_genesis = new.root != CasDigest::ZERO || !nodes.is_empty();
                    if populated_genesis && initial_epoch.is_none() {
                        return Err(Errno::EINVAL.into());
                    }
                    // H10: Empty `ReformatVolume` (`initial_epoch: None`) on an already-initialized
                    // encrypted volume MUST require an active non-revoked wrap holder (never let
                    // an unapproved writer wipe contents and reset `wraps_initialized` to `0`!).
                    if initial_epoch.is_none() && was_initialized {
                        let caller_approved = prev_holders.as_ref().is_some_and(|h| {
                            h.active_kids
                                .iter()
                                .chain(h.pending_replacement_kids.iter())
                                .any(|kid| g.has_caller_kem_kid(kid) && !is_kid_revoked(db, v, kid))
                        });
                        if !caller_approved {
                            return Err(Errno::EACCES.into());
                        }
                    }
                    let lineage = if let Some(ref upd) = initial_epoch {
                        if upd.new_key_epoch != KEY_EPOCH_INITIAL {
                            return Err(Errno::EINVAL.into());
                        }
                        if let Some(ref ne) = new.encryption
                            && !ne.origin_lineage_id.is_zero()
                            && ne.origin_lineage_id != upd.origin_lineage_id
                        {
                            return Err(Errno::EINVAL.into());
                        }
                        verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                        upd.origin_lineage_id
                    } else if let Some(ref ne) = new.encryption
                        && !ne.origin_lineage_id.is_zero()
                    {
                        ne.origin_lineage_id
                    } else {
                        generate_lineage_id()?
                    };
                    if existing.mode.is_encrypted()
                        && existing.rekey_required
                        && lineage == existing.origin_lineage_id
                    {
                        return Err(VolErr::rekey_required());
                    }
                    VolumeEncryptionMeta::encrypted(lineage, KEY_EPOCH_INITIAL)?
                }
            };
            verify_nodes(
                db,
                v,
                new.root,
                &nodes,
                NodeScope::SuppliedOnly,
                &HashSet::new(),
                &meta,
            )?;
            grace(db, &h);
            clear_volume_keep_revoked(db, v);
            let mut h = fresh(db, v, new.root)?;
            h.fence = 1;
            save_encryption_meta(db, v, &meta)?;
            if let Some(ref upd) = initial_epoch {
                save_key_epoch_update(db, v, upd);
            } else if was_initialized && meta.mode.is_encrypted() {
                mark_volume_wraps_initialized(db, v);
                set_active_wrap_epoch(
                    db,
                    v,
                    &lineage_id_to_hex(&meta.origin_lineage_id),
                    meta.key_epoch,
                );
            }
            h.encryption = Some(meta);
            save(db, &h);
            Ok(Reply::Head(h))
        }
        Op::RotateIncarnation {} => {
            if !g.tenant_admin {
                return Err(Errno::EACCES.into());
            }
            rotate(db, &checkpoint(db)?)?;
            Ok(Reply::Head(head_with_encryption(db, v)?))
        }
        Op::ListPacks {} => {
            head(db, v)?;

            Ok(Reply::Packs(
                strings(
                    db,
                    "SELECT pack_id v FROM packs WHERE status='sealed' ORDER BY pack_id",
                    vec![],
                )
                .into_iter()
                .filter(|id| !scoped || visible_pack(db, v, id))
                .map(PackId)
                .collect(),
            ))
        }
        Op::GetEncryptionMeta {} => {
            let meta = if let Some(m) = load_encryption_meta(db, v)? {
                m
            } else if head(db, v).is_ok() {
                ensure_volume_encryption(db, v)?
            } else {
                return Err(Errno::ENOENT.into());
            };
            Ok(Reply::EncryptionMeta(meta))
        }
        Op::GetDekWraps {
            recipient_kid_hex,
            key_epoch,
        } => {
            if !w::is_valid_key_id_hex(&recipient_kid_hex) {
                return Err(Errno::EINVAL.into());
            }
            if let Some(ep) = key_epoch
                && ep < KEY_EPOCH_INITIAL
            {
                return Err(Errno::EINVAL.into());
            }
            if is_kid_revoked(db, v, &recipient_kid_hex) {
                return Err(Errno::EACCES.into());
            }
            // Non-admin callers may only fetch wraps bound to their own authenticated ML-KEM kid,
            // or a retained `pending_rotation_handoff` sole-owner wrap handed off to their new key.
            if !g.admin
                && !g.tenant_admin
                && !g.has_caller_kem_kid(&recipient_kid_hex)
                && !is_authorized_pending_rotation_handoff(db, g, v, &recipient_kid_hex)
            {
                return Err(Errno::EACCES.into());
            }
            let meta = if let Some(m) = load_encryption_meta(db, v)? {
                m
            } else if head(db, v).is_ok() {
                ensure_volume_encryption(db, v)?
            } else {
                return Err(Errno::ENOENT.into());
            };
            if !meta.mode.is_encrypted() {
                return Ok(Reply::DekWraps {
                    meta,
                    wraps: Vec::new(),
                    sealed_keyring: None,
                });
            }
            #[derive(Deserialize)]
            struct WrapRow {
                recipient_kid_hex: String,
                granter_kid_hex: String,
                origin_lineage_id: String,
                key_epoch: u32,
                wrap_json: String,
            }
            let rows = if let Some(ep) = key_epoch {
                db.rows::<WrapRow>(
                    "SELECT recipient_kid_hex, granter_kid_hex, origin_lineage_id, key_epoch, wrap_json \
                     FROM volume_dek_wraps \
                     WHERE volume_id = ? AND recipient_kid_hex = ? AND key_epoch = ? \
                     ORDER BY key_epoch DESC",
                    vec![text(&v.0), text(&recipient_kid_hex), int(ep)],
                )
            } else {
                db.rows::<WrapRow>(
                    "SELECT recipient_kid_hex, granter_kid_hex, origin_lineage_id, key_epoch, wrap_json \
                     FROM volume_dek_wraps \
                     WHERE volume_id = ? AND recipient_kid_hex = ? \
                     ORDER BY key_epoch DESC",
                    vec![text(&v.0), text(&recipient_kid_hex)],
                )
            };
            let mut wraps = Vec::with_capacity(rows.len());
            for row in rows {
                let origin_lineage_id =
                    lineage_id_from_hex(&row.origin_lineage_id).map_err(|_| Errno::EIO)?;
                wraps.push(w::StoredDekWrap {
                    recipient_kid_hex: row.recipient_kid_hex,
                    granter_kid_hex: row.granter_kid_hex,
                    origin_lineage_id,
                    key_epoch: row.key_epoch,
                    wrap_json: row.wrap_json,
                });
            }
            let load_keyring = |lineage: &LineageId, ep: KeyEpoch| -> VResult<Option<Vec<u8>>> {
                string(
                    db,
                    "SELECT sealed_keyring v FROM volume_keyrings \
                     WHERE volume_id = ? AND origin_lineage_id = ? AND key_epoch = ?",
                    vec![text(&v.0), text(&lineage_id_to_hex(lineage)), int(ep)],
                )
                .map(|b64| STANDARD.decode(b64).map_err(|_| Errno::EIO))
                .transpose()
            };
            let target_epoch = key_epoch.unwrap_or(meta.key_epoch);
            let mut sealed_keyring = load_keyring(&meta.origin_lineage_id, target_epoch)?;
            if sealed_keyring.is_none()
                && key_epoch.is_none()
                && let Some(first) = wraps.first()
                && (first.origin_lineage_id != meta.origin_lineage_id
                    || first.key_epoch != target_epoch)
            {
                sealed_keyring = load_keyring(&first.origin_lineage_id, first.key_epoch)?;
            }
            Ok(Reply::DekWraps {
                meta,
                wraps,
                sealed_keyring,
            })
        }
        Op::RotateKeyEpoch { lease, update } => {
            let h = writer_head(db, v, g)?;
            verify_lease(db, &h, lease, g)?;
            let (mut meta, min_write_epoch_u64) = ensure_volume_encryption_u64(db, v)?;
            if !meta.mode.is_encrypted() {
                return Err(Errno::EINVAL.into());
            }
            update.validate()?;
            if update.origin_lineage_id != meta.origin_lineage_id {
                return Err(Errno::EINVAL.into());
            }
            let has_wraps = wrap_count(db, v) > 0;
            let ever_initialized = volume_ever_initialized_wraps(db, v);
            let has_own_wraps = own_lineage_wrap_count(db, v, &meta.origin_lineage_id) > 0;
            let initial_seed = !has_wraps
                && !ever_initialized
                && h.epoch == 0
                && !meta.rekey_required
                && meta.key_epoch == KEY_EPOCH_INITIAL
                && min_write_epoch_u64 == u64::from(KEY_EPOCH_INITIAL)
                && update.new_key_epoch == KEY_EPOCH_INITIAL;
            // Freshly forked child (`origin_lineage_id` is brand-new with 0 wraps, parent lineage
            // is in `ancestor_lineages`, `rekey_required = true`, `epoch = 0`): accept epoch 1
            // (browser `init_epoch_one_on_empty_volume` first-mount) in addition to epoch 2.
            let fork_initial_seed = !has_own_wraps
                && h.epoch == 0
                && !meta.ancestor_lineages.is_empty()
                && meta.rekey_required
                && meta.key_epoch == KEY_EPOCH_INITIAL
                && min_write_epoch_u64 == u64::from(KEY_EPOCH_INITIAL) + 1
                && update.new_key_epoch == KEY_EPOCH_INITIAL;
            if !initial_seed && !fork_initial_seed {
                if u64::from(update.new_key_epoch) < min_write_epoch_u64 {
                    return Err(VolErr::rekey_required());
                }
                let expected_next = meta.key_epoch.checked_add(1).ok_or(Errno::ENOSPC)?;
                if update.new_key_epoch != expected_next {
                    return Err(Errno::EINVAL.into());
                }
            }
            verify_key_epoch_update(db, g, v, &update, iam_allowed_kids)?;
            save_key_epoch_update(db, v, &update);
            purge_pending_rotation_handoffs(db, v);
            meta.key_epoch = update.new_key_epoch;
            meta.min_write_epoch = update.new_key_epoch;
            meta.rekey_required = false;
            meta.validate()?;
            save_encryption_meta(db, v, &meta)?;
            Ok(Reply::EncryptionMeta(meta))
        }
        Op::InitVolumeMode {
            mode,
            initial_epoch,
        } => {
            if !mode.is_encrypted()
                && load_encryption_meta(db, v)?.is_some_and(|m| m.mode.is_encrypted())
            {
                return Err(Errno::EACCES.into());
            }
            if wrap_count(db, v) > 0 || volume_ever_initialized_wraps(db, v) {
                let existing_head = match head(db, v) {
                    Ok(h) => Some(h),
                    Err(Errno::ENOENT) => None,
                    Err(e) => return Err(e.into()),
                };
                let head_empty = existing_head
                    .as_ref()
                    .is_none_or(|h| h.epoch == 0 && !h.modified && h.root == CasDigest::ZERO);
                let has_published_state = number(
                    db,
                    "SELECT 1 n FROM snapshots WHERE volume = ? LIMIT 1",
                    vec![text(&v.0)],
                )
                .is_some()
                    || has_committed_receipt(db, v);
                if !mode.is_encrypted() || !head_empty || has_published_state {
                    return Err(Errno::EEXIST.into());
                }
                let Some(ref upd) = initial_epoch else {
                    return Err(Errno::EEXIST.into());
                };
                // Always verify caller authority, ML-DSA-87 signatures, and non-revoked recipients
                // BEFORE comparing against persisted wraps so retries fail closed cleanly.
                // Map strict-subset mismatch (`ESTALE`) to `EEXIST` because an idempotent retry of
                // `InitVolumeMode` with fewer wraps conflicts with the already-initialized manifest.
                match verify_key_epoch_update(db, g, v, upd, iam_allowed_kids) {
                    Ok(()) => {}
                    Err(Errno::ESTALE) => return Err(Errno::EEXIST.into()),
                    Err(e) => return Err(e.into()),
                }
                if let Some((em, min_write_u64)) = load_encryption_meta_u64(db, v)?
                    && matches_initialized_epoch_manifest(db, v, &em, min_write_u64, upd)?
                {
                    return Ok(Reply::EncryptionMeta(em));
                }
                return Err(Errno::EEXIST.into());
            }
            for table in ["snapshots", "staged_nodes", "staging_pins"] {
                if number(
                    db,
                    &format!("SELECT 1 n FROM {table} WHERE volume = ? LIMIT 1"),
                    vec![text(&v.0)],
                )
                .is_some()
                {
                    return Err(Errno::EEXIST.into());
                }
            }
            if has_committed_receipt(db, v) {
                return Err(Errno::EEXIST.into());
            }
            let existing_head = match head(db, v) {
                Ok(h) => Some(h),
                Err(Errno::ENOENT) => None,
                Err(e) => return Err(e.into()),
            };
            if existing_head
                .as_ref()
                .is_some_and(|h| h.epoch > 0 || h.modified)
            {
                if !mode.is_encrypted()
                    && load_encryption_meta(db, v)?.is_none_or(|m| m.mode.is_encrypted())
                {
                    return Err(Errno::EACCES.into());
                }
                return Err(Errno::EEXIST.into());
            }
            let truly_empty = existing_head
                .as_ref()
                .is_none_or(|h| h.epoch == 0 && !h.modified && h.root == CasDigest::ZERO);
            let existing_meta = load_encryption_meta(db, v)?;
            match mode {
                VolumeEncryptionMode::PublicUnencrypted => {
                    if initial_epoch.is_some() {
                        return Err(Errno::EINVAL.into());
                    }
                    if existing_meta.as_ref().is_some_and(|m| m.mode.is_encrypted()) {
                        return Err(Errno::EACCES.into());
                    }
                    if existing_head.is_some() {
                        return Err(Errno::EACCES.into());
                    }
                    if !g.can_use_public_unencrypted(v) {
                        return Err(Errno::EACCES.into());
                    }
                    let meta = VolumeEncryptionMeta::public_unencrypted();
                    save_encryption_meta(db, v, &meta)?;
                    Ok(Reply::EncryptionMeta(meta))
                }
                VolumeEncryptionMode::Encrypted => {
                    if existing_meta
                        .as_ref()
                        .is_some_and(|m| !m.mode.is_encrypted())
                        && existing_head.is_some()
                    {
                        return Err(Errno::EEXIST.into());
                    }
                    let meta = if let Some(em) = existing_meta.filter(|m| m.mode.is_encrypted()) {
                        if em.rekey_required {
                            return Err(Errno::EEXIST.into());
                        }
                        if let Some(ref upd) = initial_epoch {
                            if truly_empty {
                                verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                                let m = VolumeEncryptionMeta::encrypted(
                                    upd.origin_lineage_id,
                                    upd.new_key_epoch,
                                )?;
                                save_encryption_meta(db, v, &m)?;
                                save_key_epoch_update(db, v, upd);
                                m
                            } else {
                                if em.key_epoch != KEY_EPOCH_INITIAL
                                    || upd.new_key_epoch != em.key_epoch
                                    || upd.origin_lineage_id != em.origin_lineage_id
                                {
                                    return Err(Errno::EINVAL.into());
                                }
                                verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                                save_key_epoch_update(db, v, upd);
                                em
                            }
                        } else {
                            if em.key_epoch != KEY_EPOCH_INITIAL {
                                return Err(Errno::EEXIST.into());
                            }
                            em
                        }
                    } else if let Some(ref upd) = initial_epoch {
                        if !truly_empty && upd.new_key_epoch != KEY_EPOCH_INITIAL {
                            return Err(Errno::EINVAL.into());
                        }
                        verify_key_epoch_update(db, g, v, upd, iam_allowed_kids)?;
                        let m = VolumeEncryptionMeta::encrypted(
                            upd.origin_lineage_id,
                            upd.new_key_epoch,
                        )?;
                        save_encryption_meta(db, v, &m)?;
                        save_key_epoch_update(db, v, upd);
                        m
                    } else {
                        let m = VolumeEncryptionMeta::encrypted(
                            generate_lineage_id()?,
                            KEY_EPOCH_INITIAL,
                        )?;
                        save_encryption_meta(db, v, &m)?;
                        m
                    };
                    Ok(Reply::EncryptionMeta(meta))
                }
            }
        }
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids,
        } => {
            if !g.can_revoke_members() {
                return Err(Errno::EACCES.into());
            }
            w::validate_revoked_recipient_kids(&revoked_recipient_kids)?;
            if load_encryption_meta(db, v)?.is_none() && head(db, v).is_err() {
                return Err(Errno::ENOENT.into());
            }
            let meta = apply_revoke_on_volume(db, v, &revoked_recipient_kids)?;
            Ok(Reply::EncryptionMeta(meta))
        }
        Op::RunGc {} => Err(Errno::EACCES.into()),
    }
}

fn block(db: &Db, key: &str) -> VResult<Option<BlockLoc>> {
    string(
        db,
        "SELECT loc v FROM blocks JOIN packs USING(pack_id) WHERE digest=? AND status='sealed'",
        vec![text(key)],
    )
    .map(|s| parse(&s))
    .transpose()
}
fn node_kind(db: &Db, d: &Digest, level: i16) -> VResult<()> {
    if number(
        db,
        "SELECT 1 n FROM nodes WHERE digest=? AND kind=?",
        vec![text(&hex(d)), int(level)],
    )
    .is_none()
    {
        return Err(Errno::EIO);
    }
    Ok(())
}
// A volume's index counts distinct live parents of each immutable node or block. Adding a
// root stops at shared subtrees. Removing its last reference visits only newly unreachable
// objects. Forks stay O(1): an index is materialized on the first scoped access to a volume.
fn indexed(db: &Db, v: &VolumeId) -> bool {
    number(
        db,
        "SELECT 1 n FROM indexed_volumes WHERE volume=?",
        vec![text(&v.0)],
    )
    .is_some()
}
fn visible_node(db: &Db, v: &VolumeId, digest: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_nodes WHERE volume=? AND digest=?",
        vec![text(&v.0), text(digest)],
    )
    .is_some()
}
fn visible_block(db: &Db, v: &VolumeId, digest: &str) -> bool {
    number(
        db,
        "SELECT 1 n FROM volume_blocks WHERE volume=? AND digest=?",
        vec![text(&v.0), text(digest)],
    )
    .is_some()
}
fn visible_pack(db: &Db, v: &VolumeId, pack: &str) -> bool {
    number(db, "SELECT 1 n FROM blocks b JOIN volume_blocks v ON v.digest=b.digest WHERE b.pack_id=? AND v.volume=? LIMIT 1",
           vec![text(pack), text(&v.0)]).is_some()
}
fn clear_foreign_pack_owner(db: &mut Db, pack_id: &str, v: &VolumeId) {
    db.run(
        "UPDATE packs SET owner_volume = '' WHERE pack_id = ? AND (owner_volume IS NULL OR owner_volume != ?)",
        vec![text(pack_id), text(&v.0)],
    );
}
fn is_exclusive_pack_owner(db: &Db, pack_id: &str, v: &VolumeId, now_ts: u64) -> bool {
    let Some(owner) = string(
        db,
        "SELECT owner_volume v FROM packs WHERE pack_id = ? AND owner_volume IS NOT NULL",
        vec![text(pack_id)],
    ) else {
        return false;
    };
    if owner.is_empty() || owner != v.0 {
        return false;
    }
    let has_foreign_block = number(
        db,
        "SELECT 1 n FROM pack_entries e \
         JOIN volume_blocks vb ON vb.digest = e.digest \
         WHERE e.pack_id = ?1 AND vb.volume != ?2 LIMIT 1",
        vec![text(pack_id), text(&v.0)],
    )
    .is_some();
    if has_foreign_block {
        return false;
    }
    let has_foreign_stage = number(
        db,
        "SELECT 1 n FROM staging_pins sp \
         WHERE sp.pack_id = ?1 AND sp.volume != ?2 AND sp.expires > ?3 LIMIT 1",
        vec![text(pack_id), text(&v.0), int(now_ts)],
    )
    .is_some();
    if has_foreign_stage {
        return false;
    }
    number(
        db,
        "SELECT 1 n FROM staging_pins sp \
         JOIN staged_blocks sb ON sb.pin = sp.id \
         JOIN pack_entries e ON e.pack_id = ?1 AND e.digest = sb.digest \
         WHERE sp.volume != ?2 AND sp.expires > ?3 LIMIT 1",
        vec![text(pack_id), text(&v.0), int(now_ts)],
    )
    .is_none()
}
fn change_ref(db: &mut Db, table: &str, v: &VolumeId, digest: &str, add: bool) -> bool {
    let args = vec![text(&v.0), text(digest)];
    if add {
        return number(
            db,
            &format!(
                "INSERT INTO {table} VALUES(?,?,1) ON CONFLICT(volume,digest) DO UPDATE SET refs=refs+1 RETURNING refs n"
            ),
            args,
        ) == Some(1);
    }
    if number(
        db,
        &format!("DELETE FROM {table} WHERE volume=? AND digest=? AND refs=1 RETURNING 1 n"),
        args.clone(),
    )
    .is_some()
    {
        return true;
    }
    db.run(
        &format!("UPDATE {table} SET refs=refs-1 WHERE volume=? AND digest=?"),
        args,
    );
    false
}
fn sync_root(db: &mut Db, v: &VolumeId, root: &str) {
    if !indexed(db, v) {
        return;
    }
    let args = vec![text(&v.0), text(root)];
    let existing = number(
        db,
        "SELECT expires n FROM volume_roots WHERE volume=? AND root=?",
        args.clone(),
    );
    // Zero denotes a timeless head/snapshot. Timed pins contribute their latest live expiry.
    let expires = number(
        db,
        "SELECT MIN(n) n FROM (
          SELECT 0 n FROM volumes WHERE volume=?1 AND root=?2 UNION ALL
          SELECT 0 FROM snapshots WHERE volume=?1 AND root=?2 UNION ALL
          SELECT MAX(expires) FROM (
            SELECT expires FROM ro_pins WHERE volume=?1 AND root=?2 AND expires>?3 UNION ALL
            SELECT expires FROM grace_pins WHERE volume=?1 AND root=?2 AND expires>?3)
          ) HAVING MIN(n) IS NOT NULL",
        vec![text(&v.0), text(root), int(auth::now())],
    );
    if existing == expires {
        return;
    }
    if let Some(end) = expires {
        db.run(
            "INSERT OR REPLACE INTO volume_roots VALUES(?,?,?)",
            vec![text(&v.0), text(root), int(end)],
        );
    } else {
        db.run("DELETE FROM volume_roots WHERE volume=? AND root=?", args);
    }
    if existing.is_some() == expires.is_some() {
        return;
    }
    let add = expires.is_some();
    let mut work = vec![root.to_owned()];
    while let Some(node) = work.pop() {
        if change_ref(db, "volume_nodes", v, &node, add) {
            work.extend(strings(
                db,
                "SELECT child v FROM node_edges WHERE parent=?",
                vec![text(&node)],
            ));
            for block in strings(
                db,
                "SELECT digest v FROM node_blocks WHERE parent=?",
                vec![text(&node)],
            ) {
                change_ref(db, "volume_blocks", v, &block, add);
            }
        }
    }
}
fn ensure_volume_index(db: &mut Db, v: &VolumeId) {
    let roots = if indexed(db, v) {
        strings(
            db,
            "SELECT root v FROM volume_roots WHERE volume=? AND expires>0 AND expires<=?",
            vec![text(&v.0), int(auth::now())],
        )
    } else {
        db.run("INSERT INTO indexed_volumes VALUES(?)", vec![text(&v.0)]);
        strings(db,"SELECT root v FROM volumes WHERE volume=?1 UNION SELECT root FROM snapshots WHERE volume=?1
          UNION SELECT root FROM ro_pins WHERE volume=?1 AND expires>?2 UNION SELECT root FROM grace_pins WHERE volume=?1 AND expires>?2",vec![text(&v.0),int(auth::now())])
    };
    for root in roots {
        sync_root(db, v, &root);
    }
}
#[derive(Default)]
struct Marks {
    incomplete: bool,
    nodes: HashSet<String>,
    blocks: HashSet<String>,
    packs: HashSet<String>,
}
fn roots(db: &Db) -> Vec<String> {
    strings(
        db,
        "SELECT root v FROM volumes UNION SELECT root FROM snapshots UNION SELECT root FROM ro_pins WHERE expires>?1 UNION SELECT root FROM grace_pins WHERE expires>?1",
        vec![int(auth::now())],
    )
}
fn mark(db: &Db, mut stack: Vec<String>) -> VResult<Marks> {
    let mut marks = Marks::default();
    while let Some(node) = stack.pop() {
        if !marks.nodes.insert(node.clone()) {
            continue;
        }
        if number(
            db,
            "SELECT 1 n FROM nodes WHERE digest=?",
            vec![text(&node)],
        )
        .is_none()
        {
            marks.incomplete = true;
            continue;
        }
        stack.extend(strings(
            db,
            "SELECT child v FROM node_edges WHERE parent=?",
            vec![text(&node)],
        ));
        for d in strings(
            db,
            "SELECT digest v FROM node_blocks WHERE parent=?",
            vec![text(&node)],
        ) {
            if marks.blocks.insert(d.clone()) {
                if let Some(loc) = block(db, &d)? {
                    marks.packs.insert(loc.pack_id.0);
                } else {
                    marks.incomplete = true;
                }
            }
        }
    }
    Ok(marks)
}
#[derive(Clone, Copy)]
enum NodeScope<'a> {
    Tenant,
    Volume(&'a VolumeId),
    SuppliedOnly,
}
impl NodeScope<'_> {
    fn allows(self, db: &Db, digest: &str, lookup: fn(&Db, &VolumeId, &str) -> bool) -> bool {
        match self {
            Self::Tenant => true,
            Self::Volume(v) => lookup(db, v, digest),
            Self::SuppliedOnly => false,
        }
    }
}
/// Index each newly verified node's direct edges. Previously committed nodes carry the same
/// invariant. GC follows the same edges, including children of young, unpublished nodes.
///
/// On `Encrypted` volumes, Option 2 zero-knowledge verification runs strictly over authenticated
/// `COWE` v2 plaintext `outer_edges` & `outer_blocks` without ever reading `enc_payload`.
fn verify_nodes(
    db: &mut Db,
    v: &VolumeId,
    root: Digest,
    nodes: &[(Digest, Vec<u8>)],
    scope: NodeScope,
    admitted: &HashSet<String>,
    meta: &VolumeEncryptionMeta,
) -> VolResult<()> {
    let mut scratch = meta.clone();
    verify_nodes_with_restore(db, v, root, nodes, scope, admitted, &mut scratch, None)
}

#[allow(clippy::too_many_arguments)]
fn verify_nodes_with_restore(
    db: &mut Db,
    v: &VolumeId,
    root: Digest,
    nodes: &[(Digest, Vec<u8>)],
    scope: NodeScope,
    admitted: &HashSet<String>,
    meta: &mut VolumeEncryptionMeta,
    restore_keyring_entries: Option<usize>,
) -> VolResult<()> {
    let mut supplied = HashSet::new();
    let mut children = Vec::new();
    let max_ancestors = restore_keyring_entries
        .map(|cap| MAX_ANCESTOR_LINEAGES.min(cap.saturating_sub(1)))
        .unwrap_or(0);
    for (d, bytes) in nodes {
        let key = hex(d);
        supplied.insert(key.clone());
        let (kind, encrypted_flag, node_lineage_hex, node_epoch) = match meta.mode {
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let env = inspect_outer_envelope_verified(d, bytes)?;
                if env.origin_lineage_id.is_zero() {
                    return Err(Errno::EINVAL.into());
                }
                // H5: Ordinary commits/genesis (`restore_keyring_entries.is_none()`) MUST carry
                // the volume's own `origin_lineage_id` on every newly uploaded node/root. Already-
                // stored inherited ancestor nodes remain reachable by digest via `outer_edges`.
                let is_own_lineage = env.origin_lineage_id == meta.origin_lineage_id;
                let is_root = *d == root || env.kind == EnvelopeKind::RootObject;
                if !is_own_lineage {
                    if restore_keyring_entries.is_some() && !is_root {
                        if !meta.ancestor_lineages.contains(&env.origin_lineage_id) {
                            if meta.ancestor_lineages.len() >= max_ancestors {
                                return Err(Errno::EINVAL.into());
                            }
                            meta.ancestor_lineages.push(env.origin_lineage_id);
                        }
                    } else {
                        return Err(Errno::EINVAL.into());
                    }
                }
                // H8: During initial empty-volume encrypted snapshot restore with a multi-entry
                // `sealed_keyring`, inherited ancestor-lineage nodes have independent parent epoch
                // counters (`key_epoch >= 1`, even if `> meta.key_epoch`), own-lineage nodes stay
                // within `1..=meta.key_epoch`, and the root MUST match exact `meta.key_epoch`.
                let epoch_ok = if restore_keyring_entries.is_some() {
                    !meta.rekey_required
                        && if is_root {
                            env.key_epoch == meta.key_epoch
                        } else if is_own_lineage {
                            env.key_epoch >= KEY_EPOCH_INITIAL && env.key_epoch <= meta.key_epoch
                        } else {
                            env.key_epoch >= KEY_EPOCH_INITIAL
                        }
                } else {
                    meta.allows_write_epoch(env.key_epoch)
                };
                if !epoch_ok {
                    return Err(VolErr::rekey_required());
                }
                let kind = match env.kind {
                    EnvelopeKind::RootObject => {
                        if env.outer_edges.is_empty() {
                            return Err(Errno::EIO.into());
                        }
                        // M2: Reject wildcard `0xff` child levels on `EncryptedRootEnvelope` outer
                        // edges; every subvolume edge must declare its exact verified `node_level`.
                        for &(child, edge_level) in &env.outer_edges {
                            if edge_level == ENVELOPE_EDGE_LEVEL_ANY {
                                return Err(Errno::EINVAL.into());
                            }
                            children.push((key.clone(), child, Some(i16::from(edge_level))));
                        }
                        -1i16
                    }
                    EnvelopeKind::Node => {
                        if env.node_level >= 1 {
                            for &(child, edge_level) in &env.outer_edges {
                                if edge_level != env.node_level - 1 {
                                    return Err(Errno::EIO.into());
                                }
                                children.push((
                                    key.clone(),
                                    child,
                                    Some(i16::from(env.node_level) - 1),
                                ));
                            }
                        } else {
                            for &digest in &env.outer_blocks {
                                let bd = hex(&digest);
                                if !admitted.contains(&bd) && !scope.allows(db, &bd, visible_block)
                                {
                                    return Err(Errno::EIO.into());
                                }
                                let loc = block(db, &bd)?.ok_or(Errno::EIO)?;
                                validate_block_loc_for_mode(VolumeEncryptionMode::Encrypted, &loc)?;
                                if restore_keyring_entries.is_none()
                                    && let Some((_, Some(pack_lin))) =
                                        load_pack_epoch_and_lineage(db, &loc.pack_id.0)?
                                    && !meta.allows_lineage(&pack_lin)
                                {
                                    return Err(Errno::EINVAL.into());
                                }
                                clear_foreign_pack_owner(db, &loc.pack_id.0, v);
                                db.run(
                                    "INSERT OR IGNORE INTO node_blocks VALUES(?,?)",
                                    vec![text(&key), text(&bd)],
                                );
                            }
                        }
                        i16::from(env.node_level)
                    }
                };
                (
                    kind,
                    1u8,
                    lineage_id_to_hex(&env.origin_lineage_id),
                    env.key_epoch,
                )
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                if is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let kind = if bytes.starts_with(&cowtree::COWFS_ROOT_MAGIC) {
                    let r = RootObject::decode_verified(d, bytes)?;
                    if r.subvols.is_empty() {
                        return Err(Errno::EIO.into());
                    }
                    for child in r.subvols.values() {
                        children.push((key.clone(), *child, None));
                    }
                    -1i16
                } else {
                    let n = Node::decode_verified(d, bytes)?;
                    let level = n.level();
                    match n {
                        Node::Internal { entries, .. } => {
                            for e in entries {
                                children.push((key.clone(), e.child, Some(i16::from(level) - 1)));
                            }
                        }
                        Node::Leaf { entries } => {
                            for e in entries {
                                if e.key.kind == cowtree::KIND_EXTENT_DATA
                                    && let cowtree::node::ExtentDataValue::Extent {
                                        digest,
                                        len,
                                        block_offset,
                                    } = cowtree::node::ExtentDataValue::decode(&e.value)?
                                {
                                    let bd = hex(&digest);
                                    if !admitted.contains(&bd)
                                        && !scope.allows(db, &bd, visible_block)
                                    {
                                        return Err(Errno::EIO.into());
                                    }
                                    let loc = block(db, &bd)?.ok_or(Errno::EIO)?;
                                    validate_block_loc_for_mode(
                                        VolumeEncryptionMode::PublicUnencrypted,
                                        &loc,
                                    )?;
                                    if block_offset
                                        .checked_add(len)
                                        .is_none_or(|end| end > loc.raw_len)
                                    {
                                        return Err(Errno::EIO.into());
                                    }
                                    clear_foreign_pack_owner(db, &loc.pack_id.0, v);
                                    db.run(
                                        "INSERT OR IGNORE INTO node_blocks VALUES(?,?)",
                                        vec![text(&key), text(&bd)],
                                    );
                                }
                            }
                        }
                    }
                    i16::from(level)
                };
                (
                    kind,
                    0u8,
                    lineage_id_to_hex(&LineageId::ZERO),
                    KEY_EPOCH_UNENCRYPTED,
                )
            }
        };
        db.run(
            "INSERT OR IGNORE INTO nodes VALUES(?,?,?,?)",
            vec![
                text(&key),
                int(kind),
                text(&STANDARD.encode(bytes)),
                int(auth::now()),
            ],
        );
        db.run(
            "INSERT OR IGNORE INTO node_encryption(digest, encrypted, origin_lineage_id, key_epoch) VALUES(?,?,?,?)",
            vec![
                text(&key),
                int(encrypted_flag),
                text(&node_lineage_hex),
                int(node_epoch),
            ],
        );
    }
    let mut restore_visited = HashSet::new();
    for (parent, child, level) in children {
        let key = hex(&child);
        let is_supplied = supplied.contains(&key);
        if !is_supplied && !scope.allows(db, &key, visible_node) {
            return Err(Errno::EIO.into());
        }
        if let Some(l) = level {
            node_kind(db, &child, l)?;
        } else if number(
            db,
            "SELECT 1 n FROM nodes WHERE digest=? AND kind>=0",
            vec![text(&key)],
        )
        .is_none()
        {
            return Err(Errno::EIO.into());
        }
        if !is_supplied {
            if restore_keyring_entries.is_some() && meta.mode.is_encrypted() {
                verify_and_adopt_existing_subtree_for_restore(
                    db,
                    v,
                    &key,
                    false,
                    meta,
                    max_ancestors,
                    &mut restore_visited,
                )?;
            } else {
                verify_existing_node_encryption(db, &key, meta)?;
            }
        }
        db.run(
            "INSERT OR IGNORE INTO node_edges VALUES(?,?)",
            vec![text(&parent), text(&key)],
        );
    }
    let root_key = hex(&root);
    let root_supplied = supplied.contains(&root_key);
    if !root_supplied && !scope.allows(db, &root_key, visible_node) {
        return Err(Errno::EIO.into());
    }
    node_kind(db, &root, -1)?;
    if !root_supplied {
        if restore_keyring_entries.is_some() && meta.mode.is_encrypted() {
            verify_and_adopt_existing_subtree_for_restore(
                db,
                v,
                &root_key,
                true,
                meta,
                max_ancestors,
                &mut restore_visited,
            )?;
        } else {
            verify_existing_node_encryption(db, &root_key, meta)?;
        }
    }
    Ok(())
}

/// Staging admits immutable objects for a bounded time without making a head visible.
/// These joins bind every provisional read to the current writer and DO clock.
fn staged_node(db: &Db, g: &Grant, v: &VolumeId, key: &str) -> Option<String> {
    string(db, "SELECT n.data_b64 v FROM staged_nodes n JOIN writer_leases l USING(volume,incarnation,fence)
            WHERE n.volume=? AND n.digest=? AND l.owner=? AND n.expires>?4 AND l.expires>?4",
           vec![text(&v.0), text(key), text(&g.owner), int(auth::now())])
}
fn staged_loc(db: &Db, g: &Grant, v: &VolumeId, key: &str) -> VResult<Option<BlockLoc>> {
    string(db, "SELECT e.loc v FROM staged_blocks b JOIN staged_pack_entries e USING(pin,digest,offset)
           JOIN staging_pins s ON s.id=b.pin JOIN writer_leases l USING(volume,incarnation,fence)
           WHERE s.volume=? AND b.digest=? AND l.owner=? AND s.verified=1 AND s.expires>?4 AND l.expires>?4 LIMIT 1",
           vec![text(&v.0), text(key), text(&g.owner), int(auth::now())]).map(|s| parse(&s)).transpose()
}
fn stage_objects(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    nodes: Vec<(Digest, Vec<u8>)>,
    packs: Vec<PackMeta>,
    blocks: Vec<(Digest, BlockLoc)>,
) -> VolResult<Reply> {
    verify_lease(db, &writer_head(db, v, g)?, lease, g)?;
    let meta = ensure_volume_encryption(db, v)?;
    if meta.mode.is_encrypted() && meta.rekey_required {
        return Err(VolErr::rekey_required());
    }
    let restore_cap = initial_receive_historical_cap(db, v, &meta);
    let allow_historical = restore_cap.is_some();
    let max_ancestors = restore_cap
        .map(|cap| MAX_ANCESTOR_LINEAGES.min(cap.saturating_sub(1)))
        .unwrap_or(0);
    let mut seen_ancestors: HashSet<LineageId> = meta.ancestor_lineages.iter().copied().collect();
    let scope = if g.scope.volume_ids.is_empty() {
        NodeScope::Tenant
    } else {
        NodeScope::Volume(v)
    };
    let mut pins = std::collections::HashMap::new();
    for pack in packs {
        let pin = string(db, "SELECT s.id v FROM staging_pins s JOIN packs p USING(pack_id)
                    WHERE s.volume=? AND s.incarnation=? AND s.fence=? AND s.pack_id=? AND s.verified=1
                    AND s.expires>? AND p.size=? AND p.entry_count=? LIMIT 1",
                    vec![text(&v.0),int(lease.incarnation),int(lease.fence),text(&pack.pack_id.0),
                         int(auth::now()),int(pack.size),int(pack.entry_count)]).ok_or(Errno::EIO)?;
        verify_pack_epoch_for_commit(db, &pack.pack_id.0, &meta, true, allow_historical)?;
        pins.insert(pack.pack_id, pin);
    }
    for (d, loc) in blocks {
        validate_block_loc_for_mode(meta.mode, &loc)?;
        let digest = hex(&d);
        let Some(pin) = pins.get(&loc.pack_id) else {
            // Allow clean idempotent digest reuse when the exact sealed `BlockLoc` already exists
            // and is authorized under caller's scope (no staging pin needed); reject anything else
            // with `EIO` (matching `commit`).
            let existing = block(db, &digest)?;
            if existing.as_ref() != Some(&loc) || !scope.allows(db, &digest, visible_block) {
                return Err(Errno::EIO.into());
            }
            if meta.mode.is_encrypted()
                && !allow_historical
                && let Some((_, Some(pack_lin))) = load_pack_epoch_and_lineage(db, &loc.pack_id.0)?
                && !meta.allows_lineage(&pack_lin)
            {
                return Err(Errno::EINVAL.into());
            }
            continue;
        };
        let verified = string(
            db,
            "SELECT loc v FROM staged_pack_entries WHERE pin=? AND digest=? AND offset=?",
            vec![text(pin), text(&digest), int(loc.offset)],
        )
        .ok_or(Errno::EIO)?;
        if parse::<BlockLoc>(&verified)? != loc {
            return Err(Errno::EIO.into());
        }
        db.run(
            "INSERT OR IGNORE INTO staged_blocks VALUES(?,?,?)",
            vec![text(pin), text(&digest), int(loc.offset)],
        );
    }
    for (d, bytes) in nodes {
        let digest_hex = hex(&d);
        let encoded_b64 = STANDARD.encode(&bytes);
        match meta.mode {
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(&bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let env = inspect_outer_envelope_verified(&d, &bytes)?;
                if env.origin_lineage_id.is_zero() {
                    return Err(Errno::EINVAL.into());
                }
                if env.kind == EnvelopeKind::RootObject
                    && env
                        .outer_edges
                        .iter()
                        .any(|&(_, edge_level)| edge_level == ENVELOPE_EDGE_LEVEL_ANY)
                {
                    return Err(Errno::EINVAL.into());
                }
                // Reuse already-stored authorized identical non-root ancestor/historical nodes
                // without re-staging them as new writes during repeated/overlapping restores.
                let is_root = env.kind == EnvelopeKind::RootObject;
                if !is_root
                    && scope.allows(db, &digest_hex, visible_node)
                    && string(
                        db,
                        "SELECT data_b64 v FROM nodes WHERE digest = ?",
                        vec![text(&digest_hex)],
                    )
                    .as_deref()
                        == Some(encoded_b64.as_str())
                    && verify_existing_node_encryption(db, &digest_hex, &meta).is_ok()
                {
                    continue;
                }
                let is_own_lineage = env.origin_lineage_id == meta.origin_lineage_id;
                if !is_own_lineage {
                    if allow_historical && !is_root {
                        if !seen_ancestors.contains(&env.origin_lineage_id) {
                            if seen_ancestors.len() >= max_ancestors {
                                return Err(Errno::EINVAL.into());
                            }
                            seen_ancestors.insert(env.origin_lineage_id);
                        }
                    } else {
                        return Err(Errno::EINVAL.into());
                    }
                }
                let epoch_ok = if allow_historical {
                    !meta.rekey_required
                        && if is_root {
                            env.key_epoch == meta.key_epoch
                        } else if is_own_lineage {
                            env.key_epoch >= KEY_EPOCH_INITIAL && env.key_epoch <= meta.key_epoch
                        } else {
                            env.key_epoch >= KEY_EPOCH_INITIAL
                        }
                } else {
                    meta.allows_write_epoch(env.key_epoch)
                };
                if !epoch_ok {
                    return Err(VolErr::rekey_required());
                }
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                if is_encrypted_envelope(&bytes) {
                    return Err(Errno::EINVAL.into());
                }
                if bytes.starts_with(&cowtree::COWFS_ROOT_MAGIC) {
                    RootObject::decode_verified(&d, &bytes)?;
                } else {
                    Node::decode_verified(&d, &bytes)?;
                }
            }
        }
        db.run(
            "INSERT OR REPLACE INTO staged_nodes VALUES(?,?,?,?,?,?)",
            vec![
                text(&v.0),
                int(lease.incarnation),
                int(lease.fence),
                text(&digest_hex),
                text(&encoded_b64),
                int(auth::now() + w::STAGING_PIN_TTL_SECS),
            ],
        );
    }
    Ok(Reply::Done)
}

/// Fold only provisional objects reached by this publication into its ordinary commit checks.
fn discover_staged(
    db: &Db,
    g: &Grant,
    r: &mut w::CommitRequest,
    meta: &VolumeEncryptionMeta,
) -> VolResult<()> {
    if number(
        db,
        "SELECT 1 n FROM staged_nodes WHERE volume=? AND incarnation=? AND fence=? LIMIT 1",
        vec![
            text(&r.volume.0),
            int(r.expected_incarnation),
            int(r.expected_fence),
        ],
    )
    .is_none()
    {
        return Ok(());
    }
    let mut work = vec![r.new_root];
    let mut found = HashSet::new();
    let mut blocks = HashSet::new();
    let mut packs: HashSet<_> = r.put_packs.iter().map(|p| p.pack_id.clone()).collect();
    let supplied: std::collections::HashMap<_, _> =
        r.put_nodes.iter().map(|(d, b)| (*d, b)).collect();
    work.extend(supplied.keys().copied());
    let mut extra = Vec::new();
    let fold_block = |digest: Digest,
                          blocks: &mut HashSet<Digest>,
                          packs: &mut HashSet<PackId>,
                          put_packs: &mut Vec<PackMeta>,
                          put_blocks: &mut Vec<(Digest, BlockLoc)>|
     -> VResult<()> {
        if blocks.insert(digest)
            && let Some(loc) = staged_loc(db, g, &r.volume, &hex(&digest))?
        {
            if packs.insert(loc.pack_id.clone()) {
                #[derive(Deserialize)]
                struct Size {
                    size: u32,
                    entry_count: u32,
                }
                let p = db
                    .rows::<Size>(
                        "SELECT size,entry_count FROM packs WHERE pack_id=? AND status!='deleting'",
                        vec![text(&loc.pack_id.0)],
                    )
                    .pop()
                    .ok_or(Errno::EIO)?;
                put_packs.push(PackMeta {
                    pack_id: loc.pack_id.clone(),
                    size: p.size,
                    entry_count: p.entry_count,
                    created_at: now(),
                });
            }
            put_blocks.push((digest, loc));
        }
        Ok(())
    };
    while let Some(d) = work.pop() {
        if !found.insert(d) {
            continue;
        }
        let staged;
        let bytes = if let Some(bytes) = supplied.get(&d) {
            bytes.as_slice()
        } else {
            let Some(encoded) = staged_node(db, g, &r.volume, &hex(&d)) else {
                continue;
            };
            staged = STANDARD.decode(encoded).map_err(|_| Errno::EIO)?;
            extra.push((d, staged.clone()));
            staged.as_slice()
        };
        match meta.mode {
            VolumeEncryptionMode::Encrypted => {
                if !is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                let env = inspect_outer_envelope_verified(&d, bytes)?;
                work.extend(env.outer_edges.into_iter().map(|(child, _)| child));
                for digest in env.outer_blocks {
                    fold_block(
                        digest,
                        &mut blocks,
                        &mut packs,
                        &mut r.put_packs,
                        &mut r.put_blocks,
                    )?;
                }
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                if is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL.into());
                }
                if bytes.starts_with(&cowtree::COWFS_ROOT_MAGIC) {
                    work.extend(
                        RootObject::decode_verified(&d, bytes)?
                            .subvols
                            .into_values(),
                    );
                } else {
                    match Node::decode_verified(&d, bytes)? {
                        Node::Internal { entries, .. } => {
                            work.extend(entries.into_iter().map(|e| e.child))
                        }
                        Node::Leaf { entries } => {
                            for e in entries {
                                if e.key.kind == cowtree::KIND_EXTENT_DATA
                                    && let cowtree::node::ExtentDataValue::Extent { digest, .. } =
                                        cowtree::node::ExtentDataValue::decode(&e.value)?
                                {
                                    fold_block(
                                        digest,
                                        &mut blocks,
                                        &mut packs,
                                        &mut r.put_packs,
                                        &mut r.put_blocks,
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    r.put_nodes.extend(extra);
    Ok(())
}
fn publication_hash(r: &w::CommitRequest, snapshot: Option<&str>) -> VResult<Digest> {
    let bytes = match snapshot {
        Some(name) => json(&(r, name))?,
        None => json(r)?,
    };
    Ok(sha384(bytes.as_bytes()))
}
fn commit(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    mut r: w::CommitRequest,
    snapshot_name: Option<String>,
    receive: bool,
) -> VolResult<Reply> {
    if r.volume != *v {
        return Err(Errno::EINVAL.into());
    }
    let hash = publication_hash(&r, snapshot_name.as_deref())?;
    if let Some(saved) = string(
        db,
        "SELECT payload_hash v FROM receipts WHERE volume=? AND op_id=?",
        vec![text(&v.0), text(&STANDARD.encode(r.op_id))],
    ) {
        if saved != hex(&hash) {
            return Err(Errno::EINVAL.into());
        }
        let (saved_status, saved_rekey) = status_with_rekey(db, v, &r.op_id)?;
        return match saved_status {
            w::Status::Committed(rec) => Ok(Reply::Receipt(rec)),
            w::Status::Aborted {
                errno: Errno::ESTALE,
            } if saved_rekey => Err(VolErr::rekey_required()),
            w::Status::Aborted { errno } => Err(errno.into()),
            _ => Err(Errno::EIO.into()),
        };
    }
    let initial_receive = receive && head(db, v).is_err();
    let mut h = if receive {
        writer_head(db, v, g)?
    } else {
        head(db, v)?
    };
    verify_lease(
        db,
        &h,
        w::Fence {
            incarnation: r.expected_incarnation,
            fence: r.expected_fence,
        },
        g,
    )?;
    let mut meta = ensure_volume_encryption(db, v)?;
    if !meta.mode.is_encrypted() {
        if h.epoch >= 1 {
            return Err(Errno::EROFS.into());
        }
        // Phase 3 R6 (R5-H8): Re-verify active unexpired staging/official authorization on the
        // initial epoch-0 -> epoch-1 seal so a lease grabbed prior to expiry cannot commit later.
        if !g.can_use_public_unencrypted(v) {
            return Err(Errno::EACCES.into());
        }
    }
    if meta.mode.is_encrypted() && meta.rekey_required {
        return Err(VolErr::rekey_required());
    }
    if h.epoch != r.expected_epoch {
        return Err(Errno::EAGAIN.into());
    }
    // M4: Initial `Receive` publishing a populated encrypted volume (`root != ZERO`) MUST have at
    // least one active (non-revoked, non-pending-rotation) `volume_dek_wraps` row matching the
    // root's `(origin_lineage_id, key_epoch)` (re-verified against the root envelope below).
    let initial_encrypted_receive = receive
        && (initial_receive || (h.epoch == 0 && h.root == CasDigest::ZERO))
        && meta.mode.is_encrypted()
        && r.new_root != CasDigest::ZERO;
    if initial_encrypted_receive
        && !has_active_wrap_for_epoch(db, v, &meta.origin_lineage_id, meta.key_epoch)
    {
        return Err(Errno::EINVAL.into());
    }
    let restore_cap = if initial_receive {
        initial_receive_historical_cap(db, v, &meta)
    } else {
        None
    };
    let allow_historical = restore_cap.is_some();
    discover_staged(db, g, &mut r, &meta)?;
    let scope = if g.scope.volume_ids.is_empty() {
        NodeScope::Tenant
    } else {
        NodeScope::Volume(v)
    };
    let mut admitted = HashSet::new();
    let mut consumed = Vec::new();
    for p in &r.put_packs {
        let args = vec![
            text(&p.pack_id.0),
            text(&v.0),
            int(h.incarnation),
            int(h.fence),
            int(auth::now()),
        ];
        let pins = strings(
            db,
            "SELECT id v FROM staging_pins WHERE pack_id=? AND volume=? AND incarnation=? AND fence=? AND expires>? AND verified=1",
            args,
        );
        let sealed = number(
            db,
            "SELECT 1 n FROM packs WHERE pack_id=? AND status='sealed'",
            vec![text(&p.pack_id.0)],
        )
        .is_some();
        if pins.is_empty() && (!sealed || !scope.allows(db, &p.pack_id.0, visible_pack)) {
            return Err(Errno::EIO.into());
        }
        let sql = "SELECT 1 n FROM packs WHERE pack_id=? AND size=? AND entry_count=? AND status!='deleting'";
        let args = vec![text(&p.pack_id.0), int(p.size), int(p.entry_count)];
        if number(db, sql, args).is_none() {
            return Err(Errno::EIO.into());
        }
        verify_pack_epoch_for_commit(db, &p.pack_id.0, &meta, !pins.is_empty(), allow_historical)?;
        db.run(
            "UPDATE packs SET status='sealed', owner_volume = CASE WHEN owner_volume = ?2 AND ?2 != '' THEN owner_volume ELSE '' END WHERE pack_id=?1",
            vec![text(&p.pack_id.0), text(&v.0)],
        );
        consumed.extend(pins);
    }
    for (d, loc) in &r.put_blocks {
        validate_block_loc_for_mode(meta.mode, loc)?;
        let key = hex(d);
        let existing = block(db, &key)?;
        let authorized = existing.as_ref() == Some(loc) && scope.allows(db, &key, visible_block);
        if !authorized
            && !consumed.iter().any(|pin| {
                string(
                    db,
                    "SELECT loc v FROM staged_pack_entries WHERE pin=? AND digest=? AND offset=?",
                    vec![text(pin), text(&key), int(loc.offset)],
                )
                .and_then(|s| parse::<BlockLoc>(&s).ok())
                .as_ref()
                    == Some(loc)
            })
        {
            return Err(Errno::EIO.into());
        }
        clear_foreign_pack_owner(db, &loc.pack_id.0, v);
        // Keep a healthy canonical location shared by existing volumes. Restore verification
        // evicts corrupt locations, allowing a verified replacement to become canonical.
        if existing.is_none() {
            db.run(
                "INSERT OR REPLACE INTO blocks VALUES(?,?,?)",
                vec![text(&key), text(&loc.pack_id.0), text(&json(loc)?)],
            );
        }
        admitted.insert(key);
    }
    let orig_ancestor_len = meta.ancestor_lineages.len();
    verify_nodes_with_restore(
        db,
        v,
        r.new_root,
        &r.put_nodes,
        scope,
        &admitted,
        &mut meta,
        restore_cap,
    )?;
    if initial_encrypted_receive {
        let (root_enc, root_lineage, root_epoch) = load_node_encryption_info(db, &hex(&r.new_root))?;
        if !root_enc || !has_active_wrap_for_epoch(db, v, &root_lineage, root_epoch) {
            return Err(Errno::EINVAL.into());
        }
    }
    if meta.ancestor_lineages.len() != orig_ancestor_len {
        save_encryption_meta(db, v, &meta)?;
    }
    for (digest, _) in &r.put_nodes {
        db.run(
            "DELETE FROM staged_nodes WHERE volume=? AND incarnation=? AND fence=? AND digest=?",
            vec![
                text(&v.0),
                int(h.incarnation),
                int(h.fence),
                text(&hex(digest)),
            ],
        );
    }
    for pin in consumed {
        db.run("DELETE FROM staged_blocks WHERE pin=?", vec![text(&pin)]);
        db.run(
            "DELETE FROM staged_pack_entries WHERE pin=?",
            vec![text(&pin)],
        );
        db.run("DELETE FROM staging_pins WHERE id=?", vec![text(&pin)]);
    }
    let old_root = h.root;
    if h.root != CasDigest::ZERO {
        grace(db, &h);
    }
    h.root = r.new_root;
    h.epoch = next(h.epoch)?;
    h.modified = true;
    h.updated_at = now();
    h.encryption = Some(meta);
    save(db, &h);
    sync_root(db, v, &hex(&old_root));
    db.run(
        "UPDATE schema_meta SET publication_seq=publication_seq+1",
        vec![],
    );
    if let Some(name) = snapshot_name {
        rpc(
            db,
            g,
            v,
            Op::CreateSnapshot {
                name,
                head: h.clone(),
            },
        )?;
    }
    let rec = w::Receipt {
        op_id: r.op_id,
        payload_hash: hash,
        head: h,
    };
    save_status(db, v, &r.op_id, &hash, &w::Status::Committed(rec.clone()))?;
    Ok(Reply::Receipt(rec))
}

fn begin(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    p: &PackId,
    size: u32,
    quota: u64,
) -> VolResult<BeginReply> {
    verify_lease(db, &writer_head(db, v, g)?, lease, g)?;
    let meta = ensure_volume_encryption(db, v)?;
    if meta.mode.is_encrypted() && meta.rekey_required {
        return Err(VolErr::rekey_required());
    }
    digest_from_hex(&p.0)?;
    if size as usize > w::PACK_MAX_BYTES {
        return Err(Errno::EFBIG.into());
    }
    if number(
        db,
        "SELECT in_flight n FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=?",
        vec![text(&p.0)],
    ) == Some(1)
    {
        return Err(Errno::EAGAIN.into());
    }
    db.run(
        "DELETE FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=?",
        vec![text(&p.0)],
    );
    db.run(
        "UPDATE packs SET status='staged' WHERE pack_id=? AND status IN ('deleting','corrupt')",
        vec![text(&p.0)],
    );
    let allow_historical_restore_epochs = initial_receive_historical_cap(db, v, &meta).is_some();
    if let Some(existing) = number(
        db,
        "SELECT size n FROM packs WHERE pack_id=?",
        vec![text(&p.0)],
    ) {
        if existing != size as u64 {
            return Err(Errno::EIO.into());
        }
        if meta.mode.is_encrypted()
            && !allow_historical_restore_epochs
            && let Some((_, Some(existing_lin))) = load_pack_epoch_and_lineage(db, &p.0)?
            && existing_lin != meta.origin_lineage_id
        {
            return Err(Errno::EINVAL.into());
        }
        clear_foreign_pack_owner(db, &p.0, v);
    } else {
        let used = used_quota_bytes(db)?;
        if used.saturating_add(size.into()) > quota {
            return Err(Errno::EDQUOT.into());
        }
        db.run(
            "INSERT INTO packs(pack_id,size,entry_count,status,created_at,owner_volume) VALUES(?,?,0,'staged',?,?)",
            vec![text(&p.0), int(size), int(auth::now()), text(&v.0)],
        );
    }
    let id = auth::random_token();
    db.run(
        "INSERT INTO staging_pins VALUES(?,?,?,?,?,?,0)",
        vec![
            text(&id),
            text(&v.0),
            int(lease.incarnation),
            int(lease.fence),
            text(&p.0),
            int(auth::now() + w::STAGING_PIN_TTL_SECS),
        ],
    );
    Ok(BeginReply {
        id,
        encryption: meta,
        allow_historical_restore_epochs,
    })
}
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn seal(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    p: &PackId,
    id: &str,
    key_epoch: KeyEpoch,
    etag_entries: (String, Vec<PackIndexEntry>),
) -> VolResult<PackMeta> {
    let test_lineage = load_encryption_meta(db, v)
        .ok()
        .flatten()
        .filter(|m| m.mode.is_encrypted())
        .map(|m| m.origin_lineage_id);
    seal_with_lineage(
        db,
        g,
        v,
        lease,
        p,
        id,
        key_epoch,
        test_lineage,
        etag_entries,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_with_lineage(
    db: &mut Db,
    g: &Grant,
    v: &VolumeId,
    lease: w::Fence,
    p: &PackId,
    id: &str,
    key_epoch: KeyEpoch,
    origin_lineage_id: Option<LineageId>,
    (etag, entries): (String, Vec<PackIndexEntry>),
) -> VolResult<PackMeta> {
    verify_lease(db, &writer_head(db, v, g)?, lease, g)?;
    let sql = "SELECT 1 n FROM staging_pins WHERE id=? AND volume=? AND incarnation=? AND fence=? AND pack_id=? AND expires>?";
    let args = vec![
        text(id),
        text(&v.0),
        int(lease.incarnation),
        int(lease.fence),
        text(&p.0),
        int(auth::now()),
    ];
    if number(db, sql, args).is_none() {
        return Err(Errno::ESTALE.into());
    }
    let meta = ensure_volume_encryption(db, v)?;
    let allow_historical = initial_receive_historical_cap(db, v, &meta).is_some();
    if meta.mode.is_encrypted() && origin_lineage_id.is_none() {
        return Err(Errno::EINVAL.into());
    }
    validate_pack_for_encryption_with_lineage(
        &meta,
        key_epoch,
        origin_lineage_id,
        &entries,
        allow_historical,
    )?;
    let existing_pack = load_pack_epoch_and_lineage(db, &p.0)?;
    let existing_pack_lineage = if let Some((existing_epoch, existing_lin)) = existing_pack {
        if existing_epoch != key_epoch {
            return Err(Errno::EINVAL.into());
        }
        if meta.mode.is_encrypted()
            && let Some(existing_lin) = existing_lin
        {
            if !allow_historical && existing_lin != meta.origin_lineage_id {
                return Err(Errno::EINVAL.into());
            }
            if let Some(declared) = origin_lineage_id
                && declared != existing_lin
            {
                return Err(Errno::EINVAL.into());
            }
        }
        existing_lin
    } else {
        None
    };
    let recorded_lineage_hex: Option<String> = match meta.mode {
        VolumeEncryptionMode::Encrypted => {
            let declared = origin_lineage_id.ok_or(Errno::EINVAL)?;
            let authoritative = existing_pack_lineage.unwrap_or(declared);
            Some(lineage_id_to_hex(&authoritative))
        }
        VolumeEncryptionMode::PublicUnencrypted => None,
    };
    let size = number(
        db,
        "SELECT size n FROM packs WHERE pack_id=? AND status!='deleting'",
        vec![text(&p.0)],
    )
    .ok_or(Errno::ESTALE)? as u32;
    let entry_count = entries.len() as u32;
    for e in entries {
        let loc = BlockLoc {
            pack_id: p.clone(),
            offset: e.offset,
            len: e.len,
            raw_len: e.raw_len,
            flags: e.flags,
        };
        validate_block_loc_for_mode(meta.mode, &loc)?;
        db.run(
            "INSERT OR IGNORE INTO pack_entries VALUES(?,?,?,?)",
            vec![
                text(&p.0),
                int(e.offset),
                int(e.offset.checked_add(e.len).ok_or(Errno::EIO)?),
                text(&hex(&e.digest)),
            ],
        );
        db.run(
            "INSERT OR REPLACE INTO staged_pack_entries VALUES(?,?,?,?)",
            vec![
                text(id),
                text(&hex(&e.digest)),
                int(e.offset),
                text(&json(&loc)?),
            ],
        );
    }
    db.run(
        "INSERT OR REPLACE INTO pack_epochs(pack_id, key_epoch, origin_lineage_id) VALUES(?, ?, ?)",
        vec![
            text(&p.0),
            int(key_epoch),
            recorded_lineage_hex.as_deref().into(),
        ],
    );
    db.run(
        "UPDATE packs SET entry_count=?1,etag=?2,owner_volume = CASE WHEN owner_volume = ?4 AND ?4 != '' THEN owner_volume ELSE '' END WHERE pack_id=?3",
        vec![int(entry_count), text(&etag), text(&p.0), text(&v.0)],
    );
    db.run(
        "UPDATE staging_pins SET verified=1,expires=? WHERE id=?",
        vec![int(auth::now() + w::STAGING_PIN_TTL_SECS), text(id)],
    );
    Ok(PackMeta {
        pack_id: p.clone(),
        size,
        entry_count,
        created_at: now(),
    })
}
fn abandon(db: &mut Db, v: &VolumeId, p: &PackId, id: &str) {
    db.run(
        "DELETE FROM staging_pins WHERE id=? AND pack_id=? AND volume=?",
        vec![text(id), text(&p.0), text(&v.0)],
    );
    db.run("DELETE FROM staged_pack_entries WHERE pin=? AND NOT EXISTS(SELECT 1 FROM staging_pins WHERE id=?)",vec![text(id),text(id)]);
    // A very slow stream can finish after its reservation was already swept. Queue the canonical
    // `cas` key for DO-owned reference-counted GC even if its old row is gone. Any other live
    // uploader or committed head keeps it safe — the gateway NEVER deletes canonical R2 keys directly.
    let enqueue = "INSERT OR IGNORE INTO gc_pending_deletes(namespace, pack_id, in_flight, delete_after)
                   SELECT 'cas', ?1, 0, COALESCE((SELECT retain_until FROM packs WHERE pack_id=?1), 0)
                   WHERE NOT EXISTS(SELECT 1 FROM packs WHERE pack_id=?1 AND status='sealed')
                     AND NOT EXISTS(SELECT 1 FROM staging_pins WHERE volume!='__registry__' AND pack_id=?1)";
    db.run(enqueue, vec![text(&p.0)]);
    let mark = "UPDATE packs SET status='deleting' WHERE pack_id=? AND EXISTS(SELECT 1 FROM gc_pending_deletes WHERE namespace='cas' AND pack_id=packs.pack_id)";
    db.run(mark, vec![text(&p.0)]);
}
pub(crate) fn collect(db: &mut Db, retain: u64) -> VResult<CowfsGcResp> {
    let time = auth::now();
    let old = time.saturating_sub(w::GC_GRACE_WINDOW_SECS);
    // Expire abandoned OCI chunked upload sessions and queue their staged R2 parts for deletion.
    db.run(
        "INSERT OR IGNORE INTO registry_pending_deletes(r2_key, in_flight, delete_after)
         SELECT c.r2_key, 0, ?1 FROM registry_upload_chunks c
         JOIN registry_uploads u ON u.upload_id = c.upload_id
         WHERE u.expires <= ?1",
        vec![int(time)],
    );
    db.run(
        "DELETE FROM registry_upload_chunks WHERE upload_id IN (SELECT upload_id FROM registry_uploads WHERE expires <= ?)",
        vec![int(time)],
    );
    db.run(
        "DELETE FROM registry_uploads WHERE expires <= ?",
        vec![int(time)],
    );
    db.run(
        "INSERT OR IGNORE INTO gc_pending_deletes(namespace, pack_id, in_flight, delete_after)
         SELECT DISTINCT 'cas', s.pack_id, 0, MAX(p.retain_until, ?1)
         FROM staging_pins s JOIN packs p USING(pack_id)
         WHERE s.volume != '__registry__' AND s.verified=0 AND s.expires<=?1 AND p.status='staged'
           AND NOT EXISTS(SELECT 1 FROM staging_pins live WHERE live.volume!='__registry__' AND live.pack_id=s.pack_id AND live.expires>?1)",
        vec![int(time)],
    );
    #[derive(Deserialize)]
    struct TimedRoot {
        volume: VolumeId,
        root: String,
    }
    let expired = db.rows::<TimedRoot>(
        "SELECT volume,root FROM ro_pins WHERE expires<=?1
        UNION SELECT volume,root FROM grace_pins WHERE expires<=?1",
        vec![int(time)],
    );
    for pin in expired {
        sync_root(db, &pin.volume, &pin.root);
    }
    for table in [
        "writer_leases",
        "staging_pins",
        "staged_nodes",
        "grace_pins",
        "ro_pins",
    ] {
        db.run(
            &format!("DELETE FROM {table} WHERE expires<=?"),
            vec![int(time)],
        );
    }
    db.run(
        "DELETE FROM staged_pack_entries WHERE pin NOT IN(SELECT id FROM staging_pins)",
        vec![],
    );
    let abandoned = strings(
        db,
        "SELECT volume v FROM volumes WHERE ephemeral=1 AND modified=0 AND updated_at<=? AND volume NOT IN(SELECT volume FROM writer_leases UNION SELECT volume FROM ro_pins WHERE expires>? UNION SELECT volume FROM snapshots)",
        vec![int(old), int(time)],
    );
    if !abandoned.is_empty() {
        let previous = checkpoint(db)?;
        for id in abandoned {
            clear_volume(db, &VolumeId(id));
        }
        advance(db, &previous)?;
    }
    db.run(
        "DELETE FROM staged_blocks WHERE pin NOT IN(SELECT id FROM staging_pins)",
        vec![],
    );
    let mut live = roots(db);
    let live_roots = live.len();
    live.extend(strings(
        db,
        "SELECT digest v FROM nodes WHERE created_at>?",
        vec![int(old)],
    ));
    let mut m = mark(db, live)?;
    m.packs.extend(strings(
        db,
        "SELECT pack_id v FROM staging_pins WHERE volume != '__registry__'",
        vec![],
    ));
    let vol_live_packs = m.packs;
    // Physically separate R2 namespaces (`t/{t}/cas/{sha384}` vs `t/{t}/oci/sha256/{sha256}`):
    // volume GC and OCI registry GC track their live sets and pending deletes independently with
    // zero cross-namespace collision.
    let reg_live_blobs: HashSet<String> = strings(
        db,
        "SELECT ref_digest v FROM registry_manifest_refs WHERE ref_kind='blob'
         UNION SELECT digest v FROM oci_claim_pin_blobs
         UNION SELECT digest v FROM registry_repo_blobs WHERE created_at>?1
         UNION SELECT digest v FROM registry_blobs WHERE status!='deleting' AND created_at>?1
         UNION SELECT pack_id v FROM staging_pins WHERE volume='__registry__'",
        vec![int(old)],
    )
    .into_iter()
    .collect();

    for n in strings(
        db,
        "SELECT digest v FROM nodes WHERE created_at<=?",
        vec![int(old)],
    ) {
        if !m.nodes.contains(&n) {
            db.run("DELETE FROM nodes WHERE digest=?", vec![text(&n)]);
            db.run("DELETE FROM node_encryption WHERE digest=?", vec![text(&n)]);
            db.run("DELETE FROM node_edges WHERE parent=?", vec![text(&n)]);
            db.run("DELETE FROM node_blocks WHERE parent=?", vec![text(&n)]);
        }
    }
    let mut swept = Vec::new();
    for p in strings(
        db,
        "SELECT pack_id v FROM packs WHERE status!='deleting' AND (created_at<=? OR status='staged') ORDER BY pack_id",
        vec![int(old)],
    ) {
        if !vol_live_packs.contains(&p) {
            let sealed = number(
                db,
                "SELECT 1 n FROM packs WHERE pack_id=? AND status='sealed'",
                vec![text(&p)],
            )
            .is_some();
            db.run("DELETE FROM blocks WHERE pack_id=?", vec![text(&p)]);
            db.run(
                "UPDATE packs SET status='deleting',retain_until=MAX(retain_until,?) WHERE pack_id=?",
                vec![int(if sealed {time + retain} else {time}),text(&p)],
            );
            db.run(
                "INSERT INTO gc_pending_deletes(namespace,pack_id,in_flight,delete_after)
                 SELECT 'cas',pack_id,0,retain_until FROM packs WHERE pack_id=?
                 ON CONFLICT(namespace,pack_id) DO UPDATE SET delete_after=MAX(gc_pending_deletes.delete_after, excluded.delete_after)",
                vec![text(&p)],
            );
            swept.push(p);
        }
    }
    // Sweep dead OCI registry blobs into the dedicated `'oci'` namespace.
    for d in strings(
        db,
        "SELECT digest v FROM registry_blobs WHERE status!='deleting' AND created_at<=? ORDER BY digest",
        vec![int(old)],
    ) {
        if !reg_live_blobs.contains(&d) {
            db.run(
                "DELETE FROM registry_repo_blobs WHERE digest=?",
                vec![text(&d)],
            );
            let delete_at = time.saturating_add(retain);
            db.run(
                "UPDATE registry_blobs SET status='deleting', retain_until=MAX(retain_until, ?) WHERE digest=?",
                vec![int(delete_at), text(&d)],
            );
            db.run(
                "INSERT INTO gc_pending_deletes(namespace,pack_id,in_flight,delete_after)
                 SELECT 'oci',digest,0,retain_until FROM registry_blobs WHERE digest=?
                 ON CONFLICT(namespace,pack_id) DO UPDATE SET delete_after=MAX(gc_pending_deletes.delete_after, excluded.delete_after)",
                vec![text(&d)],
            );
            swept.push(d);
        }
    }
    for d in strings(
        db,
        "SELECT digest v FROM blocks JOIN packs USING(pack_id) WHERE created_at<=?",
        vec![int(old)],
    ) {
        if !m.blocks.contains(&d) {
            db.run("DELETE FROM blocks WHERE digest=?", vec![text(&d)]);
        }
    }
    db.run(
        "INSERT OR REPLACE INTO gc_state VALUES(1,?)",
        vec![int(time)],
    );
    Ok(CowfsGcResp {
        live_roots,
        live_nodes: m.nodes.len(),
        live_blocks: m.blocks.len(),
        live_packs: vol_live_packs.len() + reg_live_blobs.len(),
        swept_packs: swept,
    })
}

#[cfg(all(test, unix))]
mod security_tests {
    use super::*;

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
        let meta = created.encryption.clone().expect("head.encryption populated");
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
        let Reply::Heads(heads) = run_rpc(&mut db, &grant, &vol, Op::ListVolumes {}).unwrap()
        else {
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
            run_rpc(&mut db, &other_scoped, &other_vol, Op::GetNode { digest: leaf1 })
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
        for fake_name in ["public-foo", "public_bar", "sysroot-baz", "sr_acme_prod_unregistered"] {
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
        .unwrap() else {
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
        .unwrap() else {
            panic!("expected DekWraps");
        };
        assert_eq!(bob_all[0].key_epoch, 2);
        let opened = cowtree::LineageKeyring::open_keyring(
            bob_kr2.as_deref().unwrap(),
            lineage,
            2,
            &dek2,
        )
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
        approve_test_wrap(&mut db, &alice, &parent, &alice.wrap_for(&bob, lineage, 1, &dek1));
        approve_test_wrap(&mut db, &alice, &parent, &alice.wrap_for(&carol, lineage, 1, &dek1));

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
        .unwrap() else {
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
        assert_eq!(load_encryption_meta(&db, &parent).unwrap().unwrap().key_epoch, 1);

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
        .unwrap() else {
            panic!("expected Attached");
        };
        assert_eq!(forked_from, Some(parent.clone()));
        assert!(af_head.encryption.as_ref().unwrap().rekey_required);
        assert!(is_kid_revoked(&db, &auto_fork, &carol.kem_kid_hex));

        // Ancestor lineage verification: child referencing an existing anc_lineage node passes when anc_lineage is in ancestor_lineages!
        let anc_ctx = cowtree::PackEncryptionCtx::new(
            anc_lineage,
            1,
            cowtree::VolumeDek::generate().unwrap(),
        )
        .unwrap();
        let (_, anc_leaf, anc_nodes) =
            make_encrypted_tree(&child, &anc_ctx, b"ancestor-leaf", None, false);
        let (anc_leaf_d, anc_leaf_bytes) =
            anc_nodes.into_iter().find(|(d, _)| *d == anc_leaf).unwrap();
        db.run(
            "INSERT INTO nodes VALUES(?, 0, ?, 1)",
            vec![text(&hex(&anc_leaf_d)), text(&STANDARD.encode(&anc_leaf_bytes))],
        );
        db.run(
            "INSERT INTO node_encryption VALUES(?, 1, ?, 1)",
            vec![text(&hex(&anc_leaf_d)), text(&lineage_id_to_hex(&anc_lineage))],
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
        assert_eq!(sa_grant.caller_dsa_pk_for(&sa_k2.dsa_kid_hex), Some(sa_k2.dsa_pk));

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
            apply_tenant_key_revocation(&mut db, None, std::slice::from_ref(&bob.kem_kid_hex))
                .unwrap();
        assert!(revoked_count >= 2);
        assert!(load_encryption_meta(&db, &child).unwrap().unwrap().rekey_required);
        assert!(!load_encryption_meta(&db, &pub_sr).unwrap().unwrap().rekey_required);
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
        let pt_pack =
            cowtree::encode_pack(&[(sha384(pt_block_data), pt_block_data.to_vec())]).unwrap();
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
            &alice_g,
            &pub_sr,
            pub_lease,
            &pt_pack.pack_id,
            pt_pack.bytes.len() as u32,
            64 * 1024 * 1024,
        )
        .unwrap();
        let pub_pmeta = seal(
            &mut db,
            &alice_g,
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
        approve_test_wrap(&mut db, &alice, &enc_vol, &alice.wrap_for(&carol, lineage, 1, &dek1));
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
        }
        .encode()
        .unwrap();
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
        let Reply::Attached { head: carol_att, .. } = run_rpc(
            &mut db,
            &carol_cat_g,
            &cat_dst,
            Op::AttachRw {
                mode: WriterMode::Exclusive,
            },
        )
        .unwrap() else {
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
        let ctx_handoff =
            cowtree::PackEncryptionCtx::new(lineage_handoff, 1, dek1.clone()).unwrap();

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
        let (r_ho, _, n_ho) =
            make_encrypted_tree(&handoff_vol, &ctx_handoff, b"handoff", None, false);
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
        let outcome =
            apply_revoke_member_keys_cmd_with_iam(&mut db, &rot_cmd, Some(&rot_iam)).unwrap();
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
        assert!(is_kid_pending_rotation(&db, &sole_vol, &alice_old.kem_kid_hex));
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
        assert!(!is_kid_pending_rotation(&db, &sole_vol, &alice_old.kem_kid_hex));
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
        assert!(!load_encryption_meta(&db2, &v2).unwrap().unwrap().rekey_required);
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
            load_encryption_meta(&db, &enc_dst_fork).unwrap().unwrap().mode,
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
            load_encryption_meta(&db, &enc_dst_busy).unwrap().unwrap().mode,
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
            load_encryption_meta(&db, &enc_dst_cat).unwrap().unwrap().mode,
            VolumeEncryptionMode::Encrypted
        );

        // Initial Commit (epoch 0 -> 1) publishes the immutable sysroot cleanly.
        sr_grant.volume_generation = Some("a".repeat(32));
        let (r1, n1) = make_plaintext_tree(&sr_src, b"published-v1", None);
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
        assert!(!load_encryption_meta(&db, &sr_keep).unwrap().unwrap().rekey_required);
        assert_eq!(wrap_count(&db, &sr_keep), 2);
        // `sr_drop` and `generic_vol` MUST revoke Bob immediately!
        for dropped in [&sr_drop, &generic_vol] {
            assert!(is_kid_revoked(&db, dropped, &bob.kem_kid_hex));
            assert!(load_encryption_meta(&db, dropped).unwrap().unwrap().rekey_required);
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
        let solo_payload_end =
            u64::from(solo_pack.entries[0].offset + solo_pack.entries[0].len);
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
        assert!(stat_range(&mut db, &solo_pack.pack_id, &format!("bytes=0-{}", solo_size - 1)).is_ok());
        assert!(stat_range(&mut db, &solo_pack.pack_id, &format!("bytes={solo_payload_end}-{}", solo_size - 1)).is_ok());
        assert!(stat_range(&mut db, &solo_pack.pack_id, &format!("bytes={}-{}", solo_size - 56, solo_size - 1)).is_ok());
        assert!(stat_range(&mut db, &solo_pack.pack_id, &format!("bytes=0-{}", solo_payload_end - 1)).is_ok());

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
        assert!(stat_range(&mut db, &shared_pack.pack_id, &format!("bytes=0-{}", e0_end - 1)).is_ok());
        assert_eq!(
            stat_range(&mut db, &shared_pack.pack_id, &format!("bytes={e0_end}-{}", e1_end - 1)).unwrap_err(),
            VolErr::new(Errno::EACCES)
        );
        assert_eq!(
            stat_range(&mut db, &shared_pack.pack_id, &format!("bytes={e1_end}-{}", sh_size - 1)).unwrap_err(),
            VolErr::new(Errno::EACCES)
        );
        assert_eq!(
            stat_range(&mut db, &shared_pack.pack_id, &format!("bytes=0-{}", sh_size - 1)).unwrap_err(),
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
        assert!(!load_encryption_meta(&db, &vol).unwrap().unwrap().rekey_required);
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
        let (v_rev_recip, lin_rev, _) = mk_vol(&mut db, "vol-revoked-recip", &[&alice_old, &bob], vec![]);
        let (v_stale, lin_stale, _) = mk_vol(&mut db, "vol-stale-epoch", &[&alice_old, &carol], vec![]);
        let (v_bad_sig, lin_bad, _) = mk_vol(&mut db, "vol-bad-sig", &[&alice_old], vec![]);
        let (v_plain, _, _) = mk_vol(&mut db, "vol-plain", &[&alice_old], vec![]);

        // Concurrently revoke Bob on `vol-revoked-recip` AFTER the rotation handoff was prepared.
        apply_tenant_key_revocation(&mut db, Some(&v_rev_recip), std::slice::from_ref(&bob.kem_kid_hex))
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
        assert!(rev_info.sole_owner, "Bob was revoked, so Alice is now sole owner");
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
        let outcome = apply_revoke_member_keys_cmd_with_iam(&mut db, &cmd, Some(&cmd_iam))
            .expect("rejected per-volume handoffs must NEVER abort the tenant batch or deadlock outbox");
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
        let pack = cowtree::encode_encrypted_pack(&ctx_a, &[b"keep-live-0", b"expire-dead-1"])
            .unwrap();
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
        let c1_root_b = c1_rnodes.into_iter().find(|(d, _)| *d == c1_root).unwrap().1;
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
        let p5_root_b = p5_rnodes.into_iter().find(|(d, _)| *d == p5_root).unwrap().1;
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
                nodes: vec![
                    (p5_leaf, p5_leaf_b),
                    (c1_leaf, c1_leaf_b),
                    (root_d, root_b),
                ],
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
        let (wrong_root, wrong_root_b) = ctx
            .seal_root_with_levels(&root_obj, &wrong_levels)
            .unwrap();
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
        let outcome =
            apply_revoke_member_keys_cmd_with_iam(&mut db, &cmd, Some(&empty_iam)).unwrap();
        assert_eq!(
            outcome.skipped_handoffs,
            vec![SkippedRotationHandoff {
                volume_id: "vol-pop".into(),
                errno: "EINVAL".into(),
            }]
        );
        assert!(is_kid_pending_rotation(&db, &v_pop, &old_id.kem_kid_hex));
        assert_eq!(load_encryption_meta(&db, &v_pop).unwrap().unwrap().key_epoch, 1);
        assert_eq!(load_encryption_meta(&db, &v_empty).unwrap().unwrap().key_epoch, 2);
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
        assert_eq!(listed[0].other_active_wrap_kids, vec![bob.kem_kid_hex.clone()]);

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
        assert_eq!(load_encryption_meta(&db, &v_staged).unwrap().unwrap().key_epoch, 1);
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
        assert_eq!(load_encryption_meta(&db, &v_staged).unwrap().unwrap().key_epoch, 2);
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
        let r1 =
            apply_rotation_handoffs_cmd_with_iam(&mut db, &retry_cmd, Some(&u41_new_iam)).unwrap();
        assert_eq!(r1.applied, 1);
        assert!(r1.skipped_handoffs.is_empty());
        assert!(pending_rotation_handoff_volumes_db(&db, &old_id.kem_kid_hex).unwrap().is_empty());
        assert!(is_kid_revoked(&db, &v_discard, &old_id.kem_kid_hex));
        assert!(!load_encryption_meta(&db, &v_discard).unwrap().unwrap().rekey_required);

        // Idempotent replay reports already_done == 1.
        let r2 =
            apply_rotation_handoffs_cmd_with_iam(&mut db, &retry_cmd, Some(&u41_new_iam)).unwrap();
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
            validate_pack_for_encryption_with_lineage(
                &meta_a,
                1,
                Some(lin_b),
                &built_a.entries,
                false,
            ),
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
            validate_pack_for_encryption_with_lineage(
                &meta_a,
                1,
                Some(lin_b),
                &built_a.entries,
                true,
            )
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
        assert!(!is_exclusive_pack_owner(&db, &p_solo_vb, &VolumeId("vol-1".into()), ts));
        assert!(!is_exclusive_pack_owner(&db, &p_solo_stage, &VolumeId("vol-2".into()), ts));
        assert!(!is_exclusive_pack_owner(&db, &p_shared, &VolumeId("vol-1".into()), ts));
        assert!(!is_exclusive_pack_owner(&db, &p_orphan, &VolumeId("vol-1".into()), ts));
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
        let Reply::Attached { head: rh, .. } =
            run_rpc(&mut db, &g, &vol, Op::BeginReceive {}).unwrap()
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
        approve_test_wrap(&mut db, &alice, &v_ok, &alice.wrap_for(&bob, lin_ok, 1, &dek_ok));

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
        let (r_src, anc_leaf, n_src) =
            make_encrypted_tree(&v_src, &ctx_p, b"parent-leaf", Some((blk_digest, 20)), false);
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
        assert!(!is_exclusive_pack_owner(&db, &built_p.pack_id.0, &v_dst, auth::now()));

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

        let seal_kr = |entries: &[(u32, &cowtree::VolumeDek)], active_ep: u32, active: &cowtree::VolumeDek| {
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
        assert_eq!(load_encryption_meta(&db, &vol).unwrap().unwrap().key_epoch, 1);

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
        assert_eq!(load_encryption_meta(&db, &vol).unwrap().unwrap().key_epoch, 1);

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
        let out =
            apply_rotation_handoffs_cmd_with_iam(&mut db, &alice_apply, Some(&b2_iam)).unwrap();
        assert_eq!(out.applied, 1);
        assert!(is_kid_revoked(&db, &vol, &alice_old.kem_kid_hex));
        assert!(pending_rotation_handoff_volumes_db(&db, &alice_old.kem_kid_hex).unwrap().is_empty());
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
        assert_eq!(load_encryption_meta(&db, &vol).unwrap().unwrap().key_epoch, 2);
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
        assert!(is_kid_pending_rotation(&db, &v_sole, &alice_old.kem_kid_hex));
        assert_eq!(
            number(
                &db,
                "SELECT pending_rotation_handoff n FROM volume_dek_wraps WHERE volume_id = ? AND recipient_kid_hex = ?",
                vec![text(&v_sole.0), text(&alice_old.kem_kid_hex)],
            ),
            Some(1)
        );
        assert!(load_encryption_meta(&db, &v_sole).unwrap().unwrap().rekey_required);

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
        let o1 =
            apply_revoke_member_keys_cmd_with_iam(&mut db, &chunk1, Some(&u49_new_iam)).unwrap();
        assert!(o1.skipped_handoffs.is_empty());
        assert_eq!(load_encryption_meta(&db, &v_good).unwrap().unwrap().key_epoch, 2);
        assert_eq!(
            number(&db, "SELECT COUNT(*) n FROM volume_staged_rotation_handoffs", vec![]),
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
            number(&db, "SELECT COUNT(*) n FROM volume_staged_rotation_handoffs", vec![]),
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
        let built = cowtree::encode_encrypted_pack(&ctx, &[b"shared-entry-0", b"parent-only-1"])
            .unwrap();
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
        assert!(!is_exclusive_pack_owner(&db, &built.pack_id.0, &fork, auth::now()));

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
        assert!(stat_fork(&mut db, &format!("bytes={}-{}", e0.offset, e0.offset + e0.len - 1)).is_ok());
        assert_eq!(
            stat_fork(&mut db, &format!("bytes={}-{}", e1.offset, e1.offset + e1.len - 1)).unwrap_err(),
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
            &w::Status::Aborted { errno: Errno::ESTALE },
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
        assert_eq!(fork_info.other_active_wrap_kids, vec![bob.kem_kid_hex.clone()]);
        assert!(!fork_info.other_active_wrap_kids.contains(&eve_hist.kem_kid_hex));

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
        let _ = apply_revoke_on_volume(&mut db, &child, std::slice::from_ref(&bob.kem_kid_hex))
            .unwrap();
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
        assert_eq!(resolve_active_wrap_epoch(&db, &child_rot, &crot_after), None);
        assert!(active_wrap_holders_db(&db, &child_rot, None).unwrap().active_kids.is_empty());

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
        assert!(!active_wrap_holders_db(&db, &vol_h10, None).unwrap().is_uninitialized_genesis());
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
        db.run("DELETE FROM volume_dek_wraps WHERE volume_id = ?", vec![text(&vol_tomb.0)]);
        db.run("DELETE FROM volume_keyrings WHERE volume_id = ?", vec![text(&vol_tomb.0)]);
        db.run("DELETE FROM volume_dek_request_receipts WHERE volume_id = ?", vec![text(&vol_tomb.0)]);
        db.run("DELETE FROM volume_nodes WHERE volume = ?", vec![text(&vol_tomb.0)]);
        db.run("DELETE FROM volume_blocks WHERE volume = ?", vec![text(&vol_tomb.0)]);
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
        apply_tenant_key_revocation(&mut db, None, std::slice::from_ref(&carol.kem_kid_hex))
            .unwrap();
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
            pin_oci_claim_db(&mut db, "org-acme", "sr:acme:default:app", "gen1", "acme/app", &m_hex, 1)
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
        assert_eq!(OCI_COWFS_ENCRYPTION_ANNOTATION, "org.os.cowfs.encryption_mode");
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
            verify_oci_snapshot_single_manifest_root(&no_ann_m, &no_ann_hex, &root_sha, true, &allowed, read_good),
            OciSnapshotRootCheck::EncryptionMismatch(_)
        ));
        assert!(matches!(
            verify_oci_snapshot_single_manifest_root(&no_ann_m, &no_ann_hex, &root_sha, false, &allowed, read_good),
            OciSnapshotRootCheck::EncryptionMismatch(_)
        ));

        // R3-H2: Legacy typo key `org.os.cowfs.encryption` MUST also be rejected as missing.
        let mut wrong_key_ann = std::collections::BTreeMap::new();
        wrong_key_ann.insert("org.os.cowfs.encryption".into(), "public_unencrypted".into());
        let (wk_m, wk_hex, _, _) =
            build_test_snapshot_manifest(&cfg_bytes, &good_np, Some(wrong_key_ann));
        assert!(matches!(
            verify_oci_snapshot_single_manifest_root(&wk_m, &wk_hex, &root_sha, true, &allowed, read_good),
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
        let bog_allowed: HashSet<String> =
            [bog_cfg_hex.clone(), bog_np_hex.clone()].into_iter().collect();
        assert!(matches!(
            verify_oci_snapshot_single_manifest_root(&bog_m, &bog_hex, &root_sha, true, &bog_allowed, |h| {
                if h == bog_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else {
                    Ok(Some(bogus_np.clone()))
                }
            }),
            OciSnapshotRootCheck::Mismatch(_)
        ));

        // R3-H1: Valid `COWNP2\0\0` NodePack missing `root_dig` (contains only `other_dig`) fails.
        let wrong_np = build_test_nodepack(vec![(other_dig, other_bytes)]);
        let (wn_m, wn_hex, wn_cfg_hex, wn_np_hex) =
            build_test_snapshot_manifest(&cfg_bytes, &wrong_np, Some(pub_ann.clone()));
        let wn_allowed: HashSet<String> =
            [wn_cfg_hex.clone(), wn_np_hex.clone()].into_iter().collect();
        assert!(matches!(
            verify_oci_snapshot_single_manifest_root(&wn_m, &wn_hex, &root_sha, true, &wn_allowed, |h| {
                if h == wn_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else {
                    Ok(Some(wrong_np.clone()))
                }
            }),
            OciSnapshotRootCheck::Mismatch(_)
        ));

        // R3-H1: Matching NodePack containing real verified `RootObject` succeeds.
        let (ok_m, ok_hex, _, _) =
            build_test_snapshot_manifest(&cfg_bytes, &good_np, Some(pub_ann));
        assert_eq!(
            verify_oci_snapshot_single_manifest_root(&ok_m, &ok_hex, &root_sha, true, &allowed, read_good),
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
            verify_oci_snapshot_single_manifest_root(&ok_m, &ok_hex, &root_sha, true, &ok_allowed, |h| {
                if h == ok_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else if h == ok_np_hex {
                    Ok(Some(ok_np.clone()))
                } else {
                    Ok(None)
                }
            }),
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
            verify_oci_snapshot_single_manifest_root(&cor_m, &cor_hex, &root_sha, true, &cor_allowed, |h| {
                if h == cor_cfg_hex {
                    Ok(Some(cfg_bytes.clone()))
                } else {
                    Ok(Some(corrupt_np.clone()))
                }
            }),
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
        assert_eq!(np_reads, 1, "repeated NodePack layer must be read only once");
    }

    #[test]
    fn r5_h3_h4_h7_h9_m7_migration_unresolved_restore_unpinned_index_and_budget() {
        // 1. R4-H7: Idempotent migration of legacy 3-column `oci_claim_pin_blobs` without `repo`.
        let mut db = init_test_db("org-acme");
        db.run("DROP TABLE oci_claim_pin_blobs", vec![]);
        db.run("DROP TABLE oci_claim_meta", vec![]);
        db.run("DROP TABLE oci_claim_unresolved", vec![]);
        db.run(
            "CREATE TABLE oci_claim_pin_blobs(sysroot_id TEXT NOT NULL,generation TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(sysroot_id,generation,digest))",
            vec![],
        );
        db.run(
            "CREATE TABLE oci_claim_meta(id INTEGER PRIMARY KEY CHECK(id = 1), backfill_pending INTEGER NOT NULL DEFAULT 0)",
            vec![],
        );
        let b1 = "11".repeat(32);
        let b_orphan = "22".repeat(32);
        let m1 = "33".repeat(32);
        db.run(
            "INSERT INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at) VALUES('sr:acme:default:a','g1','acme/repo-a',?,1)",
            vec![text(&m1)],
        );
        db.run(
            "INSERT INTO oci_claim_pin_blobs(sysroot_id,generation,digest) VALUES('sr:acme:default:a','g1',?)",
            vec![text(&b1)],
        );
        db.run(
            "INSERT INTO oci_claim_pin_blobs(sysroot_id,generation,digest) VALUES('sr:acme:default:orphan','g0',?)",
            vec![text(&b_orphan)],
        );
        migrate_oci_claim_schema(&mut db);
        migrate_oci_claim_schema(&mut db); // idempotent!
        assert_eq!(
            string(
                &db,
                "SELECT repo v FROM oci_claim_pin_blobs WHERE sysroot_id='sr:acme:default:a' AND digest=?",
                vec![text(&b1)],
            )
            .as_deref(),
            Some("acme/repo-a")
        );
        assert_eq!(
            string(
                &db,
                "SELECT repo v FROM oci_claim_pin_blobs WHERE sysroot_id='sr:acme:default:orphan' AND digest=?",
                vec![text(&b_orphan)],
            )
            .as_deref(),
            Some("")
        );
        assert!(oci_claim_backfill_pending(&db));
        assert!(oci_claim_backfill_needs_scan(&db));
        assert!(oci_claim_backfill_state(&db).0, "orphan blob must trigger restore reconcile");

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
        pin_oci_claim_db(&mut db, "org-acme", "sr:acme:default:big", "g-big", "acme/app", &big_root, 20)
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
        assert!(!manifest_referenced_by_unpinned_index(&db, "acme/app", &big_root));
        assert!(!manifest_referenced_by_unpinned_index(&db, "acme/app", &big_child));
        assert!(!blob_used_by_unpinned_manifest(&db, "acme/app", &shared_blob));
        db.run(
            "INSERT INTO registry_manifest_refs(repo,manifest_digest,ref_kind,ref_digest) VALUES('acme/app',?,'manifest',?)",
            vec![text(&unrelated), text(&big_child)],
        );
        assert!(manifest_referenced_by_unpinned_index(&db, "acme/app", &big_child));
        assert!(blob_used_by_unpinned_manifest(&db, "acme/app", &shared_blob));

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
        // 1. R5-H1 + R5-M1: Pre-R6 / R4 database with `backfill_pending = 0, scan_complete = 1`,
        // NO `verifier_version` column, and NO `repo = ''` blobs (completely unpinned skipped
        // ready claim!) MUST trigger a full versioned upgrade scan (`reconcile_restore = 1`).
        db.run("DROP TABLE IF EXISTS oci_claim_meta", vec![]);
        db.run("DROP TABLE IF EXISTS oci_claim_pins", vec![]);
        db.run("DROP TABLE IF EXISTS oci_claim_pin_blobs", vec![]);
        db.run("DROP TABLE IF EXISTS oci_claim_ack_outbox", vec![]);
        db.run("DROP TABLE IF EXISTS oci_claim_reconcile_seen", vec![]);
        db.run(
            "CREATE TABLE oci_claim_meta(id INTEGER PRIMARY KEY CHECK(id = 1), backfill_pending INTEGER NOT NULL DEFAULT 0, scan_complete INTEGER NOT NULL DEFAULT 0, reconcile_restore INTEGER NOT NULL DEFAULT 0, backfill_cursor TEXT NOT NULL DEFAULT '')",
            vec![],
        );
        db.run(
            "CREATE TABLE oci_claim_pins(sysroot_id TEXT NOT NULL, generation TEXT NOT NULL, repo TEXT NOT NULL, digest TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(sysroot_id,generation,repo,digest))",
            vec![],
        );
        db.run(
            "CREATE TABLE oci_claim_pin_blobs(sysroot_id TEXT NOT NULL, generation TEXT NOT NULL, repo TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(sysroot_id,generation,repo,digest))",
            vec![],
        );
        db.run(
            "INSERT INTO oci_claim_meta(id, backfill_pending, scan_complete, reconcile_restore, backfill_cursor) VALUES(1, 0, 1, 0, '')",
            vec![],
        );
        let old_root = "11".repeat(32);
        db.run(
            "INSERT INTO oci_claim_pins(sysroot_id,generation,repo,digest,created_at) VALUES('sr:acme:default:old','g-old','acme/app',?,1)",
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
        assert_eq!(is_blob_readable(&snap_blob), Some(1), "shared snapshot blob must stay readable=1");
        assert_eq!(is_blob_readable(&ver_sig_blob), Some(1), "verified sig blob must be readable=1");
        assert_eq!(is_blob_readable(&empty_cfg), Some(1), "empty JSON config must be readable=1");
        assert_eq!(is_blob_readable(&ancillary_blob), Some(0), "R5-H4: ancillary layer must be retention-only (0)");
        assert_eq!(is_blob_readable(&evil_cfg_blob), Some(0), "R5-H4: non-empty referrer config must be retention-only (0)");
        assert_eq!(is_blob_readable(&late_secret_blob), Some(0), "R5-H4: late unverified referrer blob must be retention-only (0)");
        assert!(is_oci_manifest_pinned(&db, "acme/app", &late_ref), "late referrer remains GC-retained");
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
        record_oci_claim_unresolved_db(&mut db, "sr:acme:default:q", "gq", "acme/q", &q_idx, "graph_limit_exceeded", 70);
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
}
