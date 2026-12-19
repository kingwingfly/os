//! One SQLite metadata authority per authenticated tenant. Only the pack gateway speaks the
//! internal staging protocol. All head, graph, quota and deletion decisions are synchronous.
use crate::{
    auth,
    db::{self, Db, int, text},
};
use abi::{
    Errno,
    auth_v2::RemoteScope,
    fs::Timespec,
    remote_volume::{self as w, Operation as Op},
};
use cowtree::{
    LineageId, OciSha256, PackId, PackIndexEntry, VolumeEncryptionMeta, VolumeHead, VolumeId,
};
use futures_util::lock::Mutex;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::cell::Cell;
use worker::*;

mod catalog_backing;
mod gc;
mod leases;
mod objects;
mod oci_claims;
mod oci_reconcile;
mod registry_handlers;
mod reset;
mod rotation;
mod rpc;
mod schema;
mod wraps;

#[cfg(all(test, unix))]
mod tests;

use self::objects::publication_hash;
use self::reset::fence_action_generation;
use self::reset::save_status_with_rekey;
use self::reset::status;
use self::rpc::dispatch_with_fork_policy;
pub(crate) use gc::collect;
pub(crate) use oci_claims::{
    OCI_CLAIM_VERIFIER_VERSION, OciSnapshotRootCheck, blob_used_by_unpinned_manifest,
    is_oci_manifest_pinned, manifest_referenced_by_unpinned_index,
    note_manifest_uploaded_for_unresolved_claims_db, pin_referrer_for_existing_claims_db,
    verify_oci_release_signature_referrer_bytes, verify_volume_backing_db,
};
pub(crate) use oci_reconcile::{
    ack_oci_claim_outbox_batch_db, apply_confirmed_orphan_prune_db, collect_oci_manifest_graph_db,
    current_oci_restore_epoch_db, enqueue_oci_claim_ack_outbox_db, finish_oci_backfill_scan_db,
    list_oci_claim_ack_outbox_batch_db, list_unseen_local_oci_claim_generations_db,
    mark_oci_restore_reconcile_pending_db, migrate_oci_claim_schema, oci_claim_backfill_needs_scan,
    oci_claim_has_pending_outbox, oci_claim_has_pending_work, oci_claim_migration_incomplete_db,
    oci_claim_needs_verifier_upgrade, oci_claim_orphan_prune_pending,
    pin_oci_claim_with_verified_referrers_db, query_oci_blob_claim_holders_db,
    query_oci_manifest_claim_holders_db, rebuild_missing_oci_claim_meta_db,
    record_oci_claim_unresolved_db, record_oci_reconcile_seen_db, unpin_oci_claim_db,
};
#[cfg(all(test, unix))]
pub(crate) use reset::test_storage_db;
pub(crate) use rotation::{
    validate_pack_for_encryption_with_lineage, validate_sealed_keyring_bytes,
};
pub(crate) use schema::SCHEMA;

#[cfg(test)]
pub(crate) use wraps::install_approved_wrap_db;
pub(crate) use wraps::{
    active_wrap_holders_db, check_approved_wrap_receipt_db, fetch_active_wrap_holders,
    fetch_approved_wrap_receipt, install_approved_wrap_with_receipt_db, send_install_approved_wrap,
};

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
    /// Dual-signed expected SHA-384 root digest (96 lowercase hex) required on the initial
    /// epoch-0 -> epoch-1 `PublicUnencrypted` seal and `PublicUnencrypted` fork destinations (`R6-H5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_public_root_sha384: Option<String>,
    /// Verified staging revision when authorized via `catalog_official_staging` (`R6-H5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_staging_revision: Option<u64>,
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
    /// Dual-signed expected SHA-384 root digest (96 lowercase hex) required when sealing a
    /// `PublicUnencrypted` fork destination (`R6-H5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_expected_public_root_sha384: Option<String>,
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
    /// True ONLY when backed by a local pin with `readable_by_claim = 1`, current
    /// `verifier_version >= OCI_CLAIM_VERIFIER_VERSION`, and current `restore_epoch` (`R6-H1`/`R6-H3`).
    /// Retention-only rows (`readable = false`) remain GC-retained and block the empty-holder
    /// shortcut without ever granting read access.
    #[serde(default)]
    pub readable: bool,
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
    let mut resp = stub.fetch_with_request(req).await.map_err(|e| {
        (
            503,
            format!("storage_do rotation-handoffs fetch failed: {e}"),
        )
    })?;
    let status = resp.status_code();
    let text = resp.text().await.map_err(|e| {
        (
            503,
            format!("storage_do rotation-handoffs read failed: {e}"),
        )
    })?;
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

/// Phase 3 R8 (`R7-H4`): Fail closed during mixed-version rolling deploys whenever STORAGE sent
/// at least one retention-only (`readable: false`) holder tuple and AUTHORITY's HTTP 200 reply
/// omits or returns `holder_readability_checked != true`.
pub(crate) fn pull_check_response_allows_read(
    parsed: &serde_json::Value,
    sent_holders: &[ClaimPinHolder],
) -> bool {
    if parsed.get("allowed").and_then(|v| v.as_bool()) != Some(true) {
        return false;
    }
    if sent_holders.iter().any(|h| !h.readable) {
        parsed
            .get("holder_readability_checked")
            .and_then(|v| v.as_bool())
            == Some(true)
    } else {
        true
    }
}

/// Phase 3 R7 (`R6-M1`): Require explicit `ok == true` AND explicit `rejected_signers` array
/// in AUTHORITY's HTTP 200 ack before deleting `oci_claim_ack_outbox` rows so a mixed-version or
/// truncated 200 can never silently discard unacknowledged outcomes.
fn parse_oci_claim_ack_response(resp_body: &str) -> VResult<Vec<(String, String)>> {
    let parsed_ack: serde_json::Value = serde_json::from_str(resp_body).map_err(|_| Errno::EIO)?;
    if parsed_ack.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(Errno::EIO);
    }
    let rejected_val = parsed_ack
        .get("rejected_signers")
        .filter(|v| v.is_array())
        .cloned()
        .ok_or(Errno::EIO)?;
    serde_json::from_value(rejected_val).map_err(|_| Errno::EIO)
}

/// Phase 3 R7 (`R6-M1`): Require explicit `backfill` array and `has_more` bool (plus non-empty
/// `next_cursor` when `has_more == true`) before advancing/completing a backfill scan.
fn parse_oci_claim_backfill_list_response(
    body: &str,
) -> VResult<(Vec<serde_json::Value>, Option<String>, Option<String>)> {
    let parsed: serde_json::Value = serde_json::from_str(body).map_err(|_| Errno::EIO)?;
    let claims = parsed
        .get("backfill")
        .and_then(|v| v.as_array())
        .cloned()
        .ok_or(Errno::EIO)?;
    let has_more = parsed
        .get("has_more")
        .and_then(|v| v.as_bool())
        .ok_or(Errno::EIO)?;
    let next_cur = if has_more {
        Some(
            parsed
                .get("next_cursor")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Errno::EIO)?,
        )
    } else {
        None
    };
    let release_trust_json = parsed
        .get("release_trust_json")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    Ok((claims, next_cur, release_trust_json))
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
                    | Op::FactoryResetVolume {
                        initial_epoch: Some(_),
                        ..
                    }
            )
        );
        let factory_reset_request =
            matches!(cmd.action, Action::Rpc(Op::FactoryResetVolume { .. }));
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
        let mut fork_expected_public_root: Option<String> = None;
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
                            fork_expected_public_root = other.expected_public_root_sha384;
                            live.fork_generation = other.volume_generation;
                            live.fork_destination = Some(dest);
                        }
                        Err(crate::pack_gateway::RevalidateErr::DrainRequired) if !drained_once => {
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
                        Err(crate::pack_gateway::RevalidateErr::Errno(e)) if e != Errno::EACCES => {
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
                fork_expected_public_root.as_deref(),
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
        if factory_reset_request {
            // Schedule immediate R2 GC wakeup after cryptographic factory reset.
            self.state.storage().set_alarm(100).await?;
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
