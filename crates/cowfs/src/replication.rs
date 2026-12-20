//! Signed Multi-Region Snapshot Replication preserving Zero-Knowledge End-to-End Encryption.
//!
//! Security & E2EE invariants:
//! - Every [`SnapshotReplicationManifest`] and [`SignedFailoverPromotion`] is mandatory dual-signed
//!   with Pure-PQC (`ML-DSA-87 + SLH-DSA-SHA2-256s`, SHA-384) under
//!   [`os_image::SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4`] (zero `ed25519`, single-signature
//!   manifests rejected fail-closed).
//! - Monotonic `generation` and `failover_epoch` anti-rollback enforcement: stale, replayed, or
//!   superseded-primary manifests fail closed with [`Errno::ESTALE`].
//! - Content-addressed incremental delta pull: only missing chunks are fetched from the source
//!   region; every chunk's SHA-384 digest, byte length, E2EE outer framing, and complete Merkle
//!   graph reachability from `root_digest` are verified BEFORE atomically advancing replica state.
//! - Zero-Knowledge E2EE preservation: replicates ciphertext `COWE` v2 node envelopes, ciphertext
//!   `COWP` v2 data blocks, and [`WrappedDekMetadata`] (`StoredDekWrap` + sealed `COWK` v2 keyring)
//!   exclusively — never decrypts user data and never accepts or exposes raw DEK material.

use abi::Errno;
use abi::auth_v2::valid_cluster_record_id;
use abi::cluster_state::valid_tenant_name;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use cowtree::{
    CasDigest, Digest, ENVELOPE_MAX_BYTES, ENVELOPE_TAG_BYTES, EXTENT_MAX_BYTES, EnvelopeKind,
    HeadStore, KEY_EPOCH_INITIAL, KEY_EPOCH_UNENCRYPTED, KEYRING_FIXED_HEADER_BYTES,
    KEYRING_MAGIC, KEYRING_VERSION, KeyEpoch, LineageId, MAX_ANCESTOR_LINEAGES,
    MAX_DEK_WRAPS_PER_UPDATE, MAX_SEALED_KEYRING_BYTES, Node, PACK_ENC_FRAMING_BYTES,
    PACK_FLAG_ENC_AES256GCM, PackId, PackStore, RootObject, StoredDekWrap, VolumeEncryptionMode,
    VolumeId, inspect_outer_envelope_verified, is_encrypted_envelope, sha384,
};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, DualSignatureV4, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SIGNATURE_LEN, SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
    SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, SLH_DSA_SHA2_256S_SIGNATURE_LEN, key_id_hex,
    verify_mldsa87_raw, verify_slh_dsa_raw,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use vfs::Result;

/// Active [`SnapshotReplicationPayload`] schema version.
pub const REPLICATION_MANIFEST_VERSION: u32 = 1;
/// Active [`FailoverPromotionPayload`] schema version.
pub const FAILOVER_PROMOTION_VERSION: u32 = 1;
/// Hard cap on chunks in a single replication manifest.
pub const MAX_REPLICATION_CHUNKS: usize = 65_536;

const TRANSCRIPT_TAG_MANIFEST: &[u8] = b"os.snapshot.replication.manifest.v1";
const TRANSCRIPT_TAG_FAILOVER: &[u8] = b"os.snapshot.replication.failover.v1";

fn valid_region_name(region: &str) -> bool {
    !region.is_empty()
        && region.len() <= 64
        && !region.starts_with('-')
        && !region.ends_with('-')
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn push_opt_str(buf: &mut Vec<u8>, val: Option<&str>) {
    match val {
        Some(s) => {
            buf.push(1);
            push_lp(buf, s.as_bytes());
        }
        None => buf.push(0),
    }
}

fn push_opt_u64(buf: &mut Vec<u8>, val: Option<u64>) {
    match val {
        Some(n) => {
            buf.push(1);
            buf.extend_from_slice(&n.to_be_bytes());
        }
        None => buf.push(0),
    }
}

fn push_opt_digest(buf: &mut Vec<u8>, val: Option<&CasDigest>) {
    match val {
        Some(d) => {
            buf.push(1);
            buf.extend_from_slice(d.as_slice());
        }
        None => buf.push(0),
    }
}

/// Content-addressed chunk kind carried in a [`SnapshotReplicationManifest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationChunkKind {
    Node,
    Block,
}

impl ReplicationChunkKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Node => 1,
            Self::Block => 2,
        }
    }
}

/// Content-addressed ciphertext (or opt-in public) chunk descriptor in a replication manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationChunkEntry {
    pub digest: CasDigest,
    pub kind: ReplicationChunkKind,
    pub byte_len: u32,
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_lineage_id: Option<LineageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_epoch: Option<KeyEpoch>,
}

/// Zero-knowledge encryption metadata replicated alongside ciphertext chunks.
/// Carries ONLY wrapped recipient DEKs (`StoredDekWrap`) and optional sealed `COWK` v2 keyring —
/// NEVER plaintext DEKs or secret key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedDekMetadata {
    pub encryption_mode: VolumeEncryptionMode,
    pub origin_lineage_id: LineageId,
    pub key_epoch: KeyEpoch,
    pub min_write_epoch: KeyEpoch,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestor_lineages: Vec<LineageId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dek_wraps: Vec<StoredDekWrap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_keyring_b64: Option<String>,
}

const DEK_WRAP_V2_VERSION: u8 = 2;
const DEK_WRAP_KEM_CT_LEN: usize = 1568;
const DEK_WRAP_NONCE_LEN: usize = 12;
const DEK_WRAP_COMMIT_LEN: usize = 48;
const DEK_WRAP_WRAPPED_DEK_LEN: usize = 48;
const DEK_WRAP_SIG_LEN: usize = 4627;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DekWrapV2Envelope {
    version: u8,
    origin_lineage_id_hex: String,
    key_epoch: u32,
    recipient_kid_hex: String,
    granter_kid_hex: String,
    kem_ct_b64: String,
    nonce_b64: String,
    dek_commit_b64: String,
    wrapped_dek_b64: String,
    granter_sig_b64: String,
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

fn validate_stored_dek_wrap_json(w: &StoredDekWrap) -> Result<()> {
    let parsed: DekWrapV2Envelope = serde_json::from_str(&w.wrap_json).map_err(|_| Errno::EINVAL)?;
    if parsed.version != DEK_WRAP_V2_VERSION
        || parsed.origin_lineage_id_hex != hex_lower(w.origin_lineage_id.as_slice())
        || parsed.key_epoch != w.key_epoch
        || parsed.recipient_kid_hex != w.recipient_kid_hex
        || parsed.granter_kid_hex != w.granter_kid_hex
    {
        return Err(Errno::EINVAL);
    }
    let kem = URL_SAFE_NO_PAD
        .decode(&parsed.kem_ct_b64)
        .map_err(|_| Errno::EINVAL)?;
    let nonce = URL_SAFE_NO_PAD
        .decode(&parsed.nonce_b64)
        .map_err(|_| Errno::EINVAL)?;
    let commit = URL_SAFE_NO_PAD
        .decode(&parsed.dek_commit_b64)
        .map_err(|_| Errno::EINVAL)?;
    let wrapped = URL_SAFE_NO_PAD
        .decode(&parsed.wrapped_dek_b64)
        .map_err(|_| Errno::EINVAL)?;
    let sig = URL_SAFE_NO_PAD
        .decode(&parsed.granter_sig_b64)
        .map_err(|_| Errno::EINVAL)?;
    if kem.len() != DEK_WRAP_KEM_CT_LEN
        || nonce.len() != DEK_WRAP_NONCE_LEN
        || commit.len() != DEK_WRAP_COMMIT_LEN
        || wrapped.len() != DEK_WRAP_WRAPPED_DEK_LEN
        || sig.len() != DEK_WRAP_SIG_LEN
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

impl WrappedDekMetadata {
    pub fn validate(&self) -> Result<()> {
        if self.ancestor_lineages.len() > MAX_ANCESTOR_LINEAGES
            || self.dek_wraps.len() > MAX_DEK_WRAPS_PER_UPDATE
        {
            return Err(Errno::EINVAL);
        }
        match self.encryption_mode {
            VolumeEncryptionMode::Encrypted => {
                if self.origin_lineage_id.is_zero()
                    || self.key_epoch < KEY_EPOCH_INITIAL
                    || self.min_write_epoch < KEY_EPOCH_INITIAL
                    || self.min_write_epoch > self.key_epoch
                    || self.dek_wraps.is_empty()
                {
                    return Err(Errno::EINVAL);
                }
                let mut recipients = BTreeSet::new();
                for w in &self.dek_wraps {
                    w.validate()?;
                    if w.origin_lineage_id != self.origin_lineage_id
                        || w.key_epoch != self.key_epoch
                    {
                        return Err(Errno::EINVAL);
                    }
                    if !recipients.insert(w.recipient_kid_hex.as_str()) {
                        return Err(Errno::EINVAL);
                    }
                    // Defense-in-depth: refuse any wrap JSON that attempts to embed raw DEK keys.
                    if w.wrap_json.contains("\"raw_dek\"") || w.wrap_json.contains("\"dek_b64\"") {
                        return Err(Errno::EACCES);
                    }
                    validate_stored_dek_wrap_json(w)?;
                }
                if let Some(ref kr_b64) = self.sealed_keyring_b64 {
                    let raw = STANDARD.decode(kr_b64).map_err(|_| Errno::EINVAL)?;
                    if raw.len() < KEYRING_FIXED_HEADER_BYTES + 4 + ENVELOPE_TAG_BYTES
                        || raw.len() > MAX_SEALED_KEYRING_BYTES
                        || raw[..4] != KEYRING_MAGIC
                        || raw[4] != KEYRING_VERSION
                    {
                        return Err(Errno::EINVAL);
                    }
                    let enc_len =
                        u32::from_be_bytes([raw[17], raw[18], raw[19], raw[20]]) as usize;
                    if enc_len < 4 + ENVELOPE_TAG_BYTES
                        || KEYRING_FIXED_HEADER_BYTES.checked_add(enc_len) != Some(raw.len())
                    {
                        return Err(Errno::EINVAL);
                    }
                }
            }
            VolumeEncryptionMode::PublicUnencrypted => {
                if !self.origin_lineage_id.is_zero()
                    || self.key_epoch != KEY_EPOCH_UNENCRYPTED
                    || self.min_write_epoch != KEY_EPOCH_UNENCRYPTED
                    || !self.dek_wraps.is_empty()
                    || self.sealed_keyring_b64.is_some()
                {
                    return Err(Errno::EINVAL);
                }
            }
        }
        Ok(())
    }

    pub fn canonical_digest(&self) -> Result<CasDigest> {
        self.validate()?;
        let mut h = Sha384::new();
        h.update(b"os.replication.wrapped-dek-meta.v1");
        h.update([if self.encryption_mode.is_encrypted() {
            1u8
        } else {
            0u8
        }]);
        h.update(self.origin_lineage_id.as_slice());
        h.update(self.key_epoch.to_be_bytes());
        h.update(self.min_write_epoch.to_be_bytes());
        h.update((self.ancestor_lineages.len() as u32).to_be_bytes());
        for anc in &self.ancestor_lineages {
            h.update(anc.as_slice());
        }
        let mut sorted_wraps = self.dek_wraps.clone();
        sorted_wraps.sort_by(|a, b| a.recipient_kid_hex.cmp(&b.recipient_kid_hex));
        h.update((sorted_wraps.len() as u32).to_be_bytes());
        for w in &sorted_wraps {
            let mut f = Vec::new();
            f.extend_from_slice(w.origin_lineage_id.as_slice());
            f.extend_from_slice(&w.key_epoch.to_be_bytes());
            push_lp(&mut f, w.recipient_kid_hex.as_bytes());
            push_lp(&mut f, w.granter_kid_hex.as_bytes());
            push_lp(&mut f, w.wrap_json.as_bytes());
            h.update(&f);
        }
        let mut kr = Vec::new();
        push_opt_str(&mut kr, self.sealed_keyring_b64.as_deref());
        h.update(&kr);
        let out = h.finalize();
        CasDigest::from_slice(&out)
    }
}

/// Compute the canonical SHA-384 Merkle digest over an ordered chunk manifest list.
pub fn compute_chunks_merkle_digest(chunks: &[ReplicationChunkEntry]) -> CasDigest {
    let mut h = Sha384::new();
    h.update(b"os.replication.chunks.v1");
    h.update((chunks.len() as u32).to_be_bytes());
    for c in chunks {
        h.update([c.kind.tag(), if c.encrypted { 1 } else { 0 }]);
        h.update(c.digest.as_slice());
        h.update(c.byte_len.to_be_bytes());
        match &c.origin_lineage_id {
            Some(lid) => {
                h.update([1]);
                h.update(lid.as_slice());
            }
            None => h.update([0]),
        }
        match c.key_epoch {
            Some(ep) => {
                h.update([1]);
                h.update(ep.to_be_bytes());
            }
            None => h.update([0]),
        }
    }
    let out = h.finalize();
    let mut bytes = [0u8; 48];
    bytes.copy_from_slice(&out);
    CasDigest(bytes)
}

/// Unsigned payload of a multi-region snapshot replication manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotReplicationPayload {
    pub version: u32,
    pub tenant: String,
    pub volume_id: VolumeId,
    pub source_region: String,
    pub target_region: String,
    pub snapshot_name: String,
    pub generation: u64,
    pub failover_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_root: Option<CasDigest>,
    pub root_digest: CasDigest,
    pub chunks_merkle_digest: CasDigest,
    pub chunks: Vec<ReplicationChunkEntry>,
    pub encryption: WrappedDekMetadata,
    pub created_at: u64,
}

impl SnapshotReplicationPayload {
    pub fn validate(&self) -> Result<()> {
        if self.version != REPLICATION_MANIFEST_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        if !valid_tenant_name(&self.tenant)
            || !valid_cluster_record_id(&self.volume_id.0)
            || !valid_region_name(&self.source_region)
            || !valid_region_name(&self.target_region)
            || self.source_region == self.target_region
            || !valid_cluster_record_id(&self.snapshot_name)
            || self.generation == 0
            || self.failover_epoch == 0
            || self.root_digest == CasDigest::ZERO
            || self.chunks.is_empty()
            || self.chunks.len() > MAX_REPLICATION_CHUNKS
        {
            return Err(Errno::EINVAL);
        }
        if let Some(pg) = self.parent_generation
            && (pg == 0 || pg >= self.generation)
        {
            return Err(Errno::EINVAL);
        }
        self.encryption.validate()?;
        let is_enc = self.encryption.encryption_mode.is_encrypted();
        let mut seen = BTreeSet::new();
        let mut has_root = false;
        for c in &self.chunks {
            if c.digest == CasDigest::ZERO || c.byte_len == 0 || !seen.insert(c.digest) {
                return Err(Errno::EINVAL);
            }
            if c.encrypted != is_enc {
                return Err(Errno::EACCES);
            }
            if c.kind == ReplicationChunkKind::Node {
                if c.byte_len as usize > ENVELOPE_MAX_BYTES {
                    return Err(Errno::EINVAL);
                }
                if c.digest == self.root_digest {
                    has_root = true;
                }
            } else {
                let max_blk = if is_enc {
                    EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES
                } else {
                    EXTENT_MAX_BYTES
                };
                if c.byte_len > max_blk || (is_enc && c.byte_len <= PACK_ENC_FRAMING_BYTES) {
                    return Err(Errno::EINVAL);
                }
            }
        }
        if !has_root {
            return Err(Errno::EINVAL);
        }
        if compute_chunks_merkle_digest(&self.chunks) != self.chunks_merkle_digest {
            return Err(Errno::EIO);
        }
        Ok(())
    }
}

/// Build the canonical length-prefixed transcript signed by `ML-DSA-87 + SLH-DSA-SHA2-256s`.
pub fn replication_manifest_transcript(payload: &SnapshotReplicationPayload) -> Result<Vec<u8>> {
    payload.validate()?;
    let enc_digest = payload.encryption.canonical_digest()?;
    let mut out = Vec::with_capacity(512);
    push_lp(&mut out, TRANSCRIPT_TAG_MANIFEST);
    out.extend_from_slice(&payload.version.to_be_bytes());
    push_lp(&mut out, payload.tenant.as_bytes());
    push_lp(&mut out, payload.volume_id.0.as_bytes());
    push_lp(&mut out, payload.source_region.as_bytes());
    push_lp(&mut out, payload.target_region.as_bytes());
    push_lp(&mut out, payload.snapshot_name.as_bytes());
    out.extend_from_slice(&payload.generation.to_be_bytes());
    out.extend_from_slice(&payload.failover_epoch.to_be_bytes());
    push_opt_u64(&mut out, payload.parent_generation);
    push_opt_digest(&mut out, payload.parent_root.as_ref());
    out.extend_from_slice(payload.root_digest.as_slice());
    out.extend_from_slice(payload.chunks_merkle_digest.as_slice());
    out.extend_from_slice(enc_digest.as_slice());
    out.extend_from_slice(&payload.created_at.to_be_bytes());
    Ok(out)
}

/// Dual-signed (`ML-DSA-87 + SLH-DSA-SHA2-256s`) multi-region snapshot replication manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotReplicationManifest {
    pub payload: SnapshotReplicationPayload,
    pub signature: DualSignatureV4,
}

/// Unsigned payload for a fenced regional failover promotion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailoverPromotionPayload {
    pub version: u32,
    pub tenant: String,
    pub volume_id: VolumeId,
    pub promoted_region: String,
    pub previous_primary_region: String,
    pub new_failover_epoch: u64,
    pub verified_generation: u64,
    pub verified_root_digest: CasDigest,
    pub promoted_at: u64,
}

impl FailoverPromotionPayload {
    pub fn validate(&self) -> Result<()> {
        if self.version != FAILOVER_PROMOTION_VERSION {
            return Err(Errno::EPROTONOSUPPORT);
        }
        if !valid_tenant_name(&self.tenant)
            || !valid_cluster_record_id(&self.volume_id.0)
            || !valid_region_name(&self.promoted_region)
            || !valid_region_name(&self.previous_primary_region)
            || self.promoted_region == self.previous_primary_region
            || self.new_failover_epoch == 0
            || self.verified_generation == 0
            || self.verified_root_digest == CasDigest::ZERO
        {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

pub fn failover_promotion_transcript(payload: &FailoverPromotionPayload) -> Result<Vec<u8>> {
    payload.validate()?;
    let mut out = Vec::with_capacity(256);
    push_lp(&mut out, TRANSCRIPT_TAG_FAILOVER);
    out.extend_from_slice(&payload.version.to_be_bytes());
    push_lp(&mut out, payload.tenant.as_bytes());
    push_lp(&mut out, payload.volume_id.0.as_bytes());
    push_lp(&mut out, payload.promoted_region.as_bytes());
    push_lp(&mut out, payload.previous_primary_region.as_bytes());
    out.extend_from_slice(&payload.new_failover_epoch.to_be_bytes());
    out.extend_from_slice(&payload.verified_generation.to_be_bytes());
    out.extend_from_slice(payload.verified_root_digest.as_slice());
    out.extend_from_slice(&payload.promoted_at.to_be_bytes());
    Ok(out)
}

/// Dual-signed (`ML-DSA-87 + SLH-DSA-SHA2-256s`) regional failover promotion order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedFailoverPromotion {
    pub payload: FailoverPromotionPayload,
    pub signature: DualSignatureV4,
}

/// Pinned Pure-PQC dual-signature trust anchor (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) for verifying
/// multi-region replication manifests and failover promotions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationTrustAnchor {
    /// Map of `key_id_hex("ml-dsa-87", pk) -> 2592B ML-DSA-87 public key`.
    pub mldsa87_pks: BTreeMap<String, Vec<u8>>,
    /// Map of `key_id_hex("slh-dsa-sha2-256s", pk) -> 64B SLH-DSA-SHA2-256s public key`.
    pub slh_dsa_pks: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    pub revoked_key_ids: BTreeSet<String>,
}

impl ReplicationTrustAnchor {
    pub fn add_keypair(&mut self, mldsa_pk: Vec<u8>, slh_pk: Vec<u8>) -> Result<(String, String)> {
        if mldsa_pk.len() != ML_DSA_87_PUBLIC_KEY_LEN
            || slh_pk.len() != SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN
        {
            return Err(Errno::EINVAL);
        }
        let ml_id = key_id_hex(ALG_ML_DSA_87, &mldsa_pk);
        let slh_id = key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_pk);
        self.mldsa87_pks.insert(ml_id.clone(), mldsa_pk);
        self.slh_dsa_pks.insert(slh_id.clone(), slh_pk);
        Ok((ml_id, slh_id))
    }

    /// Strictly verify BOTH `ML-DSA-87` and `SLH-DSA-SHA2-256s` signatures over `transcript` under
    /// [`SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4`]. Rejects single-signature, revoked, or unknown keys.
    pub fn verify_dual(&self, transcript: &[u8], sig: &DualSignatureV4) -> Result<()> {
        sig.validate_structure(SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4)
            .map_err(|_| Errno::EACCES)?;
        if self.revoked_key_ids.contains(&sig.mldsa.key)
            || self.revoked_key_ids.contains(&sig.slh.key)
        {
            return Err(Errno::EACCES);
        }
        let Some(ml_pk) = self.mldsa87_pks.get(&sig.mldsa.key) else {
            return Err(Errno::EACCES);
        };
        let Some(slh_pk) = self.slh_dsa_pks.get(&sig.slh.key) else {
            return Err(Errno::EACCES);
        };
        let ml_sig = URL_SAFE_NO_PAD
            .decode(&sig.mldsa.signature)
            .map_err(|_| Errno::EACCES)?;
        let slh_sig = URL_SAFE_NO_PAD
            .decode(&sig.slh.signature)
            .map_err(|_| Errno::EACCES)?;
        if ml_sig.len() != ML_DSA_87_SIGNATURE_LEN || slh_sig.len() != SLH_DSA_SHA2_256S_SIGNATURE_LEN
        {
            return Err(Errno::EACCES);
        }
        if !verify_mldsa87_raw(
            SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
            transcript,
            ml_pk,
            &ml_sig,
        ) {
            return Err(Errno::EACCES);
        }
        if !verify_slh_dsa_raw(
            SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
            transcript,
            slh_pk,
            &slh_sig,
        ) {
            return Err(Errno::EACCES);
        }
        Ok(())
    }
}

/// Dual-sign a validated [`SnapshotReplicationPayload`] with `ML-DSA-87 + SLH-DSA-SHA2-256s`.
#[cfg(any(feature = "signing", test))]
pub fn sign_replication_manifest(
    payload: SnapshotReplicationPayload,
    mldsa_seed: &[u8; os_image::ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<SnapshotReplicationManifest> {
    let transcript = replication_manifest_transcript(&payload)?;
    let signature = os_image::sign_dual_v4(
        SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
        &transcript,
        mldsa_seed,
        slh_sk,
    )
    .map_err(|_| Errno::EIO)?;
    Ok(SnapshotReplicationManifest { payload, signature })
}

/// Dual-sign a validated [`FailoverPromotionPayload`] with `ML-DSA-87 + SLH-DSA-SHA2-256s`.
#[cfg(any(feature = "signing", test))]
pub fn sign_failover_promotion(
    payload: FailoverPromotionPayload,
    mldsa_seed: &[u8; os_image::ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Result<SignedFailoverPromotion> {
    let transcript = failover_promotion_transcript(&payload)?;
    let signature = os_image::sign_dual_v4(
        SIGNING_DOMAIN_SNAPSHOT_REPLICATION_V4,
        &transcript,
        mldsa_seed,
        slh_sk,
    )
    .map_err(|_| Errno::EIO)?;
    Ok(SignedFailoverPromotion { payload, signature })
}

/// Verify a [`SnapshotReplicationManifest`]'s structure, chunk Merkle digest, E2EE invariants,
/// and dual PQC signature (`ML-DSA-87 + SLH-DSA-SHA2-256s`).
pub fn verify_replication_manifest(
    manifest: &SnapshotReplicationManifest,
    trust: &ReplicationTrustAnchor,
) -> Result<()> {
    let transcript = replication_manifest_transcript(&manifest.payload)?;
    trust.verify_dual(&transcript, &manifest.signature)
}

/// Verify a [`SignedFailoverPromotion`]'s structure and dual PQC signature.
pub fn verify_failover_promotion(
    promotion: &SignedFailoverPromotion,
    trust: &ReplicationTrustAnchor,
) -> Result<()> {
    let transcript = failover_promotion_transcript(&promotion.payload)?;
    trust.verify_dual(&transcript, &promotion.signature)
}

/// Authoritative regional role for a replicated volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionRole {
    Primary,
    Replica,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicatedSnapshotRef {
    pub snapshot_name: String,
    pub generation: u64,
    pub failover_epoch: u64,
    pub root_digest: CasDigest,
    pub source_region: String,
    pub applied_at: u64,
}

/// Persisted anti-rollback & failover fencing state for one `(tenant, volume_id)` in a region.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaRegionState {
    pub tenant: String,
    pub volume_id: VolumeId,
    pub region: String,
    pub role: RegionRole,
    /// Authoritative primary region for `failover_epoch` (equals `region` when `role == Primary`).
    pub authoritative_primary_region: String,
    pub failover_epoch: u64,
    pub last_applied_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_root: Option<CasDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<WrappedDekMetadata>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub replicated_snapshots: BTreeMap<String, ReplicatedSnapshotRef>,
}

/// Content-addressed chunk and atomic state store interface for a regional replication endpoint.
pub trait RegionChunkStore {
    fn region_name(&self) -> &str;
    fn has_chunk(&self, digest: &CasDigest) -> bool;
    fn get_chunk(&self, digest: &CasDigest) -> Result<Vec<u8>>;
    fn put_chunk(&self, digest: CasDigest, kind: ReplicationChunkKind, bytes: Vec<u8>) -> Result<()>;
    fn load_state(&self, tenant: &str, volume_id: &VolumeId) -> Result<Option<ReplicaRegionState>>;
    fn commit_state_atomic(
        &self,
        expected_epoch: u64,
        expected_generation: u64,
        new_state: ReplicaRegionState,
    ) -> Result<()>;
}

#[derive(Default)]
struct MemRegionInner {
    chunks: BTreeMap<CasDigest, (ReplicationChunkKind, Vec<u8>)>,
    states: BTreeMap<(String, String), ReplicaRegionState>,
    fetch_count: usize,
}

/// Reference thread-safe in-memory [`RegionChunkStore`] for multi-region replication tests and
/// deterministic staging. Tracks exact chunk fetch counts to verify incremental delta transfers.
pub struct MemoryRegionReplicaStore {
    region: String,
    inner: Mutex<MemRegionInner>,
}

impl MemoryRegionReplicaStore {
    pub fn new(region: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            inner: Mutex::new(MemRegionInner::default()),
        }
    }

    pub fn chunk_fetch_count(&self) -> usize {
        self.inner.lock().unwrap().fetch_count
    }

    pub fn reset_fetch_count(&self) {
        self.inner.lock().unwrap().fetch_count = 0;
    }

    pub fn chunk_count(&self) -> usize {
        self.inner.lock().unwrap().chunks.len()
    }

    pub fn seed_state(&self, state: ReplicaRegionState) {
        let mut g = self.inner.lock().unwrap();
        g.states
            .insert((state.tenant.clone(), state.volume_id.0.clone()), state);
    }

    /// Corrupt a stored chunk's bytes in place (for adversarial tamper-detection tests).
    pub fn tamper_chunk_bytes(&self, digest: &CasDigest, flip_byte_idx: usize) -> bool {
        let mut g = self.inner.lock().unwrap();
        if let Some((_, bytes)) = g.chunks.get_mut(digest)
            && flip_byte_idx < bytes.len()
        {
            bytes[flip_byte_idx] ^= 0x01;
            return true;
        }
        false
    }
}

impl RegionChunkStore for MemoryRegionReplicaStore {
    fn region_name(&self) -> &str {
        &self.region
    }

    fn has_chunk(&self, digest: &CasDigest) -> bool {
        self.inner.lock().unwrap().chunks.contains_key(digest)
    }

    fn get_chunk(&self, digest: &CasDigest) -> Result<Vec<u8>> {
        let mut g = self.inner.lock().unwrap();
        g.fetch_count = g.fetch_count.saturating_add(1);
        g.chunks
            .get(digest)
            .map(|(_, b)| b.clone())
            .ok_or(Errno::ENOENT)
    }

    fn put_chunk(&self, digest: CasDigest, kind: ReplicationChunkKind, bytes: Vec<u8>) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        g.chunks.entry(digest).or_insert((kind, bytes));
        Ok(())
    }

    fn load_state(&self, tenant: &str, volume_id: &VolumeId) -> Result<Option<ReplicaRegionState>> {
        let g = self.inner.lock().unwrap();
        Ok(g.states
            .get(&(tenant.to_string(), volume_id.0.clone()))
            .cloned())
    }

    fn commit_state_atomic(
        &self,
        expected_epoch: u64,
        expected_generation: u64,
        new_state: ReplicaRegionState,
    ) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        let key = (new_state.tenant.clone(), new_state.volume_id.0.clone());
        match g.states.get(&key) {
            Some(cur) => {
                if cur.failover_epoch != expected_epoch
                    || cur.last_applied_generation != expected_generation
                {
                    return Err(Errno::ESTALE);
                }
            }
            None => {
                if expected_epoch != 0 || expected_generation != 0 {
                    return Err(Errno::ESTALE);
                }
            }
        }
        g.states.insert(key, new_state);
        Ok(())
    }
}

/// Summary returned after an incremental verified snapshot replication commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicationApplyReport {
    pub generation: u64,
    pub failover_epoch: u64,
    pub root_digest: CasDigest,
    pub total_chunks: usize,
    pub transferred_chunks: usize,
    pub reused_chunks: usize,
    pub encrypted_e2ee: bool,
}

/// Return ONLY the chunk digests required by `manifest` that are absent in `target`.
pub fn plan_incremental_delta<T: RegionChunkStore>(
    manifest: &SnapshotReplicationManifest,
    target: &T,
) -> Vec<CasDigest> {
    manifest
        .payload
        .chunks
        .iter()
        .filter(|c| !target.has_chunk(&c.digest))
        .map(|c| c.digest)
        .collect()
}

/// Lightweight verified graph edges extracted while streaming chunk verification.
struct VerifiedNodeEdges {
    child_nodes: Vec<CasDigest>,
    blocks: Vec<CasDigest>,
}

/// Stream-verify a single chunk's digest, framing, and lineage/epoch bounds without decrypting
/// E2EE ciphertext payloads, returning lightweight graph edges for `Node` chunks so reused chunk
/// buffers can be dropped immediately.
fn verify_chunk_streaming(
    payload: &SnapshotReplicationPayload,
    entry: &ReplicationChunkEntry,
    bytes: &[u8],
    allowed_lineages: &BTreeSet<LineageId>,
) -> Result<Option<VerifiedNodeEdges>> {
    let is_enc = payload.encryption.encryption_mode.is_encrypted();
    if bytes.len() != entry.byte_len as usize {
        return Err(Errno::EIO);
    }
    if sha384(bytes) != entry.digest {
        return Err(Errno::EIO);
    }
    let is_root = entry.digest == payload.root_digest;
    match entry.kind {
        ReplicationChunkKind::Node => {
            if is_enc {
                if !is_encrypted_envelope(bytes) {
                    return Err(Errno::EACCES);
                }
                let meta = inspect_outer_envelope_verified(&entry.digest, bytes)?;
                if is_root {
                    if meta.kind != EnvelopeKind::RootObject
                        || meta.origin_lineage_id != payload.encryption.origin_lineage_id
                        || meta.key_epoch != payload.encryption.key_epoch
                    {
                        return Err(Errno::EIO);
                    }
                } else if meta.kind != EnvelopeKind::Node
                    || !allowed_lineages.contains(&meta.origin_lineage_id)
                    || meta.key_epoch < KEY_EPOCH_INITIAL
                    || meta.key_epoch > payload.encryption.key_epoch
                {
                    return Err(Errno::EIO);
                }
                if let Some(lid) = entry.origin_lineage_id
                    && meta.origin_lineage_id != lid
                {
                    return Err(Errno::EIO);
                }
                if let Some(ep) = entry.key_epoch
                    && meta.key_epoch != ep
                {
                    return Err(Errno::EIO);
                }
                let child_nodes = meta.outer_edges.iter().map(|(d, _)| *d).collect();
                let blocks = meta.outer_blocks.clone();
                Ok(Some(VerifiedNodeEdges {
                    child_nodes,
                    blocks,
                }))
            } else {
                if is_encrypted_envelope(bytes) {
                    return Err(Errno::EINVAL);
                }
                let mut child_nodes = Vec::new();
                let mut blocks = Vec::new();
                if is_root {
                    let root = RootObject::decode_verified(&entry.digest, bytes)?;
                    child_nodes.extend(root.subvols.values().copied());
                } else {
                    let node = Node::decode_verified(&entry.digest, bytes)?;
                    match node {
                        Node::Internal { entries, .. } => {
                            child_nodes.extend(entries.into_iter().map(|e| e.child));
                        }
                        Node::Leaf { entries } => {
                            for e in entries {
                                if e.key.kind == cowtree::KIND_EXTENT_DATA
                                    && let crate::inode::ExtentDataValue::Extent {
                                        digest: bdig,
                                        ..
                                    } = crate::inode::ExtentDataValue::decode(&e.value)?
                                {
                                    blocks.push(bdig);
                                }
                            }
                        }
                    }
                }
                Ok(Some(VerifiedNodeEdges {
                    child_nodes,
                    blocks,
                }))
            }
        }
        ReplicationChunkKind::Block => {
            if is_enc {
                if bytes.len() <= PACK_ENC_FRAMING_BYTES as usize {
                    return Err(Errno::EIO);
                }
                if let Some(lid) = entry.origin_lineage_id
                    && !allowed_lineages.contains(&lid)
                {
                    return Err(Errno::EIO);
                }
                if let Some(ep) = entry.key_epoch
                    && (ep < KEY_EPOCH_INITIAL || ep > payload.encryption.key_epoch)
                {
                    return Err(Errno::EIO);
                }
            }
            Ok(None)
        }
    }
}

/// Verify complete Merkle graph closure from `payload.root_digest` over lightweight verified node
/// edges, rejecting any dangling references or unreferenced/smuggled chunks.
fn verify_merkle_reachability(
    payload: &SnapshotReplicationPayload,
    node_graph: &BTreeMap<CasDigest, VerifiedNodeEdges>,
) -> Result<()> {
    let entry_map: BTreeMap<CasDigest, &ReplicationChunkEntry> =
        payload.chunks.iter().map(|c| (c.digest, c)).collect();

    let mut visited_nodes: BTreeSet<CasDigest> = BTreeSet::new();
    let mut visited_blocks: BTreeSet<CasDigest> = BTreeSet::new();
    let mut stack: Vec<CasDigest> = vec![payload.root_digest];

    while let Some(digest) = stack.pop() {
        if !visited_nodes.insert(digest) {
            continue;
        }
        let entry = entry_map.get(&digest).ok_or(Errno::EIO)?;
        if entry.kind != ReplicationChunkKind::Node {
            return Err(Errno::EIO);
        }
        let edges = node_graph.get(&digest).ok_or(Errno::EIO)?;
        for child_digest in &edges.child_nodes {
            if !entry_map
                .get(child_digest)
                .is_some_and(|e| e.kind == ReplicationChunkKind::Node)
            {
                return Err(Errno::EIO);
            }
            stack.push(*child_digest);
        }
        for blk_digest in &edges.blocks {
            if !entry_map
                .get(blk_digest)
                .is_some_and(|e| e.kind == ReplicationChunkKind::Block)
            {
                return Err(Errno::EIO);
            }
            visited_blocks.insert(*blk_digest);
        }
    }

    if visited_nodes.len() + visited_blocks.len() != payload.chunks.len() {
        return Err(Errno::EIO);
    }

    Ok(())
}

/// Pull missing ciphertext chunks incrementally from `source`, verify dual PQC signatures,
/// anti-rollback generation, failover epoch fencing, authoritative primary identity, SHA-384 chunk
/// integrity, and full E2EE Merkle graph reachability BEFORE atomically advancing `target`'s
/// replica head.
pub fn apply_replicated_snapshot<Src: RegionChunkStore, Dst: RegionChunkStore>(
    manifest: &SnapshotReplicationManifest,
    trust: &ReplicationTrustAnchor,
    source: &Src,
    target: &Dst,
    expected_tenant: &str,
    applied_at: u64,
) -> Result<ReplicationApplyReport> {
    let p = &manifest.payload;
    if p.tenant != expected_tenant {
        return Err(Errno::EACCES);
    }
    if p.target_region != target.region_name() || p.source_region != source.region_name() {
        return Err(Errno::EINVAL);
    }
    // 1. Mandatory dual-PQC signature & manifest integrity check.
    verify_replication_manifest(manifest, trust)?;

    // 2. Anti-rollback, authoritative primary identity, and failover-epoch fencing.
    let current = target.load_state(&p.tenant, &p.volume_id)?;
    let (expected_epoch, expected_gen, mut snapshots) = match current {
        Some(ref st) => {
            if st.tenant != p.tenant || st.region != target.region_name() {
                return Err(Errno::EACCES);
            }
            // Ordinary replication must never overwrite or demote an active Primary region.
            if st.role == RegionRole::Primary {
                return Err(Errno::ESTALE);
            }
            if p.failover_epoch < st.failover_epoch {
                return Err(Errno::ESTALE);
            }
            // Within the same failover epoch, reject manifests from any non-authoritative primary.
            if p.failover_epoch == st.failover_epoch
                && p.source_region != st.authoritative_primary_region
            {
                return Err(Errno::ESTALE);
            }
            if p.generation <= st.last_applied_generation {
                return Err(Errno::ESTALE);
            }
            // Enforce E2EE anti-downgrade: once encrypted, a volume can never silently downgrade to plaintext.
            if let Some(ref cur_enc) = st.encryption
                && cur_enc.encryption_mode.is_encrypted()
                && !p.encryption.encryption_mode.is_encrypted()
            {
                return Err(Errno::EACCES);
            }
            (
                st.failover_epoch,
                st.last_applied_generation,
                st.replicated_snapshots.clone(),
            )
        }
        None => (0, 0, BTreeMap::new()),
    };

    // 3. Plan incremental delta and stream-verify chunks one-by-one (dropping reused chunk buffers
    // immediately so already-replicated blocks consume zero extra heap memory).
    let missing: BTreeSet<CasDigest> = plan_incremental_delta(manifest, target).into_iter().collect();
    let mut allowed_lineages: BTreeSet<LineageId> = BTreeSet::new();
    if p.encryption.encryption_mode.is_encrypted() {
        allowed_lineages.insert(p.encryption.origin_lineage_id);
        for anc in &p.encryption.ancestor_lineages {
            allowed_lineages.insert(*anc);
        }
    }

    let mut staged_missing: Vec<(CasDigest, ReplicationChunkKind, Vec<u8>)> = Vec::new();
    let mut node_graph: BTreeMap<CasDigest, VerifiedNodeEdges> = BTreeMap::new();
    let mut transferred_chunks = 0usize;
    let mut reused_chunks = 0usize;

    for entry in &p.chunks {
        let is_missing = missing.contains(&entry.digest);
        let bytes = if is_missing {
            transferred_chunks += 1;
            source.get_chunk(&entry.digest)?
        } else {
            reused_chunks += 1;
            target.get_chunk(&entry.digest)?
        };
        if let Some(edges) = verify_chunk_streaming(p, entry, &bytes, &allowed_lineages)? {
            node_graph.insert(entry.digest, edges);
        }
        if is_missing {
            staged_missing.push((entry.digest, entry.kind, bytes));
        }
        // Reused chunk `bytes` are dropped here after digest/framing/edge verification.
    }

    // 4. Verify complete Merkle graph reachability from `root_digest` BEFORE persisting any new
    // chunks or advancing the replica head!
    verify_merkle_reachability(p, &node_graph)?;

    // 5. Persist newly verified chunks into `target`.
    for (digest, kind, bytes) in staged_missing {
        target.put_chunk(digest, kind, bytes)?;
    }

    // 6. Atomically advance replica state (CAS on expected_epoch + expected_gen).
    snapshots.insert(
        p.snapshot_name.clone(),
        ReplicatedSnapshotRef {
            snapshot_name: p.snapshot_name.clone(),
            generation: p.generation,
            failover_epoch: p.failover_epoch,
            root_digest: p.root_digest,
            source_region: p.source_region.clone(),
            applied_at,
        },
    );
    let next_state = ReplicaRegionState {
        tenant: p.tenant.clone(),
        volume_id: p.volume_id.clone(),
        region: target.region_name().to_string(),
        role: RegionRole::Replica,
        authoritative_primary_region: p.source_region.clone(),
        failover_epoch: p.failover_epoch,
        last_applied_generation: p.generation,
        active_root: Some(p.root_digest),
        encryption: Some(p.encryption.clone()),
        replicated_snapshots: snapshots,
    };
    target.commit_state_atomic(expected_epoch, expected_gen, next_state)?;

    Ok(ReplicationApplyReport {
        generation: p.generation,
        failover_epoch: p.failover_epoch,
        root_digest: p.root_digest,
        total_chunks: p.chunks.len(),
        transferred_chunks,
        reused_chunks,
        encrypted_e2ee: p.encryption.encryption_mode.is_encrypted(),
    })
}

/// Promote a verified regional replica to `Primary` at a strictly higher `new_failover_epoch`,
/// fencing out stale primaries permanently.
pub fn promote_replica_to_primary<Dst: RegionChunkStore>(
    promotion: &SignedFailoverPromotion,
    trust: &ReplicationTrustAnchor,
    target: &Dst,
    expected_tenant: &str,
) -> Result<ReplicaRegionState> {
    let p = &promotion.payload;
    if p.tenant != expected_tenant {
        return Err(Errno::EACCES);
    }
    if p.promoted_region != target.region_name() {
        return Err(Errno::EINVAL);
    }
    verify_failover_promotion(promotion, trust)?;

    let Some(cur) = target.load_state(&p.tenant, &p.volume_id)? else {
        return Err(Errno::ENOENT);
    };
    if cur.tenant != p.tenant || cur.region != p.promoted_region {
        return Err(Errno::EACCES);
    }
    if cur.role != RegionRole::Replica {
        return Err(Errno::ESTALE);
    }
    if cur.authoritative_primary_region != p.previous_primary_region {
        return Err(Errno::ESTALE);
    }
    if p.new_failover_epoch <= cur.failover_epoch {
        return Err(Errno::ESTALE);
    }
    if cur.last_applied_generation != p.verified_generation
        || cur.active_root != Some(p.verified_root_digest)
    {
        return Err(Errno::ESTALE);
    }

    let promoted = ReplicaRegionState {
        tenant: cur.tenant,
        volume_id: cur.volume_id,
        region: cur.region,
        role: RegionRole::Primary,
        authoritative_primary_region: p.promoted_region.clone(),
        failover_epoch: p.new_failover_epoch,
        last_applied_generation: cur.last_applied_generation,
        active_root: cur.active_root,
        encryption: cur.encryption,
        replicated_snapshots: cur.replicated_snapshots,
    };
    target.commit_state_atomic(
        cur.failover_epoch,
        cur.last_applied_generation,
        promoted.clone(),
    )?;
    Ok(promoted)
}

/// Export an existing `os-cowfs` volume snapshot's opaque ciphertext (`COWE` v2 + `COWP` v2) or
/// public chunks into a regional `RegionChunkStore` WITHOUT decrypting user data, returning a
/// validated [`SnapshotReplicationPayload`] ready for Pure-PQC dual signing.
#[allow(clippy::too_many_arguments)]
pub async fn build_replication_payload_from_cowfs<H: HeadStore, P: PackStore, Dst: RegionChunkStore>(
    head_store: &H,
    pack_store: &P,
    region_store: &Dst,
    tenant: &str,
    volume_id: &VolumeId,
    root_digest: Digest,
    target_region: &str,
    snapshot_name: &str,
    generation: u64,
    failover_epoch: u64,
    parent_generation: Option<u64>,
    parent_root: Option<CasDigest>,
    encryption: WrappedDekMetadata,
    created_at: u64,
) -> Result<SnapshotReplicationPayload> {
    encryption.validate()?;
    let is_enc = encryption.encryption_mode.is_encrypted();

    let mut chunks = Vec::new();
    let mut visited_nodes: BTreeSet<Digest> = BTreeSet::new();
    let mut visited_blocks: BTreeSet<Digest> = BTreeSet::new();
    let mut pack_meta_cache: BTreeMap<PackId, (LineageId, KeyEpoch)> = BTreeMap::new();
    let mut stack: Vec<(Digest, bool)> = vec![(root_digest, true)];

    while let Some((digest, is_root)) = stack.pop() {
        if !visited_nodes.insert(digest) {
            continue;
        }
        let raw = head_store.get_node(&digest).await?;
        if sha384(&raw) != digest {
            return Err(Errno::EIO);
        }
        let (origin_lineage_id, key_epoch) = if is_enc {
            // Pure outer-envelope traversal: ZERO decryption, ZERO VolumeDek!
            let meta = inspect_outer_envelope_verified(&digest, &raw)?;
            if is_root && meta.kind != EnvelopeKind::RootObject {
                return Err(Errno::EIO);
            }
            for (child, _) in &meta.outer_edges {
                stack.push((*child, false));
            }
            for bdig in &meta.outer_blocks {
                if visited_blocks.insert(*bdig) {
                    let loc = head_store.lookup_block(bdig).await?.ok_or(Errno::ENOENT)?;
                    if loc.flags & PACK_FLAG_ENC_AES256GCM == 0 {
                        return Err(Errno::EACCES);
                    }
                    let (blk_lineage, blk_epoch) =
                        if let Some(&cached) = pack_meta_cache.get(&loc.pack_id) {
                            cached
                        } else {
                            let trailer = pack_store.read_pack_trailer(&loc.pack_id).await?;
                            if trailer.origin_lineage_id.is_zero()
                                || trailer.key_epoch < KEY_EPOCH_INITIAL
                            {
                                return Err(Errno::EIO);
                            }
                            let pair = (trailer.origin_lineage_id, trailer.key_epoch);
                            pack_meta_cache.insert(loc.pack_id.clone(), pair);
                            pair
                        };
                    let blk_bytes = pack_store
                        .read_pack_range(&loc.pack_id, loc.offset, loc.len)
                        .await?;
                    if sha384(&blk_bytes) != *bdig || blk_bytes.len() <= PACK_ENC_FRAMING_BYTES as usize
                    {
                        return Err(Errno::EIO);
                    }
                    region_store.put_chunk(*bdig, ReplicationChunkKind::Block, blk_bytes.clone())?;
                    chunks.push(ReplicationChunkEntry {
                        digest: *bdig,
                        kind: ReplicationChunkKind::Block,
                        byte_len: blk_bytes.len() as u32,
                        encrypted: true,
                        origin_lineage_id: Some(blk_lineage),
                        key_epoch: Some(blk_epoch),
                    });
                }
            }
            (Some(meta.origin_lineage_id), Some(meta.key_epoch))
        } else {
            if is_encrypted_envelope(&raw) {
                return Err(Errno::EINVAL);
            }
            if is_root {
                let root = RootObject::decode_verified(&digest, &raw)?;
                for child in root.subvols.values() {
                    stack.push((*child, false));
                }
            } else {
                let node = Node::decode_verified(&digest, &raw)?;
                match node {
                    Node::Internal { entries, .. } => {
                        for e in entries {
                            stack.push((e.child, false));
                        }
                    }
                    Node::Leaf { entries } => {
                        for e in entries {
                            if e.key.kind == cowtree::KIND_EXTENT_DATA
                                && let crate::inode::ExtentDataValue::Extent { digest: bdig, .. } =
                                    crate::inode::ExtentDataValue::decode(&e.value)?
                                && visited_blocks.insert(bdig)
                            {
                                let loc =
                                    head_store.lookup_block(&bdig).await?.ok_or(Errno::ENOENT)?;
                                if loc.flags & PACK_FLAG_ENC_AES256GCM != 0 {
                                    return Err(Errno::EINVAL);
                                }
                                let blk_bytes = pack_store
                                    .read_pack_range(&loc.pack_id, loc.offset, loc.len)
                                    .await?;
                                if sha384(&blk_bytes) != bdig {
                                    return Err(Errno::EIO);
                                }
                                region_store.put_chunk(
                                    bdig,
                                    ReplicationChunkKind::Block,
                                    blk_bytes.clone(),
                                )?;
                                chunks.push(ReplicationChunkEntry {
                                    digest: bdig,
                                    kind: ReplicationChunkKind::Block,
                                    byte_len: blk_bytes.len() as u32,
                                    encrypted: false,
                                    origin_lineage_id: None,
                                    key_epoch: None,
                                });
                            }
                        }
                    }
                }
            }
            (None, None)
        };

        let byte_len = u32::try_from(raw.len()).map_err(|_| Errno::EINVAL)?;
        region_store.put_chunk(digest, ReplicationChunkKind::Node, raw)?;
        chunks.push(ReplicationChunkEntry {
            digest,
            kind: ReplicationChunkKind::Node,
            byte_len,
            encrypted: is_enc,
            origin_lineage_id,
            key_epoch,
        });
    }

    // Deterministic canonical chunk ordering.
    chunks.sort_by(|a, b| (a.kind, a.digest).cmp(&(b.kind, b.digest)));
    let chunks_merkle_digest = compute_chunks_merkle_digest(&chunks);
    let payload = SnapshotReplicationPayload {
        version: REPLICATION_MANIFEST_VERSION,
        tenant: tenant.to_string(),
        volume_id: volume_id.clone(),
        source_region: region_store.region_name().to_string(),
        target_region: target_region.to_string(),
        snapshot_name: snapshot_name.to_string(),
        generation,
        failover_epoch,
        parent_generation,
        parent_root,
        root_digest,
        chunks_merkle_digest,
        chunks,
        encryption,
        created_at,
    };
    payload.validate()?;
    Ok(payload)
}
