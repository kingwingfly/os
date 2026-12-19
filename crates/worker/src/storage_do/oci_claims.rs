use super::schema::head;
use super::*;
use crate::db::{Db, int, text};
use abi::Errno;
use cowtree::{
    CasDigest, Digest, EnvelopeKind, KEY_EPOCH_INITIAL, KeyEpoch, LineageId, RootObject,
    VolumeEncryptionMode, VolumeId, digest_from_hex, digest_to_hex as hex,
    inspect_outer_envelope_verified, is_encrypted_envelope, lineage_id_from_hex,
    oci_sha256_from_hex, sha384,
};
use serde::Deserialize;
use std::collections::HashSet;

/// Versioned verifier schema tag (`#134` R5-H1): bump whenever admission/pinning verification
/// rules tighten so pre-existing databases with `backfill_pending = 0` trigger a full versioned
/// upgrade scan covering every `ready` digest-only OCI claim generation.
pub(crate) const OCI_CLAIM_VERIFIER_VERSION: u64 = 3;
/// Keyset SQL page size for OCI manifest graph and reverse-parent walks (`#134` R5-H9).
pub(super) const OCI_SQL_PAGE_SIZE: usize = 256;
/// Maximum total parent edges examined in reverse-parent walks to bound dense DAG work (`R5-H9`).
pub(super) const OCI_REVERSE_WALK_MAX_EDGES: usize = OCI_CLAIM_MAX_MANIFESTS * 8;
/// SHA-256 hex digest of the canonical OCI empty config blob `b"{}"` (`application/vnd.oci.empty.v1+json`).
pub(super) const OCI_EMPTY_JSON_SHA256_HEX: &str =
    "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
pub(super) const OCI_ACK_OUTBOX_BATCH_LIMIT: usize = 64;
pub(super) const OCI_CLAIM_MAX_MANIFESTS: usize = 512;
pub(super) const OCI_CLAIM_MAX_BLOBS: usize = 65_536;
/// Shared inspected-edge SQL row budget across one entire forward OCI manifest graph walk (`R6-H6`).
pub(super) const OCI_CLAIM_MAX_GRAPH_EDGES: usize = 65_536;
pub(super) const OCI_SNAPSHOT_MAX_NODES: usize = 250_000;
pub(super) const OCI_SNAPSHOT_MAX_NODE_BYTES: usize = 64 * 1024 * 1024;
pub(super) const OCI_BACKFILL_BATCH_LIMIT: usize = 32;
pub(super) const OCI_BACKFILL_MAX_BATCHES_FOR_DELETE_GC: usize = 4;
pub(super) const OCI_REFERRER_VERIFY_MAX_CANDIDATES: usize = 64;
pub(super) const OCI_SNAPSHOT_CONFIG_MAX_BYTES: usize = 1024 * 1024;
pub(super) const OCI_NODEPACK_MAGIC: [u8; 8] = *b"COWNP2\0\0";
pub(super) const OCI_NODEPACK_VERSION: u16 = 2;
pub(super) const OCI_NODEPACK_MAX_SHARD_BYTES: usize = 4 * 1024 * 1024;
pub(super) const OCI_SNAPSHOT_ARTIFACT_FORMAT: &str = "os.cowfs.snapshot";
pub(super) const OCI_SNAPSHOT_ARTIFACT_VERSION: u32 = 2;
pub(super) const OCI_COWFS_ROOT_ANNOTATION: &str = "org.os.cowfs.root";
/// Canonical encryption mode annotation matching `cowfs::oci_snapshot::COWFS_ENCRYPTION_MODE_ANNOTATION`.
pub(super) const OCI_COWFS_ENCRYPTION_ANNOTATION: &str = "org.os.cowfs.encryption_mode";
pub(super) const OCI_COWFS_ORIGIN_LINEAGE_ANNOTATION: &str = "org.os.cowfs.origin_lineage_id";
pub(super) const OCI_COWFS_KEY_EPOCH_ANNOTATION: &str = "org.os.cowfs.key_epoch";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ParsedOciSnapshotEncryption {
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

pub(super) fn ct_eq_hex(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

pub(super) fn parse_sha256_prefixed_hex(raw: &str) -> Option<&str> {
    let hex_part = raw.strip_prefix("sha256:")?;
    oci_sha256_from_hex(hex_part).ok()?;
    Some(hex_part)
}

/// Phase 3 R4 H2: Require an explicit canonical `org.os.cowfs.encryption_mode` annotation matching
/// `allow_public_unencrypted` (rejecting missing annotations, mismatched modes, and invalid
/// `origin_lineage_id`/`key_epoch` metadata).
pub(super) fn check_snapshot_encryption_annotation(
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
        _ => {
            Err("OCI snapshot manifest has invalid org.os.cowfs.encryption_mode annotation".into())
        }
    }
}

pub(super) fn check_snapshot_root_annotation(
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
pub(super) struct NodePackVerifyBudget {
    pub(super) total_nodes: usize,
    pub(super) total_raw_bytes: usize,
    pub(super) max_nodes: usize,
    pub(super) max_raw_bytes: usize,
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

pub(super) enum NodePackRootScan {
    NotPresent,
    Found,
    Invalid(String),
    EncryptionMismatch(String),
    BudgetExceeded(String),
}

/// Phase 3 R5 (R4-H1 + R4-H8): Validate `COWNP2\0\0` framing, enforce aggregate snapshot node/byte
/// budgets, verify outer SHA-384 and plaintext/encrypted envelope mode on **every** entry (matching
/// `crates/cowfs/src/oci_snapshot.rs:1255-1299`), and report whether `expected_root` is present.
pub(super) fn scan_nodepack_for_root_budgeted(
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

pub(super) struct ParsedShardHeader {
    pub(super) shard_enc: ParsedOciSnapshotEncryption,
    pub(super) config_hex: String,
    pub(super) nodepack_hexes: Vec<String>,
}

pub(super) fn parse_and_validate_shard_manifest_header(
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

pub(super) fn validate_shard_config_bytes(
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

pub(super) fn verify_nodepack_blob_bytes(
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
pub(super) fn verify_oci_snapshot_shard_manifest_root_with_budget<F>(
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
    let expected_root_dig = digest_from_hex(expected_root_sha384).map_err(|_| {
        OciSnapshotRootCheck::Mismatch("Invalid expected root SHA-384 digest".into())
    })?;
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

pub(super) fn consume_edge_budget(remaining: &mut usize, count: usize) -> bool {
    if *remaining < count {
        *remaining = 0;
        false
    } else {
        *remaining -= count;
        true
    }
}

/// Phase 3 R6/R7 (R5-H3 + R5-H9 + R6-H6): Paged reverse-parent walk collecting any
/// `oci_claim_unresolved` holder tuples `(repo, sysroot_id, generation)` (`readable: false`)
/// reaching `digest` directly, as an ancestor index, or via a v4 signature referrer, charging
/// every scanned SQL edge row against a single shared `edges_remaining` work budget.
pub(super) fn manifest_unresolved_claim_holders_budget(
    db: &Db,
    repo: &str,
    digest: &str,
    edges_remaining: &mut usize,
    visited: &mut HashSet<String>,
) -> (Vec<ClaimPinHolder>, bool) {
    #[derive(Deserialize)]
    struct UnresRow {
        repo: String,
        sysroot_id: String,
        generation: String,
    }
    let mut out: Vec<ClaimPinHolder> = Vec::new();
    let mut seen_holders: HashSet<(String, String)> = HashSet::new();
    let mut record_direct = |dig: &str, budget: &mut usize| -> bool {
        if !consume_edge_budget(budget, 1) {
            return false;
        }
        let rows = db.rows::<UnresRow>(
            "SELECT repo, sysroot_id, generation FROM oci_claim_unresolved WHERE repo=? AND digest=? LIMIT 64",
            vec![text(repo), text(dig)],
        );
        for h in rows {
            if seen_holders.insert((h.sysroot_id.clone(), h.generation.clone())) {
                out.push(ClaimPinHolder {
                    repo: h.repo,
                    sysroot_id: h.sysroot_id,
                    generation: h.generation,
                    readable: false,
                });
            }
        }
        true
    };
    if !record_direct(digest, edges_remaining) {
        return (out, true);
    }
    let mut queue = std::collections::VecDeque::new();
    if visited.insert(digest.to_owned()) {
        if visited.len() > OCI_CLAIM_MAX_MANIFESTS {
            return (out, true);
        }
        queue.push_back(digest.to_owned());
    }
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
            if !consume_edge_budget(edges_remaining, 1) || !record_direct(&subj, edges_remaining) {
                return (out, true);
            }
            if visited.insert(subj.clone()) {
                if visited.len() > OCI_CLAIM_MAX_MANIFESTS {
                    return (out, true);
                }
                queue.push_back(subj);
            }
        }
        let mut cursor = String::new();
        loop {
            let page_limit = OCI_SQL_PAGE_SIZE.min((*edges_remaining).saturating_add(1));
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
                if !consume_edge_budget(edges_remaining, 1) || !record_direct(&p, edges_remaining) {
                    return (out, true);
                }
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

pub(super) fn manifest_unresolved_claim_holders_db(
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
    let mut budget = OCI_REVERSE_WALK_MAX_EDGES;
    let mut visited = HashSet::new();
    manifest_unresolved_claim_holders_budget(db, repo, digest, &mut budget, &mut visited)
}

pub(super) fn is_oci_manifest_under_unresolved_budget(
    db: &Db,
    repo: &str,
    digest: &str,
    edges_remaining: &mut usize,
) -> bool {
    let mut visited = HashSet::new();
    let (holders, limit_hit) =
        manifest_unresolved_claim_holders_budget(db, repo, digest, edges_remaining, &mut visited);
    limit_hit || !holders.is_empty()
}

pub(super) fn is_oci_manifest_under_unresolved_db(db: &Db, repo: &str, digest: &str) -> bool {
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

pub(super) fn manifest_referenced_by_unpinned_index_budget(
    db: &Db,
    repo: &str,
    digest: &str,
    has_unresolved: bool,
    edges_remaining: &mut usize,
    visited: &mut HashSet<String>,
) -> bool {
    let mut queue = std::collections::VecDeque::new();
    if visited.insert(digest.to_owned()) {
        if visited.len() > OCI_CLAIM_MAX_MANIFESTS {
            return false;
        }
        queue.push_back(digest.to_owned());
    }
    while let Some(cur) = queue.pop_front() {
        let mut cursor = String::new();
        loop {
            let page_limit = OCI_SQL_PAGE_SIZE.min((*edges_remaining).saturating_add(1));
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
                if !consume_edge_budget(edges_remaining, 1) {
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
                    && (!has_unresolved
                        || !is_oci_manifest_under_unresolved_budget(db, repo, &p, edges_remaining));
                if exists_and_unpinned {
                    return true;
                }
                if *edges_remaining == 0 {
                    return false;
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

/// Phase 3 R5/R6/R7 (R4-H4 + R5-H3 + R5-H9 + R6-H6): Returns `true` if `digest` in `repo` is a
/// child manifest reachable from at least one ordinary (unpinned and non-unresolved, including not
/// under any `oci_claim_unresolved` ancestor) parent repository index/manifest in `repo`, using a
/// single shared inspected-edge budget across the call.
pub(crate) fn manifest_referenced_by_unpinned_index(db: &Db, repo: &str, digest: &str) -> bool {
    let has_unresolved = number(
        db,
        "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? LIMIT 1",
        vec![text(repo)],
    )
    .is_some();
    let mut edges_remaining = OCI_REVERSE_WALK_MAX_EDGES;
    let mut visited = HashSet::new();
    manifest_referenced_by_unpinned_index_budget(
        db,
        repo,
        digest,
        has_unresolved,
        &mut edges_remaining,
        &mut visited,
    )
}

/// Phase 3 R5/R6/R7 (R4-H4 + R5-H3 + R5-H9 + R6-H6): Returns `true` if `digest` in `repo` is
/// referenced by an ordinary unpinned manifest directly (excluding descendants of
/// `oci_claim_unresolved`), OR via a shared child manifest reachable from an ordinary unpinned
/// index, enforcing ONE shared inspected-edge SQL work budget across the entire call.
pub(crate) fn blob_used_by_unpinned_manifest(db: &Db, repo: &str, digest: &str) -> bool {
    blob_used_by_unpinned_manifest_with_budget(db, repo, digest, OCI_REVERSE_WALK_MAX_EDGES)
}

pub(super) fn blob_used_by_unpinned_manifest_with_budget(
    db: &Db,
    repo: &str,
    digest: &str,
    max_edges: usize,
) -> bool {
    // Phase 3 R8 (`R7-H5`): Always route through the keyset-paged budgeted walk so
    // `edges_remaining` is charged for every raw `registry_manifest_refs` row inspected
    // (no unbudgeted `!has_unresolved` SQL fast path).
    let mut edges_remaining = max_edges;
    if edges_remaining == 0 {
        return false;
    }
    let has_unresolved = number(
        db,
        "SELECT 1 n FROM oci_claim_unresolved WHERE repo=? LIMIT 1",
        vec![text(repo)],
    )
    .is_some();
    let mut cursor = String::new();
    let mut examined: usize = 0;
    let mut visited = HashSet::new();
    while examined < OCI_CLAIM_MAX_MANIFESTS && edges_remaining > 0 {
        let page_limit = OCI_SQL_PAGE_SIZE
            .min(OCI_CLAIM_MAX_MANIFESTS - examined)
            .min(edges_remaining);
        let manifests = strings(
            db,
            "SELECT manifest_digest v FROM registry_manifest_refs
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
            if !consume_edge_budget(&mut edges_remaining, 1) {
                return false;
            }
            examined = examined.saturating_add(1);
            let exists_in_manifests = number(
                db,
                "SELECT 1 n FROM registry_manifests WHERE repo=?1 AND digest=?2 LIMIT 1",
                vec![text(repo), text(&m)],
            )
            .is_some();
            if !exists_in_manifests {
                continue;
            }
            if has_unresolved {
                let not_directly_pinned = number(
                    db,
                    "SELECT 1 n WHERE NOT EXISTS(SELECT 1 FROM oci_claim_pins WHERE repo=?1 AND digest=?2)
                       AND NOT EXISTS(SELECT 1 FROM oci_claim_unresolved WHERE repo=?1 AND digest=?2)",
                    vec![text(repo), text(&m)],
                )
                .is_some();
                if not_directly_pinned
                    && !is_oci_manifest_under_unresolved_budget(db, repo, &m, &mut edges_remaining)
                {
                    return true;
                }
            } else {
                let not_directly_pinned = number(
                    db,
                    "SELECT 1 n WHERE NOT EXISTS(SELECT 1 FROM oci_claim_pins WHERE repo=?1 AND digest=?2)",
                    vec![text(repo), text(&m)],
                )
                .is_some();
                if not_directly_pinned {
                    return true;
                }
            }
            if edges_remaining == 0 {
                return false;
            }
            if manifest_referenced_by_unpinned_index_budget(
                db,
                repo,
                &m,
                has_unresolved,
                &mut edges_remaining,
                &mut visited,
            ) {
                return true;
            }
            if edges_remaining == 0 {
                return false;
            }
        }
        if got < page_limit {
            break;
        }
    }
    false
}

/// Phase 3 R6/R7 (R5-H3 + R6-H6): Collect any `oci_claim_unresolved` holder tuples (`readable: false`)
/// that reach blob `digest` through `registry_manifest_refs`, enforcing ONE shared inspected-edge
/// work budget across all referencing manifests. Returns `(holders, limit_hit)`.
pub(super) fn blob_unresolved_claim_holders_db(
    db: &Db,
    repo: &str,
    digest: &str,
) -> (Vec<ClaimPinHolder>, bool) {
    blob_unresolved_claim_holders_with_budget(db, repo, digest, OCI_REVERSE_WALK_MAX_EDGES)
}

pub(super) fn blob_unresolved_claim_holders_with_budget(
    db: &Db,
    repo: &str,
    digest: &str,
    max_edges: usize,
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
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut edges_remaining = max_edges;
    let mut cursor = String::new();
    let mut examined: usize = 0;
    while examined < OCI_CLAIM_MAX_MANIFESTS {
        let page_limit = OCI_SQL_PAGE_SIZE
            .min(OCI_CLAIM_MAX_MANIFESTS - examined)
            .min(edges_remaining.saturating_add(1));
        let manifests = strings(
            db,
            "SELECT manifest_digest v FROM registry_manifest_refs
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
            if !consume_edge_budget(&mut edges_remaining, 1) {
                return (out, true);
            }
            examined = examined.saturating_add(1);
            let (hs, hit) = manifest_unresolved_claim_holders_budget(
                db,
                repo,
                &m,
                &mut edges_remaining,
                &mut visited,
            );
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
        "SELECT DISTINCT sysroot_id, generation FROM oci_claim_pins
         WHERE repo=?1 AND digest=?2 AND (readable_by_claim=1 OR verifier_version < ?3)",
        vec![text(repo), text(subj), int(OCI_CLAIM_VERIFIER_VERSION)],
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
    let restore_epoch = current_oci_restore_epoch_db(db);
    for h in holders {
        // Phase 3 R6/R7 (R5-H4 + R6-H1): Late structurally-validated v4 referrers are GC-retained
        // with `readable_by_claim = 0` via `INSERT OR IGNORE` so they NEVER grant claim-scoped or
        // unpinned bearers access to unverified referrers or ancillary layers AND never downgrade
        // an existing `readable_by_claim = 1` row belonging to the verified snapshot DAG!
        db.run(
            "INSERT OR IGNORE INTO oci_claim_pins(sysroot_id, generation, repo, digest, created_at, verifier_version, readable_by_claim, restore_epoch) VALUES(?,?,?,?,?,?,0,?)",
            vec![
                text(&h.sysroot_id),
                text(&h.generation),
                text(repo),
                text(referrer_digest),
                int(now),
                int(OCI_CLAIM_VERIFIER_VERSION),
                int(restore_epoch),
            ],
        );
        for bd in &unique_blob_refs {
            db.run(
                "INSERT OR IGNORE INTO oci_claim_pin_blobs(sysroot_id, generation, repo, digest, verifier_version, readable_by_claim, restore_epoch) VALUES(?,?,?,?,?,0,?)",
                vec![
                    text(&h.sysroot_id),
                    text(&h.generation),
                    text(repo),
                    text(bd),
                    int(OCI_CLAIM_VERIFIER_VERSION),
                    int(restore_epoch),
                ],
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
