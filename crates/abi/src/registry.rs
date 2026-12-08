//! Minimal `/dev/vdN` `COWFS_IOC_OCI_*` ioctl wire payloads (`docs/architecture/contract.md` §5, §6).
//!
//! OCI Distribution v1.1 media types, reference/repo/tag/digest validators, manifests, and
//! snapshot artifact config schemas live in `crates/oci` (`os-oci`).

use serde::{Deserialize, Serialize};

/// Detached mandatory v4 dual signature (`ML-DSA-87` + `SLH-DSA-SHA2-256s`, `os.oci.artifact.v4`)
/// attached as an OCI 1.1 `application/vnd.os.signature.v4+json` referrer targeting an uploaded
/// snapshot manifest/index (`#134` R2-B3). Private signing keys never cross the ioctl boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciAttachSig {
    pub subject_digest: String,
    pub subject_media_type: String,
    pub subject_size: u64,
    pub signature_json: String,
}

/// Payload for `COWFS_IOC_OCI_PUSH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciPushReq {
    /// OCI reference (`<repo>:<tag>` or `<repo>@sha256:<hex>`).
    pub reference: String,
    /// Optional expected volume UUID; rejected with `EINVAL` if it disagrees with the opened
    /// block device's volume (`#134` R2-H10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Optional snapshot name (default: current committed head).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// When `true`, export and push as a standard runnable OCI tar+gzip image instead of a native
    /// `cowfs` snapshot artifact.
    #[serde(default)]
    pub tar: bool,
    /// Optional max layers per shard for native `cowfs` snapshot artifacts (default 128).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_layers_per_shard: Option<usize>,
    /// Explicit caller opt-in required to export a `PublicUnencrypted` volume as plaintext OCI
    /// layers (Wave E H6; defaults to `false`). Always rejected on `Encrypted` volumes.
    #[serde(default)]
    pub allow_public_unencrypted: bool,
    /// Optional expected 96-lowercase-hex cowtree Merkle root head SHA-384 (`#134` R2-H10).
    /// Fails closed (`ESTALE`) when the pinned head differs from this expectation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_root_sha384: Option<String>,
    /// Optional target registry workspace tenant (`org-<slug>`, `org-personal-0`, or
    /// `org-personal-<uid>`; `#134` R5-H19). Validated by the kernel against credential org pins
    /// before uploading snapshot manifests/packs or attaching OCI signature referrers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// When present, attaches a detached `os.oci.artifact.v4` dual signature referrer for an
    /// already-uploaded manifest digest without re-uploading `COWP` packs (`#134` R2-B3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach_signature: Option<CowfsOciAttachSig>,
}

/// Response for `COWFS_IOC_OCI_PUSH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciPushResp {
    pub repo: String,
    pub reference: String,
    pub manifest_digest: String,
    pub media_type: String,
    pub shards: u32,
    pub packs_pushed: u64,
    pub bytes_pushed: u64,
    /// Authoritative volume UUID whose pinned head was uploaded (`#134` R2-H10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Exact 96-lowercase-hex cowtree Merkle root head SHA-384 uploaded (`#134` R2-H10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_sha384: Option<String>,
    /// Exact byte length of the top-level uploaded OCI manifest/index (`#134` R2-B3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_size: Option<u64>,
    /// Standard base64-encoded exact bytes of the top-level uploaded OCI manifest/index for local
    /// `os.oci.artifact.v4` dual signing (`#134` R2-B3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_bytes_b64: Option<String>,
}

/// Payload for `COWFS_IOC_OCI_PULL`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciPullReq {
    /// OCI reference (`<repo>:<tag>` or `<repo>@sha256:<hex>`).
    pub reference: String,
    /// Optional target snapshot name to create atomically on completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_name: Option<String>,
    /// Optional target volume UUID (default: the device's volume).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_volume: Option<String>,
    /// Raw JSON of `os_image::Trust` (v3) requiring a verified ML-DSA-87 referrer signature
    /// (`os.oci.artifact.v3`). Mandatory on production pulls unless `allow_unsigned_dev` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_json: Option<String>,
    /// Explicit opt-in ONLY for unsigned local development / test OCI pulls.
    #[serde(default)]
    pub allow_unsigned_dev: bool,
    /// Explicit caller opt-in required to import a `PublicUnencrypted` plaintext OCI snapshot
    /// (Wave E H6; defaults to `false`). Always rejected when overwriting an `Encrypted` volume.
    #[serde(default)]
    pub allow_public_unencrypted: bool,
    /// Optional initial `KeyEpochUpdate` (`origin_lineage_id`, `new_key_epoch`, per-recipient
    /// `DekWrapV2` wraps, and sealed `COWK` v2 `LineageKeyring`) used to adopt an imported
    /// encrypted snapshot's lineage on an empty remote destination volume strictly before
    /// `BeginReceive` / staging envelopes (Wave E H8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_epoch: Option<crate::remote_volume::KeyEpochUpdate>,
}

/// Response for `COWFS_IOC_OCI_PULL`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciPullResp {
    pub volume: String,
    pub root: String,
    pub epoch: u64,
    pub manifest_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_key: Option<String>,
    pub packs_pulled: u64,
    pub nodes_pulled: u64,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Payload for `COWFS_IOC_OCI_IMPORT` (stream a tar or tar+gzip layer from `stream_fd`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciImportReq {
    pub stream_fd: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_volume: Option<String>,
    #[serde(default)]
    pub strip_setuid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_diff_id: Option<String>,
    /// Optional expected 96-lowercase-hex cowtree Merkle root head SHA-384 (`#134` R6-H16).
    /// Verified strictly against the staged root *before* promoting or committing the target
    /// volume (`ESTALE` on mismatch without mutating the target volume or creating snapshots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_root_sha384: Option<String>,
    /// Optional fixed UNIX epoch timestamp (seconds, `nsec = 0`) applied to fresh volume
    /// formatting and staging inode timestamps so repeating the same archive against the same
    /// target volume produces the exact identical deterministic `root_sha384` (`#134` R6-H16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_timestamp_secs: Option<u64>,
    /// When `true`, stage and verify (`DiffID`, `fsck`, optional `expected_root_sha384`), delete
    /// the temporary staging volume, and return the computed `root` without creating, promoting,
    /// or committing the target volume (`#134` R6-H16).
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
}

/// Response for `COWFS_IOC_OCI_IMPORT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciImportResp {
    pub volume: String,
    pub root: String,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    pub diff_id: String,
    pub entries_imported: u64,
    pub uncompressed_bytes: u64,
}

/// Payload for `COWFS_IOC_OCI_EXPORT` (stream reproducible OCI tar/tar+gzip layer to `stream_fd`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciExportReq {
    pub stream_fd: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub uncompressed: bool,
}

/// Response for `COWFS_IOC_OCI_EXPORT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciExportResp {
    pub volume: String,
    pub root: String,
    pub media_type: String,
    pub diff_id: String,
    pub blob_digest: String,
    pub blob_size: u64,
    pub uncompressed_size: u64,
    pub entries_exported: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_payloads_deny_unknown_fields() {
        assert!(
            serde_json::from_str::<CowfsOciPushReq>(r#"{"reference":"a/b:v1","extra":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<CowfsOciPullReq>(r#"{"reference":"a/b:v1","extra":1}"#).is_err()
        );
        assert!(serde_json::from_str::<CowfsOciImportReq>(r#"{"stream_fd":0,"extra":1}"#).is_err());
        assert!(serde_json::from_str::<CowfsOciExportReq>(r#"{"stream_fd":1,"extra":1}"#).is_err());
    }

    #[test]
    fn oci_pull_req_initial_epoch_roundtrip_and_default_omission() {
        let minimal: CowfsOciPullReq =
            serde_json::from_str(r#"{"reference":"org/app:v1"}"#).unwrap();
        assert!(minimal.initial_epoch.is_none());
        let encoded_min = serde_json::to_string(&minimal).unwrap();
        assert!(
            !encoded_min.contains("initial_epoch"),
            "None initial_epoch must be omitted: {encoded_min}"
        );

        let lineage = crate::remote_volume::LineageId([0x42; 16]);
        let upd = crate::remote_volume::KeyEpochUpdate {
            origin_lineage_id: lineage,
            new_key_epoch: 3,
            wraps: vec![crate::remote_volume::StoredDekWrap {
                recipient_kid_hex: "a".repeat(96),
                granter_kid_hex: "b".repeat(96),
                origin_lineage_id: lineage,
                key_epoch: 3,
                wrap_json: r#"{"v":2}"#.into(),
            }],
            sealed_keyring: vec![1, 2, 3, 4],
        };
        let with_epoch = CowfsOciPullReq {
            reference: "org/app:v3".into(),
            snapshot_name: None,
            target_volume: Some("vol-dst".into()),
            trust_json: None,
            allow_unsigned_dev: false,
            allow_public_unencrypted: false,
            initial_epoch: Some(upd.clone()),
        };
        let json = serde_json::to_string(&with_epoch).unwrap();
        let decoded: CowfsOciPullReq = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, with_epoch);
        assert_eq!(decoded.initial_epoch, Some(upd));
    }

    #[test]
    fn oci_push_req_tenant_roundtrip_and_default_omission() {
        let minimal: CowfsOciPushReq =
            serde_json::from_str(r#"{"reference":"acme/app:v1"}"#).unwrap();
        assert!(minimal.tenant.is_none());
        let encoded_min = serde_json::to_string(&minimal).unwrap();
        assert!(
            !encoded_min.contains("tenant"),
            "None tenant must be omitted: {encoded_min}"
        );

        let with_tenant = CowfsOciPushReq {
            reference: "acme/app:v1".into(),
            volume: Some("vol-1".into()),
            snapshot: None,
            tar: false,
            max_layers_per_shard: None,
            allow_public_unencrypted: false,
            expected_root_sha384: None,
            tenant: Some("org-acme".into()),
            attach_signature: None,
        };
        let encoded = serde_json::to_string(&with_tenant).unwrap();
        assert!(encoded.contains(r#""tenant":"org-acme""#), "{encoded}");
        let decoded: CowfsOciPushReq = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, with_tenant);
    }

    #[test]
    fn oci_import_req_r6_h16_fields_roundtrip_and_default_omission() {
        let minimal: CowfsOciImportReq = serde_json::from_str(r#"{"stream_fd":3}"#).unwrap();
        assert!(minimal.expected_root_sha384.is_none());
        assert!(minimal.stage_timestamp_secs.is_none());
        assert!(!minimal.dry_run);
        let encoded_min = serde_json::to_string(&minimal).unwrap();
        assert!(!encoded_min.contains("expected_root_sha384"), "{encoded_min}");
        assert!(!encoded_min.contains("stage_timestamp_secs"), "{encoded_min}");
        assert!(!encoded_min.contains("dry_run"), "{encoded_min}");

        let full = CowfsOciImportReq {
            stream_fd: 5,
            snapshot_name: Some("rel-1".into()),
            target_volume: Some("vol-official-1".into()),
            strip_setuid: true,
            expected_diff_id: Some(format!("sha256:{}", "ab".repeat(32))),
            expected_root_sha384: Some("cd".repeat(48)),
            stage_timestamp_secs: Some(1_700_000_000),
            dry_run: true,
        };
        let encoded = serde_json::to_string(&full).unwrap();
        let decoded: CowfsOciImportReq = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, full);
    }
}
