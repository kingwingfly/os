//! Minimal `/dev/vdN` `COWFS_IOC_OCI_*` ioctl wire payloads (`docs/architecture/contract.md` §5, §6).
//!
//! OCI Distribution v1.1 media types, reference/repo/tag/digest validators, manifests, and
//! snapshot artifact config schemas live in `crates/oci` (`os-oci`).

use serde::{Deserialize, Serialize};

/// Payload for `COWFS_IOC_OCI_PUSH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsOciPushReq {
    /// OCI reference (`<repo>:<tag>` or `<repo>@sha256:<hex>`).
    pub reference: String,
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
}
