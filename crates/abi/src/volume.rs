//! Wire and ioctl payload types for `os-cowfs` volumes and `/dev/vdN` managed volume devices
//! (`docs/architecture/contract.md` §2.15, §2.16, §5).

use crate::contract::{Durability, WriterModel};
use crate::repart::{RepartPartitionType, valid_repart_uuid};
use serde::{Deserialize, Serialize};
use std::fmt;

pub use crate::contract::cowfs_ioctl::{
    BLK_APPLY_GPT, BLK_GET_GEOMETRY, BLK_GET_PARTITIONS, BLK_PROBE, BLKRRPART,
    COWFS_IOC_REPART_GROW, COWFS_IOC_REPART_LIST,
};

/// Extended attribute storing the Discoverable Partitions Specification (DPS) role on a
/// `cowfs` volume's `ROOT_INO` (`"esp"`, `"root"`, `"usr"`, `"var"`, or `"home"`).
pub const XATTR_COWFS_ROLE: &str = "trusted.cowfs.role";
/// Extended attribute stamping the immutable OS root layout version on `ROOT_INO`.
pub const XATTR_COWFS_LAYOUT_VERSION: &str = "trusted.cowfs.layout_version";
/// Canonical Phase 4 Amutable strict read-only layout version stamp.
pub const AMUTABLE_LAYOUT_V1: &str = "amutable-v1";
/// Extended attribute storing the lowercase 96-hex SHA-384 digest of the base `/etc` tree on
/// `ROOT_INO`.
pub const XATTR_COWFS_ETC_SHA384: &str = "trusted.cowfs.etc_sha384";

/// Discoverable volume role stored in [`XATTR_COWFS_ROLE`] for Stage 1/2 DPS auto-discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VolumeRole {
    Esp,
    Root,
    Usr,
    Var,
    Home,
}

impl VolumeRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Esp => "esp",
            Self::Root => "root",
            Self::Usr => "usr",
            Self::Var => "var",
            Self::Home => "home",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "esp" => Some(Self::Esp),
            "root" => Some(Self::Root),
            "usr" => Some(Self::Usr),
            "var" => Some(Self::Var),
            "home" => Some(Self::Home),
            _ => None,
        }
    }
}

impl fmt::Display for VolumeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Payload for `COWFS_IOC_SNAPSHOT`: create an O(1) named snapshot of a mounted `cowfs` volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSnapshotReq {
    pub name: String,
    #[serde(default)]
    pub ro: bool,
}

/// Response for `COWFS_IOC_SNAPSHOT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSnapshotResp {
    pub volume: String,
    pub name: String,
    pub root: String,
    pub epoch: u64,
}

/// Payload for `COWFS_IOC_FORK`: create an O(1) persistent volume fork seeded from a snapshot or
/// current committed head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsForkReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    pub new_volume: String,
    #[serde(default)]
    pub ephemeral_if_unmodified: bool,
}

/// Response for `COWFS_IOC_FORK`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsForkResp {
    pub volume: String,
    pub parent_volume: String,
    pub root: String,
    pub epoch: u64,
}

/// Response for `COWFS_IOC_INFO`: volume metadata, root digest, epoch, writer model, and
/// durability barrier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsInfoResp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    pub format_version: u32,
    pub volume: String,
    pub root: String,
    pub incarnation: u64,
    pub fence: u64,
    pub epoch: u64,
    pub writer_model: WriterModel,
    pub durability: Durability,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_volume: Option<String>,
}

/// Payload for `COWFS_IOC_FSCK`: verify a volume's pinned head, named snapshot, or `.cowpack`
/// archive via full Merkle fsck.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsFsckReq {
    /// Optional explicit volume UUID in the same store (must match if provided).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Optional named snapshot within the volume to verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// If `true`, verify the target regular file fd directly as an `OSCOWA1` `.cowpack` archive.
    #[serde(default)]
    pub archive: bool,
}

/// Response for `COWFS_IOC_FSCK`: authoritative Merkle verification result.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsFsckResp {
    pub ok: bool,
    pub volume: String,
    pub format_version: u32,
    pub epoch: u64,
    pub root: String,
    pub subvols_checked: usize,
    pub nodes_verified: usize,
    pub extents_verified: usize,
    pub packs_verified: usize,
    pub orphan_inodes: usize,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Payload for `COWFS_IOC_MKFS`: format a managed `/dev/vdN` or `volume:<id>` target (root only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsMkfsReq {
    #[serde(default)]
    pub force: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional explicit volume UUID in the same store (for `mkfs.cowfs volume:<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Optional DPS volume role stamped onto `ROOT_INO` as [`XATTR_COWFS_ROLE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<VolumeRole>,
    /// Optional `systemd-repart` `FactoryReset=` stamp persisted onto `ROOT_INO`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repart_factory_reset: Option<bool>,
}

/// Summary metadata for one managed `os-cowfs` volume returned by [`COWFS_IOC_REPART_LIST`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepartVolumeInfo {
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<VolumeRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repart_type: Option<RepartPartitionType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repart_uuid: Option<String>,
    #[serde(default)]
    pub factory_reset: bool,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub mounted: bool,
    #[serde(default)]
    pub read_only: bool,
}

/// Response payload for [`COWFS_IOC_REPART_LIST`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepartListResp {
    #[serde(default)]
    pub volumes: Vec<RepartVolumeInfo>,
}

/// Request payload for [`COWFS_IOC_REPART_GROW`] (RW, root `uid == 0` only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepartGrowReq {
    /// Optional explicit volume UUID (when invoking on `/dev/vdN` rather than `/dev/mapper/<name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Requested non-shrinking target size in bytes (`> 0`).
    pub new_size_bytes: u64,
    /// Optional `repart` partition type stamp to record on `ROOT_INO`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repart_type: Option<RepartPartitionType>,
    /// Optional canonical lowercase RFC 4122 partition UUID to record on `ROOT_INO`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repart_uuid: Option<String>,
    /// Optional `FactoryReset=` stamp update to record on `ROOT_INO`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factory_reset: Option<bool>,
}

impl RepartGrowReq {
    pub fn validate(&self) -> Result<(), String> {
        if self.new_size_bytes == 0 {
            return Err("new_size_bytes must be > 0".into());
        }
        if let Some(ref uuid) = self.repart_uuid
            && !valid_repart_uuid(uuid)
        {
            return Err(format!("invalid repart_uuid '{uuid}'"));
        }
        Ok(())
    }
}

/// Response payload for [`COWFS_IOC_REPART_GROW`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepartGrowResp {
    pub volume: String,
    pub old_size_bytes: u64,
    pub new_size_bytes: u64,
    pub grew: bool,
    #[serde(default)]
    pub factory_reset: bool,
}

/// Payload for `COWFS_IOC_SUBVOL`: list, create, delete, snapshot, show, or manage the default
/// subvolume on a `cowfs` volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CowfsSubvolReq {
    List {},
    Create {
        name: String,
    },
    Delete {
        name: String,
    },
    Snapshot {
        source: String,
        dest: String,
        #[serde(default)]
        ro: bool,
    },
    SetDefault {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
    },
    GetDefault {},
    Show {
        name: String,
    },
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// One subvolume entry returned by `COWFS_IOC_SUBVOL`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSubvolEntry {
    pub name: String,
    pub root: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub id: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub parent_id: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_of: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_default: bool,
}

/// Response for `COWFS_IOC_SUBVOL`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSubvolResp {
    pub volume: String,
    pub subvols: Vec<CowfsSubvolEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_subvol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_subvol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_subvol_id: Option<u64>,
}

/// One named snapshot entry returned by `COWFS_IOC_SNAP_LIST`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSnapEntry {
    pub name: String,
    pub root: String,
    pub epoch: u64,
    pub created_ms: u64,
}

/// Response for `COWFS_IOC_SNAP_LIST`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSnapListResp {
    pub volume: String,
    pub snapshots: Vec<CowfsSnapEntry>,
}

/// Payload for `COWFS_IOC_SNAP_DELETE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSnapDeleteReq {
    pub name: String,
}

/// Payload for `COWFS_IOC_SEND`: emit an `OSCOWS1` delta stream or `OSCOWA1` archive to `stream_fd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSendReq {
    /// Snapshot name (or empty / `"@"` for current committed head).
    pub snapshot: String,
    /// Optional incremental parent snapshot name in the same volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Output writable fd (stdout/pipe/file; translated guest fd -> kfd in `web/wasi/process.js`).
    pub stream_fd: u32,
    /// If `true`, emit a self-verifying read-only `.cowpack` (`OSCOWA1`) archive instead of `OSCOWS1`.
    #[serde(default)]
    pub archive: bool,
}

/// Response for `COWFS_IOC_SEND`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsSendResp {
    pub volume: String,
    pub snapshot: String,
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_root: Option<String>,
    pub bytes_written: u64,
    pub nodes_sent: u64,
    pub blocks_sent: u64,
    pub subtrees_skipped: u64,
}

/// Payload for `COWFS_IOC_RECEIVE`: ingest and atomically verify/commit an `OSCOWS1` stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsReceiveReq {
    /// Input readable fd (stdin/pipe/file; translated guest fd -> kfd in `web/wasi/process.js`).
    pub stream_fd: u32,
    /// Optional target snapshot name to create atomically on completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_name: Option<String>,
    /// Optional new or explicit volume UUID to receive into instead of updating the target device's volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_volume: Option<String>,
}

/// Response for `COWFS_IOC_RECEIVE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsReceiveResp {
    pub volume: String,
    pub root: String,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    pub nodes_received: u64,
    pub blocks_received: u64,
    pub bytes_read: u64,
}

/// Payload for `COWFS_IOC_GC`: run reachability mark-and-sweep GC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsGcReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_window_secs: Option<u64>,
}

/// Response for `COWFS_IOC_GC`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CowfsGcResp {
    pub live_roots: usize,
    pub live_nodes: usize,
    pub live_blocks: usize,
    pub live_packs: usize,
    #[serde(default)]
    pub swept_packs: Vec<String>,
}

/// Response for `LOOP_GET_STATUS64` / `LOOP_SET_FD` on `/dev/loopN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopStatus64 {
    pub device: String,
    pub bound: bool,
    pub read_only: bool,
    pub mounted: bool,
    pub backing_dev: u64,
    pub backing_ino: u64,
    pub backing_size: u64,
    pub offset: u64,
    pub sizelimit: u64,
    pub archive_format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_digest: Option<String>,
    pub file_name: String,
}

/// Response for `BLK_INFO` on `/dev/vdN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkInfoResp {
    pub device: String,
    pub volume: String,
    pub size: u64,
    pub sector: u32,
    pub writer_model: WriterModel,
    pub durability: Durability,
    pub read_only: bool,
    pub formatted: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

/// Response for `BLK_LEASE` on `/dev/vdN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkLeaseResp {
    pub volume: String,
    pub held: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub fenced: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub expired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<u64>,
    pub incarnation: u64,
    pub fence: u64,
    pub epoch: u64,
    pub read_only: bool,
}

/// Response for `BLK_GET_GEOMETRY` (`0x5457_0703`) on `/dev/vdN` or `/dev/vdNpM`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkGeometryResp {
    pub device: String,
    pub size_bytes: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub is_raw_block: bool,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_partition: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_number: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_lba: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_lba: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_type_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_label: Option<String>,
}

/// One partition entry reported by `BLK_GET_PARTITIONS` / `BLK_APPLY_GPT` / `BLKRRPART`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkPartitionEntry {
    /// 1-based partition number (`1..=128`, corresponding to `/dev/vdNp<number>`).
    pub number: u32,
    /// 0-based GPT partition array slot (`number - 1`).
    pub slot_index: u32,
    pub device: String,
    pub type_guid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    pub unique_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub size_bytes: u64,
    pub attributes: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub busy: bool,
}

/// Response for `BLK_GET_PARTITIONS` (`0x5457_0704`), `BLK_APPLY_GPT` (`0x5457_0705`), and
/// `BLKRRPART` (`0x5457_0706`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkPartitionsResp {
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_guid: Option<String>,
    pub has_gpt: bool,
    pub gpt_generation: u64,
    pub total_lbas: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    #[serde(default)]
    pub partitions: Vec<BlkPartitionEntry>,
}

/// Candidate partition entry inside [`BlkApplyGptReq`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkApplyGptPartition {
    /// 1-based GPT partition number (`1..=128`).
    pub number: u32,
    pub type_guid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_guid: Option<String>,
    pub first_lba: u64,
    pub last_lba: u64,
    #[serde(default)]
    pub attributes: u64,
    #[serde(default)]
    pub name: String,
}

/// Request payload for `BLK_APPLY_GPT` (`0x5457_0705`, root + writable fd only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkApplyGptReq {
    /// Optimistic concurrency guard: must match the current disk `gpt_generation` (`ESTALE` otherwise).
    pub expected_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_guid: Option<String>,
    #[serde(default)]
    pub partitions: Vec<BlkApplyGptPartition>,
}

/// Response for `BLK_PROBE` (`0x5457_0707`): bounded read-only superblock/partition metadata probe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlkProbeResp {
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fstype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partuuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partlabel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parttype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub luks_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<VolumeRole>,
}

/// Payload for `FICLONERANGE` (`_IOW(0x94, 13, struct file_clone_range)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCloneRangeReq {
    pub src_fd: u32,
    pub src_offset: u64,
    pub src_length: u64,
    pub dest_offset: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_ioctl_responses_round_trip_without_additional_fields() {
        let lease = serde_json::json!({"volume":"v","held":true,"incarnation":1,"fence":1,"epoch":0,"read_only":false});
        let mut decoded: BlkLeaseResp = serde_json::from_value(lease.clone()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), lease);
        decoded.fenced = true;
        decoded.expired = true;
        let value = serde_json::to_value(decoded).unwrap();
        assert_eq!(value["fenced"], true);
        assert_eq!(value["expired"], true);
        let info = serde_json::json!({"volume":"v","format_version":1,"root":"abc","incarnation":1,
            "fence":1,"epoch":0,"writer_model":"local","durability":"tree-commit","read_only":false});
        let decoded: CowfsInfoResp = serde_json::from_value(info.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), info);
    }

    #[test]
    fn volume_ioctl_payloads_deny_unknown_fields() {
        let ok: CowfsSnapshotReq = serde_json::from_str(r#"{"name":"snap1","ro":true}"#).unwrap();
        assert_eq!(ok.name, "snap1");
        assert!(ok.ro);
        assert!(serde_json::from_str::<CowfsSnapshotReq>(r#"{"name":"snap1","extra":1}"#).is_err());
        assert!(
            serde_json::from_str::<CowfsForkReq>(r#"{"new_volume":"v2","bogus":true}"#).is_err()
        );

        let mk: CowfsMkfsReq = serde_json::from_str(r#"{"force":true,"label":"data"}"#).unwrap();
        assert!(mk.force);
        assert_eq!(mk.label.as_deref(), Some("data"));
        assert_eq!(mk.role, None);
        assert_eq!(
            serde_json::to_value(&mk).unwrap(),
            serde_json::json!({"force": true, "label": "data"})
        );
        let mk_role: CowfsMkfsReq =
            serde_json::from_str(r#"{"force":false,"role":"var"}"#).unwrap();
        assert_eq!(mk_role.role, Some(VolumeRole::Var));
        assert_eq!(
            serde_json::to_value(&mk_role).unwrap(),
            serde_json::json!({"force": false, "role": "var"})
        );
        assert!(serde_json::from_str::<CowfsMkfsReq>(r#"{"role":"swap"}"#).is_err());
        assert!(serde_json::from_str::<CowfsMkfsReq>(r#"{"force":true,"unknown":1}"#).is_err());

        for (raw, role) in [
            ("esp", VolumeRole::Esp),
            ("root", VolumeRole::Root),
            ("usr", VolumeRole::Usr),
            ("var", VolumeRole::Var),
            ("home", VolumeRole::Home),
        ] {
            assert_eq!(VolumeRole::parse(raw), Some(role));
            assert_eq!(role.as_str(), raw);
            assert_eq!(role.to_string(), raw);
            let wire = format!("\"{raw}\"");
            assert_eq!(serde_json::to_string(&role).unwrap(), wire);
            assert_eq!(serde_json::from_str::<VolumeRole>(&wire).unwrap(), role);
        }
        for bad in ["", "ROOT", "swap", "tmp", "boot", "etc"] {
            assert_eq!(VolumeRole::parse(bad), None, "for {bad:?}");
        }
        assert_eq!(XATTR_COWFS_ROLE, "trusted.cowfs.role");
        assert_eq!(XATTR_COWFS_LAYOUT_VERSION, "trusted.cowfs.layout_version");
        assert_eq!(AMUTABLE_LAYOUT_V1, "amutable-v1");
        assert_eq!(XATTR_COWFS_ETC_SHA384, "trusted.cowfs.etc_sha384");

        let sv: CowfsSubvolReq = serde_json::from_str(r#"{"op":"create","name":"@data"}"#).unwrap();
        assert_eq!(
            sv,
            CowfsSubvolReq::Create {
                name: "@data".into()
            }
        );
        assert!(serde_json::from_str::<CowfsSubvolReq>(r#"{"op":"list","bogus":1}"#).is_err());

        let send: CowfsSendReq =
            serde_json::from_str(r#"{"snapshot":"b","parent":"a","stream_fd":1,"archive":false}"#)
                .unwrap();
        assert_eq!(send.snapshot, "b");
        assert_eq!(send.parent.as_deref(), Some("a"));
        assert_eq!(send.stream_fd, 1);
        assert!(
            serde_json::from_str::<CowfsSendReq>(r#"{"snapshot":"b","stream_fd":1,"x":2}"#)
                .is_err()
        );

        let recv: CowfsReceiveReq =
            serde_json::from_str(r#"{"stream_fd":0,"snapshot_name":"s1"}"#).unwrap();
        assert_eq!(recv.stream_fd, 0);
        assert_eq!(recv.snapshot_name.as_deref(), Some("s1"));
        assert!(
            serde_json::from_str::<CowfsReceiveReq>(r#"{"stream_fd":0,"extra":"no"}"#).is_err()
        );

        let ls = LoopStatus64 {
            device: "loop0".into(),
            bound: true,
            read_only: true,
            mounted: false,
            backing_dev: 1,
            backing_ino: 42,
            backing_size: 4096,
            offset: 0,
            sizelimit: 4096,
            archive_format: "cowpack-v1".into(),
            root_digest: Some("a".repeat(64)),
            file_name: "/tmp/a.cowpack".into(),
        };
        let encoded = serde_json::to_string(&ls).unwrap();
        assert_eq!(serde_json::from_str::<LoopStatus64>(&encoded).unwrap(), ls);

        // Phase 5 repart volume ioctls & optional CowfsMkfsReq.repart_factory_reset.
        assert_eq!(COWFS_IOC_REPART_LIST, 0x5457_0701);
        assert_eq!(COWFS_IOC_REPART_GROW, 0x5457_0702);
        let mk_reset: CowfsMkfsReq =
            serde_json::from_str(r#"{"force":true,"role":"var","repart_factory_reset":true}"#)
                .unwrap();
        assert_eq!(mk_reset.repart_factory_reset, Some(true));
        assert_eq!(
            serde_json::to_value(&mk_reset).unwrap(),
            serde_json::json!({"force": true, "role": "var", "repart_factory_reset": true})
        );

        let list_resp = RepartListResp {
            volumes: vec![RepartVolumeInfo {
                volume: "var-vol".into(),
                label: Some("os-var".into()),
                role: Some(VolumeRole::Var),
                repart_type: Some(RepartPartitionType::Var),
                repart_uuid: Some("550e8400-e29b-41d4-a716-446655440000".into()),
                factory_reset: true,
                size_bytes: 64 * 1024 * 1024,
                mounted: true,
                read_only: false,
            }],
        };
        let list_json = serde_json::to_string(&list_resp).unwrap();
        assert_eq!(
            serde_json::from_str::<RepartListResp>(&list_json).unwrap(),
            list_resp
        );
        assert!(
            serde_json::from_str::<RepartListResp>(r#"{"volumes":[],"extra":1}"#).is_err()
        );

        let grow_req = RepartGrowReq {
            volume: Some("var-vol".into()),
            new_size_bytes: 128 * 1024 * 1024,
            repart_type: Some(RepartPartitionType::Var),
            repart_uuid: Some("550e8400-e29b-41d4-a716-446655440000".into()),
            factory_reset: Some(true),
        };
        grow_req.validate().unwrap();
        let grow_json = serde_json::to_string(&grow_req).unwrap();
        assert_eq!(
            serde_json::from_str::<RepartGrowReq>(&grow_json).unwrap(),
            grow_req
        );
        assert!(
            serde_json::from_str::<RepartGrowReq>(r#"{"new_size_bytes":4096,"bogus":true}"#)
                .is_err()
        );
        assert!(
            RepartGrowReq {
                volume: None,
                new_size_bytes: 0,
                repart_type: None,
                repart_uuid: None,
                factory_reset: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            RepartGrowReq {
                volume: None,
                new_size_bytes: 4096,
                repart_type: None,
                repart_uuid: Some("NOT-A-UUID".into()),
                factory_reset: None,
            }
            .validate()
            .is_err()
        );

        let grow_resp = RepartGrowResp {
            volume: "var-vol".into(),
            old_size_bytes: 64 * 1024 * 1024,
            new_size_bytes: 128 * 1024 * 1024,
            grew: true,
            factory_reset: true,
        };
        let grow_resp_json = serde_json::to_string(&grow_resp).unwrap();
        assert_eq!(
            serde_json::from_str::<RepartGrowResp>(&grow_resp_json).unwrap(),
            grow_resp
        );

        // Phase 2 block/partition ioctls & extended btrfs-compatible subvolume requests.
        assert_eq!(BLK_GET_GEOMETRY, 0x5457_0703);
        assert_eq!(BLK_GET_PARTITIONS, 0x5457_0704);
        assert_eq!(BLK_APPLY_GPT, 0x5457_0705);
        assert_eq!(BLKRRPART, 0x5457_0706);
        assert_eq!(BLK_PROBE, 0x5457_0707);

        let snap_req: CowfsSubvolReq =
            serde_json::from_str(r#"{"op":"snapshot","source":"@","dest":"@snap","ro":true}"#)
                .unwrap();
        assert_eq!(
            snap_req,
            CowfsSubvolReq::Snapshot {
                source: "@".into(),
                dest: "@snap".into(),
                ro: true,
            }
        );
        let def_req: CowfsSubvolReq =
            serde_json::from_str(r#"{"op":"set_default","name":"@"}"#).unwrap();
        assert_eq!(
            def_req,
            CowfsSubvolReq::SetDefault {
                name: Some("@".into()),
                id: None,
            }
        );
        let get_def: CowfsSubvolReq = serde_json::from_str(r#"{"op":"get_default"}"#).unwrap();
        assert_eq!(get_def, CowfsSubvolReq::GetDefault {});
        assert!(serde_json::from_str::<BlkApplyGptReq>(r#"{"expected_generation":0,"extra":1}"#).is_err());
    }
}
