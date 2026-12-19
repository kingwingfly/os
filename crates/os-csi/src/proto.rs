//! Protobuf v3 wire codec (`prost`) with exact CSI v1.9 (`csi.v1.*`) field numbers.

use crate::spec::*;
use prost::Message;
use std::collections::BTreeMap;

/// Maximum gRPC message payload size (`4 MiB`).
pub const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// CSI v1.9 Protobuf wire messages (derived via `prost::Message`)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct PbEmpty {}

#[derive(Clone, PartialEq, Message)]
pub struct PbCapacityRange {
    #[prost(int64, tag = "1")]
    pub required_bytes: i64,
    #[prost(int64, tag = "2")]
    pub limit_bytes: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbBlockVolume {}

#[derive(Clone, PartialEq, Message)]
pub struct PbMountVolume {
    #[prost(string, tag = "1")]
    pub fs_type: String,
    #[prost(string, repeated, tag = "2")]
    pub mount_flags: Vec<String>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum PbAccessType {
    #[prost(message, tag = "1")]
    Block(PbBlockVolume),
    #[prost(message, tag = "2")]
    Mount(PbMountVolume),
}

#[derive(Clone, PartialEq, Message)]
pub struct PbAccessMode {
    #[prost(uint32, tag = "1")]
    pub mode: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbVolumeCapability {
    #[prost(oneof = "PbAccessType", tags = "1, 2")]
    pub access_type: Option<PbAccessType>,
    #[prost(message, optional, tag = "3")]
    pub access_mode: Option<PbAccessMode>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbSnapshotSource {
    #[prost(string, tag = "1")]
    pub snapshot_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbVolumeSource {
    #[prost(string, tag = "1")]
    pub volume_id: String,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum PbContentSourceType {
    #[prost(message, tag = "1")]
    Snapshot(PbSnapshotSource),
    #[prost(message, tag = "2")]
    Volume(PbVolumeSource),
}

#[derive(Clone, PartialEq, Message)]
pub struct PbVolumeContentSource {
    #[prost(oneof = "PbContentSourceType", tags = "1, 2")]
    pub r#type: Option<PbContentSourceType>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbTopology {
    #[prost(btree_map = "string, string", tag = "1")]
    pub segments: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbTimestamp {
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbVolume {
    #[prost(int64, tag = "1")]
    pub capacity_bytes: i64,
    #[prost(string, tag = "2")]
    pub volume_id: String,
    #[prost(btree_map = "string, string", tag = "3")]
    pub volume_context: BTreeMap<String, String>,
    #[prost(message, optional, tag = "4")]
    pub content_source: Option<PbVolumeContentSource>,
    #[prost(message, repeated, tag = "5")]
    pub accessible_topology: Vec<PbTopology>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbSnapshot {
    #[prost(int64, tag = "1")]
    pub size_bytes: i64,
    #[prost(string, tag = "2")]
    pub snapshot_id: String,
    #[prost(string, tag = "3")]
    pub source_volume_id: String,
    #[prost(message, optional, tag = "4")]
    pub creation_time: Option<PbTimestamp>,
    #[prost(bool, tag = "5")]
    pub ready_to_use: bool,
}

// Identity messages

#[derive(Clone, PartialEq, Message)]
pub struct PbGetPluginInfoResponse {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub vendor_version: String,
    #[prost(btree_map = "string, string", tag = "3")]
    pub manifest: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbPluginServiceCapability {
    #[prost(uint32, tag = "1")]
    pub r#type: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbPluginCapability {
    #[prost(message, optional, tag = "1")]
    pub service: Option<PbPluginServiceCapability>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbGetPluginCapabilitiesResponse {
    #[prost(message, repeated, tag = "1")]
    pub capabilities: Vec<PbPluginCapability>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbBoolValue {
    #[prost(bool, tag = "1")]
    pub value: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbProbeResponse {
    #[prost(message, optional, tag = "1")]
    pub ready: Option<PbBoolValue>,
}

// Controller messages

#[derive(Clone, PartialEq, Message)]
pub struct PbCreateVolumeRequest {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(message, optional, tag = "2")]
    pub capacity_range: Option<PbCapacityRange>,
    #[prost(message, repeated, tag = "3")]
    pub volume_capabilities: Vec<PbVolumeCapability>,
    #[prost(btree_map = "string, string", tag = "4")]
    pub parameters: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "5")]
    pub secrets: BTreeMap<String, String>,
    #[prost(message, optional, tag = "6")]
    pub volume_content_source: Option<PbVolumeContentSource>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbCreateVolumeResponse {
    #[prost(message, optional, tag = "1")]
    pub volume: Option<PbVolume>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbDeleteVolumeRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(btree_map = "string, string", tag = "2")]
    pub secrets: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbControllerPublishVolumeRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub node_id: String,
    #[prost(message, optional, tag = "3")]
    pub volume_capability: Option<PbVolumeCapability>,
    #[prost(bool, tag = "4")]
    pub readonly: bool,
    #[prost(btree_map = "string, string", tag = "5")]
    pub secrets: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "6")]
    pub volume_context: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbControllerPublishVolumeResponse {
    #[prost(btree_map = "string, string", tag = "1")]
    pub publish_context: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbControllerUnpublishVolumeRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub node_id: String,
    #[prost(btree_map = "string, string", tag = "3")]
    pub secrets: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbValidateVolumeCapabilitiesRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(btree_map = "string, string", tag = "2")]
    pub volume_context: BTreeMap<String, String>,
    #[prost(message, repeated, tag = "3")]
    pub volume_capabilities: Vec<PbVolumeCapability>,
    #[prost(btree_map = "string, string", tag = "4")]
    pub parameters: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "5")]
    pub secrets: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbValidateVolumeCapabilitiesConfirmed {
    #[prost(btree_map = "string, string", tag = "1")]
    pub volume_context: BTreeMap<String, String>,
    #[prost(message, repeated, tag = "2")]
    pub volume_capabilities: Vec<PbVolumeCapability>,
    #[prost(btree_map = "string, string", tag = "3")]
    pub parameters: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbValidateVolumeCapabilitiesResponse {
    #[prost(message, optional, tag = "1")]
    pub confirmed: Option<PbValidateVolumeCapabilitiesConfirmed>,
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbListVolumesRequest {
    #[prost(int32, tag = "1")]
    pub max_entries: i32,
    #[prost(string, tag = "2")]
    pub starting_token: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbVolumeStatus {
    #[prost(string, repeated, tag = "1")]
    pub published_node_ids: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbListVolumesEntry {
    #[prost(message, optional, tag = "1")]
    pub volume: Option<PbVolume>,
    #[prost(message, optional, tag = "2")]
    pub status: Option<PbVolumeStatus>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbListVolumesResponse {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<PbListVolumesEntry>,
    #[prost(string, tag = "2")]
    pub next_token: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbControllerRpc {
    #[prost(uint32, tag = "1")]
    pub r#type: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbControllerServiceCapability {
    #[prost(message, optional, tag = "1")]
    pub rpc: Option<PbControllerRpc>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbControllerGetCapabilitiesResponse {
    #[prost(message, repeated, tag = "1")]
    pub capabilities: Vec<PbControllerServiceCapability>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbCreateSnapshotRequest {
    #[prost(string, tag = "1")]
    pub source_volume_id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(btree_map = "string, string", tag = "3")]
    pub secrets: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "4")]
    pub parameters: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbCreateSnapshotResponse {
    #[prost(message, optional, tag = "1")]
    pub snapshot: Option<PbSnapshot>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbDeleteSnapshotRequest {
    #[prost(string, tag = "1")]
    pub snapshot_id: String,
    #[prost(btree_map = "string, string", tag = "2")]
    pub secrets: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbListSnapshotsRequest {
    #[prost(int32, tag = "1")]
    pub max_entries: i32,
    #[prost(string, tag = "2")]
    pub starting_token: String,
    #[prost(string, tag = "3")]
    pub source_volume_id: String,
    #[prost(string, tag = "4")]
    pub snapshot_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbListSnapshotsEntry {
    #[prost(message, optional, tag = "1")]
    pub snapshot: Option<PbSnapshot>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbListSnapshotsResponse {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<PbListSnapshotsEntry>,
    #[prost(string, tag = "2")]
    pub next_token: String,
}

// Node messages

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeStageVolumeRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(btree_map = "string, string", tag = "2")]
    pub publish_context: BTreeMap<String, String>,
    #[prost(string, tag = "3")]
    pub staging_target_path: String,
    #[prost(message, optional, tag = "4")]
    pub volume_capability: Option<PbVolumeCapability>,
    #[prost(btree_map = "string, string", tag = "5")]
    pub secrets: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "6")]
    pub volume_context: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeUnstageVolumeRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub staging_target_path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodePublishVolumeRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(btree_map = "string, string", tag = "2")]
    pub publish_context: BTreeMap<String, String>,
    #[prost(string, tag = "3")]
    pub staging_target_path: String,
    #[prost(string, tag = "4")]
    pub target_path: String,
    #[prost(message, optional, tag = "5")]
    pub volume_capability: Option<PbVolumeCapability>,
    #[prost(bool, tag = "6")]
    pub readonly: bool,
    #[prost(btree_map = "string, string", tag = "7")]
    pub secrets: BTreeMap<String, String>,
    #[prost(btree_map = "string, string", tag = "8")]
    pub volume_context: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeUnpublishVolumeRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub target_path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeGetVolumeStatsRequest {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub volume_path: String,
    #[prost(string, tag = "3")]
    pub staging_target_path: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbVolumeUsage {
    #[prost(int64, tag = "1")]
    pub available: i64,
    #[prost(int64, tag = "2")]
    pub total: i64,
    #[prost(int64, tag = "3")]
    pub used: i64,
    #[prost(uint32, tag = "4")]
    pub unit: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeGetVolumeStatsResponse {
    #[prost(message, repeated, tag = "1")]
    pub usage: Vec<PbVolumeUsage>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeRpc {
    #[prost(uint32, tag = "1")]
    pub r#type: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeServiceCapability {
    #[prost(message, optional, tag = "1")]
    pub rpc: Option<PbNodeRpc>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeGetCapabilitiesResponse {
    #[prost(message, repeated, tag = "1")]
    pub capabilities: Vec<PbNodeServiceCapability>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PbNodeGetInfoResponse {
    #[prost(string, tag = "1")]
    pub node_id: String,
    #[prost(int64, tag = "2")]
    pub max_volumes_per_node: i64,
    #[prost(message, optional, tag = "3")]
    pub accessible_topology: Option<PbTopology>,
}

// ---------------------------------------------------------------------------
// Conversions between `crate::spec::*` and `Pb*` wire types
// ---------------------------------------------------------------------------

impl From<&CapacityRange> for PbCapacityRange {
    fn from(cr: &CapacityRange) -> Self {
        Self {
            required_bytes: cr.required_bytes,
            limit_bytes: cr.limit_bytes,
        }
    }
}

impl From<PbCapacityRange> for CapacityRange {
    fn from(cr: PbCapacityRange) -> Self {
        Self {
            required_bytes: cr.required_bytes,
            limit_bytes: cr.limit_bytes,
        }
    }
}

impl From<&VolumeCapability> for PbVolumeCapability {
    fn from(cap: &VolumeCapability) -> Self {
        let access_type = Some(match &cap.access_type {
            AccessType::Block => PbAccessType::Block(PbBlockVolume {}),
            AccessType::Mount {
                fs_type,
                mount_flags,
            } => PbAccessType::Mount(PbMountVolume {
                fs_type: fs_type.clone(),
                mount_flags: mount_flags.clone(),
            }),
        });
        Self {
            access_type,
            access_mode: Some(PbAccessMode {
                mode: cap.access_mode.as_u32(),
            }),
        }
    }
}

impl From<PbVolumeCapability> for VolumeCapability {
    fn from(cap: PbVolumeCapability) -> Self {
        let access_type = match cap.access_type {
            Some(PbAccessType::Block(_)) => AccessType::Block,
            Some(PbAccessType::Mount(m)) => AccessType::Mount {
                fs_type: m.fs_type,
                mount_flags: m.mount_flags,
            },
            None => AccessType::default(),
        };
        let access_mode = cap
            .access_mode
            .map(|m| AccessMode::from_u32(m.mode))
            .unwrap_or_default();
        Self {
            access_type,
            access_mode,
        }
    }
}

impl From<&VolumeContentSource> for PbVolumeContentSource {
    fn from(src: &VolumeContentSource) -> Self {
        Self {
            r#type: Some(match src {
                VolumeContentSource::Snapshot { snapshot_id } => {
                    PbContentSourceType::Snapshot(PbSnapshotSource {
                        snapshot_id: snapshot_id.clone(),
                    })
                }
                VolumeContentSource::Volume { volume_id } => {
                    PbContentSourceType::Volume(PbVolumeSource {
                        volume_id: volume_id.clone(),
                    })
                }
            }),
        }
    }
}

impl PbVolumeContentSource {
    fn into_spec(self) -> Option<VolumeContentSource> {
        self.r#type.map(|t| match t {
            PbContentSourceType::Snapshot(s) => VolumeContentSource::Snapshot {
                snapshot_id: s.snapshot_id,
            },
            PbContentSourceType::Volume(v) => VolumeContentSource::Volume {
                volume_id: v.volume_id,
            },
        })
    }
}

impl From<&Topology> for PbTopology {
    fn from(t: &Topology) -> Self {
        Self {
            segments: t.segments.clone(),
        }
    }
}

impl From<PbTopology> for Topology {
    fn from(t: PbTopology) -> Self {
        Self {
            segments: t.segments,
        }
    }
}

impl From<&Timestamp> for PbTimestamp {
    fn from(ts: &Timestamp) -> Self {
        Self {
            seconds: ts.seconds,
            nanos: ts.nanos,
        }
    }
}

impl From<PbTimestamp> for Timestamp {
    fn from(ts: PbTimestamp) -> Self {
        Self {
            seconds: ts.seconds,
            nanos: ts.nanos,
        }
    }
}

impl From<&Volume> for PbVolume {
    fn from(v: &Volume) -> Self {
        Self {
            capacity_bytes: v.capacity_bytes,
            volume_id: v.volume_id.clone(),
            volume_context: v.volume_context.clone(),
            content_source: v.content_source.as_ref().map(Into::into),
            accessible_topology: v.accessible_topology.iter().map(Into::into).collect(),
        }
    }
}

impl From<PbVolume> for Volume {
    fn from(v: PbVolume) -> Self {
        Self {
            capacity_bytes: v.capacity_bytes,
            volume_id: v.volume_id,
            volume_context: v.volume_context,
            content_source: v.content_source.and_then(PbVolumeContentSource::into_spec),
            accessible_topology: v.accessible_topology.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<&Snapshot> for PbSnapshot {
    fn from(s: &Snapshot) -> Self {
        Self {
            size_bytes: s.size_bytes,
            snapshot_id: s.snapshot_id.clone(),
            source_volume_id: s.source_volume_id.clone(),
            creation_time: s.creation_time.as_ref().map(Into::into),
            ready_to_use: s.ready_to_use,
        }
    }
}

impl From<PbSnapshot> for Snapshot {
    fn from(s: PbSnapshot) -> Self {
        Self {
            size_bytes: s.size_bytes,
            snapshot_id: s.snapshot_id,
            source_volume_id: s.source_volume_id,
            creation_time: s.creation_time.map(Into::into),
            ready_to_use: s.ready_to_use,
        }
    }
}

impl From<&GetPluginInfoResponse> for PbGetPluginInfoResponse {
    fn from(r: &GetPluginInfoResponse) -> Self {
        Self {
            name: r.name.clone(),
            vendor_version: r.vendor_version.clone(),
            manifest: r.manifest.clone(),
        }
    }
}

impl From<PbGetPluginInfoResponse> for GetPluginInfoResponse {
    fn from(r: PbGetPluginInfoResponse) -> Self {
        Self {
            name: r.name,
            vendor_version: r.vendor_version,
            manifest: r.manifest,
        }
    }
}

impl From<&GetPluginCapabilitiesResponse> for PbGetPluginCapabilitiesResponse {
    fn from(r: &GetPluginCapabilitiesResponse) -> Self {
        Self {
            capabilities: r
                .service_capabilities
                .iter()
                .map(|&cap| PbPluginCapability {
                    service: Some(PbPluginServiceCapability { r#type: cap as u32 }),
                })
                .collect(),
        }
    }
}

impl From<PbGetPluginCapabilitiesResponse> for GetPluginCapabilitiesResponse {
    fn from(r: PbGetPluginCapabilitiesResponse) -> Self {
        Self {
            service_capabilities: r
                .capabilities
                .into_iter()
                .filter_map(|c| c.service)
                .map(|svc| match svc.r#type {
                    1 => PluginServiceCapability::ControllerService,
                    2 => PluginServiceCapability::VolumeAccessibilityConstraints,
                    _ => PluginServiceCapability::Unknown,
                })
                .collect(),
        }
    }
}

impl From<&ProbeResponse> for PbProbeResponse {
    fn from(r: &ProbeResponse) -> Self {
        Self {
            ready: r.ready.map(|value| PbBoolValue { value }),
        }
    }
}

impl From<PbProbeResponse> for ProbeResponse {
    fn from(r: PbProbeResponse) -> Self {
        Self {
            ready: r.ready.map(|bv| bv.value),
        }
    }
}

impl From<&CreateVolumeRequest> for PbCreateVolumeRequest {
    fn from(r: &CreateVolumeRequest) -> Self {
        Self {
            name: r.name.clone(),
            capacity_range: r.capacity_range.as_ref().map(Into::into),
            volume_capabilities: r.volume_capabilities.iter().map(Into::into).collect(),
            parameters: r.parameters.clone(),
            secrets: r.secrets.clone(),
            volume_content_source: r.volume_content_source.as_ref().map(Into::into),
        }
    }
}

impl From<PbCreateVolumeRequest> for CreateVolumeRequest {
    fn from(r: PbCreateVolumeRequest) -> Self {
        Self {
            name: r.name,
            capacity_range: r.capacity_range.map(Into::into),
            volume_capabilities: r.volume_capabilities.into_iter().map(Into::into).collect(),
            parameters: r.parameters,
            secrets: r.secrets,
            volume_content_source: r
                .volume_content_source
                .and_then(PbVolumeContentSource::into_spec),
        }
    }
}

impl From<&CreateVolumeResponse> for PbCreateVolumeResponse {
    fn from(r: &CreateVolumeResponse) -> Self {
        Self {
            volume: Some(PbVolume::from(&r.volume)),
        }
    }
}

impl From<PbCreateVolumeResponse> for CreateVolumeResponse {
    fn from(r: PbCreateVolumeResponse) -> Self {
        Self {
            volume: r.volume.map(Into::into).unwrap_or_default(),
        }
    }
}

impl From<&DeleteVolumeRequest> for PbDeleteVolumeRequest {
    fn from(r: &DeleteVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            secrets: r.secrets.clone(),
        }
    }
}

impl From<PbDeleteVolumeRequest> for DeleteVolumeRequest {
    fn from(r: PbDeleteVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            secrets: r.secrets,
        }
    }
}

impl From<&ControllerPublishVolumeRequest> for PbControllerPublishVolumeRequest {
    fn from(r: &ControllerPublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            node_id: r.node_id.clone(),
            volume_capability: r.volume_capability.as_ref().map(Into::into),
            readonly: r.readonly,
            secrets: r.secrets.clone(),
            volume_context: r.volume_context.clone(),
        }
    }
}

impl From<PbControllerPublishVolumeRequest> for ControllerPublishVolumeRequest {
    fn from(r: PbControllerPublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            node_id: r.node_id,
            volume_capability: r.volume_capability.map(Into::into),
            readonly: r.readonly,
            secrets: r.secrets,
            volume_context: r.volume_context,
        }
    }
}

impl From<&ControllerPublishVolumeResponse> for PbControllerPublishVolumeResponse {
    fn from(r: &ControllerPublishVolumeResponse) -> Self {
        Self {
            publish_context: r.publish_context.clone(),
        }
    }
}

impl From<PbControllerPublishVolumeResponse> for ControllerPublishVolumeResponse {
    fn from(r: PbControllerPublishVolumeResponse) -> Self {
        Self {
            publish_context: r.publish_context,
        }
    }
}

impl From<&ControllerUnpublishVolumeRequest> for PbControllerUnpublishVolumeRequest {
    fn from(r: &ControllerUnpublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            node_id: r.node_id.clone(),
            secrets: r.secrets.clone(),
        }
    }
}

impl From<PbControllerUnpublishVolumeRequest> for ControllerUnpublishVolumeRequest {
    fn from(r: PbControllerUnpublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            node_id: r.node_id,
            secrets: r.secrets,
        }
    }
}

impl From<&ValidateVolumeCapabilitiesRequest> for PbValidateVolumeCapabilitiesRequest {
    fn from(r: &ValidateVolumeCapabilitiesRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            volume_context: r.volume_context.clone(),
            volume_capabilities: r.volume_capabilities.iter().map(Into::into).collect(),
            parameters: r.parameters.clone(),
            secrets: r.secrets.clone(),
        }
    }
}

impl From<PbValidateVolumeCapabilitiesRequest> for ValidateVolumeCapabilitiesRequest {
    fn from(r: PbValidateVolumeCapabilitiesRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            volume_context: r.volume_context,
            volume_capabilities: r.volume_capabilities.into_iter().map(Into::into).collect(),
            parameters: r.parameters,
            secrets: r.secrets,
        }
    }
}

impl From<&ValidateVolumeCapabilitiesResponse> for PbValidateVolumeCapabilitiesResponse {
    fn from(r: &ValidateVolumeCapabilitiesResponse) -> Self {
        Self {
            confirmed: r
                .confirmed
                .as_ref()
                .map(|c| PbValidateVolumeCapabilitiesConfirmed {
                    volume_context: c.volume_context.clone(),
                    volume_capabilities: c.volume_capabilities.iter().map(Into::into).collect(),
                    parameters: c.parameters.clone(),
                }),
            message: r.message.clone(),
        }
    }
}

impl From<PbValidateVolumeCapabilitiesResponse> for ValidateVolumeCapabilitiesResponse {
    fn from(r: PbValidateVolumeCapabilitiesResponse) -> Self {
        Self {
            confirmed: r.confirmed.map(|c| ValidateVolumeCapabilitiesConfirmed {
                volume_context: c.volume_context,
                volume_capabilities: c.volume_capabilities.into_iter().map(Into::into).collect(),
                parameters: c.parameters,
            }),
            message: r.message,
        }
    }
}

impl From<&ListVolumesRequest> for PbListVolumesRequest {
    fn from(r: &ListVolumesRequest) -> Self {
        Self {
            max_entries: r.max_entries,
            starting_token: r.starting_token.clone(),
        }
    }
}

impl From<PbListVolumesRequest> for ListVolumesRequest {
    fn from(r: PbListVolumesRequest) -> Self {
        Self {
            max_entries: r.max_entries,
            starting_token: r.starting_token,
        }
    }
}

impl From<&ListVolumesResponse> for PbListVolumesResponse {
    fn from(r: &ListVolumesResponse) -> Self {
        Self {
            entries: r
                .entries
                .iter()
                .map(|e| PbListVolumesEntry {
                    volume: Some(PbVolume::from(&e.volume)),
                    status: (!e.published_node_ids.is_empty()).then(|| PbVolumeStatus {
                        published_node_ids: e.published_node_ids.clone(),
                    }),
                })
                .collect(),
            next_token: r.next_token.clone(),
        }
    }
}

impl From<PbListVolumesResponse> for ListVolumesResponse {
    fn from(r: PbListVolumesResponse) -> Self {
        Self {
            entries: r
                .entries
                .into_iter()
                .map(|e| ListVolumesEntry {
                    volume: e.volume.map(Into::into).unwrap_or_default(),
                    published_node_ids: e
                        .status
                        .map(|s| s.published_node_ids)
                        .unwrap_or_default(),
                })
                .collect(),
            next_token: r.next_token,
        }
    }
}

impl From<&ControllerGetCapabilitiesResponse> for PbControllerGetCapabilitiesResponse {
    fn from(r: &ControllerGetCapabilitiesResponse) -> Self {
        Self {
            capabilities: r
                .capabilities
                .iter()
                .map(|&cap| PbControllerServiceCapability {
                    rpc: Some(PbControllerRpc { r#type: cap as u32 }),
                })
                .collect(),
        }
    }
}

impl From<PbControllerGetCapabilitiesResponse> for ControllerGetCapabilitiesResponse {
    fn from(r: PbControllerGetCapabilitiesResponse) -> Self {
        Self {
            capabilities: r
                .capabilities
                .into_iter()
                .filter_map(|c| c.rpc)
                .map(|rpc| match rpc.r#type {
                    1 => ControllerRpcCapability::CreateDeleteVolume,
                    2 => ControllerRpcCapability::PublishUnpublishVolume,
                    3 => ControllerRpcCapability::ListVolumes,
                    4 => ControllerRpcCapability::GetCapacity,
                    5 => ControllerRpcCapability::CreateDeleteSnapshot,
                    6 => ControllerRpcCapability::ListSnapshots,
                    7 => ControllerRpcCapability::CloneVolume,
                    8 => ControllerRpcCapability::PublishReadonly,
                    13 => ControllerRpcCapability::SingleNodeMultiWriter,
                    _ => ControllerRpcCapability::Unknown,
                })
                .collect(),
        }
    }
}

impl From<&CreateSnapshotRequest> for PbCreateSnapshotRequest {
    fn from(r: &CreateSnapshotRequest) -> Self {
        Self {
            source_volume_id: r.source_volume_id.clone(),
            name: r.name.clone(),
            secrets: r.secrets.clone(),
            parameters: r.parameters.clone(),
        }
    }
}

impl From<PbCreateSnapshotRequest> for CreateSnapshotRequest {
    fn from(r: PbCreateSnapshotRequest) -> Self {
        Self {
            source_volume_id: r.source_volume_id,
            name: r.name,
            secrets: r.secrets,
            parameters: r.parameters,
        }
    }
}

impl From<&CreateSnapshotResponse> for PbCreateSnapshotResponse {
    fn from(r: &CreateSnapshotResponse) -> Self {
        Self {
            snapshot: Some(PbSnapshot::from(&r.snapshot)),
        }
    }
}

impl From<PbCreateSnapshotResponse> for CreateSnapshotResponse {
    fn from(r: PbCreateSnapshotResponse) -> Self {
        Self {
            snapshot: r.snapshot.map(Into::into).unwrap_or_default(),
        }
    }
}

impl From<&DeleteSnapshotRequest> for PbDeleteSnapshotRequest {
    fn from(r: &DeleteSnapshotRequest) -> Self {
        Self {
            snapshot_id: r.snapshot_id.clone(),
            secrets: r.secrets.clone(),
        }
    }
}

impl From<PbDeleteSnapshotRequest> for DeleteSnapshotRequest {
    fn from(r: PbDeleteSnapshotRequest) -> Self {
        Self {
            snapshot_id: r.snapshot_id,
            secrets: r.secrets,
        }
    }
}

impl From<&ListSnapshotsRequest> for PbListSnapshotsRequest {
    fn from(r: &ListSnapshotsRequest) -> Self {
        Self {
            max_entries: r.max_entries,
            starting_token: r.starting_token.clone(),
            source_volume_id: r.source_volume_id.clone(),
            snapshot_id: r.snapshot_id.clone(),
        }
    }
}

impl From<PbListSnapshotsRequest> for ListSnapshotsRequest {
    fn from(r: PbListSnapshotsRequest) -> Self {
        Self {
            max_entries: r.max_entries,
            starting_token: r.starting_token,
            source_volume_id: r.source_volume_id,
            snapshot_id: r.snapshot_id,
        }
    }
}

impl From<&ListSnapshotsResponse> for PbListSnapshotsResponse {
    fn from(r: &ListSnapshotsResponse) -> Self {
        Self {
            entries: r
                .entries
                .iter()
                .map(|snap| PbListSnapshotsEntry {
                    snapshot: Some(PbSnapshot::from(snap)),
                })
                .collect(),
            next_token: r.next_token.clone(),
        }
    }
}

impl From<PbListSnapshotsResponse> for ListSnapshotsResponse {
    fn from(r: PbListSnapshotsResponse) -> Self {
        Self {
            entries: r
                .entries
                .into_iter()
                .filter_map(|e| e.snapshot)
                .map(Into::into)
                .collect(),
            next_token: r.next_token,
        }
    }
}

impl From<&NodeStageVolumeRequest> for PbNodeStageVolumeRequest {
    fn from(r: &NodeStageVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            publish_context: r.publish_context.clone(),
            staging_target_path: r.staging_target_path.clone(),
            volume_capability: r.volume_capability.as_ref().map(Into::into),
            secrets: r.secrets.clone(),
            volume_context: r.volume_context.clone(),
        }
    }
}

impl From<PbNodeStageVolumeRequest> for NodeStageVolumeRequest {
    fn from(r: PbNodeStageVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            publish_context: r.publish_context,
            staging_target_path: r.staging_target_path,
            volume_capability: r.volume_capability.map(Into::into),
            secrets: r.secrets,
            volume_context: r.volume_context,
        }
    }
}

impl From<&NodeUnstageVolumeRequest> for PbNodeUnstageVolumeRequest {
    fn from(r: &NodeUnstageVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            staging_target_path: r.staging_target_path.clone(),
        }
    }
}

impl From<PbNodeUnstageVolumeRequest> for NodeUnstageVolumeRequest {
    fn from(r: PbNodeUnstageVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            staging_target_path: r.staging_target_path,
        }
    }
}

impl From<&NodePublishVolumeRequest> for PbNodePublishVolumeRequest {
    fn from(r: &NodePublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            publish_context: r.publish_context.clone(),
            staging_target_path: r.staging_target_path.clone(),
            target_path: r.target_path.clone(),
            volume_capability: r.volume_capability.as_ref().map(Into::into),
            readonly: r.readonly,
            secrets: r.secrets.clone(),
            volume_context: r.volume_context.clone(),
        }
    }
}

impl From<PbNodePublishVolumeRequest> for NodePublishVolumeRequest {
    fn from(r: PbNodePublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            publish_context: r.publish_context,
            staging_target_path: r.staging_target_path,
            target_path: r.target_path,
            volume_capability: r.volume_capability.map(Into::into),
            readonly: r.readonly,
            secrets: r.secrets,
            volume_context: r.volume_context,
        }
    }
}

impl From<&NodeUnpublishVolumeRequest> for PbNodeUnpublishVolumeRequest {
    fn from(r: &NodeUnpublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            target_path: r.target_path.clone(),
        }
    }
}

impl From<PbNodeUnpublishVolumeRequest> for NodeUnpublishVolumeRequest {
    fn from(r: PbNodeUnpublishVolumeRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            target_path: r.target_path,
        }
    }
}

impl From<&NodeGetVolumeStatsRequest> for PbNodeGetVolumeStatsRequest {
    fn from(r: &NodeGetVolumeStatsRequest) -> Self {
        Self {
            volume_id: r.volume_id.clone(),
            volume_path: r.volume_path.clone(),
            staging_target_path: r.staging_target_path.clone(),
        }
    }
}

impl From<PbNodeGetVolumeStatsRequest> for NodeGetVolumeStatsRequest {
    fn from(r: PbNodeGetVolumeStatsRequest) -> Self {
        Self {
            volume_id: r.volume_id,
            volume_path: r.volume_path,
            staging_target_path: r.staging_target_path,
        }
    }
}

impl From<&NodeGetVolumeStatsResponse> for PbNodeGetVolumeStatsResponse {
    fn from(r: &NodeGetVolumeStatsResponse) -> Self {
        Self {
            usage: r
                .usage
                .iter()
                .map(|u| PbVolumeUsage {
                    available: u.available,
                    total: u.total,
                    used: u.used,
                    unit: u.unit as u32,
                })
                .collect(),
        }
    }
}

impl From<PbNodeGetVolumeStatsResponse> for NodeGetVolumeStatsResponse {
    fn from(r: PbNodeGetVolumeStatsResponse) -> Self {
        Self {
            usage: r
                .usage
                .into_iter()
                .map(|u| VolumeUsage {
                    available: u.available,
                    total: u.total,
                    used: u.used,
                    unit: match u.unit {
                        1 => VolumeUsageUnit::Bytes,
                        2 => VolumeUsageUnit::Inodes,
                        _ => VolumeUsageUnit::Unknown,
                    },
                })
                .collect(),
        }
    }
}

impl From<&NodeGetCapabilitiesResponse> for PbNodeGetCapabilitiesResponse {
    fn from(r: &NodeGetCapabilitiesResponse) -> Self {
        Self {
            capabilities: r
                .capabilities
                .iter()
                .map(|&cap| PbNodeServiceCapability {
                    rpc: Some(PbNodeRpc { r#type: cap as u32 }),
                })
                .collect(),
        }
    }
}

impl From<PbNodeGetCapabilitiesResponse> for NodeGetCapabilitiesResponse {
    fn from(r: PbNodeGetCapabilitiesResponse) -> Self {
        Self {
            capabilities: r
                .capabilities
                .into_iter()
                .filter_map(|c| c.rpc)
                .map(|rpc| match rpc.r#type {
                    1 => NodeRpcCapability::StageUnstageVolume,
                    2 => NodeRpcCapability::GetVolumeStats,
                    5 => NodeRpcCapability::SingleNodeMultiWriter,
                    _ => NodeRpcCapability::Unknown,
                })
                .collect(),
        }
    }
}

impl From<&NodeGetInfoResponse> for PbNodeGetInfoResponse {
    fn from(r: &NodeGetInfoResponse) -> Self {
        Self {
            node_id: r.node_id.clone(),
            max_volumes_per_node: r.max_volumes_per_node,
            accessible_topology: r.accessible_topology.as_ref().map(Into::into),
        }
    }
}

impl From<PbNodeGetInfoResponse> for NodeGetInfoResponse {
    fn from(r: PbNodeGetInfoResponse) -> Self {
        Self {
            node_id: r.node_id,
            max_volumes_per_node: r.max_volumes_per_node,
            accessible_topology: r.accessible_topology.map(Into::into),
        }
    }
}

// ---------------------------------------------------------------------------
// Direct wire encode/decode helpers (used by `CsiServiceRouter::dispatch` & tests)
// ---------------------------------------------------------------------------

fn decode_pb<P: Message + Default, T: From<P>>(raw: &[u8]) -> CsiResult<T> {
    P::decode(raw)
        .map(Into::into)
        .map_err(|e| CsiError::invalid_argument(format!("invalid protobuf payload: {e}")))
}

pub fn encode_get_plugin_info_resp(r: &GetPluginInfoResponse) -> Vec<u8> {
    PbGetPluginInfoResponse::from(r).encode_to_vec()
}
pub fn decode_get_plugin_info_resp(raw: &[u8]) -> CsiResult<GetPluginInfoResponse> {
    decode_pb::<PbGetPluginInfoResponse, _>(raw)
}

pub fn encode_get_plugin_capabilities_resp(r: &GetPluginCapabilitiesResponse) -> Vec<u8> {
    PbGetPluginCapabilitiesResponse::from(r).encode_to_vec()
}
pub fn decode_get_plugin_capabilities_resp(raw: &[u8]) -> CsiResult<GetPluginCapabilitiesResponse> {
    decode_pb::<PbGetPluginCapabilitiesResponse, _>(raw)
}

pub fn encode_probe_resp(r: &ProbeResponse) -> Vec<u8> {
    PbProbeResponse::from(r).encode_to_vec()
}
pub fn decode_probe_resp(raw: &[u8]) -> CsiResult<ProbeResponse> {
    decode_pb::<PbProbeResponse, _>(raw)
}

pub fn encode_create_volume_req(r: &CreateVolumeRequest) -> Vec<u8> {
    PbCreateVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_create_volume_req(raw: &[u8]) -> CsiResult<CreateVolumeRequest> {
    decode_pb::<PbCreateVolumeRequest, _>(raw)
}

pub fn encode_create_volume_resp(r: &CreateVolumeResponse) -> Vec<u8> {
    PbCreateVolumeResponse::from(r).encode_to_vec()
}
pub fn decode_create_volume_resp(raw: &[u8]) -> CsiResult<CreateVolumeResponse> {
    decode_pb::<PbCreateVolumeResponse, _>(raw)
}

pub fn encode_delete_volume_req(r: &DeleteVolumeRequest) -> Vec<u8> {
    PbDeleteVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_delete_volume_req(raw: &[u8]) -> CsiResult<DeleteVolumeRequest> {
    decode_pb::<PbDeleteVolumeRequest, _>(raw)
}

pub fn encode_controller_publish_req(r: &ControllerPublishVolumeRequest) -> Vec<u8> {
    PbControllerPublishVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_controller_publish_req(raw: &[u8]) -> CsiResult<ControllerPublishVolumeRequest> {
    decode_pb::<PbControllerPublishVolumeRequest, _>(raw)
}

pub fn encode_controller_publish_resp(r: &ControllerPublishVolumeResponse) -> Vec<u8> {
    PbControllerPublishVolumeResponse::from(r).encode_to_vec()
}
pub fn decode_controller_publish_resp(raw: &[u8]) -> CsiResult<ControllerPublishVolumeResponse> {
    decode_pb::<PbControllerPublishVolumeResponse, _>(raw)
}

pub fn encode_controller_unpublish_req(r: &ControllerUnpublishVolumeRequest) -> Vec<u8> {
    PbControllerUnpublishVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_controller_unpublish_req(raw: &[u8]) -> CsiResult<ControllerUnpublishVolumeRequest> {
    decode_pb::<PbControllerUnpublishVolumeRequest, _>(raw)
}

pub fn encode_validate_volume_caps_req(r: &ValidateVolumeCapabilitiesRequest) -> Vec<u8> {
    PbValidateVolumeCapabilitiesRequest::from(r).encode_to_vec()
}
pub fn decode_validate_volume_caps_req(raw: &[u8]) -> CsiResult<ValidateVolumeCapabilitiesRequest> {
    decode_pb::<PbValidateVolumeCapabilitiesRequest, _>(raw)
}

pub fn encode_validate_volume_caps_resp(r: &ValidateVolumeCapabilitiesResponse) -> Vec<u8> {
    PbValidateVolumeCapabilitiesResponse::from(r).encode_to_vec()
}
pub fn decode_validate_volume_caps_resp(
    raw: &[u8],
) -> CsiResult<ValidateVolumeCapabilitiesResponse> {
    decode_pb::<PbValidateVolumeCapabilitiesResponse, _>(raw)
}

pub fn encode_list_volumes_req(r: &ListVolumesRequest) -> Vec<u8> {
    PbListVolumesRequest::from(r).encode_to_vec()
}
pub fn decode_list_volumes_req(raw: &[u8]) -> CsiResult<ListVolumesRequest> {
    decode_pb::<PbListVolumesRequest, _>(raw)
}

pub fn encode_list_volumes_resp(r: &ListVolumesResponse) -> Vec<u8> {
    PbListVolumesResponse::from(r).encode_to_vec()
}
pub fn decode_list_volumes_resp(raw: &[u8]) -> CsiResult<ListVolumesResponse> {
    decode_pb::<PbListVolumesResponse, _>(raw)
}

pub fn encode_controller_get_caps_resp(r: &ControllerGetCapabilitiesResponse) -> Vec<u8> {
    PbControllerGetCapabilitiesResponse::from(r).encode_to_vec()
}
pub fn decode_controller_get_caps_resp(raw: &[u8]) -> CsiResult<ControllerGetCapabilitiesResponse> {
    decode_pb::<PbControllerGetCapabilitiesResponse, _>(raw)
}

pub fn encode_create_snapshot_req(r: &CreateSnapshotRequest) -> Vec<u8> {
    PbCreateSnapshotRequest::from(r).encode_to_vec()
}
pub fn decode_create_snapshot_req(raw: &[u8]) -> CsiResult<CreateSnapshotRequest> {
    decode_pb::<PbCreateSnapshotRequest, _>(raw)
}

pub fn encode_create_snapshot_resp(r: &CreateSnapshotResponse) -> Vec<u8> {
    PbCreateSnapshotResponse::from(r).encode_to_vec()
}
pub fn decode_create_snapshot_resp(raw: &[u8]) -> CsiResult<CreateSnapshotResponse> {
    decode_pb::<PbCreateSnapshotResponse, _>(raw)
}

pub fn encode_delete_snapshot_req(r: &DeleteSnapshotRequest) -> Vec<u8> {
    PbDeleteSnapshotRequest::from(r).encode_to_vec()
}
pub fn decode_delete_snapshot_req(raw: &[u8]) -> CsiResult<DeleteSnapshotRequest> {
    decode_pb::<PbDeleteSnapshotRequest, _>(raw)
}

pub fn encode_list_snapshots_req(r: &ListSnapshotsRequest) -> Vec<u8> {
    PbListSnapshotsRequest::from(r).encode_to_vec()
}
pub fn decode_list_snapshots_req(raw: &[u8]) -> CsiResult<ListSnapshotsRequest> {
    decode_pb::<PbListSnapshotsRequest, _>(raw)
}

pub fn encode_list_snapshots_resp(r: &ListSnapshotsResponse) -> Vec<u8> {
    PbListSnapshotsResponse::from(r).encode_to_vec()
}
pub fn decode_list_snapshots_resp(raw: &[u8]) -> CsiResult<ListSnapshotsResponse> {
    decode_pb::<PbListSnapshotsResponse, _>(raw)
}

pub fn encode_node_stage_req(r: &NodeStageVolumeRequest) -> Vec<u8> {
    PbNodeStageVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_node_stage_req(raw: &[u8]) -> CsiResult<NodeStageVolumeRequest> {
    decode_pb::<PbNodeStageVolumeRequest, _>(raw)
}

pub fn encode_node_unstage_req(r: &NodeUnstageVolumeRequest) -> Vec<u8> {
    PbNodeUnstageVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_node_unstage_req(raw: &[u8]) -> CsiResult<NodeUnstageVolumeRequest> {
    decode_pb::<PbNodeUnstageVolumeRequest, _>(raw)
}

pub fn encode_node_publish_req(r: &NodePublishVolumeRequest) -> Vec<u8> {
    PbNodePublishVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_node_publish_req(raw: &[u8]) -> CsiResult<NodePublishVolumeRequest> {
    decode_pb::<PbNodePublishVolumeRequest, _>(raw)
}

pub fn encode_node_unpublish_req(r: &NodeUnpublishVolumeRequest) -> Vec<u8> {
    PbNodeUnpublishVolumeRequest::from(r).encode_to_vec()
}
pub fn decode_node_unpublish_req(raw: &[u8]) -> CsiResult<NodeUnpublishVolumeRequest> {
    decode_pb::<PbNodeUnpublishVolumeRequest, _>(raw)
}

pub fn encode_node_volume_stats_req(r: &NodeGetVolumeStatsRequest) -> Vec<u8> {
    PbNodeGetVolumeStatsRequest::from(r).encode_to_vec()
}
pub fn decode_node_volume_stats_req(raw: &[u8]) -> CsiResult<NodeGetVolumeStatsRequest> {
    decode_pb::<PbNodeGetVolumeStatsRequest, _>(raw)
}

pub fn encode_node_volume_stats_resp(r: &NodeGetVolumeStatsResponse) -> Vec<u8> {
    PbNodeGetVolumeStatsResponse::from(r).encode_to_vec()
}
pub fn decode_node_volume_stats_resp(raw: &[u8]) -> CsiResult<NodeGetVolumeStatsResponse> {
    decode_pb::<PbNodeGetVolumeStatsResponse, _>(raw)
}

pub fn encode_node_get_caps_resp(r: &NodeGetCapabilitiesResponse) -> Vec<u8> {
    PbNodeGetCapabilitiesResponse::from(r).encode_to_vec()
}
pub fn decode_node_get_caps_resp(raw: &[u8]) -> CsiResult<NodeGetCapabilitiesResponse> {
    decode_pb::<PbNodeGetCapabilitiesResponse, _>(raw)
}

pub fn encode_node_get_info_resp(r: &NodeGetInfoResponse) -> Vec<u8> {
    PbNodeGetInfoResponse::from(r).encode_to_vec()
}
pub fn decode_node_get_info_resp(raw: &[u8]) -> CsiResult<NodeGetInfoResponse> {
    decode_pb::<PbNodeGetInfoResponse, _>(raw)
}
