//! Portable state machine, wire protocol types, Varlink response mappers, and
//! OpenAPI 3.1.0 / `.varlink` IDL projection helpers for `/usr/bin/sysmon`
//! (System Monitor / Control Plane).
//!
//! Contains zero WASI or OS I/O so all state transitions, fault-isolated mappers,
//! health classification, authorization checks, and OpenAPI projections can be
//! exhaustively unit tested on native targets.

use os_varlink::{
    ALL_SYSTEMD_INTERFACES, InterfaceDef, LocalRule, VarlinkError, builtin_idl_source,
    generate_openapi_3_1, lookup_method_policy, parse_builtin_interface, parse_idl,
    socket_path_for_interface,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// OpenAPI 3.1.0 document title emitted by System Monitor.
pub const OPENAPI_TITLE: &str = "OS Varlink Control Plane";

/// OpenAPI 3.1.0 document version emitted by System Monitor.
pub const OPENAPI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Soft threshold above which `SchemaDoc` switches from pretty-printed JSON to
/// compact JSON so streamed Document payloads always remain well inside the
/// sealed iframe's 512 KiB chunk reassembly cap.
pub const MAX_OPENAPI_PRETTY_BYTES: usize = 460 * 1024;

/// Self-critical system units whose `Stop` action requires a 2-click confirmation
/// guardrail in the UI so users never terminate the desktop or Varlink daemon by accident.
pub const CRITICAL_STOP_UNITS: &[&str] = &[
    "compositor.service",
    "varlinkd.service",
    "desktop-shell.service",
    "desktop-shell-root.service",
];

/// Return `true` if stopping `unit` could interrupt the active desktop or Varlink control plane.
pub fn is_critical_stop_unit(unit: &str) -> bool {
    CRITICAL_STOP_UNITS.contains(&unit)
}

/// Validate a systemd unit name before forwarding to `io.systemd.Manager.*`.
pub fn valid_unit_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// Validate a volume/partition identifier before forwarding to `io.systemd.Repart.Inspect`.
pub fn valid_volume_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\0')
        && !name.bytes().any(|b| b.is_ascii_control())
}

/// Validate a portable `homed` username before forwarding to `io.systemd.Home.Inspect`.
pub fn valid_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !name.contains("..")
}

/// Return `true` if `iface` is one of the 8 canonical `io.systemd.*` Varlink interfaces.
pub fn valid_systemd_interface(iface: &str) -> bool {
    ALL_SYSTEMD_INTERFACES.contains(&iface)
}

/// Format a byte length cleanly for user-facing toast confirmations (e.g. `84.2 KiB`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

// ---------------------------------------------------------------------------
// Tabs, Enums & Wire Protocol Messages
// ---------------------------------------------------------------------------

/// Active tab inside the System Monitor GUI (5-tab layout).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SysmonTab {
    #[default]
    Overview,
    Services,
    Updates,
    Storage,
    Api,
}

impl SysmonTab {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "services" | "units" => Self::Services,
            "updates" | "extensions" | "ext" => Self::Updates,
            "storage" | "homes" | "volumes" | "repart" => Self::Storage,
            "api" | "varlink" | "openapi" => Self::Api,
            _ => Self::Overview,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Services => "services",
            Self::Updates => "updates",
            Self::Storage => "storage",
            Self::Api => "api",
        }
    }
}

/// Unit lifecycle action requested from the Services tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitActionKind {
    Start,
    Stop,
    Restart,
    Reload,
}

impl UnitActionKind {
    pub const fn varlink_method(self) -> &'static str {
        match self {
            Self::Start => "io.systemd.Manager.StartUnit",
            Self::Stop => "io.systemd.Manager.StopUnit",
            Self::Restart => "io.systemd.Manager.RestartUnit",
            Self::Reload => "io.systemd.Manager.ReloadUnit",
        }
    }

    pub const fn past_tense(self) -> &'static str {
        match self {
            Self::Start => "Started",
            Self::Stop => "Stopped",
            Self::Restart => "Restarted",
            Self::Reload => "Reloaded",
        }
    }
}

/// Schema serialization format for the API / Varlink viewer and clipboard export.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFormat {
    #[serde(rename = "openapi", alias = "open_api")]
    OpenApi,
    Idl,
}

impl SchemaFormat {
    pub const fn label(self) -> &'static str {
        match self {
            Self::OpenApi => "OpenAPI 3.1.0",
            Self::Idl => ".varlink IDL",
        }
    }
}

/// High-level host health severity displayed in the Overview hero banner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthLevel {
    #[default]
    Healthy,
    Degraded,
    Attention,
}

/// Non-blocking toast notification severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToastLevel {
    Info,
    Success,
    Error,
}

/// Wire message sent by the sealed System Monitor Document iframe to `/usr/bin/sysmon`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum SysmonUiMsg {
    Ready {},
    Refresh {},
    SelectTab {
        tab: String,
    },
    SoftRebootCheck {
        #[serde(default)]
        entry: Option<String>,
    },
    UnitAction {
        unit: String,
        action: UnitActionKind,
    },
    CheckUpdates {},
    InspectVolume {
        volume: String,
    },
    InspectHome {
        user: String,
    },
    LoadSchema {
        #[serde(default)]
        interface: Option<String>,
        format: SchemaFormat,
    },
    CopySchema {
        #[serde(default)]
        interface: Option<String>,
        format: SchemaFormat,
    },
    CopyText {
        text: String,
        #[serde(default)]
        label: Option<String>,
    },
}

/// Control request accepted on `/run/user/<uid>/sysmon.sock` (JSONL).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SysmonControlReq {
    Focus {
        #[serde(default)]
        tab: Option<String>,
    },
    Refresh {
        #[serde(default)]
        reset: bool,
    },
    Status {},
}

/// Control reply emitted on `/run/user/<uid>/sysmon.sock` (JSONL).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysmonControlReply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// View Models (Rust -> Iframe)
// ---------------------------------------------------------------------------

/// Fault-isolated per-subsystem error descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemError {
    pub code: String,
    pub message: String,
}

/// Summary of `io.systemd.Manager.Describe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerSummaryView {
    pub version: String,
    pub protocol_version: u64,
    pub control_socket: String,
    pub notify_socket: String,
    pub soft_reboot_count: u64,
    pub unit_count: usize,
    pub active_units: usize,
    pub failed_units: usize,
}

/// Per-entry A/B boot counter from `io.systemd.Boot.GetStatus`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootEntryView {
    pub entry_id: String,
    pub tries_left: u64,
    pub tries_done: u64,
    pub status: String,
}

/// Host boot attempt state from `io.systemd.Boot.GetStatus`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootStatusView {
    pub active_attempt_id: u64,
    pub active_entry_id: String,
    pub active_status: String,
    pub soft_reboot_count: u64,
    pub factory_reset_pending: bool,
    pub entries: Vec<BootEntryView>,
}

/// Out-of-`/var` anti-rollback security floor from `io.systemd.Boot.GetSecurityState`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityStateView {
    pub version: u64,
    pub trust_epoch: u64,
    pub min_release_seq: u64,
    pub committed_trust_sha384: String,
    pub revoked_key_ids: Vec<String>,
    pub updated_at: u64,
}

/// Honest hardware trust / TPM2 status from `io.systemd.Credentials.HasTpm2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2StatusView {
    pub has_tpm2: bool,
    pub backend: String,
    pub active_bank: Option<String>,
    pub pre_unlock_pcrs: Vec<u32>,
    pub diagnostic: Option<String>,
}

/// Stage 2 soft-reboot eligibility result from `io.systemd.Boot.SoftRebootCheck`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftRebootCheckView {
    pub eligible: bool,
    pub candidate_entry: String,
    pub kernel_digest_matches: bool,
    pub initrd_digest_matches: bool,
    pub reason: Option<String>,
}

/// Live cgroup v2 telemetry attached to a managed unit (`UnitStatus.resources`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitResourcesView {
    pub cpu_usage_usec: u64,
    pub cpu_nr_throttled: u64,
    pub cpu_throttled_usec: u64,
    pub memory_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max: Option<u64>,
    pub memory_peak: u64,
    pub pids_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,
    pub io_rbytes: u64,
    pub io_wbytes: u64,
    pub frozen: bool,
}

/// Live cgroup v2 directory snapshot projected from `/sys/fs/cgroup`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupNodeView {
    pub path: String,
    pub depth: usize,
    pub populated: bool,
    pub frozen: bool,
    pub cpu_max: String,
    pub cpu_weight: u32,
    pub cpu_usage_usec: u64,
    pub cpu_user_usec: u64,
    pub cpu_system_usec: u64,
    pub cpu_nr_periods: u64,
    pub cpu_nr_throttled: u64,
    pub cpu_throttled_usec: u64,
    pub memory_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max: Option<u64>,
    pub memory_peak: u64,
    pub memory_oom_kills: u64,
    pub pids_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,
    pub pids_events_max: u64,
    pub io_rbytes: u64,
    pub io_wbytes: u64,
    pub io_rios: u64,
    pub io_wios: u64,
    pub direct_procs: Vec<u32>,
}

/// Summary of the live `/sys/fs/cgroup` v2 hierarchy surfaced in Overview.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupsView {
    pub available: bool,
    pub total_groups: usize,
    pub frozen_groups: usize,
    pub root_memory_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_memory_max: Option<u64>,
    pub root_pids_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_pids_max: Option<u64>,
    pub root_cpu_usage_usec: u64,
    pub root_io_rbytes: u64,
    pub root_io_wbytes: u64,
    pub nodes: Vec<CgroupNodeView>,
}

/// Tab 1 (Overview) state snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewView {
    pub health: HealthLevel,
    pub health_summary: String,
    pub manager: Option<ManagerSummaryView>,
    pub manager_error: Option<SubsystemError>,
    pub boot: Option<BootStatusView>,
    pub boot_error: Option<SubsystemError>,
    pub security: Option<SecurityStateView>,
    pub security_error: Option<SubsystemError>,
    pub tpm2: Option<Tpm2StatusView>,
    pub tpm2_error: Option<SubsystemError>,
    pub last_soft_reboot_check: Option<SoftRebootCheckView>,
    #[serde(default)]
    pub cgroups: CgroupsView,
}

/// Single unit row from `io.systemd.Manager.ListUnits`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitRowView {
    pub name: String,
    pub kind: String,
    pub state: String,
    pub enabled: bool,
    pub pid: Option<u32>,
    pub attempts: u64,
    pub status_text: Option<String>,
    pub last_error: Option<String>,
    pub critical_stop: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<UnitResourcesView>,
}

/// Tab 2 (Services) state snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicesView {
    pub units: Vec<UnitRowView>,
    pub total_count: usize,
    pub active_count: usize,
    pub inactive_count: usize,
    pub failed_count: usize,
    pub error: Option<SubsystemError>,
}

/// Single sysext or confext layer entry from `io.systemd.{Sysext,Confext}.List`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionEntryView {
    pub name: String,
    pub version: Option<String>,
    pub path: String,
    pub architecture: String,
    pub scopes: Vec<String>,
    pub verified: bool,
    pub active: bool,
    pub sha384: Option<String>,
}

/// Combined status + discovered layers for `sysext` or `confext`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionStackView {
    pub merged: bool,
    pub hierarchies: Vec<String>,
    pub active_extensions: Vec<String>,
    pub pcr14_extended: bool,
    pub entries: Vec<ExtensionEntryView>,
    pub error: Option<SubsystemError>,
}

/// Updateable A/B component row from `io.systemd.SysUpdate.List`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateComponentView {
    pub name: String,
    pub installed_version: Option<String>,
    pub available_version: Option<String>,
    pub release_seq: u64,
    pub verified: bool,
    pub active: bool,
}

/// Update feed check result from `io.systemd.SysUpdate.Check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckView {
    pub source: String,
    pub update_available: bool,
    pub current_version: Option<String>,
    pub target_version: Option<String>,
    pub target_release_seq: u64,
    pub metadata_expires_at: u64,
}

/// System updater state from `io.systemd.SysUpdate.{List,Check}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysUpdateView {
    pub cache_fresh: Option<bool>,
    pub metadata_expired: bool,
    pub offline: bool,
    pub status_label: String,
    pub components: Vec<UpdateComponentView>,
    pub last_check: Option<UpdateCheckView>,
    pub error: Option<SubsystemError>,
}

/// Tab 3 (Extensions & Updates) state snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionsUpdatesView {
    pub sysext: ExtensionStackView,
    pub confext: ExtensionStackView,
    pub sysupdate: SysUpdateView,
}

/// Provisioned volume/partition row from `io.systemd.Repart.List`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeRowView {
    pub volume: String,
    pub label: Option<String>,
    pub partition_type: String,
    pub type_guid: String,
    pub partition_uuid: String,
    pub size_bytes: u64,
    pub min_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
    pub encrypt: String,
    pub factory_reset: bool,
    pub mounted: Option<bool>,
    pub read_only: Option<bool>,
    pub role: Option<String>,
}

/// Portable home summary row from `io.systemd.Home.List` (public fields only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeRowView {
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub state: String,
    pub home_directory: String,
    pub shell: String,
    pub can_inspect: bool,
}

/// Tab 4 (Storage & Homes) state snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageHomesView {
    pub volumes: Vec<VolumeRowView>,
    pub repart_error: Option<SubsystemError>,
    pub homes: Vec<HomeRowView>,
    pub home_error: Option<SubsystemError>,
}

/// Single Varlink method entry enriched with `AUTHZ_MATRIX` local/remote policy metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarlinkMethodView {
    pub interface: String,
    pub name: String,
    pub qualified: String,
    pub summary: String,
    pub mutating: bool,
    pub local_rule: String,
    pub local_rule_label: String,
    pub remote_permission: Option<String>,
    pub target_kind: Option<String>,
    pub target_param: Option<String>,
}

/// Live reachability and method catalog for one `io.systemd.*` Varlink socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarlinkInterfaceView {
    pub name: String,
    pub socket_path: String,
    pub online: bool,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub doc: Option<String>,
    pub method_count: usize,
    pub methods: Vec<VarlinkMethodView>,
    pub error: Option<String>,
}

/// Tab 5 (API / Varlink) state snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarlinkApiSummaryView {
    pub interfaces: Vec<VarlinkInterfaceView>,
    pub total_methods: usize,
}

/// Full System Monitor UI snapshot payload (boxed inside `SysmonHostMsg::Snapshot` to keep
/// the wire enum compact while serializing flat top-level fields under `"t": "snapshot"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysmonSnapshot {
    pub tab: String,
    pub caller_uid: u32,
    pub caller_user: String,
    pub is_root: bool,
    pub updated_epoch_ms: u64,
    pub varlink_online: usize,
    pub varlink_total: usize,
    pub overview: OverviewView,
    pub services: ServicesView,
    pub extensions: ExtensionsUpdatesView,
    pub storage: StorageHomesView,
    pub api: VarlinkApiSummaryView,
    pub busy_unit: Option<String>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

/// Wire message sent by `/usr/bin/sysmon` to the sealed System Monitor Document iframe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum SysmonHostMsg {
    Snapshot(Box<SysmonSnapshot>),
    SoftRebootResult {
        ok: bool,
        result: Option<SoftRebootCheckView>,
        error: Option<String>,
    },
    UpdateCheckResult {
        ok: bool,
        result: Option<UpdateCheckView>,
        error_code: Option<String>,
        error: Option<String>,
    },
    VolumeDetail {
        volume: String,
        partition: Option<Value>,
        error: Option<String>,
    },
    HomeDetail {
        user: String,
        record: Option<Value>,
        error: Option<String>,
    },
    SchemaDoc {
        interface: Option<String>,
        format: SchemaFormat,
        text: String,
        byte_len: usize,
        path_count: usize,
        schema_count: usize,
    },
    Toast {
        level: ToastLevel,
        message: String,
    },
}

// ---------------------------------------------------------------------------
// Varlink Error & Response Mappers
// ---------------------------------------------------------------------------

/// Build a concise [`SubsystemError`] from a structured [`VarlinkError`].
pub fn subsystem_error_from_varlink(err: &VarlinkError) -> SubsystemError {
    let params = &err.parameters;
    let message = params
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| params.get("reason").and_then(Value::as_str))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if err.error == "io.systemd.SysUpdate.MetadataExpired" {
                let exp = params.get("expires_at").and_then(Value::as_u64).unwrap_or(0);
                if exp > 0 {
                    format!("Update feed metadata expired at unix timestamp {exp}")
                } else {
                    "Update feed metadata has expired (freeze-attack protection)".to_owned()
                }
            } else if err.error == os_varlink::ERR_PERMISSION_DENIED {
                "Permission denied by Varlink policy".to_owned()
            } else if let Some(param) = params.get("parameter").and_then(Value::as_str) {
                format!("Invalid parameter '{param}'")
            } else if let Some(unit) = params.get("unit").and_then(Value::as_str) {
                format!("{}: {unit}", short_error_name(&err.error))
            } else if let Some(vol) = params.get("volume").and_then(Value::as_str) {
                format!("{}: {vol}", short_error_name(&err.error))
            } else if let Some(user) = params.get("user").and_then(Value::as_str) {
                format!("{}: {user}", short_error_name(&err.error))
            } else {
                err.error.clone()
            }
        });
    SubsystemError {
        code: err.error.clone(),
        message,
    }
}

/// Construct a [`SubsystemError`] for transport/socket/parse failures.
pub fn subsystem_error_from_io(
    code: impl Into<String>,
    message: impl Into<String>,
) -> SubsystemError {
    SubsystemError {
        code: code.into(),
        message: message.into(),
    }
}

fn short_error_name(qualified: &str) -> &str {
    qualified.rsplit_once('.').map_or(qualified, |(_, s)| s)
}

fn opt_str_nonempty(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn str_vec(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_owned))
        .collect()
}

/// Parse `io.systemd.Manager.Describe` reply parameters.
pub fn parse_manager_description(params: &Value) -> Result<ManagerSummaryView, SubsystemError> {
    let Some(desc) = params.get("description").and_then(Value::as_object) else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing description object in Manager.Describe reply",
        ));
    };
    let get_u64 = |k: &str| desc.get(k).and_then(Value::as_u64).unwrap_or(0);
    Ok(ManagerSummaryView {
        version: desc
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        protocol_version: get_u64("protocol_version"),
        control_socket: desc
            .get("control_socket")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        notify_socket: desc
            .get("notify_socket")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        soft_reboot_count: get_u64("soft_reboot_count"),
        unit_count: usize::try_from(get_u64("unit_count")).unwrap_or(usize::MAX),
        active_units: usize::try_from(get_u64("active_units")).unwrap_or(usize::MAX),
        failed_units: usize::try_from(get_u64("failed_units")).unwrap_or(usize::MAX),
    })
}

/// Parse a single `UnitStatus` JSON object.
pub fn parse_unit_row(val: &Value) -> Option<UnitRowView> {
    let name = val.get("name")?.as_str()?.to_owned();
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("service")
        .to_owned();
    let state = val
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("inactive")
        .to_owned();
    let enabled = val.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let pid = val
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let attempts = val.get("attempts").and_then(Value::as_u64).unwrap_or(0);
    let status_text = opt_str_nonempty(val, "status_text");
    let last_error = opt_str_nonempty(val, "last_error");
    let critical_stop = is_critical_stop_unit(&name);
    let cgroup = opt_str_nonempty(val, "cgroup");
    let resources = val.get("resources").and_then(Value::as_object).map(|r| {
        let g = |k: &str| r.get(k).and_then(Value::as_u64).unwrap_or(0);
        UnitResourcesView {
            cpu_usage_usec: g("cpu_usage_usec"),
            cpu_nr_throttled: g("cpu_nr_throttled"),
            cpu_throttled_usec: g("cpu_throttled_usec"),
            memory_current: g("memory_current"),
            memory_max: r.get("memory_max").and_then(Value::as_u64),
            memory_peak: g("memory_peak"),
            pids_current: g("pids_current"),
            pids_max: r.get("pids_max").and_then(Value::as_u64),
            io_rbytes: g("io_rbytes"),
            io_wbytes: g("io_wbytes"),
            frozen: r.get("frozen").and_then(Value::as_bool).unwrap_or(false),
        }
    });
    Some(UnitRowView {
        name,
        kind,
        state,
        enabled,
        pid,
        attempts,
        status_text,
        last_error,
        critical_stop,
        cgroup,
        resources,
    })
}

/// Parse `io.systemd.Manager.ListUnits` reply parameters (sorted deterministically by name).
pub fn parse_units_list(params: &Value) -> Result<Vec<UnitRowView>, SubsystemError> {
    let Some(arr) = params.get("units").and_then(Value::as_array) else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing units array in Manager.ListUnits reply",
        ));
    };
    let mut rows: Vec<UnitRowView> = arr.iter().filter_map(parse_unit_row).collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rows)
}

/// Parse `io.systemd.Manager.{StartUnit,StopUnit,RestartUnit,ReloadUnit,GetUnitStatus}` reply.
pub fn parse_unit_action_status(params: &Value) -> Result<UnitRowView, SubsystemError> {
    let Some(status) = params.get("status") else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing status object in Manager unit reply",
        ));
    };
    parse_unit_row(status).ok_or_else(|| {
        subsystem_error_from_io("InvalidReply", "malformed UnitStatus in Manager unit reply")
    })
}

/// Parse `io.systemd.Boot.GetStatus` reply parameters.
pub fn parse_boot_status(params: &Value) -> Result<BootStatusView, SubsystemError> {
    let Some(st) = params.get("status").and_then(Value::as_object) else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing status object in Boot.GetStatus reply",
        ));
    };
    let mut entries: Vec<BootEntryView> = st
        .get("entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let entry_id = e.get("entry_id")?.as_str()?.to_owned();
            Some(BootEntryView {
                entry_id,
                tries_left: e.get("tries_left").and_then(Value::as_u64).unwrap_or(0),
                tries_done: e.get("tries_done").and_then(Value::as_u64).unwrap_or(0),
                status: e
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unblessed")
                    .to_owned(),
            })
        })
        .collect();
    entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
    Ok(BootStatusView {
        active_attempt_id: st
            .get("active_attempt_id")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        active_entry_id: st
            .get("active_entry_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        active_status: st
            .get("active_status")
            .and_then(Value::as_str)
            .unwrap_or("unblessed")
            .to_owned(),
        soft_reboot_count: st
            .get("soft_reboot_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        factory_reset_pending: st
            .get("factory_reset_pending")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        entries,
    })
}

/// Parse `io.systemd.Boot.GetSecurityState` reply parameters.
pub fn parse_security_state(params: &Value) -> Result<SecurityStateView, SubsystemError> {
    let Some(sec) = params.get("security_state") else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing security_state object in Boot.GetSecurityState reply",
        ));
    };
    if !sec.is_object() {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "security_state in Boot.GetSecurityState reply is not an object",
        ));
    }
    Ok(SecurityStateView {
        version: sec.get("version").and_then(Value::as_u64).unwrap_or(0),
        trust_epoch: sec.get("trust_epoch").and_then(Value::as_u64).unwrap_or(0),
        min_release_seq: sec
            .get("min_release_seq")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        committed_trust_sha384: sec
            .get("committed_trust_sha384")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        revoked_key_ids: str_vec(sec, "revoked_key_ids"),
        updated_at: sec.get("updated_at").and_then(Value::as_u64).unwrap_or(0),
    })
}

/// Parse `io.systemd.Boot.SoftRebootCheck` reply parameters.
pub fn parse_soft_reboot_check(params: &Value) -> Result<SoftRebootCheckView, SubsystemError> {
    let Some(res) = params.get("result") else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing result object in Boot.SoftRebootCheck reply",
        ));
    };
    if !res.is_object() {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "result in Boot.SoftRebootCheck reply is not an object",
        ));
    }
    Ok(SoftRebootCheckView {
        eligible: res.get("eligible").and_then(Value::as_bool).unwrap_or(false),
        candidate_entry: res
            .get("candidate_entry")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        kernel_digest_matches: res
            .get("kernel_digest_matches")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        initrd_digest_matches: res
            .get("initrd_digest_matches")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        reason: opt_str_nonempty(res, "reason"),
    })
}

/// Parse `io.systemd.Credentials.HasTpm2` reply parameters.
pub fn parse_tpm2_status(params: &Value) -> Result<Tpm2StatusView, SubsystemError> {
    let Some(st) = params.get("status") else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing status object in Credentials.HasTpm2 reply",
        ));
    };
    if !st.is_object() {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "status in Credentials.HasTpm2 reply is not an object",
        ));
    }
    let pre_unlock_pcrs = st
        .get("pre_unlock_pcrs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
        .collect();
    Ok(Tpm2StatusView {
        has_tpm2: st.get("has_tpm2").and_then(Value::as_bool).unwrap_or(false),
        backend: st
            .get("backend")
            .and_then(Value::as_str)
            .unwrap_or("software-vault")
            .to_owned(),
        active_bank: opt_str_nonempty(st, "active_bank"),
        pre_unlock_pcrs,
        diagnostic: opt_str_nonempty(st, "diagnostic"),
    })
}

/// Parsed status fields from `io.systemd.{Sysext,Confext}.Status`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedExtStatus {
    pub merged: bool,
    pub hierarchies: Vec<String>,
    pub active_extensions: Vec<String>,
    pub pcr14_extended: bool,
}

/// Parse `io.systemd.{Sysext,Confext}.Status` reply parameters.
pub fn parse_ext_status(params: &Value) -> Result<ParsedExtStatus, SubsystemError> {
    let Some(st) = params.get("status") else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing status object in extension Status reply",
        ));
    };
    if !st.is_object() {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "status in extension Status reply is not an object",
        ));
    }
    Ok(ParsedExtStatus {
        merged: st.get("merged").and_then(Value::as_bool).unwrap_or(false),
        hierarchies: str_vec(st, "hierarchies"),
        active_extensions: str_vec(st, "active_extensions"),
        pcr14_extended: st
            .get("pcr14_extended")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// Parse `io.systemd.{Sysext,Confext}.List` reply parameters.
pub fn parse_ext_list(params: &Value) -> Result<Vec<ExtensionEntryView>, SubsystemError> {
    let Some(arr) = params.get("extensions").and_then(Value::as_array) else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing extensions array in extension List reply",
        ));
    };
    let mut entries: Vec<ExtensionEntryView> = arr
        .iter()
        .filter_map(|e| {
            let name = e.get("name")?.as_str()?.to_owned();
            Some(ExtensionEntryView {
                name,
                version: opt_str_nonempty(e, "version"),
                path: e
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                architecture: e
                    .get("architecture")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                scopes: str_vec(e, "scopes"),
                verified: e.get("verified").and_then(Value::as_bool).unwrap_or(false),
                active: e.get("active").and_then(Value::as_bool).unwrap_or(false),
                sha384: opt_str_nonempty(e, "sha384"),
            })
        })
        .collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Parse `io.systemd.SysUpdate.List` reply parameters.
pub fn parse_sysupdate_list(
    params: &Value,
) -> Result<(Vec<UpdateComponentView>, bool), SubsystemError> {
    let Some(arr) = params.get("components").and_then(Value::as_array) else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing components array in SysUpdate.List reply",
        ));
    };
    let cache_fresh = params
        .get("cache_fresh")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut components: Vec<UpdateComponentView> = arr
        .iter()
        .filter_map(|c| {
            let name = c.get("name")?.as_str()?.to_owned();
            Some(UpdateComponentView {
                name,
                installed_version: opt_str_nonempty(c, "installed_version"),
                available_version: opt_str_nonempty(c, "available_version"),
                release_seq: c.get("release_seq").and_then(Value::as_u64).unwrap_or(0),
                verified: c.get("verified").and_then(Value::as_bool).unwrap_or(false),
                active: c.get("active").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect();
    components.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((components, cache_fresh))
}

/// Parse `io.systemd.SysUpdate.Check` reply parameters.
pub fn parse_sysupdate_check(params: &Value) -> Result<UpdateCheckView, SubsystemError> {
    let Some(res) = params.get("result") else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing result object in SysUpdate.Check reply",
        ));
    };
    if !res.is_object() {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "result in SysUpdate.Check reply is not an object",
        ));
    }
    Ok(UpdateCheckView {
        source: res
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("official")
            .to_owned(),
        update_available: res
            .get("update_available")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        current_version: opt_str_nonempty(res, "current_version"),
        target_version: opt_str_nonempty(res, "target_version"),
        target_release_seq: res
            .get("target_release_seq")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        metadata_expires_at: res
            .get("metadata_expires_at")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    })
}

/// Classify a `SysUpdate` error into clean `(metadata_expired, offline, status_label)`.
pub fn classify_sysupdate_error(err: &SubsystemError) -> (bool, bool, String) {
    let lower_msg = err.message.to_ascii_lowercase();
    if err.code == "io.systemd.SysUpdate.MetadataExpired"
        || lower_msg.contains("expired")
        || lower_msg.contains("stale")
        || lower_msg.contains("freeze")
    {
        (true, false, "Metadata expired".to_owned())
    } else if lower_msg.contains("no cached")
        || lower_msg.contains("not found")
        || lower_msg.contains("offline")
        || lower_msg.contains("no such file")
        || lower_msg.contains("enoent")
        || lower_msg.contains("unreachable")
        || lower_msg.contains("feed")
        || err.code == "io.systemd.SysUpdate.Error"
    {
        (false, true, "Offline · No cached feed".to_owned())
    } else {
        (false, true, "Unavailable".to_owned())
    }
}

/// Parse `io.systemd.Repart.List` reply parameters.
pub fn parse_repart_list(params: &Value) -> Result<Vec<VolumeRowView>, SubsystemError> {
    let Some(arr) = params.get("volumes").and_then(Value::as_array) else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing volumes array in Repart.List reply",
        ));
    };
    let mut rows: Vec<VolumeRowView> = arr
        .iter()
        .filter_map(|v| {
            let volume = v.get("volume")?.as_str()?.to_owned();
            let meta = v.get("metadata").and_then(Value::as_object);
            Some(VolumeRowView {
                volume,
                label: opt_str_nonempty(v, "label"),
                partition_type: v
                    .get("partition_type")
                    .and_then(Value::as_str)
                    .unwrap_or("linux_generic")
                    .to_owned(),
                type_guid: v
                    .get("type_guid")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                partition_uuid: v
                    .get("partition_uuid")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                size_bytes: v.get("size_bytes").and_then(Value::as_u64).unwrap_or(0),
                min_bytes: v.get("min_bytes").and_then(Value::as_u64),
                max_bytes: v.get("max_bytes").and_then(Value::as_u64),
                encrypt: v
                    .get("encrypt")
                    .and_then(Value::as_str)
                    .unwrap_or("off")
                    .to_owned(),
                factory_reset: v
                    .get("factory_reset")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                mounted: meta.and_then(|m| m.get("mounted").and_then(Value::as_bool)),
                read_only: meta.and_then(|m| m.get("read_only").and_then(Value::as_bool)),
                role: meta.and_then(|m| {
                    m.get("role")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                }),
            })
        })
        .collect();
    rows.sort_by(|a, b| a.volume.cmp(&b.volume));
    Ok(rows)
}

/// Parse `io.systemd.Repart.Inspect` reply parameters.
pub fn parse_repart_inspect(params: &Value) -> Result<Value, SubsystemError> {
    match params.get("partition") {
        Some(val) if val.is_object() => Ok(val.clone()),
        _ => Err(subsystem_error_from_io(
            "InvalidReply",
            "missing partition object in Repart.Inspect reply",
        )),
    }
}

/// Parse `io.systemd.Home.List` reply parameters, computing `can_inspect` for `caller_uid`.
pub fn parse_home_list(params: &Value, caller_uid: u32) -> Result<Vec<HomeRowView>, SubsystemError> {
    let Some(arr) = params.get("homes").and_then(Value::as_array) else {
        return Err(subsystem_error_from_io(
            "InvalidReply",
            "missing homes array in Home.List reply",
        ));
    };
    let mut rows: Vec<HomeRowView> = arr
        .iter()
        .filter_map(|h| {
            let user = h.get("user")?.as_str()?.to_owned();
            let uid = h
                .get("uid")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(u32::MAX);
            let gid = h
                .get("gid")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(uid);
            Some(HomeRowView {
                user,
                uid,
                gid,
                state: h
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("inactive")
                    .to_owned(),
                home_directory: h
                    .get("home_directory")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                shell: h
                    .get("shell")
                    .and_then(Value::as_str)
                    .unwrap_or("/bin/sh")
                    .to_owned(),
                can_inspect: caller_uid == 0 || (caller_uid != u32::MAX && uid == caller_uid),
            })
        })
        .collect();
    rows.sort_by(|a, b| a.user.cmp(&b.user));
    Ok(rows)
}

/// Parse `io.systemd.Home.Inspect` reply parameters (public signed `HomeRecord` only).
pub fn parse_home_inspect(params: &Value) -> Result<Value, SubsystemError> {
    match params.get("record") {
        Some(val) if val.is_object() => Ok(val.clone()),
        _ => Err(subsystem_error_from_io(
            "InvalidReply",
            "missing record object in Home.Inspect reply",
        )),
    }
}

/// Parsed fields from `org.varlink.service.GetInfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedVarlinkInfo {
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub interfaces: Vec<String>,
}

/// Parse `org.varlink.service.GetInfo` reply parameters.
pub fn parse_varlink_get_info(params: &Value) -> ParsedVarlinkInfo {
    ParsedVarlinkInfo {
        vendor: opt_str_nonempty(params, "vendor"),
        product: opt_str_nonempty(params, "product"),
        version: opt_str_nonempty(params, "version"),
        interfaces: str_vec(params, "interfaces"),
    }
}

/// Parse `org.varlink.service.GetInterfaceDescription` reply parameters.
pub fn parse_varlink_interface_description(params: &Value) -> Option<String> {
    opt_str_nonempty(params, "description")
}

// ---------------------------------------------------------------------------
// Refresh Batch, API Projection & State Machine
// ---------------------------------------------------------------------------

/// Live probe outcome for one of the 8 `/run/systemd/io.systemd.*` sockets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveInterfaceProbe {
    pub name: String,
    pub online: bool,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub idl_source: Option<String>,
    pub error: Option<String>,
}

/// Combined fault-isolated results of one full subsystem refresh cycle.
#[derive(Clone, Debug)]
pub struct RefreshBatch {
    pub updated_epoch_ms: u64,
    pub manager: Result<ManagerSummaryView, SubsystemError>,
    pub units: Result<Vec<UnitRowView>, SubsystemError>,
    pub boot: Result<BootStatusView, SubsystemError>,
    pub security: Result<SecurityStateView, SubsystemError>,
    pub tpm2: Result<Tpm2StatusView, SubsystemError>,
    pub sysext_status: Result<ParsedExtStatus, SubsystemError>,
    pub sysext_list: Result<Vec<ExtensionEntryView>, SubsystemError>,
    pub confext_status: Result<ParsedExtStatus, SubsystemError>,
    pub confext_list: Result<Vec<ExtensionEntryView>, SubsystemError>,
    pub sysupdate_list: Result<(Vec<UpdateComponentView>, bool), SubsystemError>,
    pub repart_list: Result<Vec<VolumeRowView>, SubsystemError>,
    pub home_list: Result<Vec<HomeRowView>, SubsystemError>,
    pub interface_probes: Vec<LiveInterfaceProbe>,
    pub cgroups: CgroupsView,
}

const MAX_CGROUP_SCAN_DEPTH: usize = 6;
const MAX_CGROUP_SCAN_NODES: usize = 128;

fn parse_cg_kv_u64(text: &str, key: &str) -> u64 {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some(key)
            && let Some(raw) = it.next()
            && let Ok(val) = raw.parse::<u64>()
        {
            return val;
        }
    }
    0
}

fn parse_cg_opt_limit(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "max" {
        None
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Parse one cgroup v2 directory on disk into a [`CgroupNodeView`].
pub fn parse_cgroup_dir(dir: &std::path::Path, rel_path: &str, depth: usize) -> CgroupNodeView {
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
    let cpu_stat = read("cpu.stat");
    let mem_events = read("memory.events");
    let pids_events = read("pids.events");
    let cg_events = read("cgroup.events");
    let io_stat = read("io.stat");
    let mut io_rbytes = 0u64;
    let mut io_wbytes = 0u64;
    let mut io_rios = 0u64;
    let mut io_wios = 0u64;
    for line in io_stat.lines() {
        for tok in line.split_whitespace().skip(1) {
            if let Some(v) = tok.strip_prefix("rbytes=") {
                io_rbytes = io_rbytes.saturating_add(v.parse::<u64>().unwrap_or(0));
            } else if let Some(v) = tok.strip_prefix("wbytes=") {
                io_wbytes = io_wbytes.saturating_add(v.parse::<u64>().unwrap_or(0));
            } else if let Some(v) = tok.strip_prefix("rios=") {
                io_rios = io_rios.saturating_add(v.parse::<u64>().unwrap_or(0));
            } else if let Some(v) = tok.strip_prefix("wios=") {
                io_wios = io_wios.saturating_add(v.parse::<u64>().unwrap_or(0));
            }
        }
    }
    let direct_procs: Vec<u32> = read("cgroup.procs")
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect();
    let cpu_max = {
        let s = read("cpu.max").trim().to_owned();
        if s.is_empty() {
            "max 100000".to_owned()
        } else {
            s
        }
    };
    let cpu_weight = read("cpu.weight")
        .trim()
        .parse::<u32>()
        .unwrap_or(100);
    CgroupNodeView {
        path: rel_path.to_owned(),
        depth,
        populated: parse_cg_kv_u64(&cg_events, "populated") != 0 || !direct_procs.is_empty(),
        frozen: parse_cg_kv_u64(&cg_events, "frozen") != 0,
        cpu_max,
        cpu_weight,
        cpu_usage_usec: parse_cg_kv_u64(&cpu_stat, "usage_usec"),
        cpu_user_usec: parse_cg_kv_u64(&cpu_stat, "user_usec"),
        cpu_system_usec: parse_cg_kv_u64(&cpu_stat, "system_usec"),
        cpu_nr_periods: parse_cg_kv_u64(&cpu_stat, "nr_periods"),
        cpu_nr_throttled: parse_cg_kv_u64(&cpu_stat, "nr_throttled"),
        cpu_throttled_usec: parse_cg_kv_u64(&cpu_stat, "throttled_usec"),
        memory_current: read("memory.current").trim().parse::<u64>().unwrap_or(0),
        memory_max: parse_cg_opt_limit(&read("memory.max")),
        memory_peak: read("memory.peak").trim().parse::<u64>().unwrap_or(0),
        memory_oom_kills: parse_cg_kv_u64(&mem_events, "oom_kill"),
        pids_current: read("pids.current").trim().parse::<u64>().unwrap_or(0),
        pids_max: parse_cg_opt_limit(&read("pids.max")),
        pids_events_max: parse_cg_kv_u64(&pids_events, "max"),
        io_rbytes,
        io_wbytes,
        io_rios,
        io_wios,
        direct_procs,
    }
}

/// Recursively scan a cgroup v2 hierarchy root (`/sys/fs/cgroup`) with bounded depth and count,
/// returning a deterministic sorted [`CgroupsView`] projection.
pub fn scan_cgroup_hierarchy(root: &std::path::Path) -> CgroupsView {
    if !root.is_dir() {
        return CgroupsView::default();
    }
    let mut nodes = Vec::new();
    fn visit(
        dir: &std::path::Path,
        rel_path: &str,
        depth: usize,
        out: &mut Vec<CgroupNodeView>,
    ) {
        if out.len() >= MAX_CGROUP_SCAN_NODES {
            return;
        }
        out.push(parse_cgroup_dir(dir, rel_path, depth));
        if depth >= MAX_CGROUP_SCAN_DEPTH {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut child_dirs: Vec<(String, std::path::PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if !ft.is_dir() {
                    return None;
                }
                let name = e.file_name().to_str()?.to_owned();
                if name.starts_with('.') {
                    return None;
                }
                Some((name, e.path()))
            })
            .collect();
        child_dirs.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in child_dirs {
            if out.len() >= MAX_CGROUP_SCAN_NODES {
                break;
            }
            let child_rel = if rel_path == "/" {
                format!("/{name}")
            } else {
                format!("{rel_path}/{name}")
            };
            visit(&path, &child_rel, depth + 1, out);
        }
    }
    visit(root, "/", 0, &mut nodes);
    let frozen_groups = nodes.iter().filter(|n| n.frozen).count();
    let (
        root_memory_current,
        root_memory_max,
        root_pids_current,
        root_pids_max,
        root_cpu_usage_usec,
        root_io_rbytes,
        root_io_wbytes,
    ) = nodes.first().map_or((0, None, 0, None, 0, 0, 0), |r| {
        (
            r.memory_current,
            r.memory_max,
            r.pids_current,
            r.pids_max,
            r.cpu_usage_usec,
            r.io_rbytes,
            r.io_wbytes,
        )
    });
    CgroupsView {
        available: true,
        total_groups: nodes.len(),
        frozen_groups,
        root_memory_current,
        root_memory_max,
        root_pids_current,
        root_pids_max,
        root_cpu_usage_usec,
        root_io_rbytes,
        root_io_wbytes,
        nodes,
    }
}

/// Rendered OpenAPI 3.1.0 or `.varlink` IDL document plus summary counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedSchema {
    pub interface: Option<String>,
    pub format: SchemaFormat,
    pub text: String,
    pub byte_len: usize,
    pub path_count: usize,
    pub schema_count: usize,
}

fn summarize_doc(doc: Option<&str>) -> String {
    doc.and_then(|d| d.lines().next())
        .map(str::trim)
        .unwrap_or("")
        .to_owned()
}

fn build_methods_for_interface(def: &InterfaceDef) -> Vec<VarlinkMethodView> {
    let mut methods: Vec<VarlinkMethodView> = def
        .methods
        .iter()
        .map(|m| {
            let qualified = format!("{}.{}", def.name, m.name);
            let policy = lookup_method_policy(&qualified);
            let (mutating, local_rule, local_rule_label, remote_permission, target_kind, target_param) =
                match policy {
                    Some(p) => {
                        let (rule, label) = match p.local {
                            LocalRule::AnyUid => ("any_uid", "Any UID"),
                            LocalRule::RootOnly => ("root_only", "Root only"),
                            LocalRule::RootOrTargetUser { .. } => {
                                ("root_or_target_user", "Root or self")
                            }
                        };
                        (
                            p.mutating,
                            rule.to_owned(),
                            label.to_owned(),
                            Some(p.remote.permission.to_owned()),
                            Some(p.remote.target_kind.as_str().to_owned()),
                            p.remote.target_param.map(str::to_owned),
                        )
                    }
                    None => (
                        false,
                        "denied".to_owned(),
                        "Denied".to_owned(),
                        None,
                        None,
                        None,
                    ),
                };
            VarlinkMethodView {
                interface: def.name.clone(),
                name: m.name.clone(),
                qualified,
                summary: summarize_doc(m.doc.as_deref()),
                mutating,
                local_rule,
                local_rule_label,
                remote_permission,
                target_kind,
                target_param,
            }
        })
        .collect();
    methods.sort_by(|a, b| a.name.cmp(&b.name));
    methods
}

fn build_interface_view(probe: &LiveInterfaceProbe) -> (VarlinkInterfaceView, Option<String>) {
    let parsed_live = probe
        .idl_source
        .as_deref()
        .and_then(|src| parse_idl(src).ok().map(|def| (def, src.to_owned())));
    let (def_opt, cached_live_idl) = match parsed_live {
        Some((def, src)) => (Some(def), Some(src)),
        None => (parse_builtin_interface(&probe.name), None),
    };
    let (doc, methods) = match def_opt {
        Some(ref def) => (def.doc.clone(), build_methods_for_interface(def)),
        None => (None, Vec::new()),
    };
    let view = VarlinkInterfaceView {
        name: probe.name.clone(),
        socket_path: socket_path_for_interface(&probe.name),
        online: probe.online,
        vendor: probe.vendor.clone(),
        product: probe.product.clone(),
        version: probe.version.clone(),
        doc,
        method_count: methods.len(),
        methods,
        error: probe.error.clone(),
    };
    (view, cached_live_idl)
}

fn build_ext_stack(
    status: Result<ParsedExtStatus, SubsystemError>,
    list: Result<Vec<ExtensionEntryView>, SubsystemError>,
) -> ExtensionStackView {
    match (status, list) {
        (Ok(st), Ok(entries)) => ExtensionStackView {
            merged: st.merged,
            hierarchies: st.hierarchies,
            active_extensions: st.active_extensions,
            pcr14_extended: st.pcr14_extended,
            entries,
            error: None,
        },
        (Ok(st), Err(err)) => ExtensionStackView {
            merged: st.merged,
            hierarchies: st.hierarchies,
            active_extensions: st.active_extensions,
            pcr14_extended: st.pcr14_extended,
            entries: Vec::new(),
            error: Some(err),
        },
        (Err(err), Ok(entries)) => ExtensionStackView {
            merged: entries.iter().any(|e| e.active),
            hierarchies: Vec::new(),
            active_extensions: entries
                .iter()
                .filter(|e| e.active)
                .map(|e| e.name.clone())
                .collect(),
            pcr14_extended: false,
            entries,
            error: Some(err),
        },
        (Err(err), Err(_)) => ExtensionStackView {
            error: Some(err),
            ..ExtensionStackView::default()
        },
    }
}

fn is_active_unit_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("active") || state.eq_ignore_ascii_case("running")
}

fn is_failed_unit_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("failed")
}

fn build_services_view(units: Result<Vec<UnitRowView>, SubsystemError>) -> ServicesView {
    match units {
        Ok(rows) => {
            let mut view = ServicesView {
                units: rows,
                total_count: 0,
                active_count: 0,
                inactive_count: 0,
                failed_count: 0,
                error: None,
            };
            recompute_service_counts(&mut view);
            view
        }
        Err(err) => ServicesView {
            error: Some(err),
            ..ServicesView::default()
        },
    }
}

fn recompute_service_counts(view: &mut ServicesView) {
    view.total_count = view.units.len();
    view.active_count = view
        .units
        .iter()
        .filter(|u| is_active_unit_state(&u.state))
        .count();
    view.failed_count = view
        .units
        .iter()
        .filter(|u| is_failed_unit_state(&u.state))
        .count();
    view.inactive_count = view
        .total_count
        .saturating_sub(view.active_count + view.failed_count);
}

/// Compute high-level health pill (`Healthy` / `Degraded` / `Attention`) and human summary.
pub fn compute_overview_health(
    varlink_online: usize,
    varlink_total: usize,
    overview: &OverviewView,
    services: &ServicesView,
) -> (HealthLevel, String) {
    let failed_units = overview
        .manager
        .as_ref()
        .map(|m| m.failed_units)
        .unwrap_or(services.failed_count)
        .max(services.failed_count);

    if varlink_online == 0 {
        return (
            HealthLevel::Attention,
            "Varlink control plane unreachable".to_owned(),
        );
    }
    if failed_units > 0 {
        let noun = if failed_units == 1 {
            "service"
        } else {
            "services"
        };
        return (
            HealthLevel::Attention,
            format!("{failed_units} failed {noun} require attention"),
        );
    }
    if let Some(ref boot) = overview.boot
        && boot.active_status.eq_ignore_ascii_case("bad")
    {
        return (
            HealthLevel::Attention,
            "Active boot attempt is marked bad".to_owned(),
        );
    }

    if let Some(ref boot) = overview.boot {
        if boot.active_status.eq_ignore_ascii_case("indeterminate") {
            return (
                HealthLevel::Degraded,
                "Active boot attempt status is indeterminate".to_owned(),
            );
        }
        if boot.active_status.eq_ignore_ascii_case("unblessed") {
            let low_tries = boot
                .entries
                .iter()
                .find(|e| e.entry_id == boot.active_entry_id)
                .is_some_and(|e| e.tries_left <= 1);
            if low_tries {
                return (
                    HealthLevel::Degraded,
                    "Boot attempt unblessed with low tries remaining".to_owned(),
                );
            }
        }
    }

    if varlink_online < varlink_total {
        return (
            HealthLevel::Degraded,
            format!("{varlink_online}/{varlink_total} Varlink interfaces online"),
        );
    }
    if overview.manager_error.is_some()
        || overview.boot_error.is_some()
        || overview.security_error.is_some()
        || overview.tpm2_error.is_some()
    {
        return (
            HealthLevel::Degraded,
            "Some system telemetry queries reported errors".to_owned(),
        );
    }

    (HealthLevel::Healthy, "All systems nominal".to_owned())
}

/// Pure portable state machine backing `/usr/bin/sysmon`.
#[derive(Clone, Debug)]
pub struct SysmonCore {
    pub tab: SysmonTab,
    pub caller_uid: u32,
    pub caller_user: String,
    pub updated_epoch_ms: u64,
    pub varlink_online: usize,
    pub varlink_total: usize,
    pub overview: OverviewView,
    pub services: ServicesView,
    pub extensions: ExtensionsUpdatesView,
    pub storage: StorageHomesView,
    pub api: VarlinkApiSummaryView,
    pub live_idls: BTreeMap<String, String>,
    pub busy_unit: Option<String>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

impl SysmonCore {
    pub fn new(caller_uid: u32, caller_user: String, initial_tab: SysmonTab) -> Self {
        let default_interfaces: Vec<VarlinkInterfaceView> = ALL_SYSTEMD_INTERFACES
            .iter()
            .map(|&name| {
                let probe = LiveInterfaceProbe {
                    name: name.to_owned(),
                    online: false,
                    vendor: None,
                    product: None,
                    version: None,
                    idl_source: None,
                    error: Some("Connecting…".to_owned()),
                };
                build_interface_view(&probe).0
            })
            .collect();
        let total_methods = default_interfaces.iter().map(|i| i.method_count).sum();
        Self {
            tab: initial_tab,
            caller_uid,
            caller_user,
            updated_epoch_ms: 0,
            varlink_online: 0,
            varlink_total: ALL_SYSTEMD_INTERFACES.len(),
            overview: OverviewView {
                health: HealthLevel::Degraded,
                health_summary: "Connecting to Varlink control plane…".to_owned(),
                ..OverviewView::default()
            },
            services: ServicesView::default(),
            extensions: ExtensionsUpdatesView {
                sysupdate: SysUpdateView {
                    status_label: "Checking…".to_owned(),
                    ..SysUpdateView::default()
                },
                ..ExtensionsUpdatesView::default()
            },
            storage: StorageHomesView::default(),
            api: VarlinkApiSummaryView {
                interfaces: default_interfaces,
                total_methods,
            },
            live_idls: BTreeMap::new(),
            busy_unit: None,
            notice: None,
            error: None,
        }
    }

    pub fn is_root(&self) -> bool {
        self.caller_uid == 0
    }

    pub fn can_manage_units(&self) -> bool {
        self.caller_uid == 0
    }

    /// Return `true` if `caller_uid` is authorized to call `io.systemd.Home.Inspect` on `user`
    /// (`LocalRule::RootOrTargetUser { user_param: "user" }`).
    pub fn can_inspect_home(&self, user: &str) -> bool {
        if self.caller_uid == 0 {
            return true;
        }
        if self.caller_uid == u32::MAX {
            return false;
        }
        self.storage
            .homes
            .iter()
            .any(|h| h.user == user && h.uid == self.caller_uid)
    }

    pub fn select_tab_raw(&mut self, raw: &str) -> SysmonTab {
        self.tab = SysmonTab::parse(raw);
        self.tab
    }

    /// Apply a complete fault-isolated refresh batch to all 5 tabs.
    pub fn apply_refresh(&mut self, batch: RefreshBatch) {
        self.updated_epoch_ms = batch.updated_epoch_ms;
        self.error = None;

        // 1. Services
        self.services = build_services_view(batch.units);

        // 2. Overview (preserving last_soft_reboot_check across refreshes)
        let prev_soft_reboot = self.overview.last_soft_reboot_check.take();
        let (mut manager, manager_error) = match batch.manager {
            Ok(m) => (Some(m), None),
            Err(e) => (None, Some(e)),
        };
        if let Some(ref mut m) = manager
            && self.services.error.is_none()
            && m.unit_count == 0
            && self.services.total_count > 0
        {
            m.unit_count = self.services.total_count;
            m.active_units = self.services.active_count;
            m.failed_units = self.services.failed_count;
        }
        let (boot, boot_error) = match batch.boot {
            Ok(b) => (Some(b), None),
            Err(e) => (None, Some(e)),
        };
        let (security, security_error) = match batch.security {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e)),
        };
        let (tpm2, tpm2_error) = match batch.tpm2 {
            Ok(t) => (Some(t), None),
            Err(e) => (None, Some(e)),
        };

        // 3. Extensions & Updates (preserving last_check across refreshes)
        let prev_update_check = self.extensions.sysupdate.last_check.take();
        let sysext = build_ext_stack(batch.sysext_status, batch.sysext_list);
        let confext = build_ext_stack(batch.confext_status, batch.confext_list);
        let sysupdate = match batch.sysupdate_list {
            Ok((components, cache_fresh)) => SysUpdateView {
                cache_fresh: Some(cache_fresh),
                metadata_expired: !cache_fresh,
                offline: false,
                status_label: if cache_fresh {
                    "Feed fresh".to_owned()
                } else {
                    "Metadata expired".to_owned()
                },
                components,
                last_check: prev_update_check,
                error: None,
            },
            Err(err) => {
                let (metadata_expired, offline, status_label) = classify_sysupdate_error(&err);
                SysUpdateView {
                    cache_fresh: if metadata_expired { Some(false) } else { None },
                    metadata_expired,
                    offline,
                    status_label,
                    components: Vec::new(),
                    last_check: prev_update_check,
                    error: Some(err),
                }
            }
        };
        self.extensions = ExtensionsUpdatesView {
            sysext,
            confext,
            sysupdate,
        };

        // 4. Storage & Homes
        let (volumes, repart_error) = match batch.repart_list {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let (homes, home_error) = match batch.home_list {
            Ok(h) => (h, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        self.storage = StorageHomesView {
            volumes,
            repart_error,
            homes,
            home_error,
        };

        // 5. API / Varlink sockets
        self.live_idls.clear();
        let mut iface_views = Vec::with_capacity(batch.interface_probes.len());
        let mut online_count = 0usize;
        for probe in &batch.interface_probes {
            if probe.online {
                online_count += 1;
            }
            let (view, live_idl) = build_interface_view(probe);
            if let Some(idl) = live_idl {
                self.live_idls.insert(probe.name.clone(), idl);
            }
            iface_views.push(view);
        }
        let total_methods = iface_views.iter().map(|i| i.method_count).sum();
        self.varlink_total = if iface_views.is_empty() {
            ALL_SYSTEMD_INTERFACES.len()
        } else {
            iface_views.len()
        };
        self.varlink_online = online_count;
        self.api = VarlinkApiSummaryView {
            interfaces: iface_views,
            total_methods,
        };

        // Finalize Overview health
        let mut overview = OverviewView {
            health: HealthLevel::Healthy,
            health_summary: String::new(),
            manager,
            manager_error,
            boot,
            boot_error,
            security,
            security_error,
            tpm2,
            tpm2_error,
            last_soft_reboot_check: prev_soft_reboot,
            cgroups: batch.cgroups,
        };
        let (health, summary) =
            compute_overview_health(self.varlink_online, self.varlink_total, &overview, &self.services);
        overview.health = health;
        overview.health_summary = summary;
        self.overview = overview;
    }

    /// Update a single unit row in-place after `StartUnit`/`StopUnit`/`RestartUnit`/`ReloadUnit`.
    pub fn apply_unit_update(&mut self, updated: UnitRowView) {
        if let Some(slot) = self.services.units.iter_mut().find(|u| u.name == updated.name) {
            *slot = updated;
        } else {
            self.services.units.push(updated);
            self.services.units.sort_by(|a, b| a.name.cmp(&b.name));
        }
        self.services.error = None;
        recompute_service_counts(&mut self.services);
        if let Some(ref mut mgr) = self.overview.manager {
            mgr.unit_count = self.services.total_count;
            mgr.active_units = self.services.active_count;
            mgr.failed_units = self.services.failed_count;
        }
        let (health, summary) = compute_overview_health(
            self.varlink_online,
            self.varlink_total,
            &self.overview,
            &self.services,
        );
        self.overview.health = health;
        self.overview.health_summary = summary;
    }

    /// Record the result of `io.systemd.Boot.SoftRebootCheck` and produce the wire message.
    pub fn apply_soft_reboot_check(
        &mut self,
        res: Result<SoftRebootCheckView, SubsystemError>,
    ) -> SysmonHostMsg {
        match res {
            Ok(view) => {
                self.overview.last_soft_reboot_check = Some(view.clone());
                SysmonHostMsg::SoftRebootResult {
                    ok: true,
                    result: Some(view),
                    error: None,
                }
            }
            Err(err) => SysmonHostMsg::SoftRebootResult {
                ok: false,
                result: None,
                error: Some(err.message),
            },
        }
    }

    /// Record the result of `io.systemd.SysUpdate.Check` and produce the wire message.
    pub fn apply_update_check(
        &mut self,
        res: Result<UpdateCheckView, SubsystemError>,
    ) -> SysmonHostMsg {
        match res {
            Ok(view) => {
                self.extensions.sysupdate.last_check = Some(view.clone());
                self.extensions.sysupdate.cache_fresh = Some(true);
                self.extensions.sysupdate.metadata_expired = false;
                self.extensions.sysupdate.offline = false;
                self.extensions.sysupdate.status_label = "Feed fresh".to_owned();
                self.extensions.sysupdate.error = None;
                SysmonHostMsg::UpdateCheckResult {
                    ok: true,
                    result: Some(view),
                    error_code: None,
                    error: None,
                }
            }
            Err(err) => {
                let (metadata_expired, offline, status_label) = classify_sysupdate_error(&err);
                self.extensions.sysupdate.metadata_expired = metadata_expired;
                self.extensions.sysupdate.offline = offline;
                self.extensions.sysupdate.status_label = status_label;
                if metadata_expired {
                    self.extensions.sysupdate.cache_fresh = Some(false);
                }
                self.extensions.sysupdate.error = Some(err.clone());
                SysmonHostMsg::UpdateCheckResult {
                    ok: false,
                    result: None,
                    error_code: Some(err.code),
                    error: Some(err.message),
                }
            }
        }
    }

    /// Render deterministic OpenAPI 3.1.0 JSON or raw `.varlink` IDL text for either a single
    /// selected `io.systemd.*` interface or all 8 interfaces combined.
    ///
    /// Prefers live IDL text fetched from `org.varlink.service.GetInterfaceDescription` and
    /// falls back cleanly to the embedded canonical IDLs in `os-varlink` when a socket is offline.
    pub fn render_schema(
        &self,
        interface: Option<&str>,
        format: SchemaFormat,
    ) -> Result<RenderedSchema, String> {
        let selected_names: Vec<&str> = match interface {
            Some(name) => {
                if !valid_systemd_interface(name) {
                    return Err(format!("Unknown Varlink interface '{name}'"));
                }
                vec![name]
            }
            None => ALL_SYSTEMD_INTERFACES.to_vec(),
        };

        let mut defs: Vec<InterfaceDef> = Vec::with_capacity(selected_names.len());
        let mut idl_blocks: Vec<String> = Vec::with_capacity(selected_names.len());

        for &name in &selected_names {
            if let Some(live_src) = self.live_idls.get(name)
                && let Ok(def) = parse_idl(live_src)
            {
                defs.push(def);
                idl_blocks.push(live_src.trim().to_owned());
                continue;
            }
            let builtin_src = builtin_idl_source(name)
                .ok_or_else(|| format!("Embedded IDL missing for '{name}'"))?;
            let def = parse_builtin_interface(name)
                .ok_or_else(|| format!("Failed to parse embedded IDL for '{name}'"))?;
            defs.push(def);
            idl_blocks.push(builtin_src.trim().to_owned());
        }

        match format {
            SchemaFormat::OpenApi => {
                let refs: Vec<&InterfaceDef> = defs.iter().collect();
                let doc = generate_openapi_3_1(&refs, OPENAPI_TITLE, OPENAPI_VERSION);
                let path_count = doc.get("paths").and_then(Value::as_object).map_or(0, Map::len);
                let schema_count = doc
                    .get("components")
                    .and_then(|c| c.get("schemas"))
                    .and_then(Value::as_object)
                    .map_or(0, Map::len);
                let mut text = serde_json::to_string_pretty(&doc)
                    .map_err(|e| format!("Failed to serialize OpenAPI JSON: {e}"))?;
                if text.len() > MAX_OPENAPI_PRETTY_BYTES {
                    text = serde_json::to_string(&doc)
                        .map_err(|e| format!("Failed to serialize compact OpenAPI JSON: {e}"))?;
                }
                let byte_len = text.len();
                Ok(RenderedSchema {
                    interface: interface.map(str::to_owned),
                    format,
                    text,
                    byte_len,
                    path_count,
                    schema_count,
                })
            }
            SchemaFormat::Idl => {
                let path_count = defs.iter().map(|d| d.methods.len()).sum();
                let schema_count = defs.iter().map(|d| d.types.len()).sum();
                let text = idl_blocks.join(
                    "\n\n# -----------------------------------------------------------------------------\n\n",
                );
                let byte_len = text.len();
                Ok(RenderedSchema {
                    interface: interface.map(str::to_owned),
                    format,
                    text,
                    byte_len,
                    path_count,
                    schema_count,
                })
            }
        }
    }

    /// Build a complete [`SysmonHostMsg::Snapshot`] message for the sealed iframe.
    pub fn snapshot(&self) -> SysmonHostMsg {
        SysmonHostMsg::Snapshot(Box::new(SysmonSnapshot {
            tab: self.tab.as_str().to_owned(),
            caller_uid: self.caller_uid,
            caller_user: self.caller_user.clone(),
            is_root: self.is_root(),
            updated_epoch_ms: self.updated_epoch_ms,
            varlink_online: self.varlink_online,
            varlink_total: self.varlink_total,
            overview: self.overview.clone(),
            services: self.services.clone(),
            extensions: self.extensions.clone(),
            storage: self.storage.clone(),
            api: self.api.clone(),
            busy_unit: self.busy_unit.clone(),
            notice: self.notice.clone(),
            error: self.error.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_probes(online_count: usize) -> Vec<LiveInterfaceProbe> {
        ALL_SYSTEMD_INTERFACES
            .iter()
            .enumerate()
            .map(|(idx, &name)| {
                let online = idx < online_count;
                LiveInterfaceProbe {
                    name: name.to_owned(),
                    online,
                    vendor: online.then(|| "os".to_owned()),
                    product: online.then(|| "os-varlinkd".to_owned()),
                    version: online.then(|| "0.1.0".to_owned()),
                    idl_source: online
                        .then(|| builtin_idl_source(name).unwrap().to_owned()),
                    error: (!online).then(|| "ENOENT".to_owned()),
                }
            })
            .collect()
    }

    fn healthy_batch() -> RefreshBatch {
        RefreshBatch {
            updated_epoch_ms: 1_700_000_000_000,
            manager: parse_manager_description(&json!({
                "description": {
                    "version": "0.1.0",
                    "protocol_version": 1,
                    "control_socket": "/run/service-ctl.sock",
                    "notify_socket": "/run/systemd/notify",
                    "soft_reboot_count": 1,
                    "unit_count": 3,
                    "active_units": 2,
                    "failed_units": 0,
                    "environment": {}
                }
            })),
            units: parse_units_list(&json!({
                "units": [
                    {
                        "name": "varlinkd.service",
                        "kind": "service",
                        "state": "active",
                        "enabled": true,
                        "pid": 42,
                        "attempts": 1,
                        "status_text": "8 sockets ready",
                        "last_error": null
                    },
                    {
                        "name": "compositor.service",
                        "kind": "service",
                        "state": "active",
                        "enabled": true,
                        "pid": 18,
                        "attempts": 1,
                        "status_text": null,
                        "last_error": null
                    },
                    {
                        "name": "kubelet.service",
                        "kind": "service",
                        "state": "inactive",
                        "enabled": false,
                        "pid": null,
                        "attempts": 0,
                        "status_text": null,
                        "last_error": null
                    }
                ]
            })),
            boot: parse_boot_status(&json!({
                "status": {
                    "active_attempt_id": 7,
                    "active_entry_id": "os-2026.1+3-0.conf",
                    "active_status": "good",
                    "soft_reboot_count": 1,
                    "factory_reset_pending": false,
                    "entries": [
                        {
                            "entry_id": "os-2026.1+3-0.conf",
                            "tries_left": 3,
                            "tries_done": 1,
                            "status": "good"
                        }
                    ]
                }
            })),
            security: parse_security_state(&json!({
                "security_state": {
                    "version": 1,
                    "trust_epoch": 2,
                    "min_release_seq": 5,
                    "committed_trust_sha384": "a".repeat(96),
                    "revoked_key_ids": [],
                    "updated_at": 1_700_000_000
                }
            })),
            tpm2: parse_tpm2_status(&json!({
                "status": {
                    "has_tpm2": false,
                    "backend": "software-vault",
                    "active_bank": null,
                    "pre_unlock_pcrs": [],
                    "diagnostic": "Browser sessions use SoftwareVault"
                }
            })),
            sysext_status: parse_ext_status(&json!({
                "status": {
                    "merged": false,
                    "hierarchies": ["/usr", "/opt"],
                    "active_extensions": [],
                    "pcr14_extended": false
                }
            })),
            sysext_list: parse_ext_list(&json!({ "extensions": [] })),
            confext_status: parse_ext_status(&json!({
                "status": {
                    "merged": false,
                    "hierarchies": ["/etc"],
                    "active_extensions": [],
                    "pcr14_extended": false
                }
            })),
            confext_list: parse_ext_list(&json!({ "extensions": [] })),
            sysupdate_list: parse_sysupdate_list(&json!({
                "components": [
                    {
                        "name": "os-rootfs",
                        "installed_version": "2026.1",
                        "available_version": "2026.2",
                        "release_seq": 6,
                        "verified": true,
                        "active": true
                    }
                ],
                "cache_fresh": true
            })),
            repart_list: parse_repart_list(&json!({
                "volumes": [
                    {
                        "volume": "var",
                        "label": "os-var",
                        "partition_type": "var",
                        "type_guid": "4d21b016-b534-45c2-a9fb-5c16e091fd2d",
                        "partition_uuid": "11111111-2222-3333-4444-555555555555",
                        "size_bytes": 67_108_864,
                        "min_bytes": null,
                        "max_bytes": null,
                        "encrypt": "pqc",
                        "factory_reset": true,
                        "metadata": {
                            "mounted": true,
                            "read_only": false,
                            "role": "var"
                        }
                    }
                ]
            })),
            home_list: parse_home_list(
                &json!({
                    "homes": [
                        {
                            "user": "alice",
                            "uid": 60001,
                            "gid": 60001,
                            "state": "active",
                            "home_directory": "/home/alice",
                            "shell": "/bin/sh"
                        },
                        {
                            "user": "bob",
                            "uid": 60002,
                            "gid": 60002,
                            "state": "inactive",
                            "home_directory": "/home/bob",
                            "shell": "/bin/sh"
                        }
                    ]
                }),
                60001,
            ),
            interface_probes: sample_probes(ALL_SYSTEMD_INTERFACES.len()),
            cgroups: CgroupsView::default(),
        }
    }

    #[test]
    fn tab_parsing_and_validators_work() {
        assert_eq!(SysmonTab::parse("overview"), SysmonTab::Overview);
        assert_eq!(SysmonTab::parse("SERVICES"), SysmonTab::Services);
        assert_eq!(SysmonTab::parse("units"), SysmonTab::Services);
        assert_eq!(SysmonTab::parse("updates"), SysmonTab::Updates);
        assert_eq!(SysmonTab::parse("extensions"), SysmonTab::Updates);
        assert_eq!(SysmonTab::parse("storage"), SysmonTab::Storage);
        assert_eq!(SysmonTab::parse("homes"), SysmonTab::Storage);
        assert_eq!(SysmonTab::parse("api"), SysmonTab::Api);
        assert_eq!(SysmonTab::parse("varlink"), SysmonTab::Api);
        assert_eq!(SysmonTab::parse("unknown-tab"), SysmonTab::Overview);

        assert!(valid_unit_name("varlinkd.service"));
        assert!(valid_unit_name("getty@tty1.service"));
        assert!(!valid_unit_name(""));
        assert!(!valid_unit_name("../etc/passwd"));
        assert!(!valid_unit_name("bad/unit"));

        assert!(valid_volume_name("var"));
        assert!(!valid_volume_name(".."));
        assert!(!valid_volume_name("a/b"));

        assert!(valid_username("alice"));
        assert!(valid_username("sysmon_user-1"));
        assert!(!valid_username(""));
        assert!(!valid_username("1bad"));
        assert!(!valid_username("a..b"));

        assert!(is_critical_stop_unit("compositor.service"));
        assert!(is_critical_stop_unit("varlinkd.service"));
        assert!(is_critical_stop_unit("desktop-shell.service"));
        assert!(is_critical_stop_unit("desktop-shell-root.service"));
        assert!(!is_critical_stop_unit("kubelet.service"));
    }

    #[test]
    fn ui_msg_and_control_req_serde_enforce_strict_schema() {
        let ready: SysmonUiMsg = serde_json::from_str(r#"{"t":"ready"}"#).unwrap();
        assert_eq!(ready, SysmonUiMsg::Ready {});

        let action: SysmonUiMsg = serde_json::from_str(
            r#"{"t":"unit_action","unit":"netd.service","action":"restart"}"#,
        )
        .unwrap();
        assert_eq!(
            action,
            SysmonUiMsg::UnitAction {
                unit: "netd.service".into(),
                action: UnitActionKind::Restart,
            }
        );
        assert_eq!(UnitActionKind::Restart.varlink_method(), "io.systemd.Manager.RestartUnit");

        // Both "openapi" and legacy alias "open_api" deserialize cleanly; serializes as "openapi".
        let s1: SysmonUiMsg =
            serde_json::from_str(r#"{"t":"load_schema","format":"openapi"}"#).unwrap();
        let s2: SysmonUiMsg = serde_json::from_str(
            r#"{"t":"load_schema","interface":null,"format":"open_api"}"#,
        )
        .unwrap();
        assert_eq!(s1, s2);
        assert_eq!(
            serde_json::to_string(&SchemaFormat::OpenApi).unwrap(),
            r#""openapi""#
        );

        // Unknown fields must fail closed.
        assert!(serde_json::from_str::<SysmonUiMsg>(r#"{"t":"refresh","extra":1}"#).is_err());

        // Control socket requests round-trip cleanly.
        let focus: SysmonControlReq =
            serde_json::from_str(r#"{"op":"focus","tab":"services"}"#).unwrap();
        assert_eq!(
            focus,
            SysmonControlReq::Focus {
                tab: Some("services".into())
            }
        );
        let refresh: SysmonControlReq = serde_json::from_str(r#"{"op":"refresh"}"#).unwrap();
        assert_eq!(refresh, SysmonControlReq::Refresh { reset: false });
        assert!(serde_json::from_str::<SysmonControlReq>(r#"{"op":"hack"}"#).is_err());
    }

    #[test]
    fn snapshot_serializes_flat_fields_and_computes_health_and_home_permissions() {
        let mut core = SysmonCore::new(60001, "alice".into(), SysmonTab::Overview);
        core.apply_refresh(healthy_batch());

        assert!(!core.is_root());
        assert!(!core.can_manage_units());
        assert!(core.can_inspect_home("alice"));
        assert!(!core.can_inspect_home("bob"));
        assert_eq!(core.overview.health, HealthLevel::Healthy);
        assert_eq!(core.varlink_online, 8);
        assert_eq!(core.varlink_total, 8);
        assert_eq!(core.services.total_count, 3);
        assert_eq!(core.services.active_count, 2);
        assert_eq!(core.services.inactive_count, 1);
        assert_eq!(core.services.failed_count, 0);
        // Sorted alphabetically: compositor, kubelet, varlinkd
        assert_eq!(core.services.units[0].name, "compositor.service");
        assert!(core.services.units[0].critical_stop);
        assert_eq!(core.services.units[1].name, "kubelet.service");
        assert!(!core.services.units[1].critical_stop);

        // Storage home permissions reflect caller UID 60001.
        assert!(core.storage.homes[0].can_inspect); // alice (60001)
        assert!(!core.storage.homes[1].can_inspect); // bob (60002)
        assert_eq!(core.storage.volumes[0].mounted, Some(true));
        assert_eq!(core.storage.volumes[0].read_only, Some(false));

        // Verify Snapshot JSON is flat under "t": "snapshot" (no wrapper field).
        let snap_val = serde_json::to_value(core.snapshot()).unwrap();
        assert_eq!(snap_val["t"], "snapshot");
        assert_eq!(snap_val["tab"], "overview");
        assert_eq!(snap_val["caller_uid"], 60001);
        assert_eq!(snap_val["caller_user"], "alice");
        assert_eq!(snap_val["is_root"], false);
        assert_eq!(snap_val["varlink_online"], 8);
        assert_eq!(snap_val["overview"]["health"], "healthy");
        assert_eq!(snap_val["overview"]["tpm2"]["has_tpm2"], false);
        assert_eq!(snap_val["overview"]["tpm2"]["backend"], "software-vault");
        assert_eq!(snap_val["api"]["interfaces"].as_array().unwrap().len(), 8);
        assert!(snap_val["api"]["total_methods"].as_u64().unwrap() >= 40);
    }

    #[test]
    fn health_degrades_on_partial_sockets_and_alerts_on_failed_unit_or_bad_boot() {
        let mut core = SysmonCore::new(0, "root".into(), SysmonTab::Overview);
        assert!(core.can_manage_units());

        // Partial sockets -> Degraded
        let mut partial = healthy_batch();
        partial.interface_probes = sample_probes(6);
        core.apply_refresh(partial);
        assert_eq!(core.overview.health, HealthLevel::Degraded);
        assert_eq!(core.varlink_online, 6);

        // Failed unit via live update -> Attention
        core.apply_refresh(healthy_batch());
        assert_eq!(core.overview.health, HealthLevel::Healthy);
        core.apply_unit_update(UnitRowView {
            name: "kubelet.service".into(),
            kind: "service".into(),
            state: "failed".into(),
            enabled: true,
            pid: None,
            attempts: 3,
            status_text: None,
            last_error: Some("exit status 1".into()),
            critical_stop: false,
            cgroup: None,
            resources: None,
        });
        assert_eq!(core.overview.health, HealthLevel::Attention);
        assert_eq!(core.services.failed_count, 1);
        assert_eq!(core.overview.manager.as_ref().unwrap().failed_units, 1);

        // Unblessed with tries_left == 1 -> Degraded
        let mut low_tries = healthy_batch();
        if let Ok(ref mut boot) = low_tries.boot {
            boot.active_status = "unblessed".into();
            boot.entries[0].tries_left = 1;
            boot.entries[0].status = "unblessed".into();
        }
        core.apply_refresh(low_tries);
        assert_eq!(core.overview.health, HealthLevel::Degraded);

        // Bad boot -> Attention
        let mut bad_boot = healthy_batch();
        if let Ok(ref mut boot) = bad_boot.boot {
            boot.active_status = "bad".into();
        }
        core.apply_refresh(bad_boot);
        assert_eq!(core.overview.health, HealthLevel::Attention);

        // Zero sockets -> Attention
        let mut offline = healthy_batch();
        offline.interface_probes = sample_probes(0);
        core.apply_refresh(offline);
        assert_eq!(core.overview.health, HealthLevel::Attention);
    }

    #[test]
    fn sysupdate_expired_and_offline_errors_are_fault_isolated() {
        let mut core = SysmonCore::new(0, "root".into(), SysmonTab::Updates);

        let expired_err = subsystem_error_from_varlink(&VarlinkError::new(
            "io.systemd.SysUpdate.MetadataExpired",
            json!({ "expires_at": 1_700_000_000 }),
        ));
        let mut batch = healthy_batch();
        batch.sysupdate_list = Err(expired_err.clone());
        core.apply_refresh(batch);
        assert!(core.extensions.sysupdate.metadata_expired);
        assert!(!core.extensions.sysupdate.offline);
        assert_eq!(core.extensions.sysupdate.status_label, "Metadata expired");
        // Other subsystems remain completely healthy.
        assert_eq!(core.overview.health, HealthLevel::Healthy);
        assert_eq!(core.services.total_count, 3);

        // CheckUpdates error yields structured UpdateCheckResult without panicking.
        let msg = core.apply_update_check(Err(expired_err));
        match msg {
            SysmonHostMsg::UpdateCheckResult {
                ok,
                error_code,
                error,
                ..
            } => {
                assert!(!ok);
                assert_eq!(
                    error_code.as_deref(),
                    Some("io.systemd.SysUpdate.MetadataExpired")
                );
                assert!(error.unwrap().contains("expired"));
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // Offline feed classification
        let offline_err = subsystem_error_from_varlink(&VarlinkError::new(
            "io.systemd.SysUpdate.Error",
            json!({ "code": "ENOENT", "message": "no cached update feed available" }),
        ));
        let (exp, off, lbl) = classify_sysupdate_error(&offline_err);
        assert!(!exp);
        assert!(off);
        assert_eq!(lbl, "Offline · No cached feed");
    }

    #[test]
    fn render_openapi_3_1_and_idl_are_deterministic_and_bounded() {
        let mut core = SysmonCore::new(0, "root".into(), SysmonTab::Api);
        core.apply_refresh(healthy_batch());

        let all_openapi = core.render_schema(None, SchemaFormat::OpenApi).unwrap();
        assert_eq!(all_openapi.interface, None);
        assert_eq!(all_openapi.format, SchemaFormat::OpenApi);
        assert_eq!(all_openapi.byte_len, all_openapi.text.len());
        assert!(all_openapi.byte_len < os_gui_proto::MAX_CLIPBOARD);
        assert!(all_openapi.byte_len < 512 * 1024);
        assert!(all_openapi.path_count >= 40);
        assert!(all_openapi.schema_count >= 20);

        let parsed: Value = serde_json::from_str(&all_openapi.text).unwrap();
        assert_eq!(parsed["openapi"], "3.1.0");
        assert!(parsed["paths"]["/v1/io.systemd.Boot/GetStatus"]["post"]["x-varlink-authz"].is_object());

        // Single interface OpenAPI
        let boot_openapi = core
            .render_schema(Some("io.systemd.Boot"), SchemaFormat::OpenApi)
            .unwrap();
        assert_eq!(boot_openapi.interface.as_deref(), Some("io.systemd.Boot"));
        assert_eq!(boot_openapi.path_count, 7);

        // IDL rendering (single + all)
        let boot_idl = core
            .render_schema(Some("io.systemd.Boot"), SchemaFormat::Idl)
            .unwrap();
        assert!(boot_idl.text.contains("interface io.systemd.Boot"));
        assert_eq!(boot_idl.path_count, 7);

        let all_idl = core.render_schema(None, SchemaFormat::Idl).unwrap();
        assert!(all_idl.text.contains("interface io.systemd.Manager"));
        assert!(all_idl.text.contains("interface io.systemd.Repart"));

        // Unknown interface rejected fail-closed.
        assert!(core.render_schema(Some("io.evil.Backdoor"), SchemaFormat::OpenApi).is_err());

        // Offline fallback still renders OpenAPI cleanly using embedded IDLs.
        let offline_core = SysmonCore::new(0, "root".into(), SysmonTab::Api);
        let fallback_openapi = offline_core.render_schema(None, SchemaFormat::OpenApi).unwrap();
        assert_eq!(fallback_openapi.text, all_openapi.text);
    }

    #[test]
    fn soft_reboot_and_tpm2_native_mappers_parse_all_fields() {
        let mut core = SysmonCore::new(0, "root".into(), SysmonTab::Overview);
        let sr = parse_soft_reboot_check(&json!({
            "result": {
                "eligible": true,
                "candidate_entry": "os-2026.2+3-0.conf",
                "kernel_digest_matches": true,
                "initrd_digest_matches": true,
                "reason": null
            }
        }))
        .unwrap();
        let msg = core.apply_soft_reboot_check(Ok(sr.clone()));
        assert_eq!(
            msg,
            SysmonHostMsg::SoftRebootResult {
                ok: true,
                result: Some(sr),
                error: None,
            }
        );
        assert!(core.overview.last_soft_reboot_check.is_some());

        let native_tpm = parse_tpm2_status(&json!({
            "status": {
                "has_tpm2": true,
                "backend": "linux-tpmrm0",
                "active_bank": "sha256",
                "pre_unlock_pcrs": [0, 7, 11, 14],
                "diagnostic": null
            }
        }))
        .unwrap();
        assert!(native_tpm.has_tpm2);
        assert_eq!(native_tpm.active_bank.as_deref(), Some("sha256"));
        assert_eq!(native_tpm.pre_unlock_pcrs, vec![0, 7, 11, 14]);
        assert!(native_tpm.diagnostic.is_none());
    }

    #[test]
    fn compositor_and_desktop_shell_register_sysmon_cleanly() {
        assert_eq!(
            crate::compositor::builtin_window_bundle("sysmon"),
            Some(os_gui_proto::SYSMON_BUNDLE)
        );
        assert_eq!(
            crate::compositor::builtin_app_for_bundle_path(os_gui_proto::SYSMON_BUNDLE),
            Some("sysmon")
        );
        assert_eq!(
            crate::compositor::builtin_app_for_bundle_path("/usr/share/gui/sysmon/./sysmon.json"),
            Some("sysmon")
        );
        assert_eq!(
            crate::desktop_shell::app_label("sysmon", "fallback"),
            "System Monitor"
        );
        assert!(
            crate::desktop_shell::default_launcher_items()
                .iter()
                .any(|item| item.app_id == "sysmon" && item.label == "System Monitor")
        );
    }

    #[test]
    fn repart_home_ext_and_varlink_mappers_and_chunking_roundtrip() {
        let part = parse_repart_inspect(&json!({
            "partition": {
                "volume": "var",
                "partition_type": "var",
                "size_bytes": 1024
            }
        }))
        .unwrap();
        assert_eq!(part["volume"], "var");
        assert!(parse_repart_inspect(&json!({})).is_err());

        let rec = parse_home_inspect(&json!({
            "record": {
                "user": "alice",
                "uid": 60001,
                "storage": "luks2"
            }
        }))
        .unwrap();
        assert_eq!(rec["user"], "alice");
        assert!(parse_home_inspect(&json!({"record": null})).is_err());

        let exts = parse_ext_list(&json!({
            "extensions": [
                {
                    "name": "devtools",
                    "version": "1.2",
                    "path": "/var/lib/extensions/devtools.raw",
                    "architecture": "wasm32",
                    "scopes": ["system"],
                    "verified": true,
                    "active": true,
                    "sha384": "b".repeat(96)
                }
            ]
        }))
        .unwrap();
        assert_eq!(exts.len(), 1);
        assert!(exts[0].verified);
        assert!(exts[0].active);

        let info = parse_varlink_get_info(&json!({
            "vendor": "os",
            "product": "os-varlinkd",
            "version": "0.1.0",
            "interfaces": ["org.varlink.service", "io.systemd.Boot"]
        }));
        assert_eq!(info.vendor.as_deref(), Some("os"));
        assert_eq!(info.interfaces.len(), 2);
        assert_eq!(
            parse_varlink_interface_description(&json!({"description": "interface io.systemd.Boot"})),
            Some("interface io.systemd.Boot".to_owned())
        );

        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(2048), "2.0 KiB");
        assert_eq!(format_bytes_human(2 * 1024 * 1024), "2.0 MiB");

        // Verify both Snapshot and full 8-interface OpenAPI SchemaDoc chunk & reassemble cleanly.
        let mut core = SysmonCore::new(0, "root".into(), SysmonTab::Api);
        core.apply_refresh(healthy_batch());
        let rendered = core.render_schema(None, SchemaFormat::OpenApi).unwrap();
        let schema_msg = SysmonHostMsg::SchemaDoc {
            interface: rendered.interface,
            format: rendered.format,
            text: rendered.text,
            byte_len: rendered.byte_len,
            path_count: rendered.path_count,
            schema_count: rendered.schema_count,
        };
        let wire = serde_json::to_string(&schema_msg).unwrap();
        let chunks = crate::gui_doc::chunk_document_message(1, &wire);
        let mut asm = crate::gui_doc::DocChunkAssembler::with_limits(520 * 1024, 512);
        let mut reassembled = None;
        for c in &chunks {
            assert!(c.len() <= os_gui_proto::MAX_DOCUMENT_MESSAGE);
            if let crate::gui_doc::FeedOutcome::Complete(full) = asm.feed(c) {
                reassembled = Some(full);
            }
        }
        assert_eq!(reassembled.as_deref(), Some(wire.as_str()));
    }

    #[test]
    fn sysmon_scans_cgroup_v2_hierarchy_and_projects_unit_resources() {
        let dir = std::env::temp_dir().join(format!(
            "os-sysmon-cgroup-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let svc_dir = dir.join("services").join("varlinkd.service");
        std::fs::create_dir_all(&svc_dir).unwrap();
        std::fs::write(
            dir.join("cpu.stat"),
            "usage_usec 120000\nuser_usec 90000\nsystem_usec 30000\nnr_periods 10\nnr_throttled 2\nthrottled_usec 5000\n",
        )
        .unwrap();
        std::fs::write(dir.join("cpu.max"), "max 100000\n").unwrap();
        std::fs::write(dir.join("cpu.weight"), "100\n").unwrap();
        std::fs::write(dir.join("memory.current"), "4194304\n").unwrap();
        std::fs::write(dir.join("memory.max"), "max\n").unwrap();
        std::fs::write(dir.join("memory.peak"), "8388608\n").unwrap();
        std::fs::write(dir.join("memory.events"), "max 0\noom 0\noom_kill 0\n").unwrap();
        std::fs::write(dir.join("pids.current"), "3\n").unwrap();
        std::fs::write(dir.join("pids.max"), "max\n").unwrap();
        std::fs::write(dir.join("pids.events"), "max 0\n").unwrap();
        std::fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        std::fs::write(dir.join("io.stat"), "254:0 rbytes=4096 wbytes=8192 rios=2 wios=4\n").unwrap();

        std::fs::write(
            svc_dir.join("cpu.stat"),
            "usage_usec 45000\nuser_usec 40000\nsystem_usec 5000\nnr_periods 5\nnr_throttled 1\nthrottled_usec 2500\n",
        )
        .unwrap();
        std::fs::write(svc_dir.join("cpu.max"), "50000 100000\n").unwrap();
        std::fs::write(svc_dir.join("cpu.weight"), "250\n").unwrap();
        std::fs::write(svc_dir.join("memory.current"), "1048576\n").unwrap();
        std::fs::write(svc_dir.join("memory.max"), "16777216\n").unwrap();
        std::fs::write(svc_dir.join("memory.peak"), "2097152\n").unwrap();
        std::fs::write(svc_dir.join("memory.events"), "max 1\noom 1\noom_kill 1\n").unwrap();
        std::fs::write(svc_dir.join("pids.current"), "1\n").unwrap();
        std::fs::write(svc_dir.join("pids.max"), "16\n").unwrap();
        std::fs::write(svc_dir.join("pids.events"), "max 2\n").unwrap();
        std::fs::write(svc_dir.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        std::fs::write(svc_dir.join("cgroup.procs"), "42\n").unwrap();
        std::fs::write(svc_dir.join("io.stat"), "254:0 rbytes=1024 wbytes=2048 rios=1 wios=1\n").unwrap();

        let view = scan_cgroup_hierarchy(&dir);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(view.available);
        assert_eq!(view.total_groups, 3);
        assert_eq!(view.frozen_groups, 1);
        assert_eq!(view.root_memory_current, 4_194_304);
        assert_eq!(view.root_memory_max, None);
        assert_eq!(view.root_pids_current, 3);
        assert_eq!(view.root_cpu_usage_usec, 120_000);
        assert_eq!(view.root_io_rbytes, 4096);
        assert_eq!(view.root_io_wbytes, 8192);

        let svc = view
            .nodes
            .iter()
            .find(|n| n.path == "/services/varlinkd.service")
            .expect("service cgroup node present");
        assert!(svc.frozen);
        assert!(svc.populated);
        assert_eq!(svc.cpu_max, "50000 100000");
        assert_eq!(svc.cpu_weight, 250);
        assert_eq!(svc.cpu_nr_throttled, 1);
        assert_eq!(svc.memory_current, 1_048_576);
        assert_eq!(svc.memory_max, Some(16_777_216));
        assert_eq!(svc.memory_peak, 2_097_152);
        assert_eq!(svc.memory_oom_kills, 1);
        assert_eq!(svc.pids_current, 1);
        assert_eq!(svc.pids_max, Some(16));
        assert_eq!(svc.pids_events_max, 2);
        assert_eq!(svc.direct_procs, vec![42]);

        // Also verify `parse_unit_row` extracts `cgroup` and `resources` from Varlink `UnitStatus`.
        let unit = parse_unit_row(&json!({
            "name": "varlinkd.service",
            "kind": "service",
            "state": "active",
            "enabled": true,
            "pid": 42,
            "attempts": 1,
            "status_text": "ready",
            "last_error": null,
            "cgroup": "/services/varlinkd.service",
            "resources": {
                "cpu_usage_usec": 45000,
                "cpu_nr_throttled": 1,
                "cpu_throttled_usec": 2500,
                "memory_current": 1048576,
                "memory_max": 16777216,
                "memory_peak": 2097152,
                "pids_current": 1,
                "pids_max": 16,
                "io_rbytes": 1024,
                "io_wbytes": 2048,
                "frozen": true
            }
        }))
        .expect("parse UnitStatus with resources");
        assert_eq!(unit.cgroup.as_deref(), Some("/services/varlinkd.service"));
        let res = unit.resources.expect("unit resources");
        assert_eq!(res.cpu_usage_usec, 45_000);
        assert_eq!(res.memory_max, Some(16_777_216));
        assert_eq!(res.pids_max, Some(16));
        assert!(res.frozen);
    }
}
