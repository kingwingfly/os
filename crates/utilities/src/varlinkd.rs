//! Guest WASI Varlink IPC control-plane daemon (`/usr/bin/varlinkd`, Phase 6 #137).
//!
//! - Binds all 8 canonical `/run/systemd/io.systemd.{Manager,Boot,SysUpdate,Sysext,Confext,Home,Credentials,Repart}`
//!   Unix-domain sockets with mode `0o666` (cleaning stale dead sockets first).
//! - Signals `NOTIFY_SOCKET` `READY=1` ONLY AFTER all 8 sockets are bound.
//! - Uses a non-busy-spinning WASI `poll_oneoff` event loop across all 8 listener fds + active
//!   client connections, authenticating every local peer strictly via kernel `SO_PEERCRED`
//!   (`UnixListener::accept_flags` — NEVER guest-supplied credentials!).
//! - Dispatches every call through [`os_varlink::VarlinkService::dispatch_local`], enforcing
//!   built-in `org.varlink.service.{GetInfo,GetInterfaceDescription}` introspection and the full
//!   45-method `SO_PEERCRED` `AUTHZ_MATRIX`, resolving target user UIDs for
//!   `io.systemd.Home.{Inspect,Activate,Deactivate}` via `/dev/homed-ctl` + merged userdb.
//! - Bridges EVERY method of all 8 interfaces onto real Phase 4/5/6 OS backends.

use crate::bless_boot::{BootCtlBackend, OsBootCtlBackend};
use crate::homectl::{self, HomedBackend, OsHomedBackend};
use crate::repart::{OsRepartVolumeBackend, RepartVolumeBackend};
use crate::service;
use crate::sysext::{ExtCtlBackend, OsExtCtlBackend};
use crate::systemd_creds::{self, TPM2_CREDS_DIAGNOSTIC};
use crate::sysupdate::{self, OsSysupdateBackend};
use crate::tpm_ctl_client::{OsTpmCtlBackend, TpmCtlBackend, query_status_or_software_vault};
use abi::Errno;
use abi::boot_ctl::{
    BootBlessAction, BootBlessReq, BootBlessResp, BootFactoryResetReq, BootFactoryResetResp,
    BootFactoryResetScope, BootSoftRebootCheckReq, BootSoftRebootCheckResp,
    BootSoftRebootPrepareReq, BootSoftRebootPrepareResp, BootStatusResp, BootSyncSecurityStateReq,
    CloudVarTarget, FACTORY_RESET_CONFIRM, SecurityStateRecord,
};
use abi::ext_ctl::{
    ExtListReq, ExtListResp, ExtMergeReq, ExtMergeResp, ExtRefreshReq, ExtRefreshResp,
    ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp, ExtensionClass,
};
use abi::homed::{
    HOMED_LUKS_CIPHER, HOMED_LUKS_VOLUME_KEY_SIZE, HOMED_RECORD_FORMAT, HOMED_RECORD_VERSION,
    HOMED_UID_MAX, HOMED_UID_MIN, HomedActivateReq, HomedActivateResp, HomedCreateReq,
    HomedCreateResp, HomedDeactivateReq, HomedDeactivateResp, HomedInspectReq, HomedInspectResp,
    HomedListReq, HomedListResp, HomedRecord, HomedRemoveReq, HomedRemoveResp, HomedStorage,
    HomedUserState, valid_homed_shell, valid_homed_username,
};
use abi::repart::{RepartPartitionType, align_up_sector};
use abi::tpm_ctl::{STAGE2_EXT_PCR, TpmEventLogResp, TpmStatusResp};
use abi::volume::{RepartGrowReq, RepartGrowResp, RepartListResp, RepartVolumeInfo};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(target_os = "wasi")]
use os_varlink::drain_wire_frames;
use os_varlink::{
    ALL_SYSTEMD_INTERFACES, PeerCred, ServiceMeta, VarlinkCall, VarlinkError, VarlinkReply,
    VarlinkResponse, VarlinkService, decode_call_frame, encode_frame, socket_path_for_interface,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const DEFAULT_NOTIFY_SOCKET_PATH: &str = "/run/init/notify.sock";
pub const MAX_ACTIVE_CLIENTS: usize = 64;
pub const MAX_PENDING_WRITE_BYTES: usize = 8 * 1024 * 1024;

pub const USAGE: &str = "\
Usage: varlinkd [OPTIONS]

System Varlink IPC control-plane daemon serving all 8 canonical /run/systemd/io.systemd.*
Unix-domain sockets with strict kernel SO_PEERCRED authorization.

Options:
  -h, --help    display this help and exit";

// ============================================================================
// Testable Backend Trait Bridging All 8 Interfaces
// ============================================================================

/// Unified host backend trait bridging all 8 `io.systemd.*` Varlink interfaces onto
/// live Phase 4/5/6 OS controls (`/run/init/control.sock`, `/dev/boot-ctl`, `sysupdate`,
/// `/dev/ext-ctl`, `/dev/homed-ctl`, `systemd-creds` + `/dev/tpm-ctl`, and `repart`).
pub trait VarlinkBackend: Send {
    fn manager_send_control(&mut self, request: Value) -> Result<service::Reply, VarlinkError>;

    fn boot_status(&mut self) -> io::Result<BootStatusResp>;
    fn boot_bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp>;
    fn boot_security_state(&mut self) -> io::Result<SecurityStateRecord>;
    fn boot_sync_security_state(
        &mut self,
        req: &BootSyncSecurityStateReq,
    ) -> io::Result<SecurityStateRecord>;
    fn boot_factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp>;
    fn boot_soft_reboot_check(
        &mut self,
        req: &BootSoftRebootCheckReq,
    ) -> io::Result<BootSoftRebootCheckResp>;
    fn boot_soft_reboot_prepare(
        &mut self,
        req: &BootSoftRebootPrepareReq,
    ) -> io::Result<BootSoftRebootPrepareResp>;

    fn sysupdate_exec(&mut self, args: &[String]) -> (Option<String>, Option<String>, i32);

    fn ext_status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp>;
    fn ext_list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp>;
    fn ext_merge(&mut self, req: &ExtMergeReq) -> io::Result<ExtMergeResp>;
    fn ext_unmerge(&mut self, req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp>;
    fn ext_refresh(&mut self, req: &ExtRefreshReq) -> io::Result<ExtRefreshResp>;

    fn home_list(&mut self, req: &HomedListReq) -> io::Result<HomedListResp>;
    fn home_inspect(&mut self, req: &HomedInspectReq) -> io::Result<HomedInspectResp>;
    fn home_activate(&mut self, req: &HomedActivateReq) -> io::Result<HomedActivateResp>;
    fn home_deactivate(&mut self, req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp>;
    fn home_create(&mut self, req: &HomedCreateReq) -> io::Result<HomedCreateResp>;
    fn home_remove(&mut self, req: &HomedRemoveReq) -> io::Result<HomedRemoveResp>;

    fn resolve_user_uid(&mut self, user: &str) -> Option<u32> {
        if let Ok(resp) = self.home_inspect(&HomedInspectReq {
            user_name: user.to_owned(),
        }) {
            return Some(resp.record.uid);
        }
        if let Ok(list) = self.home_list(&HomedListReq {})
            && let Some(found) = list.users.iter().find(|u| u.user_name == user)
        {
            return Some(found.uid);
        }
        if let Ok(merged) = crate::read_merged_passwd()
            && let Some(rec) = merged
                .lines()
                .filter_map(crate::parse_passwd_line)
                .find(|r| r.name == user)
        {
            return Some(rec.uid);
        }
        None
    }

    fn tpm_status(&mut self) -> io::Result<TpmStatusResp>;
    fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp>;
    fn creds_exec(
        &mut self,
        args: &[String],
        stdin_override: Option<&[u8]>,
    ) -> (Option<Vec<u8>>, Option<String>, i32);

    fn repart_list(&mut self) -> io::Result<RepartListResp>;
    fn repart_grow(&mut self, req: &RepartGrowReq) -> io::Result<RepartGrowResp>;
}

/// Live OS backend communicating with `/run/init/control.sock` and kernel character devices.
pub struct OsVarlinkBackend;

impl OsVarlinkBackend {
    fn send_init_control(request: &Value) -> Result<service::Reply, VarlinkError> {
        use os_posix::socket::{MSG_NOSIGNAL, SHUT_WR, UnixStream};

        let mut frame = serde_json::to_vec(request)
            .map_err(|e| VarlinkError::systemd_error("EINVAL", e.to_string()))?;
        frame.push(b'\n');

        let stream = UnixStream::connect(service::SYSTEM_CONTROL_SOCKET).map_err(|errno| {
            VarlinkError::systemd_error(
                errno.text(),
                format!(
                    "cannot connect to {}: {}",
                    service::SYSTEM_CONTROL_SOCKET,
                    errno.text()
                ),
            )
        })?;
        let mut written = 0usize;
        while written < frame.len() {
            match stream.send(&frame[written..], MSG_NOSIGNAL) {
                Ok(0) => {
                    return Err(VarlinkError::systemd_error(
                        "EPIPE",
                        "control socket closed during send",
                    ));
                }
                Ok(n) => written += n,
                Err(Errno::EINTR) => continue,
                Err(errno) => {
                    return Err(VarlinkError::systemd_error(
                        errno.text(),
                        format!("control socket send failed: {}", errno.text()),
                    ));
                }
            }
        }
        let _ = stream.shutdown(SHUT_WR);

        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.recv(&mut buf, 0) {
                Ok(0) => break,
                Ok(n) => {
                    resp.extend_from_slice(&buf[..n]);
                    if resp.ends_with(b"\n") || resp.len() > 262_144 {
                        break;
                    }
                }
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => std::thread::sleep(std::time::Duration::from_millis(2)),
                Err(errno) => {
                    return Err(VarlinkError::systemd_error(
                        errno.text(),
                        format!("control socket recv failed: {}", errno.text()),
                    ));
                }
            }
        }
        let trimmed = resp.strip_suffix(b"\n").unwrap_or(&resp);
        serde_json::from_slice(trimmed).map_err(|e| {
            VarlinkError::systemd_error("EIO", format!("invalid PID 1 control reply: {e}"))
        })
    }
}

impl VarlinkBackend for OsVarlinkBackend {
    fn manager_send_control(&mut self, request: Value) -> Result<service::Reply, VarlinkError> {
        Self::send_init_control(&request)
    }

    fn boot_status(&mut self) -> io::Result<BootStatusResp> {
        OsBootCtlBackend::new().status()
    }
    fn boot_bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp> {
        OsBootCtlBackend::new().bless(req)
    }
    fn boot_security_state(&mut self) -> io::Result<SecurityStateRecord> {
        OsBootCtlBackend::new().get_security_state()
    }
    fn boot_sync_security_state(
        &mut self,
        req: &BootSyncSecurityStateReq,
    ) -> io::Result<SecurityStateRecord> {
        OsBootCtlBackend::new().sync_security_state(req)
    }
    fn boot_factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp> {
        OsBootCtlBackend::new().factory_reset(req)
    }
    fn boot_soft_reboot_check(
        &mut self,
        req: &BootSoftRebootCheckReq,
    ) -> io::Result<BootSoftRebootCheckResp> {
        OsBootCtlBackend::new().soft_reboot_check(req)
    }
    fn boot_soft_reboot_prepare(
        &mut self,
        req: &BootSoftRebootPrepareReq,
    ) -> io::Result<BootSoftRebootPrepareResp> {
        OsBootCtlBackend::new().soft_reboot_prepare(req)
    }

    fn sysupdate_exec(&mut self, args: &[String]) -> (Option<String>, Option<String>, i32) {
        let mut su = OsSysupdateBackend::new();
        sysupdate::run_with("updatectl", args, &mut su)
    }

    fn ext_status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp> {
        OsExtCtlBackend::new().status(req)
    }
    fn ext_list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp> {
        OsExtCtlBackend::new().list(req)
    }
    fn ext_merge(&mut self, req: &ExtMergeReq) -> io::Result<ExtMergeResp> {
        OsExtCtlBackend::new().merge(req)
    }
    fn ext_unmerge(&mut self, req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp> {
        OsExtCtlBackend::new().unmerge(req)
    }
    fn ext_refresh(&mut self, req: &ExtRefreshReq) -> io::Result<ExtRefreshResp> {
        OsExtCtlBackend::new().refresh(req)
    }

    fn home_list(&mut self, req: &HomedListReq) -> io::Result<HomedListResp> {
        OsHomedBackend::new().list(req)
    }
    fn home_inspect(&mut self, req: &HomedInspectReq) -> io::Result<HomedInspectResp> {
        OsHomedBackend::new().inspect(req)
    }
    fn home_activate(&mut self, req: &HomedActivateReq) -> io::Result<HomedActivateResp> {
        OsHomedBackend::new().activate(req)
    }
    fn home_deactivate(&mut self, req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp> {
        OsHomedBackend::new().deactivate(req)
    }
    fn home_create(&mut self, req: &HomedCreateReq) -> io::Result<HomedCreateResp> {
        OsHomedBackend::new().create(req)
    }
    fn home_remove(&mut self, req: &HomedRemoveReq) -> io::Result<HomedRemoveResp> {
        OsHomedBackend::new().remove(req)
    }

    fn tpm_status(&mut self) -> io::Result<TpmStatusResp> {
        let mut tpm = OsTpmCtlBackend::new();
        query_status_or_software_vault(&mut tpm)
    }
    fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp> {
        OsTpmCtlBackend::new().event_log()
    }
    fn creds_exec(
        &mut self,
        args: &[String],
        stdin_override: Option<&[u8]>,
    ) -> (Option<Vec<u8>>, Option<String>, i32) {
        let mut tpm = OsTpmCtlBackend::new();
        systemd_creds::run_with_stdin_and_tpm(args, stdin_override, &mut tpm)
    }

    fn repart_list(&mut self) -> io::Result<RepartListResp> {
        OsRepartVolumeBackend.list_volumes()
    }
    fn repart_grow(&mut self, req: &RepartGrowReq) -> io::Result<RepartGrowResp> {
        OsRepartVolumeBackend.grow_volume(req)
    }
}

// ============================================================================
// Parameter Extraction & Mapping Helpers
// ============================================================================

fn req_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, VarlinkError> {
    params
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VarlinkError::invalid_parameter(key))
}

fn opt_str<'a>(params: &'a Value, key: &str) -> Result<Option<&'a str>, VarlinkError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        Some(_) => Err(VarlinkError::invalid_parameter(key)),
    }
}

fn opt_bool(params: &Value, key: &str) -> Result<Option<bool>, VarlinkError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(VarlinkError::invalid_parameter(key)),
    }
}

fn opt_u64(params: &Value, key: &str) -> Result<Option<u64>, VarlinkError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| VarlinkError::invalid_parameter(key))
            .map(Some),
    }
}

fn req_u64(params: &Value, key: &str) -> Result<u64, VarlinkError> {
    params
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| VarlinkError::invalid_parameter(key))
}

fn iface_err(iface: &str, code: &str, message: impl Into<String>) -> VarlinkError {
    VarlinkError::new(
        format!("{iface}.Error"),
        json!({ "code": code, "message": message.into() }),
    )
}

fn io_err_code(err: &io::Error) -> &'static str {
    os_posix::errno_of(err).map_or("EIO", |e| e.text())
}

fn current_unix_usec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(1)
        .max(1)
}

fn lock_backend<'a, B: VarlinkBackend>(
    shared: &'a Arc<Mutex<B>>,
    iface: &str,
) -> Result<std::sync::MutexGuard<'a, B>, VarlinkError> {
    shared
        .lock()
        .map_err(|_| iface_err(iface, "EIO", "internal backend lock poisoned"))
}

// ============================================================================
// 1. io.systemd.Manager
// ============================================================================

fn map_unit_status(u: &service::UnitView) -> Value {
    let kind = match u.kind.to_ascii_lowercase().as_str() {
        "service" | "target" | "socket" | "mount" | "timer" => u.kind.to_ascii_lowercase(),
        _ => "service".to_owned(),
    };
    let resources = u.resources.as_ref().map(|r| {
        json!({
            "cpu_usage_usec": r.cpu_usage_usec,
            "cpu_nr_throttled": r.cpu_nr_throttled,
            "cpu_throttled_usec": r.cpu_throttled_usec,
            "memory_current": r.memory_current,
            "memory_max": r.memory_max,
            "memory_peak": r.memory_peak,
            "pids_current": r.pids_current,
            "pids_max": r.pids_max,
            "io_rbytes": r.io_rbytes,
            "io_wbytes": r.io_wbytes,
            "frozen": r.frozen,
        })
    });
    json!({
        "name": u.name,
        "kind": kind,
        "state": u.state,
        "enabled": u.enabled,
        "pid": u.pid,
        "attempts": u.attempts,
        "status_text": u.status_text,
        "last_error": u.last_error,
        "cgroup": u.cgroup,
        "resources": resources,
    })
}

fn handle_manager<B: VarlinkBackend>(
    backend: &mut B,
    method: &str,
    params: &Value,
) -> Result<VarlinkReply, VarlinkError> {
    const IFACE: &str = "io.systemd.Manager";
    match method {
        "io.systemd.Manager.ListUnits" => match backend.manager_send_control(json!({ "op": "list" }))? {
            service::Reply::Units { units } => Ok(VarlinkReply::ok(json!({
                "units": units.iter().map(map_unit_status).collect::<Vec<_>>(),
            }))),
            service::Reply::Error { errno, message } => Err(iface_err(IFACE, errno.text(), message)),
            other => Err(iface_err(IFACE, "EIO", format!("unexpected manager reply: {other:?}"))),
        },
        "io.systemd.Manager.GetUnitStatus" => {
            let unit = req_str(params, "unit")?;
            match backend.manager_send_control(json!({ "op": "status", "unit": unit }))? {
                service::Reply::Unit { unit: u } => Ok(VarlinkReply::ok(json!({
                    "status": map_unit_status(&u),
                }))),
                service::Reply::Error {
                    errno: Errno::ENOENT,
                    ..
                } => Err(VarlinkError::new(
                    "io.systemd.Manager.NoSuchUnit",
                    json!({ "unit": unit }),
                )),
                service::Reply::Error { errno, message } => {
                    Err(iface_err(IFACE, errno.text(), message))
                }
                other => Err(iface_err(
                    IFACE,
                    "EIO",
                    format!("unexpected manager status reply: {other:?}"),
                )),
            }
        }
        "io.systemd.Manager.StartUnit"
        | "io.systemd.Manager.StopUnit"
        | "io.systemd.Manager.RestartUnit"
        | "io.systemd.Manager.ReloadUnit" => {
            let unit = req_str(params, "unit")?;
            let op = match method {
                "io.systemd.Manager.StartUnit" => "start",
                "io.systemd.Manager.StopUnit" => "stop",
                "io.systemd.Manager.RestartUnit" => "restart",
                "io.systemd.Manager.ReloadUnit" => "reload",
                _ => unreachable!(),
            };
            match backend.manager_send_control(json!({ "op": op, "unit": unit }))? {
                service::Reply::Unit { unit: u } => Ok(VarlinkReply::ok(json!({
                    "status": map_unit_status(&u),
                }))),
                service::Reply::Ok { .. } => {
                    // Fetch updated UnitStatus after lifecycle transition.
                    match backend.manager_send_control(json!({ "op": "status", "unit": unit }))? {
                        service::Reply::Unit { unit: u } => Ok(VarlinkReply::ok(json!({
                            "status": map_unit_status(&u),
                        }))),
                        _ => Ok(VarlinkReply::ok(json!({
                            "status": {
                                "name": unit,
                                "kind": if unit.ends_with(".target") { "target" } else { "service" },
                                "state": if op == "stop" { "inactive" } else { "active" },
                                "enabled": true,
                                "pid": null,
                                "attempts": 1,
                                "status_text": null,
                                "last_error": null,
                            }
                        }))),
                    }
                }
                service::Reply::Error {
                    errno: Errno::ENOENT,
                    ..
                } => Err(VarlinkError::new(
                    "io.systemd.Manager.NoSuchUnit",
                    json!({ "unit": unit }),
                )),
                service::Reply::Error { message, .. } => Err(VarlinkError::new(
                    "io.systemd.Manager.UnitOperationFailed",
                    json!({ "unit": unit, "message": message }),
                )),
                other => Err(VarlinkError::new(
                    "io.systemd.Manager.UnitOperationFailed",
                    json!({ "unit": unit, "message": format!("unexpected reply: {other:?}") }),
                )),
            }
        }
        "io.systemd.Manager.SoftReboot" => {
            let confirm = opt_bool(params, "confirm")?.unwrap_or(true);
            if !confirm {
                return Ok(VarlinkReply::ok(json!({
                    "accepted": false,
                    "message": "soft-reboot declined (confirm=false)",
                })));
            }
            match backend.manager_send_control(json!({ "op": "soft_reboot" }))? {
                service::Reply::Ok { message } => Ok(VarlinkReply::ok(json!({
                    "accepted": true,
                    "message": message.or_else(|| Some("soft-reboot initiated".to_owned())),
                }))),
                service::Reply::Error { errno, message } => Err(iface_err(IFACE, errno.text(), message)),
                other => Err(iface_err(IFACE, "EIO", format!("unexpected reply: {other:?}"))),
            }
        }
        "io.systemd.Manager.Describe" => {
            let units = match backend.manager_send_control(json!({ "op": "list" }))? {
                service::Reply::Units { units } => units,
                service::Reply::Error { errno, message } => {
                    return Err(iface_err(IFACE, errno.text(), message));
                }
                _ => Vec::new(),
            };
            let active_units = units
                .iter()
                .filter(|u| u.state.eq_ignore_ascii_case("active") || u.state.eq_ignore_ascii_case("running"))
                .count();
            let failed_units = units
                .iter()
                .filter(|u| u.state.eq_ignore_ascii_case("failed"))
                .count();
            let soft_reboot_count = backend.boot_status().map_or(0, |b| b.soft_reboot_count);
            let notify_socket = std::env::var("NOTIFY_SOCKET")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_NOTIFY_SOCKET_PATH.to_owned());
            Ok(VarlinkReply::ok(json!({
                "description": {
                    "version": env!("CARGO_PKG_VERSION"),
                    "protocol_version": 1,
                    "control_socket": service::SYSTEM_CONTROL_SOCKET,
                    "notify_socket": notify_socket,
                    "soft_reboot_count": soft_reboot_count,
                    "unit_count": units.len(),
                    "active_units": active_units,
                    "failed_units": failed_units,
                    "environment": {},
                }
            })))
        }
        _ => Err(VarlinkError::method_not_found(method)),
    }
}

// ============================================================================
// 2. io.systemd.Boot
// ============================================================================

fn map_boot_status(st: &BootStatusResp) -> Value {
    let entries: Vec<Value> = st
        .entries
        .values()
        .map(|rec| {
            json!({
                "entry_id": rec.qualified_id,
                "tries_left": rec.tries_left,
                "tries_done": rec.tries_done,
                "status": rec.status.as_str(),
            })
        })
        .collect();
    let (active_attempt_id, active_entry_id, active_status) = match st.active_attempt.as_ref() {
        Some(a) => (a.attempt_id, a.qualified_id.as_str(), a.status.as_str()),
        None => (0, "", "unblessed"),
    };
    json!({
        "active_attempt_id": active_attempt_id,
        "active_entry_id": active_entry_id,
        "active_status": active_status,
        "soft_reboot_count": st.soft_reboot_count,
        "factory_reset_pending": st.factory_reset_pending,
        "entries": entries,
    })
}

fn map_security_state(sec: &SecurityStateRecord) -> Value {
    json!({
        "version": sec.version,
        "trust_epoch": sec.trust_epoch,
        "min_release_seq": sec.min_release_seq,
        "committed_trust_sha384": sec.committed_trust_sha384.clone().unwrap_or_default(),
        "revoked_key_ids": sec.revoked_keys.iter().cloned().collect::<Vec<_>>(),
        "updated_at": sec.updated_at_sec,
    })
}

fn handle_boot<B: VarlinkBackend>(
    backend: &mut B,
    method: &str,
    params: &Value,
) -> Result<VarlinkReply, VarlinkError> {
    const IFACE: &str = "io.systemd.Boot";
    match method {
        "io.systemd.Boot.GetStatus" => {
            let st = backend
                .boot_status()
                .map_err(|e| VarlinkError::new("io.systemd.Boot.BootOperationFailed", json!({ "message": e.to_string() })))?;
            Ok(VarlinkReply::ok(json!({ "status": map_boot_status(&st) })))
        }
        "io.systemd.Boot.Bless" => {
            let action_str = req_str(params, "action")?;
            let action = BootBlessAction::parse(action_str)
                .ok_or_else(|| VarlinkError::invalid_parameter("action"))?;
            let expected_attempt_id = opt_u64(params, "attempt_id")?;
            let req = BootBlessReq {
                action,
                expected_attempt_id,
            };
            req.validate()
                .map_err(|_| VarlinkError::invalid_parameter("attempt_id"))?;
            backend.boot_bless(&req).map_err(|e| {
                VarlinkError::new(
                    "io.systemd.Boot.BootOperationFailed",
                    json!({ "message": e.to_string() }),
                )
            })?;
            let st = backend.boot_status().map_err(|e| {
                VarlinkError::new(
                    "io.systemd.Boot.BootOperationFailed",
                    json!({ "message": e.to_string() }),
                )
            })?;
            Ok(VarlinkReply::ok(json!({ "status": map_boot_status(&st) })))
        }
        "io.systemd.Boot.GetSecurityState" => {
            let sec = backend.boot_security_state().map_err(|e| {
                VarlinkError::new(
                    "io.systemd.Boot.BootOperationFailed",
                    json!({ "message": e.to_string() }),
                )
            })?;
            Ok(VarlinkReply::ok(json!({
                "security_state": map_security_state(&sec),
            })))
        }
        "io.systemd.Boot.SyncSecurityState" => {
            let trust_json = req_str(params, "trust_json")?.to_owned();
            let rotation_json = opt_str(params, "trust_rotation_json")?.map(str::to_owned);
            let req = BootSyncSecurityStateReq {
                trust_json,
                rotation_json,
            };
            req.validate()
                .map_err(|_| VarlinkError::invalid_parameter("trust_json"))?;
            let sec = backend.boot_sync_security_state(&req).map_err(|e| {
                if matches!(
                    os_posix::errno_of(&e),
                    Some(Errno::EPERM | Errno::EACCES | Errno::ESTALE | Errno::EINVAL)
                ) {
                    VarlinkError::new(
                        "io.systemd.Boot.SecurityFloorViolation",
                        json!({ "message": e.to_string() }),
                    )
                } else {
                    VarlinkError::new(
                        "io.systemd.Boot.BootOperationFailed",
                        json!({ "message": e.to_string() }),
                    )
                }
            })?;
            Ok(VarlinkReply::ok(json!({
                "security_state": map_security_state(&sec),
            })))
        }
        "io.systemd.Boot.FactoryReset" => {
            let confirm = req_str(params, "confirm")?;
            if confirm != FACTORY_RESET_CONFIRM {
                return Err(VarlinkError::invalid_parameter("confirm"));
            }
            let include_cloud = opt_bool(params, "include_cloud")?.unwrap_or(false);
            let volume = opt_str(params, "volume")?;
            let (scope, cloud_var) = if include_cloud {
                let raw = volume.ok_or_else(|| VarlinkError::invalid_parameter("volume"))?;
                let (tenant, vol_id) = raw
                    .split_once(':')
                    .or_else(|| raw.split_once('/'))
                    .ok_or_else(|| VarlinkError::invalid_parameter("volume"))?;
                let target = CloudVarTarget {
                    tenant: tenant.to_owned(),
                    volume_id: vol_id.to_owned(),
                };
                target
                    .validate()
                    .map_err(|_| VarlinkError::invalid_parameter("volume"))?;
                (BootFactoryResetScope::LocalAndCloudVar, Some(target))
            } else {
                (BootFactoryResetScope::LocalVarOnly, None)
            };
            let req = BootFactoryResetReq {
                confirm: confirm.to_owned(),
                scope,
                cloud_var,
                reboot: false,
            };
            req.validate()
                .map_err(|_| VarlinkError::invalid_parameter("confirm"))?;
            let resp = backend.boot_factory_reset(&req).map_err(|e| {
                VarlinkError::new(
                    "io.systemd.Boot.BootOperationFailed",
                    json!({ "message": e.to_string() }),
                )
            })?;
            let sec = backend.boot_security_state().ok();
            let preserved_epoch = sec.map_or(0, |s| s.trust_epoch);
            Ok(VarlinkReply::ok(json!({
                "reset_completed": resp.local_var_shredded,
                "preserved_security_epoch": preserved_epoch,
            })))
        }
        "io.systemd.Boot.SoftRebootCheck" => {
            let entry = opt_str(params, "entry")?.map(str::to_owned);
            let req = BootSoftRebootCheckReq {
                target_qualified_id: entry.clone(),
                check_existing_nextroot: entry.is_none(),
            };
            req.validate()
                .map_err(|_| VarlinkError::invalid_parameter("entry"))?;
            let resp = backend.boot_soft_reboot_check(&req).map_err(|e| {
                VarlinkError::new(
                    "io.systemd.Boot.BootOperationFailed",
                    json!({ "message": e.to_string() }),
                )
            })?;
            Ok(VarlinkReply::ok(json!({
                "result": {
                    "eligible": resp.eligible,
                    "candidate_entry": resp.target_qualified_id.unwrap_or_default(),
                    "kernel_digest_matches": resp.kernel_match,
                    "initrd_digest_matches": resp.initrd_match,
                    "reason": resp.reason,
                }
            })))
        }
        "io.systemd.Boot.SoftRebootPrepare" => {
            let entry = opt_str(params, "entry")?.map(str::to_owned);
            let staging_root = opt_str(params, "staging_root")?.map(str::to_owned);
            let req = BootSoftRebootPrepareReq {
                target_qualified_id: entry.clone(),
                use_existing_nextroot: entry.is_none(),
            };
            req.validate()
                .map_err(|_| VarlinkError::invalid_parameter("entry"))?;
            let resp = backend.boot_soft_reboot_prepare(&req).map_err(|e| {
                if os_posix::errno_of(&e) == Some(Errno::ESTALE) {
                    VarlinkError::new(
                        "io.systemd.Boot.SecurityFloorViolation",
                        json!({ "message": e.to_string() }),
                    )
                } else {
                    VarlinkError::new(
                        "io.systemd.Boot.BootOperationFailed",
                        json!({ "message": e.to_string() }),
                    )
                }
            })?;
            let release_seq = backend
                .boot_status()
                .ok()
                .and_then(|st| {
                    st.entries
                        .get(&resp.target_qualified_id)
                        .and_then(|r| r.release_seq)
                })
                .unwrap_or(0);
            Ok(VarlinkReply::ok(json!({
                "plan": {
                    "candidate_entry": resp.target_qualified_id,
                    "staging_root": staging_root.unwrap_or(resp.nextroot_path),
                    "release_seq": release_seq,
                    "ready": resp.prepared,
                }
            })))
        }
        _ => Err(iface_err(IFACE, "ENOSYS", format!("unknown method '{method}'"))),
    }
}

// ============================================================================
// 3. io.systemd.SysUpdate
// ============================================================================

fn append_source_arg(args: &mut Vec<String>, source: Option<&str>) {
    if let Some(src) = source {
        args.push("--source".to_owned());
        args.push(src.to_owned());
    }
}

fn map_sysupdate_error(err_msg: &str) -> VarlinkError {
    let lower = err_msg.to_ascii_lowercase();
    if lower.contains("stale") || lower.contains("expired") || lower.contains("freeze attack") {
        VarlinkError::new(
            "io.systemd.SysUpdate.MetadataExpired",
            json!({ "expires_at": 0 }),
        )
    } else if lower.contains("rollback") || lower.contains("min_release_seq") {
        VarlinkError::new(
            "io.systemd.SysUpdate.RollbackRejected",
            json!({ "candidate_seq": 0, "min_release_seq": 0 }),
        )
    } else if lower.contains("signature") || lower.contains("verification") || lower.contains("revoked") {
        VarlinkError::new(
            "io.systemd.SysUpdate.VerificationFailed",
            json!({ "message": err_msg }),
        )
    } else {
        iface_err("io.systemd.SysUpdate", "EIO", err_msg)
    }
}

fn handle_sysupdate<B: VarlinkBackend>(
    backend: &mut B,
    method: &str,
    params: &Value,
) -> Result<VarlinkReply, VarlinkError> {
    match method {
        "io.systemd.SysUpdate.List" => {
            let source = opt_str(params, "source")?;
            let mut args = vec!["list".to_owned(), "--json=short".to_owned()];
            append_source_arg(&mut args, source);
            let (out, err, code) = backend.sysupdate_exec(&args);
            if code != 0 {
                return Err(map_sysupdate_error(err.as_deref().unwrap_or("sysupdate list failed")));
            }
            let doc: Value = serde_json::from_str(out.as_deref().unwrap_or("{}"))
                .unwrap_or_else(|_| json!({}));
            let cache_fresh = !doc["metadata_stale"].as_bool().unwrap_or(false);
            let components: Vec<Value> = doc["items"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|it| {
                    let slug = it["slug"].as_str().unwrap_or("");
                    let ver = it["version"].as_str();
                    let seq = it["release_seq"].as_u64().unwrap_or(0);
                    let allowed = it["allowed_by_min_release_seq"].as_bool().unwrap_or(false);
                    let revoked = it["revoked"].as_bool().unwrap_or(false);
                    json!({
                        "name": slug,
                        "installed_version": null,
                        "available_version": ver,
                        "release_seq": seq,
                        "verified": allowed && !revoked,
                        "active": false,
                    })
                })
                .collect();
            Ok(VarlinkReply::ok(json!({
                "components": components,
                "cache_fresh": cache_fresh,
            })))
        }
        "io.systemd.SysUpdate.Check" => {
            let source = opt_str(params, "source")?;
            let mut args = vec!["check".to_owned(), "--json=short".to_owned()];
            append_source_arg(&mut args, source);
            let (out, err, code) = backend.sysupdate_exec(&args);
            let parsed_out: Option<Value> = out.as_deref().and_then(|s| serde_json::from_str(s).ok());
            if code != 0 {
                if let Some(ref doc) = parsed_out
                    && doc["metadata_stale"].as_bool() == Some(true)
                {
                    let expires = doc["freshness"]["expires_at"].as_u64().unwrap_or(0);
                    return Err(VarlinkError::new(
                        "io.systemd.SysUpdate.MetadataExpired",
                        json!({ "expires_at": expires }),
                    ));
                }
                return Err(map_sysupdate_error(
                    err.as_deref().unwrap_or("sysupdate check failed"),
                ));
            }
            let doc = parsed_out.unwrap_or_else(|| json!({}));
            let first = doc["candidates"].as_array().and_then(|a| a.first());
            let target_version = first.and_then(|c| c["version"].as_str()).map(str::to_owned);
            let target_release_seq = first.and_then(|c| c["release_seq"].as_u64()).unwrap_or(0);
            let expires_at = doc["freshness"]["expires_at"]
                .as_u64()
                .unwrap_or_else(|| {
                    doc["freshness"]["generated_at"].as_u64().unwrap_or(0)
                        + doc["freshness"]["effective_ttl_secs"].as_u64().unwrap_or(0)
                });
            Ok(VarlinkReply::ok(json!({
                "result": {
                    "source": source.unwrap_or("official"),
                    "update_available": doc["updates_available"].as_bool().unwrap_or(false),
                    "current_version": null,
                    "target_version": target_version,
                    "target_release_seq": target_release_seq,
                    "metadata_expires_at": expires_at,
                }
            })))
        }
        "io.systemd.SysUpdate.Update" => {
            let source = opt_str(params, "source")?;
            let entry = opt_str(params, "entry")?;
            let reboot_mode = opt_str(params, "reboot_mode")?.unwrap_or("none");
            if !matches!(reboot_mode, "none" | "soft_reboot" | "reboot") {
                return Err(VarlinkError::invalid_parameter("reboot_mode"));
            }
            let mut args = vec!["update".to_owned(), "--json=short".to_owned()];
            append_source_arg(&mut args, source);
            if let Some(ver) = entry {
                args.push("--version".to_owned());
                args.push(ver.to_owned());
            }
            match reboot_mode {
                "soft_reboot" => args.push("--soft-reboot".to_owned()),
                "reboot" => args.push("--reboot".to_owned()),
                _ => {}
            }
            let (out, err, code) = backend.sysupdate_exec(&args);
            if code != 0 {
                return Err(map_sysupdate_error(
                    err.as_deref().unwrap_or("sysupdate update failed"),
                ));
            }
            let doc: Value = serde_json::from_str(out.as_deref().unwrap_or("{}"))
                .unwrap_or_else(|_| json!({}));
            let staged = doc["staged"].as_array();
            let last = staged.and_then(|a| a.last());
            let staged_entry = last
                .and_then(|s| s["bls_qualified_id"].as_str().or_else(|| s["staged_path"].as_str()))
                .map(str::to_owned);
            let release_seq = last.and_then(|s| s["release_seq"].as_u64()).unwrap_or(0);
            let tries_registered = last
                .and_then(|s| s["tries_registered"].as_u64())
                .unwrap_or(0);
            let pcrlock_updated = staged
                .into_iter()
                .flatten()
                .any(|s| s["pcrlock_updated"].as_bool().unwrap_or(false));
            Ok(VarlinkReply::ok(json!({
                "result": {
                    "updated": staged.is_some_and(|a| !a.is_empty()),
                    "staged_entry": staged_entry,
                    "release_seq": release_seq,
                    "tries_registered": tries_registered,
                    "pcrlock_updated": pcrlock_updated,
                    "reboot_mode": reboot_mode,
                }
            })))
        }
        "io.systemd.SysUpdate.Vacuum" => {
            let keep = opt_u64(params, "keep")?;
            let mut args = vec!["vacuum".to_owned(), "--json=short".to_owned()];
            if let Some(k) = keep {
                args.push("--keep".to_owned());
                args.push(k.to_string());
            }
            let (out, err, code) = backend.sysupdate_exec(&args);
            if code != 0 {
                return Err(map_sysupdate_error(
                    err.as_deref().unwrap_or("sysupdate vacuum failed"),
                ));
            }
            let doc: Value = serde_json::from_str(out.as_deref().unwrap_or("{}"))
                .unwrap_or_else(|_| json!({}));
            let removed: Vec<String> = doc["pruned_entries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let retained: Vec<String> = doc["protected_entries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            Ok(VarlinkReply::ok(json!({
                "result": {
                    "removed_entries": removed,
                    "retained_entries": retained,
                    "reclaimed_bytes": 0,
                }
            })))
        }
        _ => Err(VarlinkError::method_not_found(method)),
    }
}

// ============================================================================
// 4 & 5. io.systemd.Sysext & io.systemd.Confext
// ============================================================================

fn check_pcr14_extended<B: VarlinkBackend>(backend: &mut B) -> bool {
    backend
        .tpm_event_log()
        .is_ok_and(|log| log.events.iter().any(|ev| ev.pcr == STAGE2_EXT_PCR))
}

fn map_ext_status(resp: &ExtStatusResp, pcr14_extended: bool) -> Value {
    let active_extensions: Vec<&str> = resp.active.iter().map(|a| a.name.as_str()).collect();
    json!({
        "merged": resp.merged,
        "hierarchies": resp.hierarchies,
        "active_extensions": active_extensions,
        "pcr14_extended": pcr14_extended,
    })
}

fn handle_ext<B: VarlinkBackend>(
    backend: &mut B,
    class: ExtensionClass,
    iface: &str,
    method: &str,
    params: &Value,
) -> Result<VarlinkReply, VarlinkError> {
    let short = method.rsplit_once('.').map_or(method, |(_, m)| m);
    let op_err = |e: io::Error| {
        VarlinkError::new(
            format!("{iface}.ExtensionOperationFailed"),
            json!({ "message": e.to_string() }),
        )
    };
    match short {
        "Status" => {
            let resp = backend
                .ext_status(&ExtStatusReq { class })
                .map_err(op_err)?;
            let pcr14 = check_pcr14_extended(backend);
            Ok(VarlinkReply::ok(json!({
                "status": map_ext_status(&resp, pcr14),
            })))
        }
        "List" => {
            let resp = backend.ext_list(&ExtListReq { class }).map_err(op_err)?;
            let extensions: Vec<Value> = resp
                .candidates
                .iter()
                .map(|c| {
                    let scopes: Vec<&str> = c.scope.iter().map(|s| s.as_str()).collect();
                    json!({
                        "name": c.name,
                        "version": c.version,
                        "path": c.path,
                        "architecture": "wasm32",
                        "scopes": scopes,
                        "verified": c.verified,
                        "active": c.merged,
                        "sha384": c.root_digest_sha384,
                    })
                })
                .collect();
            Ok(VarlinkReply::ok(json!({ "extensions": extensions })))
        }
        "Merge" => {
            // Class-wide overlay rebuild/merge requires host-scoped authorization (`TargetKind::Host`
            // in `os_varlink::authz`), so extension-scoped JWTs can never replace unrelated layers.
            let extension = opt_str(params, "extension")?.map(|s| vec![s.to_owned()]);
            let force_refresh = opt_bool(params, "force_refresh")?.unwrap_or(false);
            let rejected = if force_refresh {
                backend
                    .ext_refresh(&ExtRefreshReq {
                        class,
                        selector: extension,
                    })
                    .map_err(op_err)?
                    .rejected
            } else {
                backend
                    .ext_merge(&ExtMergeReq {
                        class,
                        selector: extension,
                    })
                    .map_err(op_err)?
                    .rejected
            };
            if let Some(bad) = rejected.first()
                && params.get("extension").and_then(Value::as_str).is_some()
            {
                return Err(VarlinkError::new(
                    format!("{iface}.ExtensionVerificationFailed"),
                    json!({
                        "extension": bad.name,
                        "message": bad.rejection_reason.as_deref().unwrap_or("verification failed"),
                    }),
                ));
            }
            let st = backend
                .ext_status(&ExtStatusReq { class })
                .map_err(op_err)?;
            let pcr14 = check_pcr14_extended(backend);
            Ok(VarlinkReply::ok(json!({
                "status": map_ext_status(&st, pcr14),
            })))
        }
        "Unmerge" => {
            if opt_str(params, "extension")?.is_some() {
                let mut err = VarlinkError::invalid_parameter("extension");
                if let Some(obj) = err.parameters.as_object_mut() {
                    obj.insert(
                        "reason".to_owned(),
                        json!(format!(
                            "{iface}.Unmerge is host-wide per class and does not support selective 'extension' targeting"
                        )),
                    );
                }
                return Err(err);
            }
            backend
                .ext_unmerge(&ExtUnmergeReq { class })
                .map_err(op_err)?;
            let st = backend
                .ext_status(&ExtStatusReq { class })
                .map_err(op_err)?;
            let pcr14 = check_pcr14_extended(backend);
            Ok(VarlinkReply::ok(json!({
                "status": map_ext_status(&st, pcr14),
            })))
        }
        "Refresh" => {
            // Class-wide overlay rebuild/refresh requires host-scoped authorization
            // (`TargetKind::Host` in `os_varlink::authz`), preventing extension-scoped JWTs from
            // evicting unrelated active extensions in the class overlay.
            let extension = opt_str(params, "extension")?.map(|s| vec![s.to_owned()]);
            let resp = backend
                .ext_refresh(&ExtRefreshReq {
                    class,
                    selector: extension,
                })
                .map_err(op_err)?;
            if let Some(bad) = resp.rejected.first()
                && params.get("extension").and_then(Value::as_str).is_some()
            {
                return Err(VarlinkError::new(
                    format!("{iface}.ExtensionVerificationFailed"),
                    json!({
                        "extension": bad.name,
                        "message": bad.rejection_reason.as_deref().unwrap_or("verification failed"),
                    }),
                ));
            }
            let st = backend
                .ext_status(&ExtStatusReq { class })
                .map_err(op_err)?;
            let pcr14 = check_pcr14_extended(backend);
            Ok(VarlinkReply::ok(json!({
                "status": map_ext_status(&st, pcr14),
            })))
        }
        _ => Err(VarlinkError::method_not_found(method)),
    }
}

// ============================================================================
// 6. io.systemd.Home
// ============================================================================

fn map_home_state(state: HomedUserState) -> &'static str {
    match state {
        HomedUserState::Inactive => "inactive",
        HomedUserState::Active => "active",
    }
}

fn map_home_record(rec: &HomedRecord, state: HomedUserState) -> Value {
    let mut env_map = Map::new();
    for entry in &rec.environment {
        if let Some((k, v)) = entry.split_once('=') {
            env_map.insert(k.to_owned(), Value::String(v.to_owned()));
        }
    }
    let real_name = if rec.real_name.is_empty() {
        Value::Null
    } else {
        Value::String(rec.real_name.clone())
    };
    json!({
        "user": rec.user_name,
        "uid": rec.uid,
        "gid": rec.gid,
        "real_name": real_name,
        "home_directory": rec.home_directory,
        "shell": rec.shell,
        "storage": rec.storage.kind_str(),
        "state": map_home_state(state),
        "revision": rec.revision,
        "member_of": rec.member_of,
        "environment": Value::Object(env_map),
    })
}

fn map_home_summary_to_record(u: &abi::homed::HomedUserSummary) -> Value {
    let real_name = if u.real_name.is_empty() {
        Value::Null
    } else {
        Value::String(u.real_name.clone())
    };
    json!({
        "user": u.user_name,
        "uid": u.uid,
        "gid": u.gid,
        "real_name": real_name,
        "home_directory": u.home_directory,
        "shell": u.shell,
        "storage": u.storage_kind,
        "state": map_home_state(u.state),
        "revision": u.revision,
        "member_of": u.member_of,
        "environment": {},
    })
}

fn map_homed_io_err(user: &str, err: io::Error) -> VarlinkError {
    match os_posix::errno_of(&err) {
        Some(Errno::ENOENT) => VarlinkError::new("io.systemd.Home.NoSuchHome", json!({ "user": user })),
        Some(Errno::EEXIST) => {
            VarlinkError::new("io.systemd.Home.HomeAlreadyExists", json!({ "user": user }))
        }
        _ => VarlinkError::new(
            "io.systemd.Home.HomeOperationFailed",
            json!({ "user": user, "message": err.to_string() }),
        ),
    }
}

fn handle_home<B: VarlinkBackend>(
    backend: &mut B,
    method: &str,
    params: &Value,
) -> Result<VarlinkReply, VarlinkError> {
    match method {
        "io.systemd.Home.List" => {
            let resp = backend
                .home_list(&HomedListReq {})
                .map_err(|e| iface_err("io.systemd.Home", io_err_code(&e), e.to_string()))?;
            let homes: Vec<Value> = resp
                .users
                .iter()
                .map(|u| {
                    json!({
                        "user": u.user_name,
                        "uid": u.uid,
                        "gid": u.gid,
                        "state": map_home_state(u.state),
                        "home_directory": u.home_directory,
                        "shell": u.shell,
                    })
                })
                .collect();
            Ok(VarlinkReply::ok(json!({ "homes": homes })))
        }
        "io.systemd.Home.Inspect" => {
            let user = req_str(params, "user")?;
            if !valid_homed_username(user) {
                return Err(VarlinkError::invalid_parameter("user"));
            }
            let resp = backend
                .home_inspect(&HomedInspectReq {
                    user_name: user.to_owned(),
                })
                .map_err(|e| map_homed_io_err(user, e))?;
            Ok(VarlinkReply::ok(json!({
                "record": map_home_record(&resp.record, resp.state),
            })))
        }
        "io.systemd.Home.Activate" => {
            let user = req_str(params, "user")?;
            if !valid_homed_username(user) {
                return Err(VarlinkError::invalid_parameter("user"));
            }
            let passphrase = match opt_str(params, "secret_b64")? {
                Some(b64) => {
                    let raw = Zeroizing::new(
                        BASE64
                            .decode(b64.as_bytes())
                            .map_err(|_| VarlinkError::invalid_parameter("secret_b64"))?,
                    );
                    let pw = Zeroizing::new(
                        String::from_utf8(raw.to_vec())
                            .map_err(|_| VarlinkError::invalid_parameter("secret_b64"))?,
                    );
                    Some(pw.as_str().to_owned())
                }
                None => None,
            };
            let req = HomedActivateReq {
                user_name: user.to_owned(),
                passphrase,
            };
            let resp = backend
                .home_activate(&req)
                .map_err(|e| map_homed_io_err(user, e))?;
            let record = match backend.home_inspect(&HomedInspectReq {
                user_name: user.to_owned(),
            }) {
                Ok(insp) => map_home_record(&insp.record, insp.state),
                Err(_) => map_home_summary_to_record(&resp.user),
            };
            Ok(VarlinkReply::ok(json!({ "record": record })))
        }
        "io.systemd.Home.Deactivate" => {
            let user = req_str(params, "user")?;
            if !valid_homed_username(user) {
                return Err(VarlinkError::invalid_parameter("user"));
            }
            let resp = backend
                .home_deactivate(&HomedDeactivateReq {
                    user_name: user.to_owned(),
                })
                .map_err(|e| map_homed_io_err(user, e))?;
            Ok(VarlinkReply::ok(json!({
                "user": resp.user_name,
                "active": !resp.deactivated,
            })))
        }
        "io.systemd.Home.Create" => {
            let user = req_str(params, "user")?;
            if !valid_homed_username(user) {
                return Err(VarlinkError::invalid_parameter("user"));
            }
            let real_name = opt_str(params, "real_name")?.unwrap_or("").to_owned();
            let shell = opt_str(params, "shell")?.unwrap_or("/bin/sh").to_owned();
            if !valid_homed_shell(&shell) {
                return Err(VarlinkError::invalid_parameter("shell"));
            }
            let storage_kind = opt_str(params, "storage")?.unwrap_or("luks2");
            let disk_size_bytes = opt_u64(params, "disk_size_bytes")?;

            let existing = backend
                .home_list(&HomedListReq {})
                .map_err(|e| map_homed_io_err(user, e))?;
            if existing.users.iter().any(|u| u.user_name == user) {
                return Err(VarlinkError::new(
                    "io.systemd.Home.HomeAlreadyExists",
                    json!({ "user": user }),
                ));
            }
            let used_uids: BTreeSet<u32> = existing.users.iter().map(|u| u.uid).collect();
            let uid = (HOMED_UID_MIN..=HOMED_UID_MAX)
                .find(|id| !used_uids.contains(id))
                .ok_or_else(|| {
                    VarlinkError::new(
                        "io.systemd.Home.HomeOperationFailed",
                        json!({ "user": user, "message": "no free homed UID available" }),
                    )
                })?;

            let storage = match storage_kind {
                "luks2" => HomedStorage::Luks2 {
                    image_path: format!("/home/{user}.home"),
                    luks_uuid: homectl::generate_luks_uuid().map_err(|e| {
                        VarlinkError::new(
                            "io.systemd.Home.HomeOperationFailed",
                            json!({ "user": user, "message": e }),
                        )
                    })?,
                    luks_cipher: HOMED_LUKS_CIPHER.to_owned(),
                    luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
                },
                "cowfs_cloud" | "cowfs-cloud" => HomedStorage::CowfsCloud {
                    volume_id: format!("home:{user}"),
                    tenant: None,
                },
                _ => return Err(VarlinkError::invalid_parameter("storage")),
            };

            let signer = homectl::load_signer_key(Path::new(homectl::DEFAULT_SIGNER_KEY_PATH))
                .map_err(|e| {
                    VarlinkError::new(
                        "io.systemd.Home.HomeOperationFailed",
                        json!({ "user": user, "message": e }),
                    )
                })?;
            let priv_block = abi::homed::HomedPrivileged {
                hashed_password: Vec::new(),
            };
            let privileged_hash_sha384 = homectl::compute_privileged_hash_sha384(&priv_block)
                .map_err(|e| {
                    VarlinkError::new(
                        "io.systemd.Home.HomeOperationFailed",
                        json!({ "user": user, "message": e }),
                    )
                })?;
            let record = HomedRecord {
                format: HOMED_RECORD_FORMAT.to_owned(),
                version: HOMED_RECORD_VERSION,
                user_name: user.to_owned(),
                uid,
                gid: uid,
                real_name,
                home_directory: format!("/home/{user}"),
                shell,
                member_of: Vec::new(),
                environment: Vec::new(),
                quota_bytes: None,
                storage,
                pqc_pubkey_b64: None,
                revision: 1,
                last_change_usec: current_unix_usec(),
                privileged_hash_sha384,
            };
            let signed_record = signer.sign_record(record.clone(), Some(priv_block)).map_err(|e| {
                VarlinkError::new(
                    "io.systemd.Home.HomeOperationFailed",
                    json!({ "user": user, "message": e }),
                )
            })?;
            let create_req = HomedCreateReq {
                signed_record,
                passphrase: None,
                image_size_bytes: disk_size_bytes,
                activate: false,
            };
            let resp = backend
                .home_create(&create_req)
                .map_err(|e| map_homed_io_err(user, e))?;
            Ok(VarlinkReply::ok(json!({
                "record": map_home_record(&record, resp.user.state),
            })))
        }
        "io.systemd.Home.Remove" => {
            let user = req_str(params, "user")?;
            if !valid_homed_username(user) {
                return Err(VarlinkError::invalid_parameter("user"));
            }
            let purge_storage = opt_bool(params, "purge_storage")?.unwrap_or(false);
            let resp = backend
                .home_remove(&HomedRemoveReq {
                    user_name: user.to_owned(),
                    purge_storage,
                })
                .map_err(|e| map_homed_io_err(user, e))?;
            Ok(VarlinkReply::ok(json!({
                "user": resp.user_name,
                "removed": true,
            })))
        }
        _ => Err(VarlinkError::method_not_found(method)),
    }
}

// ============================================================================
// 7. io.systemd.Credentials
// ============================================================================

fn handle_credentials<B: VarlinkBackend>(
    backend: &mut B,
    method: &str,
    params: &Value,
) -> Result<VarlinkReply, VarlinkError> {
    match method {
        "io.systemd.Credentials.HasTpm2" => {
            let st = backend.tpm_status().map_err(|e| {
                iface_err("io.systemd.Credentials", io_err_code(&e), e.to_string())
            })?;
            let active_bank = if st.has_tpm2 {
                st.active_bank
                    .map(|b| Value::String(b.as_str().to_owned()))
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            let diagnostic = if st.has_tpm2 {
                Value::Null
            } else {
                Value::String(TPM2_CREDS_DIAGNOSTIC.to_owned())
            };
            Ok(VarlinkReply::ok(json!({
                "status": {
                    "has_tpm2": st.has_tpm2,
                    "backend": st.backend,
                    "active_bank": active_bank,
                    "pre_unlock_pcrs": st.pre_unlock_pcrs,
                    "diagnostic": diagnostic,
                }
            })))
        }
        "io.systemd.Credentials.List" => {
            let unit = opt_str(params, "unit")?;
            let mut args = vec!["list".to_owned(), "--json".to_owned()];
            if let Some(u) = unit {
                args.push("--unit".to_owned());
                args.push(u.to_owned());
            }
            let (out, err, code) = backend.creds_exec(&args, None);
            if code != 0 {
                return Err(iface_err(
                    "io.systemd.Credentials",
                    "EIO",
                    err.unwrap_or_else(|| "systemd-creds list failed".to_owned()),
                ));
            }
            let doc: Value = out
                .as_deref()
                .and_then(|b| serde_json::from_slice(b).ok())
                .unwrap_or_else(|| json!({ "credentials": [] }));
            let creds: Vec<Value> = doc["credentials"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|c| {
                    let source = c["source"].as_str().unwrap_or("");
                    let encrypted = source != "runtime";
                    let name = c["cred_name"]
                        .as_str()
                        .or_else(|| c["name"].as_str())
                        .unwrap_or("");
                    json!({
                        "name": name,
                        "unit": c["unit_name"],
                        "path": c["path"].as_str().unwrap_or(""),
                        "encrypted": encrypted,
                        "scope": c["scope"],
                        "key_id": c["key_id_hex"],
                        "not_after": c["not_after_unix_s"],
                        "size_bytes": c["plaintext_len"].as_u64().unwrap_or(0),
                    })
                })
                .collect();
            Ok(VarlinkReply::ok(json!({ "credentials": creds })))
        }
        "io.systemd.Credentials.Encrypt" => {
            let plaintext_b64 = req_str(params, "plaintext_b64")?;
            let plaintext = Zeroizing::new(
                BASE64
                    .decode(plaintext_b64.as_bytes())
                    .map_err(|_| VarlinkError::invalid_parameter("plaintext_b64"))?,
            );
            let name = opt_str(params, "name")?;
            let unit = opt_str(params, "unit")?;
            let not_after = opt_u64(params, "not_after")?;
            let scope = opt_str(params, "scope")?;
            if let Some(sc) = scope
                && !matches!(sc, "host" | "org" | "custom")
            {
                return Err(VarlinkError::invalid_parameter("scope"));
            }
            let mut args = vec!["encrypt".to_owned()];
            if let Some(u) = unit {
                args.push(format!("--unit={u}"));
            }
            if let Some(n) = name {
                args.push(format!("--name={n}"));
            }
            if let Some(na) = not_after {
                args.push(format!("--not-after={na}"));
            }
            if let Some(sc) = scope {
                args.push(format!("--scope={sc}"));
            }
            args.push("-".to_owned());
            args.push("-".to_owned());

            let (out, err, code) = backend.creds_exec(&args, Some(&plaintext));
            if code != 0 {
                return Err(VarlinkError::new(
                    "io.systemd.Credentials.CredentialCryptoFailed",
                    json!({ "message": err.unwrap_or_else(|| "encrypt failed".to_owned()) }),
                ));
            }
            let ciphertext = out.unwrap_or_default();
            let key_id = pqc_auth::creds::inspect_cred_v1(&ciphertext)
                .map(|m| m.key_id_hex)
                .unwrap_or_default();
            Ok(VarlinkReply::ok(json!({
                "ciphertext_b64": BASE64.encode(&ciphertext),
                "key_id": key_id,
            })))
        }
        "io.systemd.Credentials.Decrypt" => {
            let ciphertext_b64 = req_str(params, "ciphertext_b64")?;
            let ciphertext = BASE64
                .decode(ciphertext_b64.as_bytes())
                .map_err(|_| VarlinkError::invalid_parameter("ciphertext_b64"))?;
            let name = opt_str(params, "name")?;
            let unit = opt_str(params, "unit")?;
            // Validate optional `now_unix` JSON type for IDL compatibility, but NEVER trust
            // caller-supplied timestamps as authoritative expiry time (H1): ALWAYS enforce
            // expiry strictly against the responder's own wall clock (`SystemTime::now()`).
            let _caller_now_unix = opt_u64(params, "now_unix")?;
            let responder_now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let meta = pqc_auth::creds::inspect_cred_v1(&ciphertext).ok();

            let mut args = vec!["decrypt".to_owned()];
            if let Some(u) = unit {
                args.push(format!("--unit={u}"));
                // H7 hardening: whenever `unit` is supplied, require strict unit binding so a
                // unit-scoped caller can never use `Credentials.Decrypt` as a decrypt oracle on
                // unbound host OSCR v1 or TPM2 OSTC1 credentials.
                args.push("--require-unit-binding".to_owned());
            }
            if let Some(n) = name {
                args.push(format!("--name={n}"));
            }
            args.push(format!("--timestamp={responder_now}"));
            args.push("-".to_owned());
            args.push("-".to_owned());

            let (out, err, code) = backend.creds_exec(&args, Some(&ciphertext));
            if code != 0 {
                return Err(VarlinkError::new(
                    "io.systemd.Credentials.CredentialCryptoFailed",
                    json!({ "message": err.unwrap_or_else(|| "decrypt failed".to_owned()) }),
                ));
            }
            let plaintext = Zeroizing::new(out.unwrap_or_default());
            let pt_b64 = Zeroizing::new(BASE64.encode(plaintext.as_slice()));
            let out_name = name
                .map(str::to_owned)
                .or_else(|| meta.as_ref().and_then(|m| m.cred_name.clone()));
            let out_unit = unit
                .map(str::to_owned)
                .or_else(|| meta.as_ref().and_then(|m| m.unit_name.clone()));
            Ok(VarlinkReply::ok(json!({
                "plaintext_b64": pt_b64.as_str(),
                "name": out_name,
                "unit": out_unit,
            })))
        }
        "io.systemd.Credentials.Setup" => {
            let location = opt_str(params, "location")?.unwrap_or("var");
            if !matches!(location, "var" | "boot") {
                return Err(VarlinkError::invalid_parameter("location"));
            }
            let force = opt_bool(params, "force")?.unwrap_or(false);
            let mut args = vec![
                "setup".to_owned(),
                format!("--location={location}"),
                "--json".to_owned(),
            ];
            if force {
                args.push("--force".to_owned());
            }
            let (out, err, code) = backend.creds_exec(&args, None);
            if code != 0 {
                return Err(VarlinkError::new(
                    "io.systemd.Credentials.CredentialCryptoFailed",
                    json!({ "message": err.unwrap_or_else(|| "setup failed".to_owned()) }),
                ));
            }
            let doc: Value = out
                .as_deref()
                .and_then(|b| serde_json::from_slice(b).ok())
                .unwrap_or_else(|| json!({}));
            Ok(VarlinkReply::ok(json!({
                "result": {
                    "location": location,
                    "key_id": doc["key_id_hex"].as_str().unwrap_or(""),
                    "public_key_path": doc["pub_path"].as_str().unwrap_or(""),
                    "created": doc["created"].as_bool().unwrap_or(false),
                }
            })))
        }
        _ => Err(VarlinkError::method_not_found(method)),
    }
}

// ============================================================================
// 8. io.systemd.Repart
// ============================================================================

fn map_repart_type(pt: RepartPartitionType) -> &'static str {
    match pt {
        RepartPartitionType::Esp => "esp",
        RepartPartitionType::Root => "root",
        RepartPartitionType::Usr => "usr",
        RepartPartitionType::Var => "var",
        RepartPartitionType::Home => "home",
        RepartPartitionType::Swap => "swap",
        RepartPartitionType::LinuxGeneric => "linux_generic",
    }
}

fn infer_repart_type(v: &RepartVolumeInfo) -> RepartPartitionType {
    if let Some(rt) = v.repart_type {
        return rt;
    }
    match v.role {
        Some(abi::volume::VolumeRole::Esp) => RepartPartitionType::Esp,
        Some(abi::volume::VolumeRole::Root) => RepartPartitionType::Root,
        Some(abi::volume::VolumeRole::Usr) => RepartPartitionType::Usr,
        Some(abi::volume::VolumeRole::Var) => RepartPartitionType::Var,
        Some(abi::volume::VolumeRole::Home) => RepartPartitionType::Home,
        _ => RepartPartitionType::LinuxGeneric,
    }
}

fn map_volume_partition(v: &RepartVolumeInfo) -> Value {
    let pt = infer_repart_type(v);
    json!({
        "volume": v.volume,
        "label": v.label,
        "partition_type": map_repart_type(pt),
        "type_guid": pt.dps_type_guid(),
        "partition_uuid": v.repart_uuid.as_deref().unwrap_or(&v.volume),
        "size_bytes": v.size_bytes,
        "min_bytes": null,
        "max_bytes": null,
        "encrypt": "off",
        "factory_reset": v.factory_reset,
        "metadata": {
            "mounted": v.mounted,
            "read_only": v.read_only,
            "role": v.role.map(|r| r.as_str()),
        }
    })
}

fn handle_repart<B: VarlinkBackend>(
    backend: &mut B,
    method: &str,
    params: &Value,
) -> Result<VarlinkReply, VarlinkError> {
    match method {
        "io.systemd.Repart.List" => {
            let resp = backend.repart_list().map_err(|e| {
                iface_err("io.systemd.Repart", io_err_code(&e), e.to_string())
            })?;
            let volumes: Vec<Value> = resp.volumes.iter().map(map_volume_partition).collect();
            Ok(VarlinkReply::ok(json!({ "volumes": volumes })))
        }
        "io.systemd.Repart.Inspect" => {
            let volume = req_str(params, "volume")?;
            let resp = backend.repart_list().map_err(|e| {
                iface_err("io.systemd.Repart", io_err_code(&e), e.to_string())
            })?;
            let found = resp.volumes.iter().find(|v| {
                v.volume == volume
                    || v.repart_uuid.as_deref() == Some(volume)
                    || v.label.as_deref() == Some(volume)
            });
            match found {
                Some(v) => Ok(VarlinkReply::ok(json!({
                    "partition": map_volume_partition(v),
                }))),
                None => Err(VarlinkError::new(
                    "io.systemd.Repart.NoSuchVolume",
                    json!({ "volume": volume }),
                )),
            }
        }
        "io.systemd.Repart.Grow" => {
            let volume = req_str(params, "volume")?;
            let target_bytes = req_u64(params, "target_bytes")?;
            if target_bytes == 0 {
                return Err(VarlinkError::invalid_parameter("target_bytes"));
            }
            let aligned = align_up_sector(target_bytes)
                .map_err(|_| VarlinkError::invalid_parameter("target_bytes"))?;
            let req = RepartGrowReq {
                volume: Some(volume.to_owned()),
                new_size_bytes: aligned,
                repart_type: None,
                repart_uuid: None,
                factory_reset: None,
            };
            req.validate()
                .map_err(|_| VarlinkError::invalid_parameter("target_bytes"))?;
            let resp = backend.repart_grow(&req).map_err(|e| {
                if os_posix::errno_of(&e) == Some(Errno::ENOENT) {
                    VarlinkError::new(
                        "io.systemd.Repart.NoSuchVolume",
                        json!({ "volume": volume }),
                    )
                } else {
                    VarlinkError::new(
                        "io.systemd.Repart.RepartOperationFailed",
                        json!({ "volume": volume, "message": e.to_string() }),
                    )
                }
            })?;
            Ok(VarlinkReply::ok(json!({
                "result": {
                    "volume": resp.volume,
                    "previous_bytes": resp.old_size_bytes,
                    "new_bytes": resp.new_size_bytes,
                    "grown": resp.grew,
                }
            })))
        }
        _ => Err(VarlinkError::method_not_found(method)),
    }
}

// ============================================================================
// VarlinkService Builder & Dispatcher Hub (Unit-Testable Without Sockets!)
// ============================================================================

/// Build a single per-socket [`VarlinkService`] hosting `org.varlink.service` + `interface_name`,
/// bridged onto `backend`.
pub fn build_interface_service<B: VarlinkBackend + 'static>(
    interface_name: &str,
    backend: Arc<Mutex<B>>,
) -> Result<VarlinkService, String> {
    let mut svc = VarlinkService::new(ServiceMeta::default());
    svc.register_builtin_interface(interface_name)
        .map_err(|e| e.to_string())?;

    let iface_owned = interface_name.to_owned();
    svc.register_interface_handler(interface_name, move |method, params, _caller| {
        let mut guard = lock_backend(&backend, &iface_owned)?;
        match iface_owned.as_str() {
            "io.systemd.Manager" => handle_manager(&mut *guard, method, params),
            "io.systemd.Boot" => handle_boot(&mut *guard, method, params),
            "io.systemd.SysUpdate" => handle_sysupdate(&mut *guard, method, params),
            "io.systemd.Sysext" => {
                handle_ext(&mut *guard, ExtensionClass::Sysext, "io.systemd.Sysext", method, params)
            }
            "io.systemd.Confext" => handle_ext(
                &mut *guard,
                ExtensionClass::Confext,
                "io.systemd.Confext",
                method,
                params,
            ),
            "io.systemd.Home" => handle_home(&mut *guard, method, params),
            "io.systemd.Credentials" => handle_credentials(&mut *guard, method, params),
            "io.systemd.Repart" => handle_repart(&mut *guard, method, params),
            other => Err(VarlinkError::interface_not_found(other)),
        }
    });
    Ok(svc)
}

/// Complete 8-socket `varlinkd` dispatch hub holding one [`VarlinkService`] per
/// `io.systemd.*` socket plus shared [`VarlinkBackend`] for UID resolution.
pub struct VarlinkDaemonHub<B: VarlinkBackend + 'static> {
    backend: Arc<Mutex<B>>,
    services: BTreeMap<String, VarlinkService>,
}

impl<B: VarlinkBackend + 'static> VarlinkDaemonHub<B> {
    pub fn new(backend: B) -> Self {
        let shared = Arc::new(Mutex::new(backend));
        let mut services = BTreeMap::new();
        for &iface in ALL_SYSTEMD_INTERFACES {
            let svc = build_interface_service(iface, Arc::clone(&shared))
                .expect("built-in systemd interface must register cleanly");
            services.insert(iface.to_owned(), svc);
        }
        Self {
            backend: shared,
            services,
        }
    }

    pub fn backend(&self) -> &Arc<Mutex<B>> {
        &self.backend
    }

    pub fn service_for(&self, iface: &str) -> Option<&VarlinkService> {
        self.services.get(iface)
    }

    /// Dispatch a single decoded [`VarlinkCall`] arriving on socket `iface` with kernel
    /// `SO_PEERCRED` `peer`.
    pub fn dispatch_local(&self, iface: &str, peer: PeerCred, call: &VarlinkCall) -> VarlinkResponse {
        let Some(svc) = self.services.get(iface) else {
            return VarlinkResponse::Error(VarlinkError::interface_not_found(iface));
        };
        let uid_resolver = |user: &str| -> Option<u32> {
            self.backend.lock().ok()?.resolve_user_uid(user)
        };
        svc.dispatch_local(peer, call, uid_resolver).into()
    }

    /// Process a single raw NUL-terminated wire frame arriving on socket `iface` with kernel
    /// `SO_PEERCRED` `peer`. Returns `None` when `call.oneway == true`.
    pub fn handle_wire_frame(
        &self,
        iface: &str,
        peer: PeerCred,
        frame: &[u8],
    ) -> Option<Vec<u8>> {
        let call = match decode_call_frame(frame) {
            Ok(c) => c,
            Err(err) => {
                let resp = VarlinkError::invalid_parameter(format!("frame: {err}"));
                return encode_frame(&resp).ok();
            }
        };
        let oneway = call.oneway;
        let response = self.dispatch_local(iface, peer, &call);
        if oneway {
            None
        } else {
            response.encode_frame().ok()
        }
    }
}

/// Ensure `/run/systemd` exists without failing on read-only `/` when already present.
#[cfg(any(target_os = "wasi", test))]
fn ensure_runtime_dir<S, M>(dir: &Path, stat_fn: S, mkdir_fn: M) -> Result<(), abi::Error>
where
    S: Fn(&Path) -> Result<abi::Stat, abi::Error>,
    M: FnOnce(&Path, u32) -> Result<(), abi::Error>,
{
    match stat_fn(dir) {
        Ok(st) if st.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(abi::Error::because(
                Errno::ENOTDIR,
                format!("{} is not a directory", dir.display()),
            ));
        }
        Err(e) if e.errno == Errno::ENOENT => {}
        Err(e) => return Err(e),
    }
    match mkdir_fn(dir, 0o755) {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.errno, Errno::EEXIST | Errno::EROFS) => match stat_fn(dir) {
            Ok(st) if st.is_dir() => Ok(()),
            Ok(_) => Err(abi::Error::because(
                Errno::ENOTDIR,
                format!("{} is not a directory", dir.display()),
            )),
            Err(_) => Err(e),
        },
        Err(e) => Err(e),
    }
}

/// Return all 8 canonical `(interface_name, socket_path)` bindings owned by `varlinkd`.
pub fn all_socket_bindings() -> Vec<(&'static str, String)> {
    ALL_SYSTEMD_INTERFACES
        .iter()
        .map(|&iface| (iface, socket_path_for_interface(iface)))
        .collect()
}

// ============================================================================
// WASI Non-Busy-Spinning `poll_oneoff` Daemon Runtime
// ============================================================================

#[cfg(target_os = "wasi")]
mod runtime {
    use super::*;
    use abi::socket::{SOCK_CLOEXEC, SOCK_NONBLOCK};
    use abi::{Call, Creds, Error};
    use os_posix::socket::{MSG_NOSIGNAL, UnixDatagram, UnixListener, UnixStream};
    use os_varlink::{MAX_VARLINK_FRAME_BYTES, VARLINK_SOCKET_DIR};
    use std::sync::atomic::{AtomicU32, Ordering};

    const SA_RESTART: u32 = 0x1000_0000;
    const POLL_TIMEOUT_NS: u64 = 50_000_000; // 50 ms stop-flag check; wakes immediately on fd events!

    static STOP: AtomicU32 = AtomicU32::new(0);

    #[unsafe(no_mangle)]
    pub extern "C" fn __os_varlinkd_signal(signal: u32) {
        if matches!(signal, 1 | 2 | 15) {
            let _ = STOP.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
        }
    }

    #[link(wasm_import_module = "wasix_32v1")]
    unsafe extern "C" {
        fn callback_signal(name: *const u8, len: usize);
    }

    #[link(wasm_import_module = "os")]
    unsafe extern "C" {
        fn sigaction(signal: u32, kind: u32, mask: u32, flags: u32) -> i32;
    }

    #[link(wasm_import_module = "wasi_snapshot_preview1")]
    unsafe extern "C" {
        fn poll_oneoff(
            in_ptr: *const u8,
            out_ptr: *mut u8,
            nsubscriptions: u32,
            nevents: *mut u32,
        ) -> u32;
    }

    fn install_signals() -> Result<(), Error> {
        let name = b"__os_varlinkd_signal";
        // SAFETY: valid exported callback name and scalar signal dispositions.
        unsafe {
            callback_signal(name.as_ptr(), name.len());
            let _ = sigaction(13, 1, 0, 0); // SIGPIPE -> SIG_IGN
            for sig in [1, 2, 15] {
                if sigaction(sig, 2, 0, SA_RESTART) < 0 {
                    return Err(Error::because(
                        Errno::EIO,
                        format!("sigaction({sig}) failed"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn io_errno(e: io::Error) -> Error {
        Error::because(os_posix::errno_of(&e).unwrap_or(Errno::EIO), e.to_string())
    }

    struct BoundListener {
        iface: &'static str,
        path: String,
        listener: UnixListener,
    }

    struct ClientConn {
        iface: &'static str,
        stream: UnixStream,
        peer: PeerCred,
        read_buf: Vec<u8>,
        write_buf: Vec<u8>,
        write_off: usize,
        eof_read: bool,
        closed: bool,
    }

    impl ClientConn {
        fn new(iface: &'static str, stream: UnixStream, peer: PeerCred) -> Self {
            Self {
                iface,
                stream,
                peer,
                read_buf: Vec::new(),
                write_buf: Vec::new(),
                write_off: 0,
                eof_read: false,
                closed: false,
            }
        }

        fn has_pending_write(&self) -> bool {
            self.write_off < self.write_buf.len()
        }

        fn flush_writes(&mut self) {
            while self.write_off < self.write_buf.len() {
                match self.stream.send(&self.write_buf[self.write_off..], MSG_NOSIGNAL) {
                    Ok(0) => {
                        self.closed = true;
                        break;
                    }
                    Ok(n) => {
                        self.write_off += n;
                    }
                    Err(Errno::EAGAIN) => break,
                    Err(Errno::EINTR) => continue,
                    Err(_) => {
                        self.closed = true;
                        break;
                    }
                }
            }
            if self.write_off >= self.write_buf.len() {
                self.write_buf.clear();
                self.write_off = 0;
            }
        }

        fn pump(&mut self, hub: &VarlinkDaemonHub<OsVarlinkBackend>) {
            self.flush_writes();
            if self.closed {
                return;
            }

            if !self.eof_read && self.write_buf.len() < MAX_PENDING_WRITE_BYTES {
                let mut tmp = [0u8; 8192];
                loop {
                    match self.stream.recv(&mut tmp, 0) {
                        Ok(0) => {
                            self.eof_read = true;
                            break;
                        }
                        Ok(n) => {
                            self.read_buf.extend_from_slice(&tmp[..n]);
                            if self.read_buf.len() > MAX_VARLINK_FRAME_BYTES {
                                let err = VarlinkError::invalid_parameter("frame_too_large");
                                if let Ok(frame) = encode_frame(&err) {
                                    self.write_buf.extend_from_slice(&frame);
                                    self.flush_writes();
                                }
                                self.closed = true;
                                return;
                            }
                        }
                        Err(Errno::EAGAIN) => break,
                        Err(Errno::EINTR) => continue,
                        Err(_) => {
                            self.closed = true;
                            return;
                        }
                    }
                }

                match drain_wire_frames(&mut self.read_buf) {
                    Ok(frames) => {
                        for frame in frames {
                            if let Some(reply_bytes) =
                                hub.handle_wire_frame(self.iface, self.peer, &frame)
                            {
                                self.write_buf.extend_from_slice(&reply_bytes);
                            }
                        }
                    }
                    Err(err) => {
                        let resp = VarlinkError::invalid_parameter(format!("framing: {err}"));
                        if let Ok(frame) = encode_frame(&resp) {
                            self.write_buf.extend_from_slice(&frame);
                            self.flush_writes();
                        }
                        self.closed = true;
                        return;
                    }
                }
            }

            self.flush_writes();
            if self.eof_read && !self.has_pending_write() {
                self.closed = true;
            }
        }
    }

    fn push_clock_sub(subs: &mut Vec<u8>, userdata: u64, timeout_ns: u64) {
        let mut entry = [0u8; 48];
        entry[0..8].copy_from_slice(&userdata.to_le_bytes());
        entry[8] = 0; // CLOCK
        entry[16..20].copy_from_slice(&1u32.to_le_bytes()); // MONOTONIC
        entry[24..32].copy_from_slice(&timeout_ns.to_le_bytes());
        entry[32..40].copy_from_slice(&1_000_000u64.to_le_bytes());
        subs.extend_from_slice(&entry);
    }

    fn push_fd_sub(subs: &mut Vec<u8>, userdata: u64, tag: u8, fd: u32) {
        let mut entry = [0u8; 48];
        entry[0..8].copy_from_slice(&userdata.to_le_bytes());
        entry[8] = tag; // 1 = FD_READ, 2 = FD_WRITE
        entry[16..20].copy_from_slice(&fd.to_le_bytes());
        subs.extend_from_slice(&entry);
    }

    fn poll_wait(listeners: &[BoundListener], clients: &[ClientConn]) {
        let cap = 1 + listeners.len() + clients.len() * 2;
        let mut subs = Vec::with_capacity(48 * cap);
        let mut count = 0u32;

        push_clock_sub(&mut subs, 0, POLL_TIMEOUT_NS);
        count += 1;

        for (idx, bl) in listeners.iter().enumerate() {
            push_fd_sub(&mut subs, (idx as u64) + 1, 1, bl.listener.as_raw_fd());
            count += 1;
        }
        for (idx, client) in clients.iter().enumerate() {
            let base = ((idx as u64) + 1) << 16;
            let fd = client.stream.as_raw_fd();
            if !client.eof_read {
                push_fd_sub(&mut subs, base | 1, 1, fd);
                count += 1;
            }
            if client.has_pending_write() {
                push_fd_sub(&mut subs, base | 2, 2, fd);
                count += 1;
            }
        }

        let mut events = vec![0u8; 32 * (count as usize)];
        let mut nevents = 0u32;
        // SAFETY: `subs` has `count * 48` valid bytes and `events` has `count * 32` writable bytes.
        let _ = unsafe { poll_oneoff(subs.as_ptr(), events.as_mut_ptr(), count, &mut nevents) };
    }

    fn remove_stale_socket(path: &str) -> Result<(), Error> {
        if let Ok(stat) = os_posix::stat(Path::new(path), false) {
            if stat.mode & abi::S_IFMT != abi::S_IFSOCK || stat.uid != 0 {
                return Err(Error::because(
                    Errno::EADDRINUSE,
                    format!("{path} exists and is not a root-owned socket"),
                ));
            }
            match UnixStream::connect(path) {
                Err(Errno::ECONNREFUSED) => {
                    std::fs::remove_file(path).map_err(io_errno)?;
                }
                _ => {
                    return Err(Error::because(
                        Errno::EADDRINUSE,
                        format!("{path} is already bound by an active daemon"),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn run() -> Result<(), Error> {
        os_posix::init_preopens().map_err(io_errno)?;
        install_signals()?;

        let creds: Creds = serde_json::from_value(
            os_posix::batch(&[Call::Getcreds])
                .map_err(io_errno)?
                .results
                .remove(0)
                .into_result()?,
        )
        .map_err(|_| Errno::EIO)?;
        if creds.uid != 0 {
            return Err(Error::because(Errno::EPERM, "varlinkd requires uid 0"));
        }

        // Ensure `/run` and `/run/systemd` exist.
        ensure_runtime_dir(
            Path::new("/run"),
            |p| os_posix::stat(p, false).map_err(io_errno),
            |p, mode| os_posix::mkdir(p, mode).map_err(io_errno),
        )?;
        ensure_runtime_dir(
            Path::new(VARLINK_SOCKET_DIR),
            |p| os_posix::stat(p, false).map_err(io_errno),
            |p, mode| os_posix::mkdir(p, mode).map_err(io_errno),
        )?;

        let mut listeners: Vec<BoundListener> = Vec::with_capacity(ALL_SYSTEMD_INTERFACES.len());
        for (iface, path) in all_socket_bindings() {
            if let Err(err) = remove_stale_socket(&path) {
                for bound in &listeners {
                    let _ = std::fs::remove_file(&bound.path);
                }
                return Err(err);
            }
            let listener = match UnixListener::bind_with_mode(&path, 0o666) {
                Ok(l) => l,
                Err(errno) => {
                    for bound in &listeners {
                        let _ = std::fs::remove_file(&bound.path);
                    }
                    return Err(Error::because(
                        errno,
                        format!("bind {path} failed: {}", errno.text()),
                    ));
                }
            };
            let _ = os_posix::chmod(Path::new(&path), 0o666);
            listener.set_nonblocking(true)?;
            listeners.push(BoundListener {
                iface,
                path,
                listener,
            });
        }

        let hub = VarlinkDaemonHub::new(OsVarlinkBackend);

        // Notify PID 1 READY=1 strictly AFTER all 8 sockets are bound!
        if let Ok(notify) = std::env::var("NOTIFY_SOCKET")
            && !notify.is_empty()
            && let Ok(dgram) = UnixDatagram::unbound()
        {
            let _ = dgram.send_to(
                b"READY=1\nSTATUS=varlinkd ready (8 io.systemd.* sockets)\n",
                &notify,
            );
        }

        let mut clients: Vec<ClientConn> = Vec::new();

        while STOP.load(Ordering::SeqCst) == 0 {
            for bl in &listeners {
                for _ in 0..16 {
                    if clients.len() >= MAX_ACTIVE_CLIENTS {
                        break;
                    }
                    match bl.listener.accept_flags(SOCK_NONBLOCK | SOCK_CLOEXEC) {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nonblocking(true);
                            clients.push(ClientConn::new(bl.iface, stream, peer));
                        }
                        Err(Errno::EAGAIN | Errno::EINTR) => break,
                        Err(e) => {
                            for bound in &listeners {
                                let _ = std::fs::remove_file(&bound.path);
                            }
                            return Err(e.into());
                        }
                    }
                }
            }

            for client in &mut clients {
                client.pump(&hub);
            }
            clients.retain(|c| !c.closed);

            if STOP.load(Ordering::SeqCst) != 0 {
                break;
            }
            poll_wait(&listeners, &clients);
        }

        for bound in &listeners {
            let _ = std::fs::remove_file(&bound.path);
        }
        Ok(())
    }
}

pub fn run(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return 0;
    }
    if let Some(arg) = args.first() {
        eprintln!("varlinkd: unsupported option '{arg}'");
        return 2;
    }
    #[cfg(target_os = "wasi")]
    {
        match runtime::run() {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("varlinkd: {err}");
                1
            }
        }
    }
    #[cfg(not(target_os = "wasi"))]
    {
        eprintln!("varlinkd: service daemon requires the OS WASI runtime");
        1
    }
}

// ============================================================================
// Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bless_boot::errno_io;
    use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;
    use abi::boot::BlsEntrySource;
    use abi::boot_ctl::{ActiveBootAttempt, BootAttemptStatus, BootEntryAttemptRecord};
    use abi::ext_ctl::{ActiveExtInfo, ExtCandidateInfo, ExtensionScope};
    use abi::homed::{HomedSignature, HomedUserSummary};
    use abi::tpm_ctl::TpmEventLogEntry;
    use abi::volume::VolumeRole;
    use os_varlink::{ERR_INVALID_PARAMETER, ERR_PERMISSION_DENIED, decode_response_frame};
    use pqc_auth::creds::{CredKeyScope, HostCredKeypair};

    struct MockVarlinkBackend {
        units: BTreeMap<String, service::UnitView>,
        boot_status: BootStatusResp,
        security_state: SecurityStateRecord,
        sysext_merged: bool,
        confext_merged: bool,
        pcr14_extended: bool,
        homes: BTreeMap<String, (HomedRecord, HomedUserState)>,
        volumes: Vec<RepartVolumeInfo>,
        tpm: MockTpmCtlBackend,
        cred_dir: std::path::PathBuf,
        last_sysupdate_args: Vec<String>,
        soft_reboot_called: bool,
    }

    impl MockVarlinkBackend {
        fn new(tpm: MockTpmCtlBackend) -> Self {
            let mut nonce = [0u8; 8];
            getrandom::fill(&mut nonce).unwrap();
            let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            let cred_dir = std::env::temp_dir().join(format!("os-varlinkd-test-{hex}"));
            std::fs::create_dir_all(&cred_dir).unwrap();
            let kp = HostCredKeypair::generate_with_meta(CredKeyScope::Host, 1_700_000_000).unwrap();
            crate::systemd_creds::write_file_atomic_mode(
                &cred_dir.join(crate::systemd_creds::HOST_KEY_FILENAME),
                kp.to_json_file().unwrap().as_bytes(),
                0o600,
            )
            .unwrap();
            crate::systemd_creds::write_file_atomic_mode(
                &cred_dir.join(crate::systemd_creds::HOST_PUB_JSON_FILENAME),
                kp.public_json().unwrap().as_bytes(),
                0o644,
            )
            .unwrap();

            let mut units = BTreeMap::new();
            units.insert(
                "varlinkd.service".into(),
                service::UnitView {
                    name: "varlinkd.service".into(),
                    kind: "service".into(),
                    state: "active".into(),
                    enabled: true,
                    pid: Some(42),
                    attempts: 1,
                    status_text: Some("varlinkd ready".into()),
                    last_error: None,
                    cgroup: Some("/services/varlinkd.service".into()),
                    resources: None,
                },
            );
            units.insert(
                "netd.service".into(),
                service::UnitView {
                    name: "netd.service".into(),
                    kind: "service".into(),
                    state: "inactive".into(),
                    enabled: true,
                    pid: None,
                    attempts: 0,
                    status_text: None,
                    last_error: None,
                    cgroup: None,
                    resources: None,
                },
            );

            let mut entries = BTreeMap::new();
            entries.insert(
                "local:os-local.conf".into(),
                BootEntryAttemptRecord {
                    qualified_id: "local:os-local.conf".into(),
                    tries_left: 3,
                    tries_done: 1,
                    status: BootAttemptStatus::Good,
                    release_seq: Some(12),
                    last_attempt_id: 5,
                    last_blessed_attempt_id: Some(5),
                    updated_at_sec: 1_700_000_000,
                },
            );
            let boot_status = BootStatusResp {
                active_attempt: Some(ActiveBootAttempt {
                    attempt_id: 5,
                    qualified_id: "local:os-local.conf".into(),
                    source: BlsEntrySource::Local,
                    release_seq: Some(12),
                    uki_sha384: "a".repeat(96),
                    initrd_sha384: Some("b".repeat(96)),
                    started_at_sec: 1_700_000_000,
                    status: BootAttemptStatus::Good,
                    fallback_used: false,
                }),
                entries,
                soft_reboot_count: 1,
                factory_reset_pending: false,
            };

            let mut sec = SecurityStateRecord::new();
            sec.trust_epoch = 3;
            sec.min_release_seq = 10;
            sec.committed_trust_sha384 = Some("c".repeat(96));
            sec.updated_at_sec = 1_700_000_000;

            let mut homes = BTreeMap::new();
            homes.insert(
                "alice".into(),
                (
                    HomedRecord {
                        format: HOMED_RECORD_FORMAT.into(),
                        version: HOMED_RECORD_VERSION,
                        user_name: "alice".into(),
                        uid: 60001,
                        gid: 60001,
                        real_name: "Alice".into(),
                        home_directory: "/home/alice".into(),
                        shell: "/bin/sh".into(),
                        member_of: vec!["wheel".into()],
                        environment: vec!["LANG=C.UTF-8".into()],
                        quota_bytes: None,
                        storage: HomedStorage::Luks2 {
                            image_path: "/home/alice.home".into(),
                            luks_uuid: "11111111-2222-4333-8444-555555555555".into(),
                            luks_cipher: HOMED_LUKS_CIPHER.into(),
                            luks_volume_key_size: HOMED_LUKS_VOLUME_KEY_SIZE,
                        },
                        pqc_pubkey_b64: None,
                        revision: 2,
                        last_change_usec: 1_700_000_000_000_000,
                        privileged_hash_sha384: "d".repeat(96),
                    },
                    HomedUserState::Inactive,
                ),
            );
            homes.insert(
                "bob".into(),
                (
                    HomedRecord {
                        format: HOMED_RECORD_FORMAT.into(),
                        version: HOMED_RECORD_VERSION,
                        user_name: "bob".into(),
                        uid: 60002,
                        gid: 60002,
                        real_name: "Bob".into(),
                        home_directory: "/home/bob".into(),
                        shell: "/bin/sh".into(),
                        member_of: Vec::new(),
                        environment: Vec::new(),
                        quota_bytes: None,
                        storage: HomedStorage::CowfsCloud {
                            volume_id: "home:bob".into(),
                            tenant: None,
                        },
                        pqc_pubkey_b64: None,
                        revision: 1,
                        last_change_usec: 1_700_000_000_000_000,
                        privileged_hash_sha384: "e".repeat(96),
                    },
                    HomedUserState::Active,
                ),
            );

            let volumes = vec![RepartVolumeInfo {
                volume: "var-vol".into(),
                label: Some("os-var".into()),
                role: Some(VolumeRole::Var),
                repart_type: Some(RepartPartitionType::Var),
                repart_uuid: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into()),
                factory_reset: true,
                size_bytes: 8 * 1024 * 1024,
                mounted: true,
                read_only: false,
            }];

            Self {
                units,
                boot_status,
                security_state: sec,
                sysext_merged: false,
                confext_merged: false,
                pcr14_extended: false,
                homes,
                volumes,
                tpm,
                cred_dir,
                last_sysupdate_args: Vec::new(),
                soft_reboot_called: false,
            }
        }
    }

    impl Drop for MockVarlinkBackend {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.cred_dir);
        }
    }

    impl VarlinkBackend for MockVarlinkBackend {
        fn manager_send_control(&mut self, request: Value) -> Result<service::Reply, VarlinkError> {
            let op = request["op"].as_str().unwrap_or("");
            let unit = request["unit"].as_str().unwrap_or("");
            match op {
                "list" => Ok(service::Reply::Units {
                    units: self.units.values().cloned().collect(),
                }),
                "status" => match self.units.get(unit) {
                    Some(u) => Ok(service::Reply::Unit { unit: u.clone() }),
                    None => Ok(service::Reply::Error {
                        errno: Errno::ENOENT,
                        message: format!("unknown unit '{unit}'"),
                    }),
                },
                "start" | "restart" | "reload" => match self.units.get_mut(unit) {
                    Some(u) => {
                        u.state = "active".into();
                        u.attempts += 1;
                        Ok(service::Reply::Unit { unit: u.clone() })
                    }
                    None => Ok(service::Reply::Error {
                        errno: Errno::ENOENT,
                        message: format!("unknown unit '{unit}'"),
                    }),
                },
                "stop" => match self.units.get_mut(unit) {
                    Some(u) => {
                        u.state = "inactive".into();
                        Ok(service::Reply::Unit { unit: u.clone() })
                    }
                    None => Ok(service::Reply::Error {
                        errno: Errno::ENOENT,
                        message: format!("unknown unit '{unit}'"),
                    }),
                },
                "soft_reboot" => {
                    self.soft_reboot_called = true;
                    Ok(service::Reply::Ok {
                        message: Some("soft-reboot queued".into()),
                    })
                }
                _ => Ok(service::Reply::Error {
                    errno: Errno::EINVAL,
                    message: "bad op".into(),
                }),
            }
        }

        fn boot_status(&mut self) -> io::Result<BootStatusResp> {
            Ok(self.boot_status.clone())
        }
        fn boot_bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp> {
            let active = self
                .boot_status
                .active_attempt
                .as_mut()
                .ok_or_else(|| errno_io(Errno::ENOENT, "no active attempt"))?;
            active.status = req.action.into();
            let entry = self
                .boot_status
                .entries
                .get_mut(&active.qualified_id)
                .unwrap();
            entry.status = req.action.into();
            Ok(BootBlessResp {
                attempt: active.clone(),
                entry: entry.clone(),
            })
        }
        fn boot_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(self.security_state.clone())
        }
        fn boot_sync_security_state(
            &mut self,
            _req: &BootSyncSecurityStateReq,
        ) -> io::Result<SecurityStateRecord> {
            self.security_state.trust_epoch += 1;
            Ok(self.security_state.clone())
        }
        fn boot_factory_reset(
            &mut self,
            req: &BootFactoryResetReq,
        ) -> io::Result<BootFactoryResetResp> {
            Ok(BootFactoryResetResp {
                scope: req.scope,
                local_var_shredded: true,
                cloud_var_purged: req.scope == BootFactoryResetScope::LocalAndCloudVar,
                purged_cloud_wraps: 0,
                purged_cloud_snapshots: 0,
                security_state_preserved: true,
                preserved_min_release_seq: self.security_state.min_release_seq,
                preserved_next_attempt_id: 6,
                reboot_armed: false,
            })
        }
        fn boot_soft_reboot_check(
            &mut self,
            req: &BootSoftRebootCheckReq,
        ) -> io::Result<BootSoftRebootCheckResp> {
            Ok(BootSoftRebootCheckResp {
                eligible: true,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: req
                    .target_qualified_id
                    .clone()
                    .or_else(|| Some("local:os-local.conf".into())),
                reason: None,
            })
        }
        fn boot_soft_reboot_prepare(
            &mut self,
            req: &BootSoftRebootPrepareReq,
        ) -> io::Result<BootSoftRebootPrepareResp> {
            Ok(BootSoftRebootPrepareResp {
                prepared: true,
                nextroot_path: "/run/nextroot".into(),
                target_qualified_id: req
                    .target_qualified_id
                    .clone()
                    .unwrap_or_else(|| "local:os-local.conf".into()),
                attempt_id: 6,
                init_path: "/usr/bin/init".into(),
            })
        }

        fn sysupdate_exec(&mut self, args: &[String]) -> (Option<String>, Option<String>, i32) {
            self.last_sysupdate_args = args.to_vec();
            match args.first().map(String::as_str) {
                Some("list") => (
                    Some(
                        json!({
                            "metadata_stale": false,
                            "items": [{
                                "slug": "os-core",
                                "version": "2.1.0",
                                "release_seq": 15,
                                "allowed_by_min_release_seq": true,
                                "revoked": false,
                            }]
                        })
                        .to_string(),
                    ),
                    None,
                    0,
                ),
                Some("check") => (
                    Some(
                        json!({
                            "metadata_stale": false,
                            "updates_available": true,
                            "freshness": { "expires_at": 1_700_086_400u64 },
                            "candidates": [{ "version": "2.1.0", "release_seq": 15 }]
                        })
                        .to_string(),
                    ),
                    None,
                    0,
                ),
                Some("update") => (
                    Some(
                        json!({
                            "staged": [{
                                "bls_qualified_id": "local:os-core-2.1.0.conf",
                                "release_seq": 15,
                                "tries_registered": 3,
                                "pcrlock_updated": true,
                            }]
                        })
                        .to_string(),
                    ),
                    None,
                    0,
                ),
                Some("vacuum") => (
                    Some(
                        json!({
                            "pruned_entries": ["local:os-core-1.0.0.conf"],
                            "protected_entries": ["local:os-local.conf"],
                        })
                        .to_string(),
                    ),
                    None,
                    0,
                ),
                _ => (None, Some("unknown sysupdate op".into()), 1),
            }
        }

        fn ext_status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp> {
            let merged = match req.class {
                ExtensionClass::Sysext => self.sysext_merged,
                ExtensionClass::Confext => self.confext_merged,
            };
            let hierarchies = req.class.hierarchies().iter().map(|s| (*s).to_owned()).collect();
            let active = if merged {
                vec![ActiveExtInfo {
                    name: "demo-ext".into(),
                    version: "1.0".into(),
                    path: "/var/lib/extensions/demo-ext.raw".into(),
                    source_dir: "/var/lib/extensions".into(),
                    hierarchies: vec!["/usr".into()],
                    scope: vec![ExtensionScope::System],
                    reload_manager: false,
                    root_digest_sha384: "f".repeat(96),
                    publisher: "official".into(),
                }]
            } else {
                Vec::new()
            };
            Ok(ExtStatusResp {
                class: req.class,
                merged,
                hierarchies,
                volatile: false,
                active,
                host_os_release: None,
            })
        }
        fn ext_list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp> {
            Ok(ExtListResp {
                class: req.class,
                candidates: vec![ExtCandidateInfo {
                    name: "demo-ext".into(),
                    version: Some("1.0".into()),
                    path: "/var/lib/extensions/demo-ext.raw".into(),
                    source_dir: "/var/lib/extensions".into(),
                    selected: true,
                    merged: self.sysext_merged,
                    verified: true,
                    rejection_reason: None,
                    scope: vec![ExtensionScope::System],
                    reload_manager: false,
                    root_digest_sha384: Some("f".repeat(96)),
                    publisher: Some("official".into()),
                }],
            })
        }
        fn ext_merge(&mut self, req: &ExtMergeReq) -> io::Result<ExtMergeResp> {
            match req.class {
                ExtensionClass::Sysext => self.sysext_merged = true,
                ExtensionClass::Confext => self.confext_merged = true,
            }
            self.pcr14_extended = true;
            Ok(ExtMergeResp {
                class: req.class,
                active: Vec::new(),
                rejected: Vec::new(),
                reload_manager_requested: false,
            })
        }
        fn ext_unmerge(&mut self, req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp> {
            match req.class {
                ExtensionClass::Sysext => self.sysext_merged = false,
                ExtensionClass::Confext => self.confext_merged = false,
            }
            Ok(ExtUnmergeResp {
                class: req.class,
                unmerged: vec!["demo-ext".into()],
                reload_manager_requested: false,
            })
        }
        fn ext_refresh(&mut self, req: &ExtRefreshReq) -> io::Result<ExtRefreshResp> {
            match req.class {
                ExtensionClass::Sysext => self.sysext_merged = true,
                ExtensionClass::Confext => self.confext_merged = true,
            }
            Ok(ExtRefreshResp {
                class: req.class,
                active: Vec::new(),
                rejected: Vec::new(),
                reload_manager_requested: false,
            })
        }

        fn home_list(&mut self, _req: &HomedListReq) -> io::Result<HomedListResp> {
            let users = self
                .homes
                .values()
                .map(|(rec, st)| HomedUserSummary {
                    user_name: rec.user_name.clone(),
                    uid: rec.uid,
                    gid: rec.gid,
                    real_name: rec.real_name.clone(),
                    home_directory: rec.home_directory.clone(),
                    shell: rec.shell.clone(),
                    member_of: rec.member_of.clone(),
                    storage_kind: rec.storage.kind_str().to_owned(),
                    state: *st,
                    revision: rec.revision,
                    signer_key_id: "0".repeat(96),
                })
                .collect();
            Ok(HomedListResp { users })
        }
        fn home_inspect(&mut self, req: &HomedInspectReq) -> io::Result<HomedInspectResp> {
            let (rec, st) = self
                .homes
                .get(&req.user_name)
                .ok_or_else(|| errno_io(Errno::ENOENT, "unknown user"))?;
            Ok(HomedInspectResp {
                record: rec.clone(),
                signature: HomedSignature {
                    alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                    signer_key_id: "0".repeat(96),
                    sig_b64: String::new(),
                },
                state: *st,
                active_mount: None,
                mapper_name: None,
            })
        }
        fn home_activate(&mut self, req: &HomedActivateReq) -> io::Result<HomedActivateResp> {
            let (rec, st) = self
                .homes
                .get_mut(&req.user_name)
                .ok_or_else(|| errno_io(Errno::ENOENT, "unknown user"))?;
            *st = HomedUserState::Active;
            Ok(HomedActivateResp {
                user: HomedUserSummary {
                    user_name: rec.user_name.clone(),
                    uid: rec.uid,
                    gid: rec.gid,
                    real_name: rec.real_name.clone(),
                    home_directory: rec.home_directory.clone(),
                    shell: rec.shell.clone(),
                    member_of: rec.member_of.clone(),
                    storage_kind: rec.storage.kind_str().to_owned(),
                    state: *st,
                    revision: rec.revision,
                    signer_key_id: "0".repeat(96),
                },
                mount_point: rec.home_directory.clone(),
                mapper_name: None,
            })
        }
        fn home_deactivate(&mut self, req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp> {
            let (_, st) = self
                .homes
                .get_mut(&req.user_name)
                .ok_or_else(|| errno_io(Errno::ENOENT, "unknown user"))?;
            *st = HomedUserState::Inactive;
            Ok(HomedDeactivateResp {
                user_name: req.user_name.clone(),
                deactivated: true,
            })
        }
        fn home_create(&mut self, req: &HomedCreateReq) -> io::Result<HomedCreateResp> {
            let rec = req.signed_record.record.clone();
            if self.homes.contains_key(&rec.user_name) {
                return Err(errno_io(Errno::EEXIST, "exists"));
            }
            self.homes
                .insert(rec.user_name.clone(), (rec.clone(), HomedUserState::Inactive));
            Ok(HomedCreateResp {
                user: HomedUserSummary {
                    user_name: rec.user_name,
                    uid: rec.uid,
                    gid: rec.gid,
                    real_name: rec.real_name,
                    home_directory: rec.home_directory,
                    shell: rec.shell,
                    member_of: rec.member_of,
                    storage_kind: rec.storage.kind_str().to_owned(),
                    state: HomedUserState::Inactive,
                    revision: rec.revision,
                    signer_key_id: "0".repeat(96),
                },
            })
        }
        fn home_remove(&mut self, req: &HomedRemoveReq) -> io::Result<HomedRemoveResp> {
            self.homes
                .remove(&req.user_name)
                .ok_or_else(|| errno_io(Errno::ENOENT, "unknown user"))?;
            Ok(HomedRemoveResp {
                user_name: req.user_name.clone(),
                removed_storage: req.purge_storage,
            })
        }

        fn tpm_status(&mut self) -> io::Result<TpmStatusResp> {
            self.tpm.status()
        }
        fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp> {
            let mut log = self.tpm.event_log()?;
            if self.pcr14_extended {
                log.events.push(TpmEventLogEntry {
                    sequence: 1,
                    timestamp_sec: 1_700_000_000,
                    pcr: STAGE2_EXT_PCR,
                    bank: self.tpm.bank,
                    event_type: "sysext-merge".into(),
                    description: "demo-ext".into(),
                    event_digest_hex: "a".repeat(96),
                    pcr_after_hex: "b".repeat(96),
                });
            }
            Ok(log)
        }
        fn creds_exec(
            &mut self,
            args: &[String],
            stdin_override: Option<&[u8]>,
        ) -> (Option<Vec<u8>>, Option<String>, i32) {
            let mut patched = args.to_vec();
            if matches!(
                patched.first().map(String::as_str),
                Some("encrypt" | "decrypt" | "setup")
            ) {
                patched.insert(1, format!("--key-dir={}", self.cred_dir.display()));
            }
            systemd_creds::run_with_stdin_and_tpm(&patched, stdin_override, &mut self.tpm)
        }

        fn repart_list(&mut self) -> io::Result<RepartListResp> {
            Ok(RepartListResp {
                volumes: self.volumes.clone(),
            })
        }
        fn repart_grow(&mut self, req: &RepartGrowReq) -> io::Result<RepartGrowResp> {
            let name = req.volume.as_deref().unwrap_or("");
            let v = self
                .volumes
                .iter_mut()
                .find(|v| v.volume == name)
                .ok_or_else(|| errno_io(Errno::ENOENT, "missing volume"))?;
            let old = v.size_bytes;
            v.size_bytes = req.new_size_bytes;
            Ok(RepartGrowResp {
                volume: v.volume.clone(),
                old_size_bytes: old,
                new_size_bytes: v.size_bytes,
                grew: v.size_bytes > old,
                factory_reset: v.factory_reset,
            })
        }
    }

    fn root_peer() -> PeerCred {
        PeerCred {
            pid: 100,
            uid: 0,
            gid: 0,
        }
    }

    fn user_peer(uid: u32) -> PeerCred {
        PeerCred {
            pid: 200,
            uid,
            gid: uid,
        }
    }

    #[test]
    fn varlinkd_dispatches_all_8_interfaces_and_enforces_so_peercred_matrix() {
        let hub = VarlinkDaemonHub::new(MockVarlinkBackend::new(
            MockTpmCtlBackend::software_vault(),
        ));

        // 0. All 8 canonical sockets registered & introspectable by unprivileged uid 1000.
        assert_eq!(all_socket_bindings().len(), 8);
        for (iface, path) in all_socket_bindings() {
            assert_eq!(path, format!("/run/systemd/{iface}"));
            let info = hub
                .dispatch_local(
                    iface,
                    user_peer(1000),
                    &VarlinkCall::empty("org.varlink.service.GetInfo"),
                )
                .into_result()
                .unwrap();
            let ifaces = info.parameters["interfaces"].as_array().unwrap();
            assert!(ifaces.iter().any(|v| v == iface));
            assert!(ifaces.iter().any(|v| v == "org.varlink.service"));
        }

        // 1. io.systemd.Manager: non-root can ListUnits/Describe, DENIED StartUnit/ReloadUnit; root allowed!
        let list = hub
            .dispatch_local(
                "io.systemd.Manager",
                user_peer(1000),
                &VarlinkCall::empty("io.systemd.Manager.ListUnits"),
            )
            .into_result()
            .unwrap();
        assert_eq!(list.parameters["units"].as_array().unwrap().len(), 2);

        let denied = hub
            .dispatch_local(
                "io.systemd.Manager",
                user_peer(1000),
                &VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "netd.service" })),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(denied.error, ERR_PERMISSION_DENIED);

        let started = hub
            .dispatch_local(
                "io.systemd.Manager",
                root_peer(),
                &VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "netd.service" })),
            )
            .into_result()
            .unwrap();
        assert_eq!(started.parameters["status"]["state"], "active");

        let reloaded = hub
            .dispatch_local(
                "io.systemd.Manager",
                root_peer(),
                &VarlinkCall::new("io.systemd.Manager.ReloadUnit", json!({ "unit": "netd.service" })),
            )
            .into_result()
            .unwrap();
        assert_eq!(reloaded.parameters["status"]["attempts"], 2);

        // 2. io.systemd.Boot: non-root GetStatus ok, Bless/FactoryReset DENIED; root ok!
        let boot_st = hub
            .dispatch_local(
                "io.systemd.Boot",
                user_peer(1000),
                &VarlinkCall::empty("io.systemd.Boot.GetStatus"),
            )
            .into_result()
            .unwrap();
        assert_eq!(boot_st.parameters["status"]["active_entry_id"], "local:os-local.conf");

        let boot_denied = hub
            .dispatch_local(
                "io.systemd.Boot",
                user_peer(1000),
                &VarlinkCall::new("io.systemd.Boot.Bless", json!({ "action": "good" })),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(boot_denied.error, ERR_PERMISSION_DENIED);

        let reset = hub
            .dispatch_local(
                "io.systemd.Boot",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Boot.FactoryReset",
                    json!({ "confirm": FACTORY_RESET_CONFIRM }),
                ),
            )
            .into_result()
            .unwrap();
        assert_eq!(reset.parameters["reset_completed"], true);
        assert_eq!(reset.parameters["preserved_security_epoch"], 3);

        // 3. io.systemd.SysUpdate: Check + Update + Vacuum.
        let upd = hub
            .dispatch_local(
                "io.systemd.SysUpdate",
                root_peer(),
                &VarlinkCall::new("io.systemd.SysUpdate.Update", json!({ "reboot_mode": "none" })),
            )
            .into_result()
            .unwrap();
        assert_eq!(upd.parameters["result"]["updated"], true);
        assert_eq!(upd.parameters["result"]["pcrlock_updated"], true);

        // 4 & 5. io.systemd.Sysext & Confext: Merge extends PCR 14, Status reflects it.
        let ext_denied = hub
            .dispatch_local(
                "io.systemd.Sysext",
                user_peer(1000),
                &VarlinkCall::empty("io.systemd.Sysext.Merge"),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(ext_denied.error, ERR_PERMISSION_DENIED);

        let merged = hub
            .dispatch_local(
                "io.systemd.Sysext",
                root_peer(),
                &VarlinkCall::empty("io.systemd.Sysext.Merge"),
            )
            .into_result()
            .unwrap();
        assert_eq!(merged.parameters["status"]["merged"], true);
        assert_eq!(merged.parameters["status"]["pcr14_extended"], true);

        // 6. io.systemd.Home: self-UID (60001 -> alice) ALLOWED, cross-UID (60001 -> bob) DENIED!
        let self_insp = hub
            .dispatch_local(
                "io.systemd.Home",
                user_peer(60001),
                &VarlinkCall::new("io.systemd.Home.Inspect", json!({ "user": "alice" })),
            )
            .into_result()
            .unwrap();
        assert_eq!(self_insp.parameters["record"]["uid"], 60001);
        assert!(self_insp.parameters["record"].get("hashed_password").is_none());

        let cross_denied = hub
            .dispatch_local(
                "io.systemd.Home",
                user_peer(60001),
                &VarlinkCall::new("io.systemd.Home.Inspect", json!({ "user": "bob" })),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(cross_denied.error, ERR_PERMISSION_DENIED);

        let self_act = hub
            .dispatch_local(
                "io.systemd.Home",
                user_peer(60001),
                &VarlinkCall::new("io.systemd.Home.Activate", json!({ "user": "alice" })),
            )
            .into_result()
            .unwrap();
        assert_eq!(self_act.parameters["record"]["state"], "active");

        // 7. io.systemd.Credentials: HasTpm2 honest false on SoftwareVault + Encrypt/Decrypt roundtrip!
        let tpm_st = hub
            .dispatch_local(
                "io.systemd.Credentials",
                user_peer(1000),
                &VarlinkCall::empty("io.systemd.Credentials.HasTpm2"),
            )
            .into_result()
            .unwrap();
        assert_eq!(tpm_st.parameters["status"]["has_tpm2"], false);
        assert_eq!(tpm_st.parameters["status"]["backend"], "software-vault");

        let enc = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Encrypt",
                    json!({
                        "plaintext_b64": BASE64.encode(b"varlink-secret-42"),
                        "unit": "demo.service",
                        "name": "tok",
                    }),
                ),
            )
            .into_result()
            .unwrap();
        let ct_b64 = enc.parameters["ciphertext_b64"].as_str().unwrap().to_owned();
        let dec = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Decrypt",
                    json!({
                        "ciphertext_b64": ct_b64,
                        "unit": "demo.service",
                        "name": "tok",
                    }),
                ),
            )
            .into_result()
            .unwrap();
        assert_eq!(
            BASE64
                .decode(dec.parameters["plaintext_b64"].as_str().unwrap())
                .unwrap(),
            b"varlink-secret-42"
        );

        // 8. io.systemd.Repart: List + Inspect + Grow (root-only).
        let rep_denied = hub
            .dispatch_local(
                "io.systemd.Repart",
                user_peer(1000),
                &VarlinkCall::new(
                    "io.systemd.Repart.Grow",
                    json!({ "volume": "var-vol", "target_bytes": 16 * 1024 * 1024 }),
                ),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(rep_denied.error, ERR_PERMISSION_DENIED);

        let grown = hub
            .dispatch_local(
                "io.systemd.Repart",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Repart.Grow",
                    json!({ "volume": "var-vol", "target_bytes": 16 * 1024 * 1024 }),
                ),
            )
            .into_result()
            .unwrap();
        assert_eq!(grown.parameters["result"]["grown"], true);
        assert_eq!(grown.parameters["result"]["new_bytes"], 16 * 1024 * 1024);

        // Wire framing roundtrip via `handle_wire_frame`!
        let call_frame = encode_frame(&VarlinkCall::empty("io.systemd.Boot.GetSecurityState")).unwrap();
        let reply_frame = hub
            .handle_wire_frame("io.systemd.Boot", user_peer(1000), &call_frame)
            .unwrap();
        let decoded = decode_response_frame(&reply_frame).unwrap().into_result().unwrap();
        assert_eq!(decoded.parameters["security_state"]["min_release_seq"], 10);
    }

    #[test]
    fn ensure_runtime_dir_handles_existing_missing_and_non_dir() {
        let dir_stat = abi::Stat {
            mode: abi::S_IFDIR | 0o755,
            ..abi::Stat::default()
        };
        let file_stat = abi::Stat {
            mode: abi::S_IFREG | 0o644,
            ..abi::Stat::default()
        };
        assert!(
            ensure_runtime_dir(
                Path::new("/run/systemd"),
                |_| Ok(dir_stat.clone()),
                |_, _| Err(abi::Error::new(Errno::EROFS)),
            )
            .is_ok()
        );
        assert!(
            ensure_runtime_dir(
                Path::new("/run/systemd"),
                |_| Err(abi::Error::new(Errno::ENOENT)),
                |_, mode| {
                    assert_eq!(mode, 0o755);
                    Ok(())
                },
            )
            .is_ok()
        );
        let err = ensure_runtime_dir(
            Path::new("/run/systemd"),
            |_| Ok(file_stat.clone()),
            |_, _| unreachable!(),
        )
        .unwrap_err();
        assert_eq!(err.errno, Errno::ENOTDIR);
    }

    #[test]
    fn sysext_and_confext_unmerge_reject_selective_extension_parameter() {
        let hub = VarlinkDaemonHub::new(MockVarlinkBackend::new(
            MockTpmCtlBackend::software_vault(),
        ));

        // Merge both sysext and confext first.
        let m_sys = hub
            .dispatch_local(
                "io.systemd.Sysext",
                root_peer(),
                &VarlinkCall::empty("io.systemd.Sysext.Merge"),
            )
            .into_result()
            .unwrap();
        assert_eq!(m_sys.parameters["status"]["merged"], true);

        let m_conf = hub
            .dispatch_local(
                "io.systemd.Confext",
                root_peer(),
                &VarlinkCall::empty("io.systemd.Confext.Merge"),
            )
            .into_result()
            .unwrap();
        assert_eq!(m_conf.parameters["status"]["merged"], true);

        // Passing a non-null `extension` on Unmerge MUST fail closed with InvalidParameter("extension")
        // without unmerging active extensions (host-wide per class, matching TargetKind::Host).
        for (iface, method, ext_name) in [
            ("io.systemd.Sysext", "io.systemd.Sysext.Unmerge", "dev-tools"),
            ("io.systemd.Confext", "io.systemd.Confext.Unmerge", "net-cfg"),
        ] {
            let err = hub
                .dispatch_local(
                    iface,
                    root_peer(),
                    &VarlinkCall::new(method, json!({ "extension": ext_name })),
                )
                .into_result()
                .unwrap_err();
            assert_eq!(err.error, ERR_INVALID_PARAMETER);
            assert_eq!(err.parameters["parameter"], "extension");
            assert!(
                err.parameters["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("host-wide")),
                "expected clear host-wide diagnostic, got: {}",
                err.parameters
            );

            // Confirm extensions remained merged!
            let st = hub
                .dispatch_local(
                    iface,
                    root_peer(),
                    &VarlinkCall::empty(format!("{iface}.Status")),
                )
                .into_result()
                .unwrap();
            assert_eq!(st.parameters["status"]["merged"], true);
        }

        // Omitting `extension` (or passing null) unmerges host-wide as expected.
        let u_sys = hub
            .dispatch_local(
                "io.systemd.Sysext",
                root_peer(),
                &VarlinkCall::empty("io.systemd.Sysext.Unmerge"),
            )
            .into_result()
            .unwrap();
        assert_eq!(u_sys.parameters["status"]["merged"], false);

        let u_conf = hub
            .dispatch_local(
                "io.systemd.Confext",
                root_peer(),
                &VarlinkCall::new("io.systemd.Confext.Unmerge", json!({ "extension": null })),
            )
            .into_result()
            .unwrap();
        assert_eq!(u_conf.parameters["status"]["merged"], false);
    }

    #[test]
    fn credentials_decrypt_ignores_caller_now_unix_and_enforces_responder_wall_clock() {
        let hub = VarlinkDaemonHub::new(MockVarlinkBackend::new(
            MockTpmCtlBackend::software_vault(),
        ));

        // 1. Encrypt an already-expired credential (`not_after = 100`, far in the past).
        let expired_enc = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Encrypt",
                    json!({
                        "plaintext_b64": BASE64.encode(b"expired-secret"),
                        "unit": "demo.service",
                        "name": "tok",
                        "not_after": 100u64,
                    }),
                ),
            )
            .into_result()
            .unwrap();
        let expired_ct = expired_enc.parameters["ciphertext_b64"]
            .as_str()
            .unwrap()
            .to_owned();

        // Caller passing `now_unix: 1` (trying to rewind the clock before `not_after: 100`)
        // MUST fail closed because responder enforces `SystemTime::now()`!
        let err = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Decrypt",
                    json!({
                        "ciphertext_b64": expired_ct,
                        "unit": "demo.service",
                        "name": "tok",
                        "now_unix": 1u64,
                    }),
                ),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(err.error, "io.systemd.Credentials.CredentialCryptoFailed");
        assert!(
            err.parameters["message"]
                .as_str()
                .is_some_and(|m| m.contains("expired")),
            "expected expired error when caller spoofs now_unix=1, got: {}",
            err.parameters
        );

        // 2. Non-expired credential (`not_after = now + 3600`) decrypts cleanly.
        let future_not_after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_add(3600);
        let valid_enc = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Encrypt",
                    json!({
                        "plaintext_b64": BASE64.encode(b"still-valid-secret"),
                        "unit": "demo.service",
                        "name": "tok",
                        "not_after": future_not_after,
                    }),
                ),
            )
            .into_result()
            .unwrap();
        let valid_ct = valid_enc.parameters["ciphertext_b64"]
            .as_str()
            .unwrap()
            .to_owned();
        let dec_ok = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Decrypt",
                    json!({
                        "ciphertext_b64": valid_ct,
                        "unit": "demo.service",
                        "name": "tok",
                        "now_unix": 1u64,
                    }),
                ),
            )
            .into_result()
            .unwrap();
        assert_eq!(
            BASE64
                .decode(dec_ok.parameters["plaintext_b64"].as_str().unwrap())
                .unwrap(),
            b"still-valid-secret"
        );
    }

    #[test]
    fn credentials_decrypt_with_unit_rejects_unbound_oscr_and_tpm2_credentials() {
        let mut backend = MockVarlinkBackend::new(MockTpmCtlBackend::hardware_sha384());

        // Seal unbound + unit-bound TPM2 OSTC1 credentials against the same mock TPM backend.
        let (unbound_tpm2_out, unbound_tpm2_err, unbound_tpm2_code) = backend.creds_exec(
            &[
                "encrypt".to_owned(),
                "--with-key=tpm2".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
            ],
            Some(b"tpm2-host-wide-secret"),
        );
        assert_eq!((unbound_tpm2_err, unbound_tpm2_code), (None, 0));
        let unbound_tpm2_b64 = BASE64.encode(unbound_tpm2_out.unwrap());

        let (bound_tpm2_out, bound_tpm2_err, bound_tpm2_code) = backend.creds_exec(
            &[
                "encrypt".to_owned(),
                "--with-key=tpm2".to_owned(),
                "--unit=foo.service".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
            ],
            Some(b"tpm2-foo-unit-secret"),
        );
        assert_eq!((bound_tpm2_err, bound_tpm2_code), (None, 0));
        let bound_tpm2_b64 = BASE64.encode(bound_tpm2_out.unwrap());

        let hub = VarlinkDaemonHub::new(backend);

        // Seal unbound + unit-bound OSCR v1 credentials via Varlink `Credentials.Encrypt`.
        let unbound_oscr_b64 = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Encrypt",
                    json!({
                        "plaintext_b64": BASE64.encode(b"oscr-host-wide-secret"),
                    }),
                ),
            )
            .into_result()
            .unwrap()
            .parameters["ciphertext_b64"]
            .as_str()
            .unwrap()
            .to_owned();

        let bound_oscr_b64 = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Encrypt",
                    json!({
                        "plaintext_b64": BASE64.encode(b"oscr-foo-unit-secret"),
                        "unit": "foo.service",
                    }),
                ),
            )
            .into_result()
            .unwrap()
            .parameters["ciphertext_b64"]
            .as_str()
            .unwrap()
            .to_owned();

        // H7: Passing `unit: "foo.service"` against an unbound OSCR v1 credential MUST fail closed!
        let err_oscr = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Decrypt",
                    json!({
                        "ciphertext_b64": unbound_oscr_b64,
                        "unit": "foo.service",
                    }),
                ),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(err_oscr.error, "io.systemd.Credentials.CredentialCryptoFailed");
        assert!(
            err_oscr.parameters["message"]
                .as_str()
                .is_some_and(|m| m.contains("unit binding mismatch")),
            "unbound OSCR v1 must fail closed when unit is passed to Credentials.Decrypt: {}",
            err_oscr.parameters
        );

        // H7: Passing `unit: "foo.service"` against an unbound TPM2 OSTC1 credential MUST fail closed!
        let err_tpm2 = hub
            .dispatch_local(
                "io.systemd.Credentials",
                root_peer(),
                &VarlinkCall::new(
                    "io.systemd.Credentials.Decrypt",
                    json!({
                        "ciphertext_b64": unbound_tpm2_b64,
                        "unit": "foo.service",
                    }),
                ),
            )
            .into_result()
            .unwrap_err();
        assert_eq!(err_tpm2.error, "io.systemd.Credentials.CredentialCryptoFailed");
        assert!(
            err_tpm2.parameters["message"]
                .as_str()
                .is_some_and(|m| m.contains("unit binding mismatch")),
            "unbound TPM2 OSTC1 must fail closed when unit is passed to Credentials.Decrypt: {}",
            err_tpm2.parameters
        );

        // Unit-bound OSCR v1 and TPM2 OSTC1 credentials succeed for their matching unit,
        // and fail closed for mismatched or omitted units.
        for (label, ct_b64, expected_pt) in [
            ("OSCR v1", &bound_oscr_b64, b"oscr-foo-unit-secret".as_slice()),
            (
                "TPM2 OSTC1",
                &bound_tpm2_b64,
                b"tpm2-foo-unit-secret".as_slice(),
            ),
        ] {
            let dec = hub
                .dispatch_local(
                    "io.systemd.Credentials",
                    root_peer(),
                    &VarlinkCall::new(
                        "io.systemd.Credentials.Decrypt",
                        json!({
                            "ciphertext_b64": ct_b64,
                            "unit": "foo.service",
                        }),
                    ),
                )
                .into_result()
                .unwrap();
            assert_eq!(
                BASE64
                    .decode(dec.parameters["plaintext_b64"].as_str().unwrap())
                    .unwrap(),
                expected_pt,
                "{label} decrypt matching unit"
            );

            let mismatch = hub
                .dispatch_local(
                    "io.systemd.Credentials",
                    root_peer(),
                    &VarlinkCall::new(
                        "io.systemd.Credentials.Decrypt",
                        json!({
                            "ciphertext_b64": ct_b64,
                            "unit": "other.service",
                        }),
                    ),
                )
                .into_result()
                .unwrap_err();
            assert_eq!(
                mismatch.error, "io.systemd.Credentials.CredentialCryptoFailed",
                "{label} mismatch must fail closed"
            );

            let omitted = hub
                .dispatch_local(
                    "io.systemd.Credentials",
                    root_peer(),
                    &VarlinkCall::new(
                        "io.systemd.Credentials.Decrypt",
                        json!({
                            "ciphertext_b64": ct_b64,
                        }),
                    ),
                )
                .into_result()
                .unwrap_err();
            assert_eq!(
                omitted.error, "io.systemd.Credentials.CredentialCryptoFailed",
                "{label} omitted unit on bound blob must fail closed"
            );
        }

        // Host-scoped decrypt (omitting `unit`) still decrypts unbound host OSCR v1 & TPM2 OSTC1 blobs.
        for (label, ct_b64, expected_pt) in [
            (
                "unbound OSCR v1",
                &unbound_oscr_b64,
                b"oscr-host-wide-secret".as_slice(),
            ),
            (
                "unbound TPM2 OSTC1",
                &unbound_tpm2_b64,
                b"tpm2-host-wide-secret".as_slice(),
            ),
        ] {
            let dec = hub
                .dispatch_local(
                    "io.systemd.Credentials",
                    root_peer(),
                    &VarlinkCall::new(
                        "io.systemd.Credentials.Decrypt",
                        json!({
                            "ciphertext_b64": ct_b64,
                        }),
                    ),
                )
                .into_result()
                .unwrap();
            assert_eq!(
                BASE64
                    .decode(dec.parameters["plaintext_b64"].as_str().unwrap())
                    .unwrap(),
                expected_pt,
                "{label} host-scoped decrypt without unit"
            );
        }
    }
}
