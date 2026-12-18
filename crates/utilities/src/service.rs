//! `service` CLI applet for PID 1 (`/run/init/control.sock`) and per-user
//! (`/run/user/<uid>/manager.sock`) Service Manager v2 (`#57` `L3d`, Contract v2 §2.8, §2.15).
//!
//! Speaks the framed newline-delimited JSON control protocol defined in
//! `crates/services/src/control.rs`. Wave 4B plugs Track 1's `os_posix::socket::UnixStream`
//! directly into `OsServiceTransport`.

use crate::bless_boot::{BootCtlBackend, OsBootCtlBackend, format_boot_ctl_err};
use crate::factory_reset::{parse_cloud_var_target, parse_scope};
use abi::boot_ctl::{
    BootFactoryResetReq, BootFactoryResetScope, BootSoftRebootCheckReq, BootSoftRebootCheckResp,
    BootSoftRebootPrepareReq, BootSoftRebootPrepareResp, FACTORY_RESET_CONFIRM,
};
use abi::{Call, Creds, Errno};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const SYSTEM_CONTROL_SOCKET: &str = "/run/init/control.sock";

pub const USAGE: &str = "\
Usage: service|systemctl [--user] [--socket PATH] [--json] COMMAND [UNIT]

Inspect and control PID 1 or per-user Service Manager v2 units.
Commands:
  list | ls            list all loaded units and their states
  status [UNIT]        show detailed status for UNIT (or all units)
  start UNIT           activate UNIT and its dependencies
  stop UNIT            stop UNIT and dependent required units
  restart UNIT         restart UNIT
  enable UNIT          mark UNIT enabled for target activation
  disable UNIT         mark UNIT disabled
  soft-reboot          verify kernel/initrd compatibility and switch to /run/nextroot in-place (root)
  poweroff             ordered reverse shutdown, unmount, and clean root close (root)
  reboot               ordered reverse shutdown, unmount, and reboot (root)

Options:
  --user               connect to /run/user/<uid>/manager.sock
  --socket PATH        connect to an explicit AF_UNIX control socket path
  --target QID         optional source-qualified BLS entry ID for soft-reboot
  --json               print raw JSON reply from the service manager
  -h, --help           display this help and exit";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceCommand {
    List,
    Status { unit: Option<String> },
    Start { unit: String },
    Stop { unit: String },
    Restart { unit: String },
    Enable { unit: String },
    Disable { unit: String },
    SoftReboot { target: Option<String> },
    Poweroff,
    Reboot,
}

impl ServiceCommand {
    /// Encode as the exact JSON control frame expected by `os_services::control::ControlRequest`.
    pub fn to_request_json(&self) -> Value {
        match self {
            Self::List => json!({ "op": "list" }),
            Self::Status { unit: None } => json!({ "op": "status" }),
            Self::Status { unit: Some(u) } => json!({ "op": "status", "unit": u }),
            Self::Start { unit } => json!({ "op": "start", "unit": unit }),
            Self::Stop { unit } => json!({ "op": "stop", "unit": unit }),
            Self::Restart { unit } => json!({ "op": "restart", "unit": unit }),
            Self::Enable { unit } => json!({ "op": "enable", "unit": unit }),
            Self::Disable { unit } => json!({ "op": "disable", "unit": unit }),
            Self::SoftReboot { .. } => json!({ "op": "soft_reboot" }),
            Self::Poweroff => json!({ "op": "poweroff" }),
            Self::Reboot => json!({ "op": "reboot" }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Help(String),
    Run(ServiceOptions),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceOptions {
    pub user_manager: bool,
    pub socket: Option<String>,
    pub json: bool,
    pub command: ServiceCommand,
}

pub fn parse_args(args: &[String]) -> Result<ServiceAction, (String, i32)> {
    let mut user_manager = false;
    let mut socket: Option<String> = None;
    let mut target: Option<String> = None;
    let mut json_out = false;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => return Ok(ServiceAction::Help(USAGE.to_owned())),
            "--user" => {
                user_manager = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--socket" => {
                let Some(path) = args.get(i + 1) else {
                    return Err(("service: --socket requires a PATH argument".into(), 2));
                };
                socket = Some(path.clone());
                i += 2;
            }
            s if s.starts_with("--socket=") => {
                socket = Some(s["--socket=".len()..].to_owned());
                i += 1;
            }
            "--target" => {
                let Some(qid) = args.get(i + 1) else {
                    return Err(("service: --target requires a qualified BLS entry ID".into(), 2));
                };
                target = Some(qid.clone());
                i += 2;
            }
            s if s.starts_with("--target=") => {
                target = Some(s["--target=".len()..].to_owned());
                i += 1;
            }
            "--" => {
                rest.extend(args[i + 1..].iter().cloned());
                break;
            }
            other if other.starts_with('-') => {
                return Err((format!("service: unsupported option '{other}'"), 2));
            }
            _ => {
                rest.push(arg.clone());
                i += 1;
            }
        }
    }

    let Some(cmd) = rest.first().map(String::as_str) else {
        return Err((
            "service: missing command (use service -h for usage)".into(),
            2,
        ));
    };

    let normalize_unit = |raw: &str| -> String {
        if raw.contains('.') {
            raw.to_owned()
        } else {
            format!("{raw}.service")
        }
    };
    let require_unit = |verb: &str| -> Result<String, (String, i32)> {
        if rest.len() != 2 {
            return Err((format!("service: '{verb}' requires exactly one UNIT"), 2));
        }
        Ok(normalize_unit(&rest[1]))
    };
    let require_no_args = |verb: &str| -> Result<(), (String, i32)> {
        if rest.len() != 1 {
            return Err((format!("service: '{verb}' takes no operands"), 2));
        }
        Ok(())
    };

    if target.is_some() && cmd != "soft-reboot" {
        return Err(("service: --target is only valid with 'soft-reboot'".into(), 2));
    }

    let command = match cmd {
        "list" | "ls" | "list-units" => {
            require_no_args(cmd)?;
            ServiceCommand::List
        }
        "status" => {
            if rest.len() > 2 {
                return Err(("service: 'status' accepts at most one UNIT".into(), 2));
            }
            ServiceCommand::Status {
                unit: rest.get(1).map(|u| normalize_unit(u)),
            }
        }
        "start" => ServiceCommand::Start {
            unit: require_unit("start")?,
        },
        "stop" => ServiceCommand::Stop {
            unit: require_unit("stop")?,
        },
        "restart" => ServiceCommand::Restart {
            unit: require_unit("restart")?,
        },
        "enable" => ServiceCommand::Enable {
            unit: require_unit("enable")?,
        },
        "disable" => ServiceCommand::Disable {
            unit: require_unit("disable")?,
        },
        "soft-reboot" => {
            if rest.len() > 2 {
                return Err((
                    "service: 'soft-reboot' accepts at most one optional qualified BLS entry ID"
                        .into(),
                    2,
                ));
            }
            let effective_target = target.or_else(|| rest.get(1).cloned());
            if let Some(ref qid) = effective_target
                && let Err(e) = abi::boot::parse_qualified_bls_id(qid)
            {
                return Err((format!("service: invalid soft-reboot target '{qid}': {e}"), 2));
            }
            ServiceCommand::SoftReboot {
                target: effective_target,
            }
        }
        "poweroff" => {
            require_no_args("poweroff")?;
            ServiceCommand::Poweroff
        }
        "reboot" => {
            require_no_args("reboot")?;
            ServiceCommand::Reboot
        }
        other => {
            return Err((
                format!("service: unknown command '{other}' (use service -h for usage)"),
                2,
            ));
        }
    };

    Ok(ServiceAction::Run(ServiceOptions {
        user_manager,
        socket,
        json: json_out,
        command,
    }))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitResourcesView {
    #[serde(default)]
    pub cpu_usage_usec: u64,
    #[serde(default)]
    pub cpu_nr_throttled: u64,
    #[serde(default)]
    pub cpu_throttled_usec: u64,
    #[serde(default)]
    pub memory_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max: Option<u64>,
    #[serde(default)]
    pub memory_peak: u64,
    #[serde(default)]
    pub pids_current: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,
    #[serde(default)]
    pub io_rbytes: u64,
    #[serde(default)]
    pub io_wbytes: u64,
    #[serde(default)]
    pub frozen: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitView {
    pub name: String,
    pub kind: String,
    pub state: String,
    pub enabled: bool,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub status_text: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<UnitResourcesView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Reply {
    Ok {
        #[serde(default)]
        message: Option<String>,
    },
    Units {
        units: Vec<UnitView>,
    },
    Unit {
        unit: UnitView,
    },
    Error {
        errno: Errno,
        message: String,
    },
}

pub trait ServiceTransport {
    fn current_uid(&mut self) -> Result<u32, abi::Error>;
    fn send_control(
        &mut self,
        socket_path: &str,
        request_frame: &[u8],
    ) -> Result<Vec<u8>, abi::Error>;
    fn soft_reboot_check(
        &mut self,
        _req: &BootSoftRebootCheckReq,
    ) -> std::io::Result<BootSoftRebootCheckResp> {
        Ok(BootSoftRebootCheckResp {
            eligible: true,
            kernel_match: true,
            initrd_match: true,
            target_qualified_id: None,
            reason: None,
        })
    }
    fn soft_reboot_prepare(
        &mut self,
        _req: &BootSoftRebootPrepareReq,
    ) -> std::io::Result<BootSoftRebootPrepareResp> {
        Ok(BootSoftRebootPrepareResp {
            prepared: true,
            nextroot_path: abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH.to_owned(),
            target_qualified_id: "local:os-local.conf".to_owned(),
            attempt_id: 1,
            init_path: "/usr/bin/init".to_owned(),
        })
    }
}

struct OsServiceTransport;

impl ServiceTransport for OsServiceTransport {
    fn soft_reboot_check(
        &mut self,
        req: &BootSoftRebootCheckReq,
    ) -> std::io::Result<BootSoftRebootCheckResp> {
        let mut ctl = OsBootCtlBackend::new();
        ctl.soft_reboot_check(req)
    }

    fn soft_reboot_prepare(
        &mut self,
        req: &BootSoftRebootPrepareReq,
    ) -> std::io::Result<BootSoftRebootPrepareResp> {
        let mut ctl = OsBootCtlBackend::new();
        ctl.soft_reboot_prepare(req)
    }

    fn current_uid(&mut self) -> Result<u32, abi::Error> {
        let mut reply = os_posix::batch(&[Call::Getcreds])
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        let val = reply.results.remove(0).into_result()?;
        let creds: Creds = serde_json::from_value(val)
            .map_err(|e| abi::Error::because(Errno::EIO, format!("invalid creds reply: {e}")))?;
        Ok(creds.uid)
    }

    fn send_control(
        &mut self,
        socket_path: &str,
        request_frame: &[u8],
    ) -> Result<Vec<u8>, abi::Error> {
        use os_posix::socket::{MSG_NOSIGNAL, SHUT_WR, UnixStream};

        let stream = UnixStream::connect(socket_path).map_err(|errno| {
            abi::Error::because(
                errno,
                format!("cannot connect to service manager socket '{socket_path}'"),
            )
        })?;
        let mut written = 0usize;
        while written < request_frame.len() {
            match stream.send(&request_frame[written..], MSG_NOSIGNAL) {
                Ok(0) => {
                    return Err(abi::Error::because(
                        Errno::EPIPE,
                        "control socket closed during send",
                    ));
                }
                Ok(n) => written += n,
                Err(Errno::EINTR) => continue,
                Err(errno) => {
                    return Err(abi::Error::because(errno, "control socket send failed"));
                }
            }
        }
        let _ = stream.shutdown(SHUT_WR);

        let mut response = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.recv(&mut buf, 0) {
                Ok(0) => break,
                Ok(n) => {
                    response.extend_from_slice(&buf[..n]);
                    if response.len() > 65_536 {
                        return Err(abi::Error::because(
                            Errno::E2BIG,
                            "service manager reply exceeded 64 KiB",
                        ));
                    }
                    if response.ends_with(b"\n") {
                        break;
                    }
                }
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(errno) => {
                    return Err(abi::Error::because(errno, "control socket receive failed"));
                }
            }
        }
        if response.is_empty() {
            return Err(abi::Error::because(
                Errno::ECONNRESET,
                "service manager closed control socket without reply",
            ));
        }
        Ok(response)
    }
}

fn format_units_table(units: &[UnitView]) -> String {
    let mut lines = vec![format!(
        "{:<30} {:<9} {:<10} {:<8} {:<6} {}",
        "UNIT", "KIND", "STATE", "ENABLED", "PID", "STATUS"
    )];
    for u in units {
        let enabled = if u.enabled { "enabled" } else { "disabled" };
        let pid = u.pid.map_or_else(|| "-".to_owned(), |p| p.to_string());
        let detail = u
            .last_error
            .as_deref()
            .or(u.status_text.as_deref())
            .unwrap_or("");
        lines.push(format!(
            "{:<30} {:<9} {:<10} {:<8} {:<6} {}",
            u.name, u.kind, u.state, enabled, pid, detail
        ));
    }
    lines.join("\n")
}

fn format_single_unit(u: &UnitView) -> String {
    let mut out = format!(
        "Unit:    {}\nKind:    {}\nState:   {}\nEnabled: {}\n",
        u.name,
        u.kind,
        u.state,
        if u.enabled { "yes" } else { "no" }
    );
    if let Some(pid) = u.pid {
        out.push_str(&format!("PID:     {pid}\n"));
    }
    if u.attempts > 0 {
        out.push_str(&format!("Retries: {}\n", u.attempts));
    }
    if let Some(text) = &u.status_text {
        out.push_str(&format!("Status:  {text}\n"));
    }
    if let Some(err) = &u.last_error {
        out.push_str(&format!("Error:   {err}\n"));
    }
    out.trim_end_matches('\n').to_owned()
}

pub fn run_with(
    args: &[String],
    transport: &mut impl ServiceTransport,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(ServiceAction::Help(help)) => return (Some(help), None, 0),
        Ok(ServiceAction::Run(opts)) => opts,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    let socket_path = match (opts.socket, opts.user_manager) {
        (Some(explicit), _) => explicit,
        (None, true) => {
            if matches!(opts.command, ServiceCommand::SoftReboot { .. }) {
                return (
                    None,
                    Some("service: soft-reboot is not permitted on per-user managers (EPERM)".into()),
                    1,
                );
            }
            match transport.current_uid() {
                Ok(uid) => format!("/run/user/{uid}/manager.sock"),
                Err(err) => return (None, Some(format!("service: {err}")), 1),
            }
        }
        (None, false) => SYSTEM_CONTROL_SOCKET.to_owned(),
    };

    // Stage 2 soft-reboot fast-fail preflight BEFORE notifying PID 1 to stop any Stage 2 services:
    // 1. BOOT_IOC_SOFT_REBOOT_CHECK catches kernel/initrd digest mismatches (EXDEV) or missing nextroot.
    // 2. BOOT_IOC_SOFT_REBOOT_PREPARE idempotently reuses an already-prepared plan or validates
    //    manually staged /run/nextroot and records the kernel cutover plan.
    if let ServiceCommand::SoftReboot { ref target } = opts.command {
        let check_req = BootSoftRebootCheckReq {
            target_qualified_id: target.clone(),
            check_existing_nextroot: target.is_none(),
        };
        let check = match transport.soft_reboot_check(&check_req) {
            Ok(resp) => resp,
            Err(err) => {
                return (None, Some(format_boot_ctl_err("systemctl soft-reboot", &err)), 1);
            }
        };
        if !check.eligible {
            let detail = check.reason.unwrap_or_else(|| {
                if !check.kernel_match || !check.initrd_match {
                    "kernel or initrd digest mismatch (EXDEV); full reboot required".to_owned()
                } else {
                    "candidate is not eligible for Stage 2 soft-reboot".to_owned()
                }
            });
            return (
                None,
                Some(format!(
                    "systemctl soft-reboot: ineligible (kernel_match={}, initrd_match={}): {detail}",
                    check.kernel_match, check.initrd_match
                )),
                1,
            );
        }
        let prep_req = BootSoftRebootPrepareReq {
            target_qualified_id: target.clone(),
            use_existing_nextroot: target.is_none(),
        };
        if let Err(err) = transport.soft_reboot_prepare(&prep_req) {
            return (None, Some(format_boot_ctl_err("systemctl soft-reboot", &err)), 1);
        }
    }

    let mut frame = match serde_json::to_vec(&opts.command.to_request_json()) {
        Ok(v) => v,
        Err(err) => return (None, Some(format!("service: encode error: {err}")), 1),
    };
    frame.push(b'\n');

    let raw_reply = match transport.send_control(&socket_path, &frame) {
        Ok(bytes) => bytes,
        Err(err) => return (None, Some(format!("service: {err}")), 1),
    };
    let trimmed = raw_reply.strip_suffix(b"\n").unwrap_or(&raw_reply);
    let reply: Reply = match serde_json::from_slice(trimmed) {
        Ok(r) => r,
        Err(err) => {
            return (
                None,
                Some(format!("service: invalid manager reply: {err}")),
                1,
            );
        }
    };

    if opts.json {
        let code = i32::from(matches!(reply, Reply::Error { .. }));
        let pretty = serde_json::to_string_pretty(&reply).unwrap_or_default();
        return (Some(pretty), None, code);
    }

    match reply {
        Reply::Ok { message } => (message, None, 0),
        Reply::Units { units } => (Some(format_units_table(&units)), None, 0),
        Reply::Unit { unit } => (Some(format_single_unit(&unit)), None, 0),
        Reply::Error { errno, message } => (
            None,
            Some(format!("service: {message} ({})", errno.text())),
            1,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut transport = OsServiceTransport;
    let (out, err, code) = run_with(args, &mut transport);
    if let Some(msg) = out {
        println!("{msg}");
    }
    if let Some(msg) = err {
        eprintln!("{msg}");
    }
    code
}

pub fn run_reboot(args: &[String]) -> i32 {
    let mut boot_menu = false;
    let mut factory_reset = false;
    let mut confirm: Option<String> = None;
    let mut explicit_scope: Option<BootFactoryResetScope> = None;
    let mut cloud_var = None;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => {
                println!(
                    "Usage: reboot [--boot-menu | --firmware-setup] [--factory-reset [--scope local|all] [--cloud-var TENANT/VOL] [--confirm FACTORY-RESET]]\n\n\
                     Request an ordered reverse shutdown, clean root unmount, and reboot via PID 1.\n\
                     Requires root (uid 0). Use --boot-menu to pause in the Stage 0 Boot Menu, or\n\
                     --factory-reset to cryptographically shred /var while preserving out-of-/var security state."
                );
                return 0;
            }
            "--boot-menu" | "--firmware-setup" => boot_menu = true,
            "--factory-reset" => factory_reset = true,
            "--confirm" => {
                let val = if let Some(v) = inline {
                    v.to_owned()
                } else if let Some(next) = args.get(i + 1) {
                    i += 1;
                    next.clone()
                } else {
                    eprintln!("reboot: --confirm requires '{FACTORY_RESET_CONFIRM}'");
                    return 2;
                };
                confirm = Some(val);
            }
            "--scope" => {
                let val = if let Some(v) = inline {
                    v.to_owned()
                } else if let Some(next) = args.get(i + 1) {
                    i += 1;
                    next.clone()
                } else {
                    eprintln!("reboot: --scope requires local|all");
                    return 2;
                };
                match parse_scope(&val) {
                    Ok(s) => explicit_scope = Some(s),
                    Err(e) => {
                        eprintln!("reboot: {e}");
                        return 2;
                    }
                }
            }
            "--cloud-var" => {
                let val = if let Some(v) = inline {
                    v.to_owned()
                } else if let Some(next) = args.get(i + 1) {
                    i += 1;
                    next.clone()
                } else {
                    eprintln!("reboot: --cloud-var requires TENANT/VOLUME_ID");
                    return 2;
                };
                match parse_cloud_var_target(&val) {
                    Ok(t) => cloud_var = Some(t),
                    Err(e) => {
                        eprintln!("reboot: {e}");
                        return 2;
                    }
                }
            }
            other => {
                eprintln!("reboot: unknown option '{other}'");
                return 2;
            }
        }
        i += 1;
    }

    if !factory_reset && (confirm.is_some() || explicit_scope.is_some() || cloud_var.is_some()) {
        eprintln!("reboot: --confirm/--scope/--cloud-var require --factory-reset");
        return 2;
    }

    if factory_reset {
        let eff_confirm = confirm.unwrap_or_else(|| FACTORY_RESET_CONFIRM.to_owned());
        if eff_confirm != FACTORY_RESET_CONFIRM {
            eprintln!("reboot: --confirm must equal '{FACTORY_RESET_CONFIRM}'");
            return 2;
        }
        let scope = match (explicit_scope, &cloud_var) {
            (Some(s), _) => s,
            (None, Some(_)) => BootFactoryResetScope::LocalAndCloudVar,
            (None, None) => BootFactoryResetScope::LocalVarOnly,
        };
        let req = BootFactoryResetReq {
            confirm: eff_confirm,
            scope,
            cloud_var,
            reboot: true,
        };
        if let Err(e) = req.validate() {
            eprintln!("reboot: {e}");
            return 2;
        }
        let mut ctl = OsBootCtlBackend::new();
        if let Err(err) = ctl.factory_reset(&req) {
            eprintln!("{}", format_boot_ctl_err("reboot --factory-reset", &err));
            return 1;
        }
        let _ = std::fs::create_dir_all("/run/os");
        let _ = std::fs::write("/run/os/reboot-factory-reset", "1\n");
    }

    if boot_menu {
        let _ = std::fs::create_dir_all("/run/os");
        let _ = std::fs::write("/run/os/reboot-menu", "1\n");
    }
    run(&["reboot".to_string()])
}

pub fn run_poweroff(args: &[String]) -> i32 {
    if let Some(arg) = args.first() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: poweroff\n\n\
                     Request an ordered reverse shutdown, clean root unmount, and poweroff via PID 1.\n\
                     Requires root (uid 0)."
                );
                return 0;
            }
            other => {
                eprintln!("poweroff: unknown option '{other}'");
                return 2;
            }
        }
    }
    run(&["poweroff".to_string()])
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTransport {
        uid: u32,
        last_socket: Option<String>,
        last_request: Option<Value>,
        reply: Reply,
        check_resp: Result<BootSoftRebootCheckResp, Errno>,
        prepare_called: bool,
    }

    impl MockTransport {
        fn ok_with(uid: u32, reply: Reply) -> Self {
            Self {
                uid,
                last_socket: None,
                last_request: None,
                reply,
                check_resp: Ok(BootSoftRebootCheckResp {
                    eligible: true,
                    kernel_match: true,
                    initrd_match: true,
                    target_qualified_id: None,
                    reason: None,
                }),
                prepare_called: false,
            }
        }
    }

    impl ServiceTransport for MockTransport {
        fn current_uid(&mut self) -> Result<u32, abi::Error> {
            Ok(self.uid)
        }

        fn send_control(
            &mut self,
            socket_path: &str,
            request_frame: &[u8],
        ) -> Result<Vec<u8>, abi::Error> {
            self.last_socket = Some(socket_path.to_owned());
            self.last_request = Some(serde_json::from_slice(request_frame).unwrap());
            let mut out = serde_json::to_vec(&self.reply).unwrap();
            out.push(b'\n');
            Ok(out)
        }

        fn soft_reboot_check(
            &mut self,
            _req: &BootSoftRebootCheckReq,
        ) -> std::io::Result<BootSoftRebootCheckResp> {
            match &self.check_resp {
                Ok(r) => Ok(r.clone()),
                Err(errno) => Err(crate::bless_boot::errno_io(*errno, "kernel mismatch")),
            }
        }

        fn soft_reboot_prepare(
            &mut self,
            req: &BootSoftRebootPrepareReq,
        ) -> std::io::Result<BootSoftRebootPrepareResp> {
            self.prepare_called = true;
            Ok(BootSoftRebootPrepareResp {
                prepared: true,
                nextroot_path: abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH.to_owned(),
                target_qualified_id: req
                    .target_qualified_id
                    .clone()
                    .unwrap_or_else(|| "local:os-local.conf".to_owned()),
                attempt_id: 2,
                init_path: "/usr/bin/init".to_owned(),
            })
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn service_cli_targets_system_or_user_socket_and_formats_replies() {
        let mut mock = MockTransport::ok_with(
            1000,
            Reply::Units {
                units: vec![UnitView {
                    name: "multi-user.target".into(),
                    kind: "target".into(),
                    state: "active".into(),
                    enabled: true,
                    pid: None,
                    attempts: 0,
                    status_text: None,
                    last_error: None,
                    cgroup: None,
                    resources: None,
                }],
            },
        );
        let (out, err, code) = run_with(&s(&["list"]), &mut mock);
        assert_eq!((err, code), (None, 0));
        assert_eq!(mock.last_socket.as_deref(), Some(SYSTEM_CONTROL_SOCKET));
        assert_eq!(mock.last_request, Some(json!({ "op": "list" })));
        assert!(out.unwrap().contains("multi-user.target"));

        mock.reply = Reply::Ok {
            message: Some("starting my.service".into()),
        };
        let (_, err, code) = run_with(&s(&["--user", "start", "my.service"]), &mut mock);
        assert_eq!((err, code), (None, 0));
        assert_eq!(
            mock.last_socket.as_deref(),
            Some("/run/user/1000/manager.sock")
        );
        assert_eq!(
            mock.last_request,
            Some(json!({ "op": "start", "unit": "my.service" }))
        );

        // Error response returns non-zero exit code.
        mock.reply = Reply::Error {
            errno: Errno::EPERM,
            message: "root required".into(),
        };
        let (_, err, code) = run_with(&s(&["poweroff"]), &mut mock);
        assert_eq!(code, 1);
        assert!(err.unwrap().contains("root required"));
    }

    #[test]
    fn systemctl_soft_reboot_preflights_before_sending_control_request() {
        // 1. Eligible soft-reboot runs CHECK -> PREPARE -> {"op":"soft_reboot"}.
        let mut mock = MockTransport::ok_with(
            0,
            Reply::Ok {
                message: Some("initiating soft-reboot".into()),
            },
        );
        let (out, err, code) = run_with(&s(&["soft-reboot"]), &mut mock);
        assert_eq!((err, code), (None, 0));
        assert!(out.unwrap().contains("soft-reboot"));
        assert!(mock.prepare_called);
        assert_eq!(mock.last_request, Some(json!({ "op": "soft_reboot" })));

        // 2. EXDEV mismatch fails fast before PREPARE or sending ControlRequest::SoftReboot!
        let mut exdev_mock = MockTransport::ok_with(0, Reply::Ok { message: None });
        exdev_mock.check_resp = Err(Errno::EXDEV);
        let (_, err, code) = run_with(&s(&["soft-reboot"]), &mut exdev_mock);
        assert_eq!(code, 1);
        assert!(err.unwrap().contains("EXDEV"));
        assert!(!exdev_mock.prepare_called);
        assert!(exdev_mock.last_request.is_none());

        // 3. Ineligible check response fails fast without stopping services.
        let mut inelig_mock = MockTransport::ok_with(0, Reply::Ok { message: None });
        inelig_mock.check_resp = Ok(BootSoftRebootCheckResp {
            eligible: false,
            kernel_match: false,
            initrd_match: true,
            target_qualified_id: Some("local:os-v2.conf".into()),
            reason: Some("kernel digest mismatch".into()),
        });
        let (_, err, code) =
            run_with(&s(&["soft-reboot", "--target=local:os-v2.conf"]), &mut inelig_mock);
        assert_eq!(code, 1);
        assert!(err.unwrap().contains("kernel_match=false"));
        assert!(!inelig_mock.prepare_called);
        assert!(inelig_mock.last_request.is_none());

        // 4. --user soft-reboot rejected.
        let mut user_mock = MockTransport::ok_with(1000, Reply::Ok { message: None });
        let (_, err, code) = run_with(&s(&["--user", "soft-reboot"]), &mut user_mock);
        assert_eq!(code, 1);
        assert!(err.unwrap().contains("EPERM"));
        assert!(user_mock.last_request.is_none());
    }

    #[test]
    fn service_cli_rejects_invalid_invocations() {
        let mut mock = MockTransport::ok_with(0, Reply::Ok { message: None });
        assert_eq!(run_with(&s(&[]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["start"]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["poweroff", "extra"]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["bogus"]), &mut mock).2, 2);
    }
}
