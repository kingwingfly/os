#![forbid(unsafe_code)]
//! `varlinkctl` CLI applet — Varlink IPC inspection, IDL validation, OpenAPI 3.1.0 projection,
//! and method invocation over local `AF_UNIX` sockets (Phase 6 #137).
//!
//! Subcommands:
//! - `validate-idl --builtin | <FILE...> [--json[=pretty|short|off]]`
//! - `info <ADDRESS> [--json[=pretty|short|off]]`
//! - `list-interfaces <ADDRESS> [--json[=pretty|short|off]]`
//! - `list-methods <ADDRESS> [INTERFACE] [--json[=pretty|short|off]]`
//! - `introspect <ADDRESS> [INTERFACE] [--openapi] [--json[=pretty|short|off]]`
//! - `openapi [--builtin | <ADDRESS> [INTERFACE]] [--title=STR] [--version=STR]`
//! - `call <ADDRESS> <INTERFACE.METHOD> [PARAMETERS_JSON] [--more] [--oneway] [--json[=pretty|short]]`

use crate::bless_boot::JsonMode;
use os_varlink::{
    ALL_SYSTEMD_INTERFACES, InterfaceDef, ORG_VARLINK_SERVICE_INTERFACE, VarlinkCall,
    VarlinkError, VarlinkResponse, all_builtin_interfaces, builtin_idl_source,
    generate_openapi_3_1, parse_builtin_interface, parse_idl, socket_path_for_interface,
    split_qualified_method, valid_interface_name,
};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

pub const DEFAULT_OPENAPI_TITLE: &str = "OS Varlink Control Plane";
pub const DEFAULT_OPENAPI_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const USAGE: &str = "\
Usage: varlinkctl COMMAND [OPTIONS]

Inspect, validate, project to OpenAPI 3.1.0, and call local Varlink IPC services.

Address forms (<ADDRESS>):
  unix:/run/systemd/io.systemd.<Name>
  /run/systemd/io.systemd.<Name>
  io.systemd.<Name>

Commands:
  validate-idl --builtin | <FILE...> [--json[=pretty|short|off]]
      Parse and validate built-in or file-based .varlink IDL definitions.
  info <ADDRESS> [--json[=pretty|short|off]]
      Query org.varlink.service.GetInfo on <ADDRESS>.
  list-interfaces <ADDRESS> [--json[=pretty|short|off]]
      List interfaces exported on <ADDRESS>.
  list-methods <ADDRESS> [INTERFACE] [--json[=pretty|short|off]]
      List fully-qualified methods exported by [INTERFACE] (or all interfaces) on <ADDRESS>.
  introspect <ADDRESS> [INTERFACE] [--openapi] [--json[=pretty|short|off]]
      Print .varlink IDL description(s) or OpenAPI 3.1.0 JSON (--openapi) from <ADDRESS>.
  openapi [--builtin | <ADDRESS> [INTERFACE]] [--title=STR] [--version=STR]
      Emit deterministic OpenAPI 3.1.0 JSON for built-in or live Varlink interface(s).
  call <ADDRESS> <INTERFACE.METHOD> [PARAMETERS_JSON] [--more] [--oneway] [--json[=pretty|short]]
      Invoke <INTERFACE.METHOD> on <ADDRESS> with optional JSON object parameters (default {}).

Options:
  --json[=pretty|short|off]  control JSON output formatting
  --openapi                  emit OpenAPI 3.1.0 JSON (introspect)
  --builtin                  target embedded built-in Varlink IDLs (validate-idl, openapi)
  --more                     request streaming multi-reply frames (call)
  --oneway                   fire-and-forget call without awaiting reply (call)
  --title=STR                OpenAPI info.title override (openapi, introspect --openapi)
  --version=STR              OpenAPI info.version override (openapi, introspect --openapi)
  -h, --help                 display this help and exit";

/// Normalize `<ADDRESS>` into a canonical `AF_UNIX` filesystem socket path.
///
/// Accepts `unix:/path`, bare `/path`, or short interface name `io.systemd.<Name>`.
pub fn normalize_address(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Varlink address must not be empty or contain NUL".to_owned());
    }
    let path = if let Some(stripped) = trimmed.strip_prefix("unix:") {
        if !stripped.starts_with('/') {
            return Err(format!(
                "invalid unix: Varlink address '{raw}' (expected absolute path after unix:)"
            ));
        }
        stripped.to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else if valid_interface_name(trimmed) {
        socket_path_for_interface(trimmed)
    } else {
        return Err(format!(
            "invalid Varlink address '{raw}' (expected unix:/path, /path, or reverse-domain interface name)"
        ));
    };
    if path.split('/').any(|seg| seg == "..") {
        return Err(format!("invalid Varlink address '{raw}' (path traversal forbidden)"));
    }
    Ok(path)
}

/// Abstract Varlink client transport so `varlinkctl` works over live `AF_UNIX` sockets on both
/// WASI (`os_posix::socket::UnixStream`) and native Unix, AND in unit tests with an in-process hub.
pub trait VarlinkTransport {
    fn exchange(
        &mut self,
        socket_path: &str,
        call: &VarlinkCall,
    ) -> Result<Vec<VarlinkResponse>, String>;
}

/// Live local `AF_UNIX` NUL-delimited Varlink transport.
pub struct OsUnixVarlinkTransport;

impl VarlinkTransport for OsUnixVarlinkTransport {
    fn exchange(
        &mut self,
        socket_path: &str,
        call: &VarlinkCall,
    ) -> Result<Vec<VarlinkResponse>, String> {
        call.validate().map_err(|e| e.to_string())?;
        let frame = os_varlink::encode_frame(call).map_err(|e| format!("encode call: {e}"))?;

        #[cfg(target_os = "wasi")]
        {
            use abi::Errno;
            use os_posix::socket::{MSG_NOSIGNAL, UnixStream};
            use os_varlink::{MAX_VARLINK_FRAME_BYTES, decode_response_frame, drain_wire_frames};

            let stream = UnixStream::connect(socket_path).map_err(|errno| {
                format!("connect {socket_path}: {}", errno.text())
            })?;
            let mut written = 0usize;
            while written < frame.len() {
                match stream.send(&frame[written..], MSG_NOSIGNAL) {
                    Ok(0) => return Err(format!("connection closed while sending to {socket_path}")),
                    Ok(n) => written += n,
                    Err(Errno::EINTR) => continue,
                    Err(Errno::EAGAIN) => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(errno) => return Err(format!("send {socket_path}: {}", errno.text())),
                }
            }
            if call.oneway {
                return Ok(Vec::new());
            }

            let mut responses = Vec::new();
            let mut read_buf = Vec::new();
            let mut tmp = [0u8; 8192];
            loop {
                let raw_frames = drain_wire_frames(&mut read_buf)
                    .map_err(|e| format!("decode response framing from {socket_path}: {e}"))?;
                for raw in raw_frames {
                    let resp = decode_response_frame(&raw)
                        .map_err(|e| format!("decode response from {socket_path}: {e}"))?;
                    let done = match &resp {
                        VarlinkResponse::Reply(r) => !r.continues,
                        VarlinkResponse::Error(_) => true,
                    };
                    responses.push(resp);
                    if done {
                        return Ok(responses);
                    }
                }

                match stream.recv(&mut tmp, 0) {
                    Ok(0) => {
                        if responses.is_empty() {
                            return Err(format!("unexpected EOF from {socket_path}"));
                        }
                        return Ok(responses);
                    }
                    Ok(n) => {
                        read_buf.extend_from_slice(&tmp[..n]);
                        if read_buf.len() > MAX_VARLINK_FRAME_BYTES {
                            return Err(format!("oversized response frame from {socket_path}"));
                        }
                    }
                    Err(Errno::EINTR) => continue,
                    Err(Errno::EAGAIN) => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(errno) => return Err(format!("recv {socket_path}: {}", errno.text())),
                }
            }
        }

        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            use os_varlink::VarlinkFrameReader;
            use std::io::Write as _;
            use std::os::unix::net::UnixStream;

            let mut stream = UnixStream::connect(socket_path)
                .map_err(|e| format!("connect {socket_path}: {e}"))?;
            stream
                .write_all(&frame)
                .map_err(|e| format!("write {socket_path}: {e}"))?;
            stream
                .flush()
                .map_err(|e| format!("flush {socket_path}: {e}"))?;
            if call.oneway {
                return Ok(Vec::new());
            }

            let mut reader = VarlinkFrameReader::new(stream);
            let mut responses = Vec::new();
            loop {
                match reader
                    .read_response()
                    .map_err(|e| format!("read response from {socket_path}: {e}"))?
                {
                    Some(resp) => {
                        let done = match &resp {
                            VarlinkResponse::Reply(r) => !r.continues,
                            VarlinkResponse::Error(_) => true,
                        };
                        responses.push(resp);
                        if done {
                            return Ok(responses);
                        }
                    }
                    None => {
                        if responses.is_empty() {
                            return Err(format!("unexpected EOF from {socket_path}"));
                        }
                        return Ok(responses);
                    }
                }
            }
        }

        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = (socket_path, frame);
            Err("AF_UNIX Varlink transport is unsupported on this target".to_owned())
        }
    }
}

fn format_varlink_error(err: &VarlinkError) -> String {
    let params_json = serde_json::to_string(&err.parameters).unwrap_or_else(|_| "{}".to_owned());
    format!("varlinkctl: {}: {params_json}", err.error)
}

fn format_json(val: &Value, mode: JsonMode) -> String {
    match mode {
        JsonMode::Short => serde_json::to_string(val).unwrap_or_default(),
        JsonMode::Pretty | JsonMode::Off => serde_json::to_string_pretty(val).unwrap_or_default(),
    }
}

fn parse_json_mode(raw: &str) -> Result<JsonMode, String> {
    match raw {
        "pretty" => Ok(JsonMode::Pretty),
        "short" => Ok(JsonMode::Short),
        "off" => Ok(JsonMode::Off),
        other => Err(format!(
            "invalid --json mode '{other}' (expected pretty|short|off)"
        )),
    }
}

fn take_val(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_owned());
    }
    let Some(next) = args.get(*idx + 1) else {
        return Err(format!("option '{flag}' requires a value"));
    };
    *idx += 1;
    Ok(next.clone())
}

#[derive(Default)]
struct CliFlags {
    json: Option<JsonMode>,
    openapi: bool,
    builtin: bool,
    more: bool,
    oneway: bool,
    title: Option<String>,
    version: Option<String>,
    help: bool,
}

fn split_subcommand_and_flags(args: &[String]) -> Result<(Option<String>, Vec<String>, CliFlags), String> {
    let mut flags = CliFlags::default();
    let mut command: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    let mut after_ddash = false;

    while i < args.len() {
        let arg = args[i].as_str();
        if after_ddash {
            if command.is_none() {
                command = Some(args[i].clone());
            } else {
                pos.push(args[i].clone());
            }
            i += 1;
            continue;
        }
        if arg == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "-h" | "--help" => {
                flags.help = true;
                return Ok((command, pos, flags));
            }
            "--json" => {
                flags.json = Some(parse_json_mode(inline.unwrap_or("pretty"))?);
            }
            "--openapi" => {
                flags.openapi = true;
            }
            "--builtin" => {
                flags.builtin = true;
            }
            "--more" => {
                flags.more = true;
            }
            "--oneway" => {
                flags.oneway = true;
            }
            "--title" => {
                flags.title = Some(take_val(args, &mut i, inline, flag)?);
            }
            "--version" => {
                flags.version = Some(take_val(args, &mut i, inline, flag)?);
            }
            other if other.starts_with('-') => {
                return Err(format!("unsupported option '{other}'"));
            }
            _ => {
                if command.is_none() {
                    command = Some(args[i].clone());
                } else {
                    pos.push(args[i].clone());
                }
            }
        }
        i += 1;
    }

    Ok((command, pos, flags))
}

fn call_single(
    transport: &mut dyn VarlinkTransport,
    socket_path: &str,
    call: &VarlinkCall,
) -> Result<Value, (String, i32)> {
    let responses = transport
        .exchange(socket_path, call)
        .map_err(|e| (format!("varlinkctl: {e}"), 1))?;
    let Some(first) = responses.into_iter().next() else {
        return Err(("varlinkctl: empty reply from Varlink server".to_owned(), 1));
    };
    match first {
        VarlinkResponse::Reply(reply) => Ok(reply.parameters),
        VarlinkResponse::Error(err) => Err((format_varlink_error(&err), 1)),
    }
}

fn fetch_service_interfaces(
    transport: &mut dyn VarlinkTransport,
    socket_path: &str,
) -> Result<(Value, Vec<String>), (String, i32)> {
    let info = call_single(
        transport,
        socket_path,
        &VarlinkCall::empty("org.varlink.service.GetInfo"),
    )?;
    let ifaces: Vec<String> = info["interfaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    Ok((info, ifaces))
}

struct FetchedInterfaceDesc {
    name: String,
    raw: String,
    def: InterfaceDef,
}

fn fetch_interface_descriptions(
    transport: &mut dyn VarlinkTransport,
    socket_path: &str,
    explicit_iface: Option<&str>,
) -> Result<Vec<FetchedInterfaceDesc>, (String, i32)> {
    let target_ifaces = match explicit_iface {
        Some(iface) => vec![iface.to_owned()],
        None => {
            let (_info, mut ifaces) = fetch_service_interfaces(transport, socket_path)?;
            ifaces.sort();
            ifaces
        }
    };

    let mut out = Vec::with_capacity(target_ifaces.len());
    for iface in target_ifaces {
        let params = call_single(
            transport,
            socket_path,
            &VarlinkCall::new(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": iface }),
            ),
        )?;
        let Some(desc) = params.get("description").and_then(Value::as_str) else {
            return Err((
                format!("varlinkctl: GetInterfaceDescription({iface}) returned missing description"),
                1,
            ));
        };
        let parsed = parse_idl(desc).map_err(|e| {
            (
                format!("varlinkctl: failed to parse IDL for '{iface}': {e}"),
                1,
            )
        })?;
        out.push(FetchedInterfaceDesc {
            name: iface,
            raw: desc.to_owned(),
            def: parsed,
        });
    }
    Ok(out)
}

fn run_validate_idl(pos: &[String], flags: &CliFlags) -> (Option<String>, Option<String>, i32) {
    if !flags.builtin && pos.is_empty() {
        return (
            None,
            Some("varlinkctl validate-idl: pass --builtin or one or more <FILE...>".to_owned()),
            2,
        );
    }

    let mut entries: Vec<Value> = Vec::new();
    let mut text_lines: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut all_valid = true;

    if flags.builtin {
        let mut names = vec![ORG_VARLINK_SERVICE_INTERFACE];
        names.extend_from_slice(ALL_SYSTEMD_INTERFACES);
        for name in names {
            let src = builtin_idl_source(name).unwrap_or("");
            match parse_idl(src) {
                Ok(def) => {
                    text_lines.push(format!(
                        "OK    {} (methods={}, types={}, errors={})",
                        def.name,
                        def.methods.len(),
                        def.types.len(),
                        def.errors.len()
                    ));
                    entries.push(json!({
                        "source": format!("builtin:{name}"),
                        "interface": def.name,
                        "valid": true,
                        "methods": def.methods.len(),
                        "types": def.types.len(),
                        "errors": def.errors.len(),
                    }));
                }
                Err(e) => {
                    all_valid = false;
                    let msg = format!("builtin:{name}: {e}");
                    errors.push(msg.clone());
                    entries.push(json!({
                        "source": format!("builtin:{name}"),
                        "interface": name,
                        "valid": false,
                        "error": e.to_string(),
                    }));
                }
            }
        }
    }

    for file in pos {
        let path = Path::new(file);
        match fs::read_to_string(path) {
            Ok(src) => match parse_idl(&src) {
                Ok(def) => {
                    text_lines.push(format!(
                        "OK    {} ({}: methods={}, types={}, errors={})",
                        def.name,
                        file,
                        def.methods.len(),
                        def.types.len(),
                        def.errors.len()
                    ));
                    entries.push(json!({
                        "source": file,
                        "interface": def.name,
                        "valid": true,
                        "methods": def.methods.len(),
                        "types": def.types.len(),
                        "errors": def.errors.len(),
                    }));
                }
                Err(e) => {
                    all_valid = false;
                    let msg = format!("{file}: {e}");
                    errors.push(msg);
                    entries.push(json!({
                        "source": file,
                        "interface": null,
                        "valid": false,
                        "error": e.to_string(),
                    }));
                }
            },
            Err(e) => {
                all_valid = false;
                let msg = format!("read {file}: {e}");
                errors.push(msg.clone());
                entries.push(json!({
                    "source": file,
                    "interface": null,
                    "valid": false,
                    "error": msg,
                }));
            }
        }
    }

    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    let code = if all_valid { 0 } else { 1 };
    if json_mode != JsonMode::Off {
        let doc = json!({
            "valid": all_valid,
            "interfaces": entries,
        });
        let err = if all_valid {
            None
        } else {
            Some(format!("varlinkctl validate-idl: {}", errors.join("; ")))
        };
        (Some(format_json(&doc, json_mode)), err, code)
    } else if all_valid {
        (Some(text_lines.join("\n")), None, 0)
    } else {
        (
            (!text_lines.is_empty()).then(|| text_lines.join("\n")),
            Some(format!("varlinkctl validate-idl: {}", errors.join("; "))),
            1,
        )
    }
}

fn run_info(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.len() != 1 {
        return (
            None,
            Some("varlinkctl info: expected exactly one <ADDRESS>".to_owned()),
            2,
        );
    }
    let socket_path = match normalize_address(&pos[0]) {
        Ok(p) => p,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let (info, ifaces) = match fetch_service_interfaces(transport, &socket_path) {
        Ok(v) => v,
        Err((e, code)) => return (None, Some(e), code),
    };
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        (Some(format_json(&info, json_mode)), None, 0)
    } else {
        let out = format!(
            "Vendor:     {}\nProduct:    {}\nVersion:    {}\nURL:        {}\nInterfaces:\n{}",
            info["vendor"].as_str().unwrap_or(""),
            info["product"].as_str().unwrap_or(""),
            info["version"].as_str().unwrap_or(""),
            info["url"].as_str().unwrap_or(""),
            ifaces
                .iter()
                .map(|i| format!("  {i}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        (Some(out), None, 0)
    }
}

fn run_list_interfaces(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.len() != 1 {
        return (
            None,
            Some("varlinkctl list-interfaces: expected exactly one <ADDRESS>".to_owned()),
            2,
        );
    }
    let socket_path = match normalize_address(&pos[0]) {
        Ok(p) => p,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let (_info, ifaces) = match fetch_service_interfaces(transport, &socket_path) {
        Ok(v) => v,
        Err((e, code)) => return (None, Some(e), code),
    };
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        (
            Some(format_json(&json!({ "interfaces": ifaces }), json_mode)),
            None,
            0,
        )
    } else {
        (Some(ifaces.join("\n")), None, 0)
    }
}

fn run_list_methods(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.is_empty() || pos.len() > 2 {
        return (
            None,
            Some("varlinkctl list-methods: expected <ADDRESS> [INTERFACE]".to_owned()),
            2,
        );
    }
    let socket_path = match normalize_address(&pos[0]) {
        Ok(p) => p,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let descs = match fetch_interface_descriptions(transport, &socket_path, pos.get(1).map(String::as_str)) {
        Ok(d) => d,
        Err((e, code)) => return (None, Some(e), code),
    };
    let mut methods: Vec<String> = Vec::new();
    for item in &descs {
        for m in &item.def.methods {
            methods.push(format!("{}.{}", item.name, m.name));
        }
    }
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        (
            Some(format_json(&json!({ "methods": methods }), json_mode)),
            None,
            0,
        )
    } else {
        (Some(methods.join("\n")), None, 0)
    }
}

fn run_introspect(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.is_empty() || pos.len() > 2 {
        return (
            None,
            Some("varlinkctl introspect: expected <ADDRESS> [INTERFACE]".to_owned()),
            2,
        );
    }
    let socket_path = match normalize_address(&pos[0]) {
        Ok(p) => p,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let descs = match fetch_interface_descriptions(transport, &socket_path, pos.get(1).map(String::as_str)) {
        Ok(d) => d,
        Err((e, code)) => return (None, Some(e), code),
    };
    if flags.openapi {
        let refs: Vec<&InterfaceDef> = descs.iter().map(|d| &d.def).collect();
        let title = flags.title.as_deref().unwrap_or(DEFAULT_OPENAPI_TITLE);
        let version = flags.version.as_deref().unwrap_or(DEFAULT_OPENAPI_VERSION);
        let doc = generate_openapi_3_1(&refs, title, version);
        let mode = flags.json.unwrap_or(JsonMode::Pretty);
        return (Some(format_json(&doc, mode)), None, 0);
    }
    let json_mode = flags.json.unwrap_or(JsonMode::Off);
    if json_mode != JsonMode::Off {
        let items: Vec<Value> = descs
            .iter()
            .map(|d| {
                json!({
                    "interface": d.name,
                    "description": d.raw,
                    "methods": d.def.methods.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
                    "types": d.def.types.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
                    "errors": d.def.errors.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
                })
            })
            .collect();
        (
            Some(format_json(&json!({ "interfaces": items }), json_mode)),
            None,
            0,
        )
    } else {
        let joined = descs
            .iter()
            .map(|d| d.raw.trim_end())
            .collect::<Vec<_>>()
            .join("\n\n");
        (Some(joined), None, 0)
    }
}

fn run_openapi(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    let title = flags.title.as_deref().unwrap_or(DEFAULT_OPENAPI_TITLE);
    let version = flags.version.as_deref().unwrap_or(DEFAULT_OPENAPI_VERSION);
    let mode = flags.json.unwrap_or(JsonMode::Pretty);

    let defs: Vec<InterfaceDef> = if flags.builtin || pos.is_empty() {
        if let Some(iface) = pos.first() {
            match parse_builtin_interface(iface) {
                Some(def) => vec![def],
                None => {
                    return (
                        None,
                        Some(format!(
                            "varlinkctl openapi: unknown built-in interface '{iface}'"
                        )),
                        1,
                    );
                }
            }
        } else {
            all_builtin_interfaces()
        }
    } else {
        if pos.len() > 2 {
            return (
                None,
                Some("varlinkctl openapi: expected [--builtin [INTERFACE] | <ADDRESS> [INTERFACE]]".to_owned()),
                2,
            );
        }
        let socket_path = match normalize_address(&pos[0]) {
            Ok(p) => p,
            Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
        };
        let descs = match fetch_interface_descriptions(transport, &socket_path, pos.get(1).map(String::as_str)) {
            Ok(d) => d,
            Err((e, code)) => return (None, Some(e), code),
        };
        descs.into_iter().map(|d| d.def).collect()
    };

    let refs: Vec<&InterfaceDef> = defs.iter().collect();
    let doc = generate_openapi_3_1(&refs, title, version);
    (Some(format_json(&doc, mode)), None, 0)
}

fn run_call(
    pos: &[String],
    flags: &CliFlags,
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    if pos.len() < 2 || pos.len() > 3 {
        return (
            None,
            Some("varlinkctl call: expected <ADDRESS> <INTERFACE.METHOD> [PARAMETERS_JSON]".to_owned()),
            2,
        );
    }
    if flags.oneway && flags.more {
        return (
            None,
            Some("varlinkctl call: --oneway and --more are mutually exclusive".to_owned()),
            2,
        );
    }
    let socket_path = match normalize_address(&pos[0]) {
        Ok(p) => p,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    let method = &pos[1];
    if split_qualified_method(method).is_none() {
        return (
            None,
            Some(format!(
                "varlinkctl call: invalid fully-qualified method '{method}' (expected <interface>.<Method>)"
            )),
            2,
        );
    }
    let parameters: Value = match pos.get(2) {
        Some(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                return (
                    None,
                    Some("varlinkctl call: PARAMETERS_JSON must be a JSON object".to_owned()),
                    2,
                );
            }
            Err(e) => {
                return (
                    None,
                    Some(format!("varlinkctl call: invalid PARAMETERS_JSON: {e}")),
                    2,
                );
            }
        },
        None => json!({}),
    };

    let call = VarlinkCall {
        method: method.clone(),
        parameters,
        more: flags.more,
        oneway: flags.oneway,
        upgrade: false,
    };
    let responses = match transport.exchange(&socket_path, &call) {
        Ok(r) => r,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 1),
    };
    if flags.oneway {
        return (None, None, 0);
    }
    let mode = flags.json.unwrap_or(JsonMode::Pretty);
    let mut rendered = Vec::new();
    for resp in responses {
        match resp {
            VarlinkResponse::Reply(reply) => {
                rendered.push(format_json(&reply.parameters, mode));
            }
            VarlinkResponse::Error(err) => {
                let partial = (!rendered.is_empty()).then(|| rendered.join("\n"));
                return (partial, Some(format_varlink_error(&err)), 1);
            }
        }
    }
    (Some(rendered.join("\n")), None, 0)
}

pub fn run_with(
    args: &[String],
    transport: &mut dyn VarlinkTransport,
) -> (Option<String>, Option<String>, i32) {
    let (cmd_opt, pos, flags) = match split_subcommand_and_flags(args) {
        Ok(v) => v,
        Err(e) => return (None, Some(format!("varlinkctl: {e}")), 2),
    };
    if flags.help {
        return (Some(USAGE.to_owned()), None, 0);
    }
    let Some(cmd) = cmd_opt else {
        return (
            None,
            Some(format!("varlinkctl: missing subcommand\n{USAGE}")),
            2,
        );
    };
    match cmd.as_str() {
        "help" => (Some(USAGE.to_owned()), None, 0),
        "validate-idl" => run_validate_idl(&pos, &flags),
        "info" => run_info(&pos, &flags, transport),
        "list-interfaces" => run_list_interfaces(&pos, &flags, transport),
        "list-methods" => run_list_methods(&pos, &flags, transport),
        "introspect" => run_introspect(&pos, &flags, transport),
        "openapi" => run_openapi(&pos, &flags, transport),
        "call" => run_call(&pos, &flags, transport),
        other => (
            None,
            Some(format!(
                "varlinkctl: unknown subcommand '{other}' (expected validate-idl|info|list-interfaces|list-methods|introspect|openapi|call)"
            )),
            2,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut transport = OsUnixVarlinkTransport;
    let (out, err, code) = run_with(args, &mut transport);
    if let Some(msg) = out {
        println!("{msg}");
    }
    if let Some(msg) = err {
        eprintln!("{msg}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varlinkd::{VarlinkBackend, VarlinkDaemonHub};
    use abi::Errno;
    use abi::boot::BlsEntrySource;
    use abi::boot_ctl::{
        ActiveBootAttempt, BootAttemptStatus, BootBlessReq, BootBlessResp, BootFactoryResetReq,
        BootFactoryResetResp, BootSoftRebootCheckReq, BootSoftRebootCheckResp,
        BootSoftRebootPrepareReq, BootSoftRebootPrepareResp, BootStatusResp,
        BootSyncSecurityStateReq, SecurityStateRecord,
    };
    use abi::ext_ctl::{
        ExtListReq, ExtListResp, ExtMergeReq, ExtMergeResp, ExtRefreshReq, ExtRefreshResp,
        ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp,
    };
    use abi::homed::{
        HomedActivateReq, HomedActivateResp, HomedCreateReq, HomedCreateResp, HomedDeactivateReq,
        HomedDeactivateResp, HomedInspectReq, HomedInspectResp, HomedListReq, HomedListResp,
        HomedRemoveReq, HomedRemoveResp,
    };
    use abi::tpm_ctl::{AttestationBackend as _, SoftwareVault, TpmEventLogResp, TpmStatusResp};
    use abi::volume::{RepartGrowReq, RepartGrowResp, RepartListResp};
    use os_varlink::{PeerCred, decode_response_frame, encode_frame};
    use std::io;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    struct StubBackend;

    impl VarlinkBackend for StubBackend {
        fn manager_send_control(
            &mut self,
            _request: Value,
        ) -> Result<crate::service::Reply, VarlinkError> {
            Ok(crate::service::Reply::Units { units: Vec::new() })
        }
        fn boot_status(&mut self) -> io::Result<BootStatusResp> {
            Ok(BootStatusResp {
                active_attempt: Some(ActiveBootAttempt {
                    attempt_id: 1,
                    qualified_id: "local:os-local.conf".into(),
                    source: BlsEntrySource::Local,
                    release_seq: Some(1),
                    uki_sha384: "a".repeat(96),
                    initrd_sha384: None,
                    started_at_sec: 1_700_000_000,
                    status: BootAttemptStatus::Good,
                    fallback_used: false,
                }),
                entries: Default::default(),
                soft_reboot_count: 0,
                factory_reset_pending: false,
            })
        }
        fn boot_bless(&mut self, _req: &BootBlessReq) -> io::Result<BootBlessResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn boot_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(SecurityStateRecord::new())
        }
        fn boot_sync_security_state(
            &mut self,
            _req: &BootSyncSecurityStateReq,
        ) -> io::Result<SecurityStateRecord> {
            Ok(SecurityStateRecord::new())
        }
        fn boot_factory_reset(
            &mut self,
            _req: &BootFactoryResetReq,
        ) -> io::Result<BootFactoryResetResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn boot_soft_reboot_check(
            &mut self,
            _req: &BootSoftRebootCheckReq,
        ) -> io::Result<BootSoftRebootCheckResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn boot_soft_reboot_prepare(
            &mut self,
            _req: &BootSoftRebootPrepareReq,
        ) -> io::Result<BootSoftRebootPrepareResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn sysupdate_exec(&mut self, _args: &[String]) -> (Option<String>, Option<String>, i32) {
            (Some("{}".into()), None, 0)
        }
        fn ext_status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp> {
            Ok(ExtStatusResp {
                class: req.class,
                merged: false,
                hierarchies: vec!["/usr".into()],
                volatile: false,
                active: Vec::new(),
                host_os_release: None,
            })
        }
        fn ext_list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp> {
            Ok(ExtListResp {
                class: req.class,
                candidates: Vec::new(),
            })
        }
        fn ext_merge(&mut self, _req: &ExtMergeReq) -> io::Result<ExtMergeResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn ext_unmerge(&mut self, _req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn ext_refresh(&mut self, _req: &ExtRefreshReq) -> io::Result<ExtRefreshResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn home_list(&mut self, _req: &HomedListReq) -> io::Result<HomedListResp> {
            Ok(HomedListResp { users: Vec::new() })
        }
        fn home_inspect(&mut self, _req: &HomedInspectReq) -> io::Result<HomedInspectResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn home_activate(&mut self, _req: &HomedActivateReq) -> io::Result<HomedActivateResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn home_deactivate(&mut self, _req: &HomedDeactivateReq) -> io::Result<HomedDeactivateResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn home_create(&mut self, _req: &HomedCreateReq) -> io::Result<HomedCreateResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "stub"))
        }
        fn home_remove(&mut self, _req: &HomedRemoveReq) -> io::Result<HomedRemoveResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
        fn tpm_status(&mut self) -> io::Result<TpmStatusResp> {
            Ok(SoftwareVault::new().status().unwrap())
        }
        fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp> {
            Ok(SoftwareVault::new().event_log().unwrap())
        }
        fn creds_exec(
            &mut self,
            _args: &[String],
            _stdin_override: Option<&[u8]>,
        ) -> (Option<Vec<u8>>, Option<String>, i32) {
            (Some(b"{\"credentials\":[]}".to_vec()), None, 0)
        }
        fn repart_list(&mut self) -> io::Result<RepartListResp> {
            Ok(RepartListResp {
                volumes: Vec::new(),
            })
        }
        fn repart_grow(&mut self, _req: &RepartGrowReq) -> io::Result<RepartGrowResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOENT, "stub"))
        }
    }

    struct InProcessHubTransport {
        hub: VarlinkDaemonHub<StubBackend>,
        peer: PeerCred,
    }

    impl VarlinkTransport for InProcessHubTransport {
        fn exchange(
            &mut self,
            socket_path: &str,
            call: &VarlinkCall,
        ) -> Result<Vec<VarlinkResponse>, String> {
            let iface = socket_path
                .strip_prefix("/run/systemd/")
                .ok_or_else(|| format!("unknown socket path '{socket_path}'"))?;
            let wire_in = encode_frame(call).map_err(|e| e.to_string())?;
            let Some(wire_out) = self.hub.handle_wire_frame(iface, self.peer, &wire_in) else {
                return Ok(Vec::new());
            };
            let resp = decode_response_frame(&wire_out).map_err(|e| e.to_string())?;
            Ok(vec![resp])
        }
    }

    #[test]
    fn normalize_address_accepts_unix_bare_and_short_interface_forms() {
        assert_eq!(
            normalize_address("unix:/run/systemd/io.systemd.Boot").unwrap(),
            "/run/systemd/io.systemd.Boot"
        );
        assert_eq!(
            normalize_address("/run/systemd/io.systemd.Boot").unwrap(),
            "/run/systemd/io.systemd.Boot"
        );
        assert_eq!(
            normalize_address("io.systemd.Boot").unwrap(),
            "/run/systemd/io.systemd.Boot"
        );
        assert!(normalize_address("unix:relative/path").is_err());
        assert!(normalize_address("/run/../etc/passwd").is_err());
    }

    #[test]
    fn validate_idl_builtin_and_file_and_openapi_3_1_projection() {
        let mut transport = InProcessHubTransport {
            hub: VarlinkDaemonHub::new(StubBackend),
            peer: PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            },
        };

        // 1. validate-idl --builtin succeeds for all 9 built-in IDLs.
        let (out, err, code) = run_with(&s(&["validate-idl", "--builtin", "--json=short"]), &mut transport);
        assert_eq!((err, code), (None, 0));
        let doc: Value = serde_json::from_str(&out.unwrap()).unwrap();
        assert_eq!(doc["valid"], true);
        assert_eq!(doc["interfaces"].as_array().unwrap().len(), 9);

        // 2. validate-idl <bad-file> fails closed with exit 1.
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let tag: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let bad_file = std::env::temp_dir().join(format!("bad-idl-{tag}.varlink"));
        fs::write(&bad_file, "interface 123invalid\nmethod Broken(\n").unwrap();
        let (_, bad_err, bad_code) = run_with(
            &s(&["validate-idl", bad_file.to_str().unwrap()]),
            &mut transport,
        );
        assert_eq!(bad_code, 1);
        assert!(bad_err.is_some());
        let _ = fs::remove_file(&bad_file);

        // 3. openapi --builtin emits deterministic OpenAPI 3.1.0 JSON!
        let (oa1, err1, code1) = run_with(&s(&["openapi", "--builtin"]), &mut transport);
        let (oa2, err2, code2) = run_with(&s(&["openapi", "--builtin"]), &mut transport);
        assert_eq!((err1, code1), (None, 0));
        assert_eq!((err2, code2), (None, 0));
        assert_eq!(oa1, oa2, "OpenAPI 3.1.0 projection must be byte-identical");
        let oa_doc: Value = serde_json::from_str(&oa1.unwrap()).unwrap();
        assert_eq!(oa_doc["openapi"], "3.1.0");
        assert!(oa_doc["paths"]["/v1/io.systemd.Boot/GetStatus"].is_object());
    }

    #[test]
    fn varlinkctl_info_list_introspect_openapi_and_call_wire_framing() {
        let mut transport = InProcessHubTransport {
            hub: VarlinkDaemonHub::new(StubBackend),
            peer: PeerCred {
                pid: 42,
                uid: 1000,
                gid: 1000,
            },
        };

        // info
        let (info_out, info_err, info_code) = run_with(
            &s(&["info", "unix:/run/systemd/io.systemd.Boot", "--json=short"]),
            &mut transport,
        );
        assert_eq!((info_err, info_code), (None, 0));
        let info_doc: Value = serde_json::from_str(&info_out.unwrap()).unwrap();
        assert_eq!(info_doc["product"], "os-varlinkd");

        // list-interfaces
        let (li_out, li_err, li_code) =
            run_with(&s(&["list-interfaces", "io.systemd.Boot"]), &mut transport);
        assert_eq!((li_err, li_code), (None, 0));
        assert!(li_out.unwrap().contains("io.systemd.Boot"));

        // list-methods
        let (lm_out, lm_err, lm_code) = run_with(
            &s(&["list-methods", "io.systemd.Boot", "io.systemd.Boot"]),
            &mut transport,
        );
        assert_eq!((lm_err, lm_code), (None, 0));
        assert!(lm_out.unwrap().contains("io.systemd.Boot.GetStatus"));

        // introspect --openapi
        let (ioa_out, ioa_err, ioa_code) = run_with(
            &s(&["introspect", "/run/systemd/io.systemd.Credentials", "--openapi"]),
            &mut transport,
        );
        assert_eq!((ioa_err, ioa_code), (None, 0));
        let ioa_doc: Value = serde_json::from_str(&ioa_out.unwrap()).unwrap();
        assert_eq!(ioa_doc["openapi"], "3.1.0");
        assert!(ioa_doc["paths"]["/v1/io.systemd.Credentials/HasTpm2"].is_object());

        // call (allowed for uid 1000) -> pure JSON of reply.parameters on stdout
        let (call_out, call_err, call_code) = run_with(
            &s(&[
                "call",
                "io.systemd.Credentials",
                "io.systemd.Credentials.HasTpm2",
                "--json=short",
            ]),
            &mut transport,
        );
        assert_eq!((call_err, call_code), (None, 0));
        let call_doc: Value = serde_json::from_str(&call_out.unwrap()).unwrap();
        assert_eq!(call_doc["status"]["has_tpm2"], false);
        assert_eq!(call_doc["status"]["backend"], "software-vault");

        // call (denied for uid 1000) -> stderr includes exact PermissionDenied error name, exit 1!
        let (den_out, den_err, den_code) = run_with(
            &s(&[
                "call",
                "io.systemd.Boot",
                "io.systemd.Boot.Bless",
                r#"{"action":"good"}"#,
            ]),
            &mut transport,
        );
        assert_eq!(den_code, 1);
        assert!(den_out.is_none());
        assert!(
            den_err
                .unwrap()
                .starts_with("varlinkctl: org.varlink.service.PermissionDenied: ")
        );
    }
}
