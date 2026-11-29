//! `iamctl` — GCP-Style Cloud IAM, Governed Tags, Explicit Deny, and OS Login NSS CLI
//! (`#116` Track B Phase B2).
//!
//! Communicates with the kernel-mediated `/dev/cloud-ctl` device (`CLOUD_CTL_IOCTL`),
//! inheriting the calling process's real `ServiceAuth v2` credential.
use abi::sysroot::{CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp};
use abi::{Call, Errno};
use os_cloud_iam::iam::{IamExplainResult, OsLoginNssResp};
use serde_json::{Value, json};

const USAGE: &str = "\
Usage:
  iamctl role list <ORG> [--json]
  iamctl role create <ORG> <SLUG> --perm <PERM>... [--title <TITLE>] [--desc <DESC>] [--json]
  iamctl role update <ORG> <SLUG> --perm <PERM>... [--title <TITLE>] [--desc <DESC>] [--json]
  iamctl role delete <ORG> <SLUG> [--json]
  iamctl tag key list <ORG> [--json]
  iamctl tag key create <ORG> <KEY> [--desc <DESC>] [--json]
  iamctl tag key delete <ORG> <KEY> [--json]
  iamctl tag value create <ORG> <KEY> <VALUE> [--desc <DESC>] [--json]
  iamctl tag value delete <ORG> <KEY> <VALUE> [--json]
  iamctl tag bind <ORG> <RESOURCE_ID> <KEY>=<VALUE> [--json]
  iamctl tag unbind <ORG> <RESOURCE_ID> <KEY> [--json]
  iamctl tag list <ORG> [--resource <RESOURCE_ID>] [--json]
  iamctl bind <ORG> <RESOURCE_ID> <PRINCIPAL> <ROLE> [--condition <EXPR>] [--title <TITLE>] [--json]
  iamctl unbind <ORG> <BINDING_ID> [--json]
  iamctl policy <ORG> [--resource <RESOURCE_ID>] [--explicit] [--json]
  iamctl deny list <ORG> [--resource <RESOURCE_ID>] [--json]
  iamctl deny create <ORG> <RESOURCE_ID> --principal <P>... --perm <PERM>... [--except <P>...] [--condition <EXPR>] [--name <NAME>] [--json]
  iamctl deny delete <ORG> <POLICY_ID> [--json]
  iamctl explain <ORG> <RESOURCE_ID> <PERMISSION> [--principal <P>] [--backing <B>] [--json]
  iamctl test <ORG> <RESOURCE_ID> <PERMISSION> [--principal <P>] [--backing <B>] [--json]
  iamctl oslogin profile <ORG> [--user <USER>] [--json]
  iamctl oslogin set <ORG> [--user <USER>] [--posix-user <NAME>] [--home <DIR>] [--shell <SHELL>] [--json]
  iamctl oslogin passwd <ORG> [--json]
  iamctl oslogin group <ORG> [--json]
  iamctl posix get <ORG> <NS> <SYSROOT> [--json]
  iamctl posix set <ORG> <NS> <SYSROOT> [--root-squash <true|false>] [--fs-group <GID>] [--json]
";

fn batch_call(call: Call) -> Result<Value, abi::Error> {
    let reply = os_posix::batch(&[call])
        .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
    reply
        .results
        .into_iter()
        .next()
        .ok_or_else(|| abi::Error::from(Errno::EIO))?
        .into_result()
}

fn with_cloud_ctl<T>(f: impl FnOnce(u32) -> Result<T, String>) -> Result<T, String> {
    let opened = batch_call(Call::Open {
        path: CLOUD_CTL_DEVICE.into(),
        flags: abi::O_RDWR,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })
    .map_err(|e| format!("cannot open {CLOUD_CTL_DEVICE}: {e}"))?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| "cloud-ctl returned no file descriptor".to_owned())? as u32;
    let res = f(fd);
    let _ = batch_call(Call::Close { fd: fd.into() });
    res
}

fn cloud_api(method: &str, path: &str, body: Option<Value>) -> Result<CloudApiIoctlResp, String> {
    with_cloud_ctl(|fd| {
        let req = CloudApiIoctlReq {
            method: method.to_owned(),
            path: path.to_owned(),
            body,
        };
        let raw = batch_call(Call::Ioctl {
            fd: fd.into(),
            request: CLOUD_CTL_IOCTL,
            arg: serde_json::to_value(req).map_err(|e| e.to_string())?,
        })
        .map_err(|e| e.to_string())?;
        serde_json::from_value::<CloudApiIoctlResp>(raw).map_err(|e| e.to_string())
    })
}

fn check_status(resp: CloudApiIoctlResp) -> Result<Value, String> {
    if (200..300).contains(&resp.status) {
        return Ok(resp.body);
    }
    let msg = resp
        .body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("cloud IAM request failed");
    Err(format!("HTTP {}: {msg}", resp.status))
}

fn strip_json_flag(args: &[String]) -> (bool, Vec<String>) {
    let mut as_json = false;
    let mut rest = Vec::with_capacity(args.len());
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            rest.push(a.clone());
        }
    }
    (as_json, rest)
}

fn url_encode_param(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn run(args: &[String]) -> i32 {
    let (as_json, args) = strip_json_flag(args);
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return 0;
    }
    match dispatch(&args, as_json) {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("iamctl: {msg}");
            1
        }
    }
}

fn print_json(v: &Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(v).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn dispatch(args: &[String], as_json: bool) -> Result<(), String> {
    match args[0].as_str() {
        "role" => cmd_role(&args[1..], as_json),
        "tag" => cmd_tag(&args[1..], as_json),
        "bind" => cmd_bind(&args[1..], as_json),
        "unbind" => cmd_unbind(&args[1..], as_json),
        "policy" => cmd_policy(&args[1..], as_json),
        "deny" => cmd_deny(&args[1..], as_json),
        "explain" | "test" => cmd_explain(&args[1..], as_json),
        "oslogin" => cmd_oslogin(&args[1..], as_json),
        "posix" => cmd_posix(&args[1..], as_json),
        other => Err(format!("unknown subcommand '{other}'\n{USAGE}")),
    }
}

fn cmd_role(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl role list <ORG>")?;
            let body = check_status(cloud_api("GET", &format!("/api/cloud/orgs/{org}/iam/roles"), None)?)?;
            if as_json {
                return print_json(&body);
            }
            println!("{:<32} {:<10} {}", "ROLE", "KIND", "TITLE");
            for r in body["roles"].as_array().into_iter().flatten() {
                let kind = if r["predefined"].as_bool().unwrap_or(false) {
                    "predefined"
                } else {
                    "custom"
                };
                println!(
                    "{:<32} {:<10} {}",
                    r["id"].as_str().unwrap_or(""),
                    kind,
                    r["title"].as_str().unwrap_or(""),
                );
            }
            Ok(())
        }
        Some(action @ ("create" | "update")) => {
            let org = args
                .get(1)
                .ok_or("usage: iamctl role create|update <ORG> <SLUG> --perm <PERM>...")?;
            let slug = args
                .get(2)
                .ok_or("usage: iamctl role create|update <ORG> <SLUG> --perm <PERM>...")?;
            let mut perms = Vec::new();
            let mut title: Option<String> = None;
            let mut desc: Option<String> = None;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--perm" => {
                        let p = args.get(i + 1).ok_or("--perm requires a permission")?;
                        for piece in p.split(',').filter(|s| !s.is_empty()) {
                            perms.push(piece.to_owned());
                        }
                        i += 2;
                    }
                    "--title" => {
                        title = Some(args.get(i + 1).ok_or("--title requires a value")?.clone());
                        i += 2;
                    }
                    "--desc" => {
                        desc = Some(args.get(i + 1).ok_or("--desc requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let (method, path, payload) = if action == "create" {
                (
                    "POST",
                    format!("/api/cloud/orgs/{org}/iam/roles"),
                    json!({
                        "slug": slug,
                        "title": title.unwrap_or_default(),
                        "description": desc.unwrap_or_default(),
                        "permissions": perms,
                    }),
                )
            } else {
                (
                    "PUT",
                    format!("/api/cloud/orgs/{org}/iam/roles/{slug}"),
                    json!({
                        "title": title,
                        "description": desc,
                        "permissions": perms,
                    }),
                )
            };
            let body = check_status(cloud_api(method, &path, Some(payload))?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "{} custom role {} (epoch={})",
                if action == "create" { "Created" } else { "Updated" },
                body["role"]["id"].as_str().unwrap_or(slug),
                body["policy_epoch"].as_u64().unwrap_or(0),
            );
            Ok(())
        }
        Some("delete") => {
            let org = args.get(1).ok_or("usage: iamctl role delete <ORG> <SLUG>")?;
            let slug = args.get(2).ok_or("usage: iamctl role delete <ORG> <SLUG>")?;
            let body = check_status(cloud_api(
                "DELETE",
                &format!("/api/cloud/orgs/{org}/iam/roles/{slug}"),
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Deleted custom role {}", body["deleted"].as_str().unwrap_or(slug));
            Ok(())
        }
        _ => Err("usage: iamctl role <list|create|update|delete> ...".into()),
    }
}

fn cmd_tag(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("key") => match args.get(1).map(String::as_str) {
            Some("list") => {
                let org = args.get(2).ok_or("usage: iamctl tag key list <ORG>")?;
                let body = check_status(cloud_api(
                    "GET",
                    &format!("/api/cloud/orgs/{org}/tags/keys"),
                    None,
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!("{:<20} {}", "KEY", "VALUES");
                let values = body["values"].as_array().cloned().unwrap_or_default();
                for k in body["keys"].as_array().into_iter().flatten() {
                    let kname = k["short_name"].as_str().unwrap_or("");
                    let vs: Vec<&str> = values
                        .iter()
                        .filter(|v| v["key_short_name"].as_str() == Some(kname))
                        .filter_map(|v| v["short_name"].as_str())
                        .collect();
                    println!("{:<20} {}", kname, vs.join(", "));
                }
                Ok(())
            }
            Some("create") => {
                let org = args.get(2).ok_or("usage: iamctl tag key create <ORG> <KEY>")?;
                let key = args.get(3).ok_or("usage: iamctl tag key create <ORG> <KEY>")?;
                let mut desc = String::new();
                let mut i = 4usize;
                while i < args.len() {
                    if args[i] == "--desc" {
                        desc = args.get(i + 1).ok_or("--desc requires a value")?.clone();
                        i += 2;
                    } else {
                        return Err(format!("unknown option '{}'", args[i]));
                    }
                }
                let body = check_status(cloud_api(
                    "POST",
                    &format!("/api/cloud/orgs/{org}/tags/keys"),
                    Some(json!({ "short_name": key, "description": desc })),
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!("Created governed tag key {}", body["key"]["id"].as_str().unwrap_or(key));
                Ok(())
            }
            Some("delete") => {
                let org = args.get(2).ok_or("usage: iamctl tag key delete <ORG> <KEY>")?;
                let key = args.get(3).ok_or("usage: iamctl tag key delete <ORG> <KEY>")?;
                let body = check_status(cloud_api(
                    "DELETE",
                    &format!("/api/cloud/orgs/{org}/tags/keys/{key}"),
                    None,
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!("Deleted governed tag key {}", body["deleted"].as_str().unwrap_or(key));
                Ok(())
            }
            _ => Err("usage: iamctl tag key <list|create|delete> ...".into()),
        },
        Some("value") => match args.get(1).map(String::as_str) {
            Some("create") => {
                let org = args.get(2).ok_or("usage: iamctl tag value create <ORG> <KEY> <VALUE>")?;
                let key = args.get(3).ok_or("usage: iamctl tag value create <ORG> <KEY> <VALUE>")?;
                let val = args.get(4).ok_or("usage: iamctl tag value create <ORG> <KEY> <VALUE>")?;
                let mut desc = String::new();
                let mut i = 5usize;
                while i < args.len() {
                    if args[i] == "--desc" {
                        desc = args.get(i + 1).ok_or("--desc requires a value")?.clone();
                        i += 2;
                    } else {
                        return Err(format!("unknown option '{}'", args[i]));
                    }
                }
                let body = check_status(cloud_api(
                    "POST",
                    &format!("/api/cloud/orgs/{org}/tags/keys/{key}/values"),
                    Some(json!({ "short_name": val, "description": desc })),
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!(
                    "Created governed tag value {}",
                    body["value"]["id"].as_str().unwrap_or(val)
                );
                Ok(())
            }
            Some("delete") => {
                let org = args.get(2).ok_or("usage: iamctl tag value delete <ORG> <KEY> <VALUE>")?;
                let key = args.get(3).ok_or("usage: iamctl tag value delete <ORG> <KEY> <VALUE>")?;
                let val = args.get(4).ok_or("usage: iamctl tag value delete <ORG> <KEY> <VALUE>")?;
                let body = check_status(cloud_api(
                    "DELETE",
                    &format!("/api/cloud/orgs/{org}/tags/keys/{key}/values/{val}"),
                    None,
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!(
                    "Deleted governed tag value {}",
                    body["deleted"].as_str().unwrap_or(val)
                );
                Ok(())
            }
            _ => Err("usage: iamctl tag value <create|delete> ...".into()),
        },
        Some("bind") => {
            let org = args.get(1).ok_or("usage: iamctl tag bind <ORG> <RESOURCE_ID> <KEY>=<VALUE>")?;
            let res = args.get(2).ok_or("usage: iamctl tag bind <ORG> <RESOURCE_ID> <KEY>=<VALUE>")?;
            let kv = args.get(3).ok_or("usage: iamctl tag bind <ORG> <RESOURCE_ID> <KEY>=<VALUE>")?;
            let (k, v) = kv.split_once('=').ok_or("tag must be formatted as KEY=VALUE")?;
            let body = check_status(cloud_api(
                "POST",
                &format!("/api/cloud/orgs/{org}/tags/bindings"),
                Some(json!({ "resource_id": res, "key": k, "value": v })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Bound tag {k}={v} on {res}");
            Ok(())
        }
        Some("unbind") => {
            let org = args.get(1).ok_or("usage: iamctl tag unbind <ORG> <RESOURCE_ID> <KEY>")?;
            let res = args.get(2).ok_or("usage: iamctl tag unbind <ORG> <RESOURCE_ID> <KEY>")?;
            let key = args.get(3).ok_or("usage: iamctl tag unbind <ORG> <RESOURCE_ID> <KEY>")?;
            let path = format!(
                "/api/cloud/orgs/{org}/tags/bindings?resource={}&key={}",
                url_encode_param(res),
                url_encode_param(key),
            );
            let body = check_status(cloud_api("DELETE", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Unbound tag {key} from {res}");
            Ok(())
        }
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl tag list <ORG> [--resource <ID>]")?;
            let mut res: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                if args[i] == "--resource" {
                    res = Some(args.get(i + 1).ok_or("--resource requires a value")?.clone());
                    i += 2;
                } else {
                    return Err(format!("unknown option '{}'", args[i]));
                }
            }
            let path = match res {
                Some(ref r) => format!(
                    "/api/cloud/orgs/{org}/tags/bindings?resource={}",
                    url_encode_param(r)
                ),
                None => format!("/api/cloud/orgs/{org}/tags/bindings"),
            };
            let body = check_status(cloud_api("GET", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            if let Some(eff) = body.get("effective").and_then(Value::as_object) {
                println!("{:<18} {:<18} {:<10} {}", "KEY", "VALUE", "INHERITED", "SOURCE");
                for (k, entry) in eff {
                    println!(
                        "{:<18} {:<18} {:<10} {}",
                        k,
                        entry["value"].as_str().unwrap_or(""),
                        entry["inherited"].as_bool().unwrap_or(false),
                        entry["source_resource_id"].as_str().unwrap_or(""),
                    );
                }
            } else {
                println!("{:<32} {:<18} {}", "RESOURCE", "KEY", "VALUE");
                for b in body["bindings"].as_array().into_iter().flatten() {
                    println!(
                        "{:<32} {:<18} {}",
                        b["resource_id"].as_str().unwrap_or(""),
                        b["key_short_name"].as_str().unwrap_or(""),
                        b["value_short_name"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        _ => Err("usage: iamctl tag <key|value|bind|unbind|list> ...".into()),
    }
}

fn cmd_bind(args: &[String], as_json: bool) -> Result<(), String> {
    let org = args
        .first()
        .ok_or("usage: iamctl bind <ORG> <RESOURCE_ID> <PRINCIPAL> <ROLE> [--condition <EXPR>]")?;
    let resource_id = args
        .get(1)
        .ok_or("usage: iamctl bind <ORG> <RESOURCE_ID> <PRINCIPAL> <ROLE>")?;
    let principal = args
        .get(2)
        .ok_or("usage: iamctl bind <ORG> <RESOURCE_ID> <PRINCIPAL> <ROLE>")?;
    let role = args
        .get(3)
        .ok_or("usage: iamctl bind <ORG> <RESOURCE_ID> <PRINCIPAL> <ROLE>")?;
    let mut cond_expr: Option<String> = None;
    let mut title = String::new();
    let mut i = 4usize;
    while i < args.len() {
        match args[i].as_str() {
            "--condition" => {
                cond_expr = Some(args.get(i + 1).ok_or("--condition requires an expression")?.clone());
                i += 2;
            }
            "--title" => {
                title = args.get(i + 1).ok_or("--title requires a value")?.clone();
                i += 2;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    let condition = cond_expr.map(|expression| json!({ "title": title, "expression": expression }));
    let body = check_status(cloud_api(
        "POST",
        &format!("/api/cloud/orgs/{org}/iam/bindings"),
        Some(json!({
            "resource_id": resource_id,
            "principal": principal,
            "role": role,
            "condition": condition,
        })),
    )?)?;
    if as_json {
        return print_json(&body);
    }
    println!(
        "Bound {} -> {} on {} (id={})",
        principal,
        role,
        resource_id,
        body["binding"]["id"].as_str().unwrap_or(""),
    );
    Ok(())
}

fn cmd_unbind(args: &[String], as_json: bool) -> Result<(), String> {
    let org = args.first().ok_or("usage: iamctl unbind <ORG> <BINDING_ID>")?;
    let id = args.get(1).ok_or("usage: iamctl unbind <ORG> <BINDING_ID>")?;
    let body = check_status(cloud_api(
        "DELETE",
        &format!("/api/cloud/orgs/{org}/iam/bindings/{id}"),
        None,
    )?)?;
    if as_json {
        return print_json(&body);
    }
    println!("Removed IAM binding {}", body["deleted"].as_str().unwrap_or(id));
    Ok(())
}

fn cmd_policy(args: &[String], as_json: bool) -> Result<(), String> {
    let org = args.first().ok_or("usage: iamctl policy <ORG> [--resource <ID>] [--explicit]")?;
    let mut resource: Option<String> = None;
    let mut explicit = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--resource" => {
                resource = Some(args.get(i + 1).ok_or("--resource requires a value")?.clone());
                i += 2;
            }
            "--explicit" => {
                explicit = true;
                i += 1;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    let mut q = Vec::new();
    if let Some(ref r) = resource {
        q.push(format!("resource={}", url_encode_param(r)));
    }
    if explicit {
        q.push("include_synthetic=0".into());
    }
    let path = if q.is_empty() {
        format!("/api/cloud/orgs/{org}/iam/bindings")
    } else {
        format!("/api/cloud/orgs/{org}/iam/bindings?{}", q.join("&"))
    };
    let body = check_status(cloud_api("GET", &path, None)?)?;
    if as_json {
        return print_json(&body);
    }
    println!("{:<22} {:<26} {:<24} {:<24} {}", "ID", "RESOURCE", "PRINCIPAL", "ROLE", "CONDITION");
    for b in body["bindings"].as_array().into_iter().flatten() {
        println!(
            "{:<22} {:<26} {:<24} {:<24} {}",
            b["id"].as_str().unwrap_or(""),
            b["resource_id"].as_str().unwrap_or(""),
            b["principal"].as_str().unwrap_or(""),
            b["role"].as_str().unwrap_or(""),
            b["condition"]["expression"].as_str().unwrap_or("-"),
        );
    }
    Ok(())
}

fn cmd_deny(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl deny list <ORG> [--resource <ID>]")?;
            let mut resource: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                if args[i] == "--resource" {
                    resource = Some(args.get(i + 1).ok_or("--resource requires a value")?.clone());
                    i += 2;
                } else {
                    return Err(format!("unknown option '{}'", args[i]));
                }
            }
            let path = match resource {
                Some(ref r) => format!(
                    "/api/cloud/orgs/{org}/iam/deny?resource={}",
                    url_encode_param(r)
                ),
                None => format!("/api/cloud/orgs/{org}/iam/deny"),
            };
            let body = check_status(cloud_api("GET", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            println!("{:<22} {:<28} {:<20} {}", "ID", "RESOURCE", "NAME", "RULES");
            for p in body["policies"].as_array().into_iter().flatten() {
                let count = p["rules"].as_array().map(|a| a.len()).unwrap_or(0);
                println!(
                    "{:<22} {:<28} {:<20} {}",
                    p["id"].as_str().unwrap_or(""),
                    p["resource_id"].as_str().unwrap_or(""),
                    p["display_name"].as_str().unwrap_or(""),
                    count,
                );
            }
            Ok(())
        }
        Some("create") => {
            let org = args
                .get(1)
                .ok_or("usage: iamctl deny create <ORG> <RESOURCE_ID> --principal <P>... --perm <PERM>...")?;
            let resource_id = args
                .get(2)
                .ok_or("usage: iamctl deny create <ORG> <RESOURCE_ID> --principal <P>... --perm <PERM>...")?;
            let mut denied_principals = Vec::new();
            let mut exception_principals = Vec::new();
            let mut denied_permissions = Vec::new();
            let mut condition: Option<String> = None;
            let mut display_name = String::new();
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--principal" => {
                        denied_principals
                            .push(args.get(i + 1).ok_or("--principal requires a value")?.clone());
                        i += 2;
                    }
                    "--except" => {
                        exception_principals
                            .push(args.get(i + 1).ok_or("--except requires a value")?.clone());
                        i += 2;
                    }
                    "--perm" => {
                        let p = args.get(i + 1).ok_or("--perm requires a value")?;
                        for piece in p.split(',').filter(|s| !s.is_empty()) {
                            denied_permissions.push(piece.to_owned());
                        }
                        i += 2;
                    }
                    "--condition" => {
                        condition = Some(args.get(i + 1).ok_or("--condition requires an expression")?.clone());
                        i += 2;
                    }
                    "--name" => {
                        display_name = args.get(i + 1).ok_or("--name requires a value")?.clone();
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let cond_val = condition.map(|expression| json!({ "expression": expression }));
            let body = check_status(cloud_api(
                "POST",
                &format!("/api/cloud/orgs/{org}/iam/deny"),
                Some(json!({
                    "resource_id": resource_id,
                    "display_name": display_name,
                    "rules": [{
                        "denied_principals": denied_principals,
                        "exception_principals": exception_principals,
                        "denied_permissions": denied_permissions,
                        "condition": cond_val,
                    }],
                })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "Created deny policy {} on {} (epoch={})",
                body["policy"]["id"].as_str().unwrap_or(""),
                resource_id,
                body["policy_epoch"].as_u64().unwrap_or(0),
            );
            Ok(())
        }
        Some("delete") => {
            let org = args.get(1).ok_or("usage: iamctl deny delete <ORG> <POLICY_ID>")?;
            let id = args.get(2).ok_or("usage: iamctl deny delete <ORG> <POLICY_ID>")?;
            let body = check_status(cloud_api(
                "DELETE",
                &format!("/api/cloud/orgs/{org}/iam/deny/{id}"),
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Deleted deny policy {}", body["deleted"].as_str().unwrap_or(id));
            Ok(())
        }
        _ => Err("usage: iamctl deny <list|create|delete> ...".into()),
    }
}

fn cmd_explain(args: &[String], as_json: bool) -> Result<(), String> {
    let org = args
        .first()
        .ok_or("usage: iamctl explain <ORG> <RESOURCE_ID> <PERMISSION> [--principal <P>]")?;
    let resource_id = args
        .get(1)
        .ok_or("usage: iamctl explain <ORG> <RESOURCE_ID> <PERMISSION>")?;
    let permission = args
        .get(2)
        .ok_or("usage: iamctl explain <ORG> <RESOURCE_ID> <PERMISSION>")?;
    let mut principal: Option<String> = None;
    let mut backing: Option<String> = None;
    let mut i = 3usize;
    while i < args.len() {
        match args[i].as_str() {
            "--principal" => {
                principal = Some(args.get(i + 1).ok_or("--principal requires a value")?.clone());
                i += 2;
            }
            "--backing" => {
                backing = Some(args.get(i + 1).ok_or("--backing requires a value")?.clone());
                i += 2;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    let body = check_status(cloud_api(
        "POST",
        &format!("/api/cloud/orgs/{org}/iam/test"),
        Some(json!({
            "resource_id": resource_id,
            "permission": permission,
            "principal": principal,
            "backing": backing,
        })),
    )?)?;
    if as_json {
        return print_json(&body);
    }
    let res: IamExplainResult = serde_json::from_value(body).map_err(|e| e.to_string())?;
    println!(
        "Decision:   {} ({:?})",
        if res.allowed { "ALLOW" } else { "DENY" },
        res.effect
    );
    println!("Permission: {}", res.permission);
    println!("Resource:   {} (epoch={})", res.resource_id, res.policy_epoch);
    println!("Reason:     {}", res.reason);
    if !res.effective_tags.is_empty() {
        let pairs: Vec<String> = res
            .effective_tags
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        println!("Tags:       {}", pairs.join(", "));
    }
    if !res.matched_deny.is_empty() {
        println!("Matched Deny Policies:");
        for d in &res.matched_deny {
            println!(
                "  - {} ({}) on {} perm={} principal={}",
                d.policy_id, d.display_name, d.resource_id, d.matched_permission, d.matched_principal
            );
        }
    }
    if !res.matched_allow.is_empty() {
        println!("Matched Allow Bindings:");
        for a in &res.matched_allow {
            println!(
                "  - {} role={} principal={} on {}",
                a.binding_id, a.role, a.principal, a.resource_id
            );
        }
    }
    Ok(())
}

fn cmd_oslogin(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("profile") => {
            let org = args.get(1).ok_or("usage: iamctl oslogin profile <ORG> [--user <USER>]")?;
            let mut user: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                if args[i] == "--user" {
                    user = Some(args.get(i + 1).ok_or("--user requires a value")?.clone());
                    i += 2;
                } else {
                    return Err(format!("unknown option '{}'", args[i]));
                }
            }
            let path = match user {
                Some(ref u) => format!(
                    "/api/cloud/orgs/{org}/oslogin/profile?username={}",
                    url_encode_param(u)
                ),
                None => format!("/api/cloud/orgs/{org}/oslogin/profile"),
            };
            let body = check_status(cloud_api("GET", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            let p = &body["profile"];
            println!("Account:     {} (cloud_uid={})", p["username"].as_str().unwrap_or(""), p["uid"]);
            println!(
                "POSIX:       {} (uid={}, gid={})",
                p["posix_username"].as_str().unwrap_or(""),
                p["posix_uid"],
                p["posix_gid"]
            );
            println!("Home/Shell:  {} ({})", p["home_dir"].as_str().unwrap_or(""), p["shell"].as_str().unwrap_or(""));
            println!("POSIX Root:  {}", body["has_posix_root"].as_bool().unwrap_or(false));
            Ok(())
        }
        Some("set") => {
            let org = args.get(1).ok_or("usage: iamctl oslogin set <ORG> [--user <U>] [--posix-user <N>] [--home <D>] [--shell <S>]")?;
            let mut user: Option<String> = None;
            let mut posix_username: Option<String> = None;
            let mut home_dir: Option<String> = None;
            let mut shell: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--user" => {
                        user = Some(args.get(i + 1).ok_or("--user requires a value")?.clone());
                        i += 2;
                    }
                    "--posix-user" => {
                        posix_username = Some(args.get(i + 1).ok_or("--posix-user requires a value")?.clone());
                        i += 2;
                    }
                    "--home" => {
                        home_dir = Some(args.get(i + 1).ok_or("--home requires a value")?.clone());
                        i += 2;
                    }
                    "--shell" => {
                        shell = Some(args.get(i + 1).ok_or("--shell requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let path = match user {
                Some(ref u) => format!(
                    "/api/cloud/orgs/{org}/oslogin/profile?username={}",
                    url_encode_param(u)
                ),
                None => format!("/api/cloud/orgs/{org}/oslogin/profile"),
            };
            let body = check_status(cloud_api(
                "PUT",
                &path,
                Some(json!({
                    "posix_username": posix_username,
                    "home_dir": home_dir,
                    "shell": shell,
                })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "Updated OS Login profile for {}",
                body["profile"]["posix_username"].as_str().unwrap_or("")
            );
            Ok(())
        }
        Some(kind @ ("passwd" | "group")) => {
            let org = args.get(1).ok_or("usage: iamctl oslogin passwd|group <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &format!("/api/cloud/orgs/{org}/oslogin/nss"),
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            let nss: OsLoginNssResp = serde_json::from_value(body).map_err(|e| e.to_string())?;
            if kind == "passwd" {
                for p in &nss.passwd {
                    println!("{}:x:{}:{}:{}:{}:{}", p.name, p.uid, p.gid, p.gecos, p.home, p.shell);
                }
            } else {
                for g in &nss.group {
                    println!("{}:x:{}:{}", g.name, g.gid, g.members.join(","));
                }
            }
            Ok(())
        }
        _ => Err("usage: iamctl oslogin <profile|set|passwd|group> ...".into()),
    }
}

fn cmd_posix(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("get") => {
            let org = args.get(1).ok_or("usage: iamctl posix get <ORG> <NS> <SYSROOT>")?;
            let ns = args.get(2).ok_or("usage: iamctl posix get <ORG> <NS> <SYSROOT>")?;
            let sr = args.get(3).ok_or("usage: iamctl posix get <ORG> <NS> <SYSROOT>")?;
            let body = check_status(cloud_api(
                "GET",
                &format!("/api/cloud/orgs/{org}/namespaces/{ns}/sysroots/{sr}/posix"),
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "sysroot={} root_squash={} fs_group={}",
                body["posix"]["sysroot_id"].as_str().unwrap_or(""),
                body["posix"]["root_squash"].as_bool().unwrap_or(true),
                body["posix"]["fs_group"]
                    .as_u64()
                    .map(|g| g.to_string())
                    .unwrap_or_else(|| "none".into()),
            );
            Ok(())
        }
        Some("set") => {
            let org = args.get(1).ok_or("usage: iamctl posix set <ORG> <NS> <SYSROOT> [--root-squash <bool>] [--fs-group <GID>]")?;
            let ns = args.get(2).ok_or("usage: iamctl posix set <ORG> <NS> <SYSROOT>")?;
            let sr = args.get(3).ok_or("usage: iamctl posix set <ORG> <NS> <SYSROOT>")?;
            let mut root_squash: Option<bool> = None;
            let mut fs_group: Option<u32> = None;
            let mut i = 4usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--root-squash" => {
                        let raw = args.get(i + 1).ok_or("--root-squash requires true|false")?;
                        root_squash = Some(match raw.as_str() {
                            "true" | "1" | "on" => true,
                            "false" | "0" | "off" => false,
                            _ => return Err("expected true or false for --root-squash".into()),
                        });
                        i += 2;
                    }
                    "--fs-group" => {
                        let raw = args.get(i + 1).ok_or("--fs-group requires a numeric GID")?;
                        let gid = raw.parse::<u32>().map_err(|_| "invalid numeric --fs-group")?;
                        fs_group = Some(gid);
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let body = check_status(cloud_api(
                "PUT",
                &format!("/api/cloud/orgs/{org}/namespaces/{ns}/sysroots/{sr}/posix"),
                Some(json!({
                    "root_squash": root_squash,
                    "fs_group": fs_group,
                })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "Updated POSIX config for {} (root_squash={}, fs_group={:?})",
                body["posix"]["sysroot_id"].as_str().unwrap_or(""),
                body["posix"]["root_squash"].as_bool().unwrap_or(true),
                body["posix"]["fs_group"].as_u64(),
            );
            Ok(())
        }
        _ => Err("usage: iamctl posix <get|set> ...".into()),
    }
}
