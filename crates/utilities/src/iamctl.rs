//! `iamctl` — GCP-Style Cloud IAM, Governed Tags, Explicit Deny, and OS Login NSS CLI
//! (`#116` Track B Phase B2).
//!
//! Communicates with the kernel-mediated `/dev/cloud-ctl` device (`CLOUD_CTL_IOCTL`),
//! inheriting the calling process's real `ServiceAuth v2` credential.
use crate::sysrootctl::{cloud_path, url_encode_param};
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
  iamctl sa list|create|disable|enable|delete <ORG> [<SLUG>] [--name <DISPLAY>] [--desc <DESC>] [--json]
  iamctl sa key list|create|revoke <ORG> <SA> [<KID>] [--ttl <SECS>] [--json]
  iamctl sa token <ORG> <SA> [--ttl <SECS>] [--instance <ID>] [--json]
  iamctl sa wi list|bind|unbind <ORG> <SA> [...] [--json]
  iamctl oidc list|create|delete <ORG> [...] [--json]
  iamctl secpolicy get|set <ORG> [--disable-sa-keys <true|false>] [--sso-only <true|false>] [--json]
  iamctl audit <ORG> [--limit <N>] [--action <ACTION>] [--json]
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
    #[cfg(test)]
    if let Some(res) = tests::mock_cloud_api(method, path, body.clone()) {
        return res;
    }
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
        "sa" => cmd_sa(&args[1..], as_json),
        "oidc" => cmd_oidc(&args[1..], as_json),
        "secpolicy" => cmd_secpolicy(&args[1..], as_json),
        "audit" => cmd_audit(&args[1..], as_json),
        other => Err(format!("unknown subcommand '{other}'\n{USAGE}")),
    }
}

fn cmd_role(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl role list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "iam", "roles"])?,
                None,
            )?)?;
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
                    cloud_path(&["orgs", org, "iam", "roles"])?,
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
                    cloud_path(&["orgs", org, "iam", "roles", slug])?,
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
                &cloud_path(&["orgs", org, "iam", "roles", slug])?,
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
                    &cloud_path(&["orgs", org, "tags", "keys"])?,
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
                    &cloud_path(&["orgs", org, "tags", "keys"])?,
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
                    &cloud_path(&["orgs", org, "tags", "keys", key])?,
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
                    &cloud_path(&["orgs", org, "tags", "keys", key, "values"])?,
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
                    &cloud_path(&["orgs", org, "tags", "keys", key, "values", val])?,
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
                &cloud_path(&["orgs", org, "tags", "bindings"])?,
                Some(json!({ "resource_id": res, "key": k, "value": v })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Bound tag {k}={v} on {res}");
            Ok(())
        }
        Some("unbind") => {
            let org = args
                .get(1)
                .ok_or("usage: iamctl tag unbind <ORG> <RESOURCE_ID> <KEY>")?;
            let res = args
                .get(2)
                .ok_or("usage: iamctl tag unbind <ORG> <RESOURCE_ID> <KEY>")?;
            let key = args
                .get(3)
                .ok_or("usage: iamctl tag unbind <ORG> <RESOURCE_ID> <KEY>")?;
            let path = format!(
                "{}?resource={}&key={}",
                cloud_path(&["orgs", org, "tags", "bindings"])?,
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
                    "{}?resource={}",
                    cloud_path(&["orgs", org, "tags", "bindings"])?,
                    url_encode_param(r)
                ),
                None => cloud_path(&["orgs", org, "tags", "bindings"])?,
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
        &cloud_path(&["orgs", org, "iam", "bindings"])?,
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
        &cloud_path(&["orgs", org, "iam", "bindings", id])?,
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
        cloud_path(&["orgs", org, "iam", "bindings"])?
    } else {
        format!(
            "{}?{}",
            cloud_path(&["orgs", org, "iam", "bindings"])?,
            q.join("&")
        )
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
                    "{}?resource={}",
                    cloud_path(&["orgs", org, "iam", "deny"])?,
                    url_encode_param(r)
                ),
                None => cloud_path(&["orgs", org, "iam", "deny"])?,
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
                &cloud_path(&["orgs", org, "iam", "deny"])?,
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
                &cloud_path(&["orgs", org, "iam", "deny", id])?,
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
        &cloud_path(&["orgs", org, "iam", "test"])?,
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
                    "{}?username={}",
                    cloud_path(&["orgs", org, "oslogin", "profile"])?,
                    url_encode_param(u)
                ),
                None => cloud_path(&["orgs", org, "oslogin", "profile"])?,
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
                    "{}?username={}",
                    cloud_path(&["orgs", org, "oslogin", "profile"])?,
                    url_encode_param(u)
                ),
                None => cloud_path(&["orgs", org, "oslogin", "profile"])?,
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
                &cloud_path(&["orgs", org, "oslogin", "nss"])?,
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
                &cloud_path(&["orgs", org, "namespaces", ns, "sysroots", sr, "posix"])?,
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
                &cloud_path(&["orgs", org, "namespaces", ns, "sysroots", sr, "posix"])?,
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

fn parse_bool_flag(raw: &str, name: &str) -> Result<bool, String> {
    match raw {
        "true" | "1" | "on" | "yes" => Ok(true),
        "false" | "0" | "off" | "no" => Ok(false),
        _ => Err(format!("expected true or false for {name}")),
    }
}

fn cmd_sa(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl sa list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "service-accounts"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("{:<20} {:<10} {:<10} {}", "SLUG", "POSIX_UID", "STATE", "EMAIL");
            for s in body["service_accounts"].as_array().into_iter().flatten() {
                let st = if s["disabled"].as_bool().unwrap_or(false) {
                    "disabled"
                } else {
                    "active"
                };
                println!(
                    "{:<20} {:<10} {:<10} {}",
                    s["slug"].as_str().unwrap_or(""),
                    s["posix_uid"].as_u64().unwrap_or(0),
                    st,
                    s["email"].as_str().unwrap_or(""),
                );
            }
            Ok(())
        }
        Some("create") => {
            let org = args.get(1).ok_or("usage: iamctl sa create <ORG> <SLUG>")?;
            let slug = args.get(2).ok_or("usage: iamctl sa create <ORG> <SLUG>")?;
            let mut display_name = String::new();
            let mut desc = String::new();
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        display_name = args.get(i + 1).ok_or("--name requires a value")?.clone();
                        i += 2;
                    }
                    "--desc" => {
                        desc = args.get(i + 1).ok_or("--desc requires a value")?.clone();
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "service-accounts"])?,
                Some(json!({
                    "slug": slug,
                    "display_name": display_name,
                    "description": desc,
                })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "Created service account {} (posix_uid={})",
                body["service_account"]["email"].as_str().unwrap_or(slug),
                body["service_account"]["posix_uid"].as_u64().unwrap_or(0),
            );
            Ok(())
        }
        Some(act @ ("disable" | "enable")) => {
            let org = args.get(1).ok_or("usage: iamctl sa disable|enable <ORG> <SLUG>")?;
            let slug = args.get(2).ok_or("usage: iamctl sa disable|enable <ORG> <SLUG>")?;
            let disabled = act == "disable";
            let body = check_status(cloud_api(
                "PATCH",
                &cloud_path(&["orgs", org, "service-accounts", slug])?,
                Some(json!({ "disabled": disabled })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "{} service account {}",
                if disabled { "Disabled" } else { "Enabled" },
                body["service_account"]["id"].as_str().unwrap_or(slug),
            );
            Ok(())
        }
        Some("delete") => {
            let org = args.get(1).ok_or("usage: iamctl sa delete <ORG> <SLUG>")?;
            let slug = args.get(2).ok_or("usage: iamctl sa delete <ORG> <SLUG>")?;
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "service-accounts", slug])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Deleted service account {}", body["deleted"].as_str().unwrap_or(slug));
            Ok(())
        }
        Some("token") => {
            let org = args.get(1).ok_or("usage: iamctl sa token <ORG> <SA> [--ttl <SECS>]")?;
            let sa = args.get(2).ok_or("usage: iamctl sa token <ORG> <SA>")?;
            let mut ttl: Option<u64> = None;
            let mut inst: Option<String> = None;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--ttl" => {
                        ttl = Some(
                            args.get(i + 1)
                                .ok_or("--ttl requires seconds")?
                                .parse::<u64>()
                                .map_err(|_| "invalid numeric --ttl")?,
                        );
                        i += 2;
                    }
                    "--instance" => {
                        inst = Some(args.get(i + 1).ok_or("--instance requires an ID")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "service-accounts", sa, "token"])?,
                Some(json!({ "ttl_secs": ttl, "instance_id": inst })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Principal:   {}", body["principal"].as_str().unwrap_or(""));
            println!("Instance ID: {}", body["instance_id"].as_str().unwrap_or(""));
            println!("Expires In:  {}s", body["expires_in"].as_u64().unwrap_or(0));
            println!("Token:       {}", body["access_token"].as_str().unwrap_or(""));
            Ok(())
        }
        Some("key") => match args.get(1).map(String::as_str) {
            Some("list") => {
                let org = args.get(2).ok_or("usage: iamctl sa key list <ORG> <SA>")?;
                let sa = args.get(3).ok_or("usage: iamctl sa key list <ORG> <SA>")?;
                let body = check_status(cloud_api(
                    "GET",
                    &cloud_path(&["orgs", org, "service-accounts", sa, "keys"])?,
                    None,
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!("{:<22} {:<8} {}", "KID", "ALG", "STATUS");
                for k in body["keys"].as_array().into_iter().flatten() {
                    let st = if k["revoked"].as_bool().unwrap_or(false) {
                        "revoked"
                    } else {
                        "active"
                    };
                    println!(
                        "{:<22} {:<8} {}",
                        k["kid"].as_str().unwrap_or(""),
                        k["algorithm"].as_str().unwrap_or(""),
                        st,
                    );
                }
                Ok(())
            }
            Some("create") => {
                let org = args.get(2).ok_or("usage: iamctl sa key create <ORG> <SA> [--ttl <SECS>]")?;
                let sa = args.get(3).ok_or("usage: iamctl sa key create <ORG> <SA>")?;
                let mut ttl: Option<u64> = None;
                if args.get(4).map(String::as_str) == Some("--ttl") {
                    ttl = Some(
                        args.get(5)
                            .ok_or("--ttl requires seconds")?
                            .parse::<u64>()
                            .map_err(|_| "invalid numeric --ttl")?,
                    );
                }
                let body = check_status(cloud_api(
                    "POST",
                    &cloud_path(&["orgs", org, "service-accounts", sa, "keys"])?,
                    Some(json!({ "ttl_secs": ttl })),
                )?)?;
                print_json(&body)
            }
            Some("revoke") => {
                let org = args.get(2).ok_or("usage: iamctl sa key revoke <ORG> <SA> <KID>")?;
                let sa = args.get(3).ok_or("usage: iamctl sa key revoke <ORG> <SA> <KID>")?;
                let kid = args.get(4).ok_or("usage: iamctl sa key revoke <ORG> <SA> <KID>")?;
                let body = check_status(cloud_api(
                    "DELETE",
                    &cloud_path(&["orgs", org, "service-accounts", sa, "keys", kid])?,
                    None,
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!("Revoked SA key {}", body["revoked_kid"].as_str().unwrap_or(kid));
                Ok(())
            }
            _ => Err("usage: iamctl sa key <list|create|revoke> ...".into()),
        },
        Some("wi") => match args.get(1).map(String::as_str) {
            Some("list") => {
                let org = args.get(2).ok_or("usage: iamctl sa wi list <ORG> <SA>")?;
                let sa = args.get(3).ok_or("usage: iamctl sa wi list <ORG> <SA>")?;
                let body = check_status(cloud_api(
                    "GET",
                    &cloud_path(&["orgs", org, "service-accounts", sa, "workload-identities"])?,
                    None,
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!("{:<20} {:<14} {:<30} {}", "ID", "KIND", "ISSUER", "SUBJECT");
                for w in body["workload_identities"].as_array().into_iter().flatten() {
                    println!(
                        "{:<20} {:<14} {:<30} {}",
                        w["id"].as_str().unwrap_or(""),
                        w["provider_kind"].as_str().unwrap_or(""),
                        w["issuer"].as_str().unwrap_or(""),
                        w["subject_pattern"].as_str().unwrap_or(""),
                    );
                }
                Ok(())
            }
            Some("bind") => {
                let org = args.get(2).ok_or("usage: iamctl sa wi bind <ORG> <SA> --kind <k8s|cf_container|oidc> --issuer <URL> --subject <PAT> [--aud <AUD>] [--jwks-url <URL>]")?;
                let sa = args.get(3).ok_or("missing SA slug")?;
                let mut kind = String::new();
                let mut issuer = String::new();
                let mut subject = String::new();
                let mut audience = String::new();
                let mut jwks_url: Option<String> = None;
                let mut i = 4usize;
                while i < args.len() {
                    match args[i].as_str() {
                        "--kind" => {
                            kind = args.get(i + 1).ok_or("--kind requires a value")?.clone();
                            i += 2;
                        }
                        "--issuer" => {
                            issuer = args.get(i + 1).ok_or("--issuer requires a value")?.clone();
                            i += 2;
                        }
                        "--subject" => {
                            subject = args.get(i + 1).ok_or("--subject requires a value")?.clone();
                            i += 2;
                        }
                        "--aud" => {
                            audience = args.get(i + 1).ok_or("--aud requires a value")?.clone();
                            i += 2;
                        }
                        "--jwks-url" => {
                            jwks_url = Some(args.get(i + 1).ok_or("--jwks-url requires a value")?.clone());
                            i += 2;
                        }
                        other => return Err(format!("unknown option '{other}'")),
                    }
                }
                let body = check_status(cloud_api(
                    "POST",
                    &cloud_path(&["orgs", org, "service-accounts", sa, "workload-identities"])?,
                    Some(json!({
                        "provider_kind": kind,
                        "issuer": issuer,
                        "subject_pattern": subject,
                        "audience": audience,
                        "jwks_url": jwks_url,
                    })),
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!(
                    "Created workload identity binding {}",
                    body["workload_identity"]["id"].as_str().unwrap_or("")
                );
                Ok(())
            }
            Some("unbind") => {
                let org = args.get(2).ok_or("usage: iamctl sa wi unbind <ORG> <SA> <ID>")?;
                let sa = args.get(3).ok_or("usage: iamctl sa wi unbind <ORG> <SA> <ID>")?;
                let id = args.get(4).ok_or("usage: iamctl sa wi unbind <ORG> <SA> <ID>")?;
                let body = check_status(cloud_api(
                    "DELETE",
                    &cloud_path(&[
                        "orgs",
                        org,
                        "service-accounts",
                        sa,
                        "workload-identities",
                        id,
                    ])?,
                    None,
                )?)?;
                if as_json {
                    return print_json(&body);
                }
                println!("Deleted workload identity binding {}", body["deleted"].as_str().unwrap_or(id));
                Ok(())
            }
            _ => Err("usage: iamctl sa wi <list|bind|unbind> ...".into()),
        },
        _ => Err("usage: iamctl sa <list|create|disable|enable|delete|key|token|wi> ...".into()),
    }
}

fn cmd_oidc(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl oidc list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "oidc", "providers"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("{:<18} {:<30} {:<20} {}", "SLUG", "ISSUER", "DOMAIN", "SYNC_GROUPS");
            for p in body["providers"].as_array().into_iter().flatten() {
                println!(
                    "{:<18} {:<30} {:<20} {}",
                    p["slug"].as_str().unwrap_or(""),
                    p["issuer"].as_str().unwrap_or(""),
                    p["verified_domain"].as_str().unwrap_or("-"),
                    p["sync_groups"].as_bool().unwrap_or(false),
                );
            }
            Ok(())
        }
        Some("delete") => {
            let org = args.get(1).ok_or("usage: iamctl oidc delete <ORG> <SLUG>")?;
            let slug = args.get(2).ok_or("usage: iamctl oidc delete <ORG> <SLUG>")?;
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "oidc", "providers", slug])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!("Deleted OIDC provider {}", body["deleted"].as_str().unwrap_or(slug));
            Ok(())
        }
        _ => Err("usage: iamctl oidc <list|delete> <ORG> ...".into()),
    }
}

fn cmd_secpolicy(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("get") => {
            let org = args.get(1).ok_or("usage: iamctl secpolicy get <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "security-policy"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            let sp = &body["security_policy"];
            println!(
                "org={} disable_sa_key_creation={} sso_only={}",
                sp["org_id"].as_str().unwrap_or(""),
                sp["disable_sa_key_creation"].as_bool().unwrap_or(false),
                sp["sso_only"].as_bool().unwrap_or(false),
            );
            Ok(())
        }
        Some("set") => {
            let org = args.get(1).ok_or("usage: iamctl secpolicy set <ORG> [--disable-sa-keys <bool>] [--sso-only <bool>]")?;
            let mut disable_sa_keys: Option<bool> = None;
            let mut sso_only: Option<bool> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--disable-sa-keys" => {
                        let raw = args.get(i + 1).ok_or("--disable-sa-keys requires true|false")?;
                        disable_sa_keys = Some(parse_bool_flag(raw, "--disable-sa-keys")?);
                        i += 2;
                    }
                    "--sso-only" => {
                        let raw = args.get(i + 1).ok_or("--sso-only requires true|false")?;
                        sso_only = Some(parse_bool_flag(raw, "--sso-only")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let body = check_status(cloud_api(
                "PUT",
                &cloud_path(&["orgs", org, "security-policy"])?,
                Some(json!({
                    "disable_sa_key_creation": disable_sa_keys,
                    "sso_only": sso_only,
                })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            let sp = &body["security_policy"];
            println!(
                "Updated security policy: disable_sa_key_creation={} sso_only={}",
                sp["disable_sa_key_creation"].as_bool().unwrap_or(false),
                sp["sso_only"].as_bool().unwrap_or(false),
            );
            Ok(())
        }
        _ => Err("usage: iamctl secpolicy <get|set> <ORG> ...".into()),
    }
}

fn cmd_audit(args: &[String], as_json: bool) -> Result<(), String> {
    let org = args.first().ok_or("usage: iamctl audit <ORG> [--limit <N>] [--action <ACTION>]")?;
    let mut limit: Option<usize> = None;
    let mut action: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--limit" => {
                limit = Some(
                    args.get(i + 1)
                        .ok_or("--limit requires a number")?
                        .parse::<usize>()
                        .map_err(|_| "invalid --limit")?,
                );
                i += 2;
            }
            "--action" => {
                action = Some(args.get(i + 1).ok_or("--action requires a value")?.clone());
                i += 2;
            }
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    let mut q = Vec::new();
    if let Some(l) = limit {
        q.push(format!("limit={l}"));
    }
    if let Some(ref a) = action {
        q.push(format!("action={}", url_encode_param(a)));
    }
    let path = if q.is_empty() {
        cloud_path(&["orgs", org, "audit"])?
    } else {
        format!("{}?{}", cloud_path(&["orgs", org, "audit"])?, q.join("&"))
    };
    let body = check_status(cloud_api("GET", &path, None)?)?;
    if as_json {
        return print_json(&body);
    }
    println!("{:<6} {:<24} {:<26} {:<24} {:<7} {}", "SEQ", "ACTOR", "ACTION", "RESOURCE", "RESULT", "DETAIL");
    for ev in body["events"].as_array().into_iter().flatten() {
        println!(
            "{:<6} {:<24} {:<26} {:<24} {:<7} {}",
            ev["seq"].as_u64().unwrap_or(0),
            ev["actor_principal"].as_str().unwrap_or(""),
            ev["action"].as_str().unwrap_or(""),
            ev["resource_id"].as_str().unwrap_or(""),
            ev["decision"].as_str().unwrap_or(""),
            ev["detail"].as_str().unwrap_or(""),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    #[derive(Clone, Debug, PartialEq)]
    struct RecordedReq {
        method: String,
        path: String,
        body: Option<Value>,
    }

    struct MockTransport {
        requests: Vec<RecordedReq>,
        responses: VecDeque<Result<CloudApiIoctlResp, String>>,
    }

    thread_local! {
        static MOCK: RefCell<Option<MockTransport>> = const { RefCell::new(None) };
    }

    pub(super) fn mock_cloud_api(
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Option<Result<CloudApiIoctlResp, String>> {
        MOCK.with(|cell| {
            let mut slot = cell.borrow_mut();
            let mock = slot.as_mut()?;
            mock.requests.push(RecordedReq {
                method: method.to_owned(),
                path: path.to_owned(),
                body,
            });
            Some(mock.responses.pop_front().unwrap_or_else(|| {
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({}),
                })
            }))
        })
    }

    fn with_mock<F: FnOnce()>(
        responses: Vec<Result<CloudApiIoctlResp, String>>,
        f: F,
    ) -> Vec<RecordedReq> {
        MOCK.with(|cell| {
            *cell.borrow_mut() = Some(MockTransport {
                requests: Vec::new(),
                responses: responses.into(),
            });
        });
        f();
        MOCK.with(|cell| cell.borrow_mut().take().unwrap().requests)
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn pure_helpers_strip_json_url_encode_parse_bool_and_check_status() {
        let (as_json, rest) = strip_json_flag(&s(&["role", "--json", "list", "acme"]));
        assert!(as_json);
        assert_eq!(rest, s(&["role", "list", "acme"]));

        let (as_json, rest) = strip_json_flag(&s(&["policy", "acme"]));
        assert!(!as_json);
        assert_eq!(rest, s(&["policy", "acme"]));

        assert_eq!(
            url_encode_param("ns:acme/prod?x=1&y=a b"),
            "ns%3Aacme%2Fprod%3Fx%3D1%26y%3Da%20b"
        );
        assert_eq!(url_encode_param("Az09-_.~"), "Az09-_.~");

        for t in ["true", "1", "on", "yes"] {
            assert_eq!(parse_bool_flag(t, "--flag").unwrap(), true);
        }
        for f in ["false", "0", "off", "no"] {
            assert_eq!(parse_bool_flag(f, "--flag").unwrap(), false);
        }
        assert!(parse_bool_flag("maybe", "--sso-only").unwrap_err().contains("--sso-only"));

        let ok = check_status(CloudApiIoctlResp {
            status: 201,
            body: json!({"ok": true}),
        })
        .unwrap();
        assert_eq!(ok["ok"], true);

        let err_with_msg = check_status(CloudApiIoctlResp {
            status: 403,
            body: json!({"error": "forbidden by deny policy"}),
        })
        .unwrap_err();
        assert_eq!(err_with_msg, "HTTP 403: forbidden by deny policy");

        let err_default = check_status(CloudApiIoctlResp {
            status: 500,
            body: json!({}),
        })
        .unwrap_err();
        assert_eq!(err_default, "HTTP 500: cloud IAM request failed");
    }

    #[test]
    fn iamctl_role_policy_bind_deny_secpolicy_and_audit_encoding() {
        let reqs = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"role": {"id": "roles/acme.deployer"}, "policy_epoch": 3}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"bindings": []}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"binding": {"id": "b-1"}}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"policy": {"id": "dp-1"}, "policy_epoch": 4}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"security_policy": {"disable_sa_key_creation": true, "sso_only": false}}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"events": []}),
                }),
            ],
            || {
                // `role create` splits comma-separated `--perm` values and encodes payload.
                assert_eq!(
                    run(&s(&[
                        "role",
                        "create",
                        "acme",
                        "deployer",
                        "--perm",
                        "sysroot.read,sysroot.write",
                        "--perm",
                        "sysroot.exec",
                        "--title",
                        "Deployer",
                        "--desc",
                        "CI role",
                        "--json",
                    ])),
                    0
                );
                // `policy` encodes `--resource` query param and `--explicit` (`include_synthetic=0`).
                assert_eq!(
                    run(&s(&[
                        "policy",
                        "acme",
                        "--resource",
                        "ns:acme/prod",
                        "--explicit",
                    ])),
                    0
                );
                // `bind` encodes optional CEL `--condition` + `--title`.
                assert_eq!(
                    run(&s(&[
                        "bind",
                        "acme",
                        "org:acme",
                        "user:alice",
                        "roles/viewer",
                        "--condition",
                        "resource.hasTag('env','prod')",
                        "--title",
                        "Prod only",
                    ])),
                    0
                );
                // `deny create` encodes principals, exceptions, split perms, condition.
                assert_eq!(
                    run(&s(&[
                        "deny",
                        "create",
                        "acme",
                        "org:acme",
                        "--principal",
                        "allOrgMembers",
                        "--except",
                        "user:root",
                        "--perm",
                        "iam.roles.*,sysroot.delete",
                        "--name",
                        "Guardrail",
                    ])),
                    0
                );
                // `secpolicy set` parses boolean flags.
                assert_eq!(
                    run(&s(&[
                        "secpolicy",
                        "set",
                        "acme",
                        "--disable-sa-keys",
                        "yes",
                        "--sso-only",
                        "0",
                    ])),
                    0
                );
                // `audit` URL-encodes `--action` and passes `--limit`.
                assert_eq!(
                    run(&s(&[
                        "audit",
                        "acme",
                        "--limit",
                        "25",
                        "--action",
                        "iam.deny/create",
                    ])),
                    0
                );
            },
        );

        assert_eq!(reqs.len(), 6);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].path, "/api/cloud/orgs/acme/iam/roles");
        assert_eq!(
            reqs[0].body.as_ref().unwrap()["permissions"],
            json!(["sysroot.read", "sysroot.write", "sysroot.exec"])
        );

        assert_eq!(reqs[1].method, "GET");
        assert_eq!(
            reqs[1].path,
            "/api/cloud/orgs/acme/iam/bindings?resource=ns%3Aacme%2Fprod&include_synthetic=0"
        );

        assert_eq!(reqs[2].method, "POST");
        assert_eq!(
            reqs[2].body.as_ref().unwrap()["condition"],
            json!({"title": "Prod only", "expression": "resource.hasTag('env','prod')"})
        );

        assert_eq!(reqs[3].method, "POST");
        assert_eq!(
            reqs[3].body.as_ref().unwrap()["rules"][0]["denied_permissions"],
            json!(["iam.roles.*", "sysroot.delete"])
        );
        assert_eq!(
            reqs[3].body.as_ref().unwrap()["rules"][0]["exception_principals"],
            json!(["user:root"])
        );

        assert_eq!(reqs[4].method, "PUT");
        assert_eq!(
            reqs[4].body,
            Some(json!({"disable_sa_key_creation": true, "sso_only": false}))
        );

        assert_eq!(reqs[5].method, "GET");
        assert_eq!(
            reqs[5].path,
            "/api/cloud/orgs/acme/audit?limit=25&action=iam.deny%2Fcreate"
        );
    }

    #[test]
    fn dynamic_route_segments_cannot_change_the_endpoint() {
        let requests = with_mock(vec![], || {
            for bad in ["", ".", "..", "a/b", "a\\b", "a\nb", "a\0b"] {
                assert!(dispatch(&s(&["sa", "key", "revoke", "org", "bot", bad]), true).is_err());
                assert!(dispatch(&s(&["role", "list", bad]), true).is_err());
                assert!(dispatch(&s(&["posix", "get", "org", bad, "sr"]), true).is_err());
            }
            dispatch(
                &s(&["tag", "value", "delete", "org?", "k#", "v %2Fé"]),
                true,
            )
            .unwrap();
            dispatch(&s(&["audit", "org#1", "--action", "a/b"]), true).unwrap();
        });
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].path,
            "/api/cloud/orgs/org%3F/tags/keys/k%23/values/v%20%252F%C3%A9"
        );
        assert_eq!(
            requests[1].path,
            "/api/cloud/orgs/org%231/audit?action=a%2Fb"
        );
    }

    #[test]
    fn iamctl_help_and_argument_validation_errors_make_no_rpc() {
        let reqs = with_mock(vec![], || {
            assert_eq!(run(&[]), 0);
            assert_eq!(run(&s(&["--help"])), 0);
            assert!(dispatch(&s(&["nonexistent"]), false).unwrap_err().contains("unknown subcommand"));
            assert!(dispatch(&s(&["role", "list"]), false).is_err());
            assert!(dispatch(&s(&["role", "create", "acme", "s", "--bogus"]), false).is_err());
            assert!(dispatch(&s(&["bind", "acme", "org:acme"]), false).is_err());
            assert!(dispatch(&s(&["secpolicy", "set", "acme", "--sso-only", "bogus"]), false).is_err());
            assert!(dispatch(&s(&["audit", "acme", "--limit", "nan"]), false).is_err());
        });
        assert!(reqs.is_empty(), "validation failures must not issue RPCs");
    }
}
