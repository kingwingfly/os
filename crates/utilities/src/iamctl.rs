//! `iamctl` — GCP-Style Cloud IAM, Governed Tags, Explicit Deny, and OS Login NSS CLI
//! (`#116` Track B Phase B2).
//!
//! Communicates with the kernel-mediated `/dev/cloud-ctl` device (`CLOUD_CTL_IOCTL`),
//! inheriting the calling process's real `ServiceAuth v2` credential.
use crate::sysrootctl::{
    cloud_path, format_cloud_ctl_open_error, storage_class_label, url_encode_param,
    validate_segment,
};
use abi::sysroot::{
    CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp, SysrootBacking,
};
use abi::{Call, Errno};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use os_cloud_iam::iam::{IamExplainResult, OsLoginNssResp};
use serde_json::{Value, json};
use std::collections::BTreeMap;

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
  iamctl sa key list|create|revoke <ORG> <SA> [<KID>] [--ttl <SECS>] [--expires-at <TS>] [--label <LABEL>] [--out <PATH>] [--json]
  iamctl sa token <ORG> <SA> [--key-file <PATH> --aud <AUD>] [--iss <ISS>] [--ttl <SECS>] [--instance <ID>] [--json]
  iamctl sa wi list|bind|unbind <ORG> <SA> [...] [--allow-classical-rsa <true|false>] [--json]
  iamctl oidc list|create|delete <ORG> [...] [--allow-classical-rsa <true|false>] [--json]
  iamctl secpolicy get|set <ORG> [--disable-sa-keys <true|false>] [--sso-only <true|false>] [--json]
  iamctl audit <ORG> [--limit <N>] [--action <ACTION>] [--json]
  iamctl org list|discoverable [--json]
  iamctl org create <SLUG> [--name <DISPLAY>] [--json]
  iamctl org delete|leave <ORG> [--json]
  iamctl org transfer-owner <ORG> <TARGET_UID> [--json]
  iamctl org set-discoverable <ORG> <true|false> [--name <DISPLAY>] [--json]
  iamctl invite send <ORG> <USERNAME> [--role <owner|admin|member|viewer>] [--ttl <SECS>] [--json]
  iamctl invite list <ORG> [--json]
  iamctl invite inbox [--json]
  iamctl invite accept|decline <INVITE_ID> [--json]
  iamctl invite revoke <ORG> <INVITE_ID> [--json]
  iamctl invite-link create <ORG> [--role <admin|member|viewer>] [--ttl <SECS>] [--max-uses <N>] [--json]
  iamctl invite-link list <ORG> [--json]
  iamctl invite-link revoke <ORG> <LINK_ID> [--json]
  iamctl invite-link redeem <TOKEN> [--json]
  iamctl join-request create <ORG> [--role <admin|member|viewer>] [--note <TEXT>] [--json]
  iamctl join-request list <ORG> [--json]
  iamctl join-request approve <ORG> <REQ_ID> [--role <ROLE>] [--json]
  iamctl join-request deny <ORG> <REQ_ID> [--json]
  iamctl claim list [<ORG> <NS>] [--json]
  iamctl claim create <ORG> <NS> <SLUG> --backing <cowfs|cloudfs|oci> [--catalog-id <ID>] [--image-ref <REF>] [--name <DISPLAY>] [--label K=V]... [--json]
  iamctl claim clone <ORG> <NS> <SLUG> <TARGET_SLUG> [--target-ns <NS>] [--snapshot <SNAP>] [--name <DISPLAY>] [--json]
  iamctl claim delete <ORG> <NS> <SLUG> [--json]
  iamctl catalog list [--scope official_public|private|org] [--kind rootfs|boot|sysext|confext|home] [--org <ORG>] [--include-revoked] [--json]
  iamctl catalog get <ID> [--json]
  iamctl catalog claim <ID> <ORG> <NS> <SLUG> [--name <DISPLAY>] [--bootable] [--label K=V]... [--json]
  iamctl catalog delete <ID> [--json]
  iamctl delegation list [--include-revoked] [--json]
  iamctl delegation add [--trust <TRUST_JSON>] [--delegation <DELEGATION_JSON>] [--json]
  iamctl delegation revoke <ID> [--bump-min-seq] [--json]
  iamctl publisher-key list <ORG> [--json]
  iamctl publisher-key generate-offline <ORG> <SLUG> --out <PATH> [--id <KEY_ID>] [--json]
  iamctl publisher-key register-offline <ORG> <SLUG> --dsa-pk <B64|PATH> --slh-pk <B64|PATH> [--id <KEY_ID>] [--version <N>] [--json]
  iamctl publisher-key rotate <ORG> <KEY_ID> [--version <N>] [--dsa-pk <B64|PATH>] [--slh-pk <B64|PATH>] [--wraps-file <PATH>] [--json]
  iamctl publisher-key revoke <ORG> <KEY_ID> [--json]
  iamctl publisher-key pins [--scope-org <ORG>] [--include-revoked] [--json]
  iamctl publisher-key pin <SUBJECT_ORG_ID> <KEY_ID> --dsa-pk <B64|PATH> --slh-pk <B64|PATH> [--scope-org <ORG>] [--label <LABEL>] [--json]
  iamctl publisher-key unpin <PIN_ID> [--json]
  iamctl dek request <VOLUME> [--tenant <TENANT>] [--role <reader|writer|admin>] [--json]
  iamctl dek requests <VOLUME> [--tenant <TENANT>] [--status <pending|approved|denied|all>] [--json]
  iamctl dek approve <VOLUME> <REQ_ID> --wrap-file <PATH> [--tenant <TENANT>] [--json]
  iamctl dek deny <VOLUME> <REQ_ID> [--tenant <TENANT>] [--json]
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
    .map_err(format_cloud_ctl_open_error)?;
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
        "org" => cmd_org(&args[1..], as_json),
        "invite" => cmd_invite(&args[1..], as_json),
        "invite-link" => cmd_invite_link(&args[1..], as_json),
        "join-request" => cmd_join_request(&args[1..], as_json),
        "claim" => cmd_claim(&args[1..], as_json),
        "catalog" => cmd_catalog(&args[1..], as_json),
        "delegation" => cmd_delegation(&args[1..], as_json),
        "publisher-key" => cmd_publisher_key(&args[1..], as_json),
        "dek" => cmd_dek(&args[1..], as_json),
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
            println!("{:<32} {:<10} TITLE", "ROLE", "KIND");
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
                println!("{:<20} VALUES", "KEY");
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
                println!("{:<18} {:<18} {:<10} SOURCE", "KEY", "VALUE", "INHERITED");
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
                println!("{:<32} {:<18} VALUE", "RESOURCE", "KEY");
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
    println!("{:<22} {:<26} {:<24} {:<24} CONDITION", "ID", "RESOURCE", "PRINCIPAL", "ROLE");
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
            println!("{:<22} {:<28} {:<20} RULES", "ID", "RESOURCE", "NAME");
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

fn random_jti() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("random bytes failed: {e}"))?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("jti-{hex}"))
}

fn load_sa_private_jwk(path: &str) -> Result<(pqc_auth::SaPrivateJwk, Option<String>), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read SA key file '{path}': {e}"))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid SA key JSON in '{path}': {e}"))?;
    if let Some(inner) = val.get("private_jwk") {
        let priv_jwk: pqc_auth::SaPrivateJwk = serde_json::from_value(inner.clone())
            .map_err(|e| format!("invalid private_jwk in '{path}': {e}"))?;
        let email = val
            .get("sa_email")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok((priv_jwk, email))
    } else {
        let priv_jwk: pqc_auth::SaPrivateJwk = serde_json::from_value(val)
            .map_err(|e| format!("invalid RFC 9964 SA private JWK in '{path}': {e}"))?;
        Ok((priv_jwk, None))
    }
}

/// Atomically create a new private key file (`O_CREAT | O_EXCL`) with mode `0600` at creation
/// time so the file is never world-readable even briefly and never clobbers an existing file
/// (matching `cryptsetup.rs::create_new_private_image`, Codex H8).
fn create_new_private_key_file(path: &str) -> Result<std::fs::File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot create SA key file '{path}': {e}"))
    }
    #[cfg(target_os = "wasi")]
    {
        // Restrict creation umask to `0177` around `O_CREAT | O_EXCL` so WASI `path_open`
        // atomically creates the key file with mode `0600` (`0666 & !0177`).
        let prev = os_posix::umask(0o177);
        let res = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("cannot create SA key file '{path}': {e}"));
        os_posix::umask(prev);
        res
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("cannot create SA key file '{path}': {e}"))
    }
}

/// Write a serialized SA private key bundle JSON into an already-created `0600` file,
/// rewinding, flushing, `sync_all()`-ing to durable storage, and zeroizing the serialized
/// secret buffer before returning on every path.
fn write_and_sync_sa_key_file(
    file: &mut std::fs::File,
    path: &str,
    bundle: &Value,
    #[allow(unused_variables)] post_registration: bool,
) -> Result<(), String> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use zeroize::Zeroize as _;

    #[cfg(test)]
    if let Some(err) = test_injected_sa_key_write_error(post_registration) {
        return Err(format!("cannot write SA key file '{path}': {err}"));
    }

    let mut serialized =
        serde_json::to_vec_pretty(bundle).map_err(|e| format!("serialize SA key bundle: {e}"))?;
    if post_registration {
        // Phase 2 atomic replacement: write & `sync_all()` into a fresh `0600` sibling file and
        // atomically rename over `path`, so ANY write/fsync/rename failure leaves the already-
        // fsynced Phase 1 `0600` private key file at `path` 100% intact on disk.
        let tmp_suffix = random_jti().unwrap_or_else(|_| "tmp".into());
        let tmp_path = format!("{path}.{tmp_suffix}.tmp");
        let write_res = create_new_private_key_file(&tmp_path).and_then(|mut tmp_file| {
            let io_res = tmp_file
                .write_all(&serialized)
                .and_then(|()| tmp_file.flush())
                .and_then(|()| tmp_file.sync_all())
                .map_err(|e| format!("cannot write SA key file '{path}': {e}"));
            drop(tmp_file);
            match io_res {
                Ok(()) => std::fs::rename(&tmp_path, path)
                    .map_err(|e| format!("cannot finalize SA key file '{path}': {e}")),
                Err(e) => Err(e),
            }
        });
        serialized.zeroize();
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        return write_res;
    }
    let write_res = file
        .seek(SeekFrom::Start(0))
        .and_then(|_| file.write_all(&serialized))
        .and_then(|()| file.set_len(serialized.len() as u64))
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all());
    serialized.zeroize();
    write_res.map_err(|e| format!("cannot write SA key file '{path}': {e}"))
}

#[cfg(test)]
fn test_injected_sa_key_write_error(post_registration: bool) -> Option<String> {
    if post_registration {
        TEST_FAIL_POST_WRITE.with(|cell| cell.borrow_mut().take())
    } else {
        TEST_FAIL_PRE_WRITE.with(|cell| cell.borrow_mut().take())
    }
}

#[cfg(test)]
thread_local! {
    static TEST_FAIL_PRE_WRITE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    static TEST_FAIL_POST_WRITE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Build the stdout JSON payload for `iamctl sa key create`: when `--out` is provided, return
/// ONLY public metadata and the output path — NEVER emit private key material on stdout (H8).
fn sa_key_create_public_summary(
    resp: &Value,
    kp: &pqc_auth::SaGeneratedKeypair,
    out_path: &str,
) -> Value {
    json!({
        "sa_id": resp["sa_id"],
        "sa_email": resp["sa_email"],
        "kid": kp.kid,
        "algorithm": "ML-DSA-87",
        "key": resp["key"],
        "public_jwk": kp.public_jwk,
        "kem_public_key_b64": kp.kem_public_key_b64,
        "out": out_path,
    })
}

/// Format a safe, secret-free stderr diagnostic and error message for stdout mode (`--out` omitted)
/// when SA key registration fails ambiguously (`408`/`5xx` or transport error). NEVER emits
/// `private_jwk` or `kem_seed_b64` to stderr or diagnostic logs (Codex Additional Medium 2).
fn format_ambiguous_stdout_sa_key_hint(err_msg: &str, kid: &str) -> (String, String) {
    let stderr_hint = format!(
        "iamctl: ambiguous SA key registration failure ({err_msg}) for kid={kid}; \
re-run with --out <path> so private keys are written safely (0600) before registration, \
or inspect/revoke kid={kid} once connectivity recovers"
    );
    let err_summary = format!(
        "{err_msg} (registration status is ambiguous for kid={kid}; re-run with --out <path> or revoke kid={kid} if committed)"
    );
    (stderr_hint, err_summary)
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
            println!("{:<20} {:<10} {:<10} EMAIL", "SLUG", "POSIX_UID", "STATE");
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
            let org = args.get(1).ok_or("usage: iamctl sa token <ORG> <SA> [--key-file <PATH> --aud <AUD>] [--ttl <SECS>]")?;
            let sa = args.get(2).ok_or("usage: iamctl sa token <ORG> <SA>")?;
            let mut ttl: Option<u64> = None;
            let mut inst: Option<String> = None;
            let mut key_file: Option<String> = None;
            let mut aud: Option<String> = None;
            let mut iss_override: Option<String> = None;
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
                    "--key-file" => {
                        key_file = Some(args.get(i + 1).ok_or("--key-file requires a path")?.clone());
                        i += 2;
                    }
                    "--aud" => {
                        aud = Some(args.get(i + 1).ok_or("--aud requires an audience")?.clone());
                        i += 2;
                    }
                    "--iss" => {
                        iss_override = Some(args.get(i + 1).ok_or("--iss requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let body = if let Some(ref kf) = key_file {
                let audience = aud
                    .filter(|s| !s.trim().is_empty())
                    .ok_or("--aud <AUD> is required when using --key-file")?;
                let (priv_jwk, file_email) = load_sa_private_jwk(kf)?;
                let iss = iss_override
                    .or(file_email)
                    .unwrap_or_else(|| os_cloud_iam::identity::sa_email_for(org, sa));
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let exp = now.saturating_add(ttl.unwrap_or(300).clamp(60, 3600));
                let jti = random_jti()?;
                let claims = json!({
                    "iss": iss,
                    "sub": iss,
                    "aud": audience,
                    "iat": now,
                    "exp": exp,
                    "jti": jti,
                });
                let assertion = pqc_auth::sign_sa_jwt(&priv_jwk, &claims.to_string())?;
                check_status(cloud_api(
                    "POST",
                    "/api/cloud/auth/sa-token",
                    Some(json!({
                        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                        "assertion": assertion,
                        "instance_id": inst,
                    })),
                )?)?
            } else {
                check_status(cloud_api(
                    "POST",
                    &cloud_path(&["orgs", org, "service-accounts", sa, "token"])?,
                    Some(json!({ "ttl_secs": ttl, "instance_id": inst })),
                )?)?
            };
            if as_json {
                return print_json(&body);
            }
            println!("Principal:   {}", body["principal"].as_str().unwrap_or(""));
            println!("Instance ID: {}", body["instance_id"].as_str().unwrap_or(""));
            println!("Expires In:  {}s", body["expires_in"].as_u64().unwrap_or(0));
            println!("Token:       {}", body["access_token"].as_str().unwrap_or(""));
            Ok(())
        }
        Some("key" | "keys") => match args.get(1).map(String::as_str) {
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
                println!("{:<22} {:<10} {:<10} LABEL", "KID", "ALG", "STATUS");
                for k in body["keys"].as_array().into_iter().flatten() {
                    let st = if k["revoked"].as_bool().unwrap_or(false) {
                        "revoked"
                    } else {
                        "active"
                    };
                    let kid = k["kid"].as_str().unwrap_or("");
                    let short_kid = if kid.len() > 20 { &kid[..20] } else { kid };
                    println!(
                        "{:<22} {:<10} {:<10} {}",
                        short_kid,
                        k["algorithm"].as_str().unwrap_or(""),
                        st,
                        k["label"].as_str().unwrap_or("-"),
                    );
                }
                Ok(())
            }
            Some("create") => {
                let org = args.get(2).ok_or("usage: iamctl sa key create <ORG> <SA> [--ttl <SECS>] [--expires-at <TS>] [--label <LABEL>] [--out <PATH>]")?;
                let sa = args.get(3).ok_or("usage: iamctl sa key create <ORG> <SA>")?;
                let mut ttl: Option<u64> = None;
                let mut expires_at: Option<u64> = None;
                let mut label: Option<String> = None;
                let mut out_path: Option<String> = None;
                let mut i = 4usize;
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
                        "--expires-at" => {
                            expires_at = Some(
                                args.get(i + 1)
                                    .ok_or("--expires-at requires unix timestamp")?
                                    .parse::<u64>()
                                    .map_err(|_| "invalid numeric --expires-at")?,
                            );
                            i += 2;
                        }
                        "--label" => {
                            label = Some(args.get(i + 1).ok_or("--label requires a value")?.clone());
                            i += 2;
                        }
                        "--out" => {
                            out_path = Some(args.get(i + 1).ok_or("--out requires a path")?.clone());
                            i += 2;
                        }
                        other => return Err(format!("unknown option '{other}'")),
                    }
                }
                // Validate API path and exclusively create `--out` with mode `0600` (`O_CREAT | O_EXCL`)
                // BEFORE sending the registration request to the server (H8).
                let api_path = cloud_path(&["orgs", org, "service-accounts", sa, "keys"])?;
                let mut out_file = match out_path.as_deref() {
                    Some(p) => Some((p.to_owned(), create_new_private_key_file(p)?)),
                    None => None,
                };
                // Generate RFC 9964 ML-DSA-87 + ML-KEM-1024 keypair LOCALLY; NEVER send private fields!
                let kp = match pqc_auth::generate_sa_keypair() {
                    Ok(kp) => kp,
                    Err(e) => {
                        if let Some((p, f)) = out_file.take() {
                            drop(f);
                            let _ = std::fs::remove_file(&p);
                        }
                        return Err(e);
                    }
                };
                let revoke_path = match cloud_path(&[
                    "orgs",
                    org,
                    "service-accounts",
                    sa,
                    "keys",
                    &kp.kid,
                ]) {
                    Ok(path) => path,
                    Err(e) => {
                        if let Some((p, f)) = out_file.take() {
                            drop(f);
                            let _ = std::fs::remove_file(&p);
                        }
                        return Err(e);
                    }
                };
                // Phase 1 (before remote registration): write & `sync_all()` a complete usable
                // private key bundle into the `0600` file so filesystem/quota failures abort
                // BEFORE registering any remote key, and secret material is safely flushed first.
                if let Some((ref p, ref mut f)) = out_file {
                    let pre_bundle = json!({
                        "sa_id": os_cloud_iam::identity::sa_id_for(org, sa),
                        "sa_email": os_cloud_iam::identity::sa_email_for(org, sa),
                        "kid": kp.kid,
                        "algorithm": "ML-DSA-87",
                        "public_jwk": kp.public_jwk,
                        "private_jwk": kp.private_jwk,
                        "kem_public_key_b64": kp.kem_public_key_b64,
                        "kem_seed_b64": kp.kem_seed_b64,
                    });
                    if let Err(e) = write_and_sync_sa_key_file(f, p, &pre_bundle, false) {
                        if let Some((p, f)) = out_file.take() {
                            drop(f);
                            let _ = std::fs::remove_file(&p);
                        }
                        return Err(e);
                    }
                }
                let pub_jwk_val = match serde_json::to_value(&kp.public_jwk) {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some((p, f)) = out_file.take() {
                            drop(f);
                            let _ = std::fs::remove_file(&p);
                        }
                        return Err(e.to_string());
                    }
                };
                let req_body = json!({
                    "public_jwk": pub_jwk_val,
                    "kem_public_key_b64": kp.kem_public_key_b64,
                    "label": label,
                    "expires_at": expires_at,
                    "ttl_secs": ttl,
                });
                let resp = match cloud_api("POST", &api_path, Some(req_body)) {
                    Ok(raw_resp) if (200..300).contains(&raw_resp.status) => raw_resp.body,
                    Ok(raw_resp)
                        if (400..500).contains(&raw_resp.status) && raw_resp.status != 408 =>
                    {
                        // Explicit 4xx HTTP rejection proves the server did NOT register the key,
                        // so it is safe to unlink the prewritten `0600` private key file.
                        if let Some((p, f)) = out_file.take() {
                            drop(f);
                            let _ = std::fs::remove_file(&p);
                        }
                        return Err(check_status(raw_resp).unwrap_err());
                    }
                    Ok(raw_resp) => {
                        // Ambiguous HTTP 408/5xx failure: server may have committed the key before
                        // returning the error. KEEP the already-fsynced `0600` private key file
                        // intact on disk (in `--out` mode); in stdout mode emit ONLY a concise
                        // hint recommending `--out <path>` and NEVER dump private keys to stderr!
                        let err = check_status(raw_resp).unwrap_err();
                        if let Some((p, f)) = out_file.take() {
                            drop(f);
                            eprintln!(
                                "iamctl: ambiguous SA key registration failure ({err}); kept prewritten 0600 private key file at '{p}' for kid={}",
                                kp.kid
                            );
                            return Err(format!(
                                "{err} (registration status is ambiguous; kept private key file at '{p}' for kid={})",
                                kp.kid
                            ));
                        }
                        let (stderr_hint, err_summary) =
                            format_ambiguous_stdout_sa_key_hint(&err, &kp.kid);
                        eprintln!("{stderr_hint}");
                        return Err(err_summary);
                    }
                    Err(transport_err) => {
                        // Ambiguous transport/network/timeout failure: response may have been lost
                        // after the server registered the key. KEEP the already-fsynced `0600`
                        // private key file intact on disk (in `--out` mode); in stdout mode emit
                        // ONLY a concise hint recommending `--out <path>` and NEVER dump private
                        // keys to stderr!
                        if let Some((p, f)) = out_file.take() {
                            drop(f);
                            eprintln!(
                                "iamctl: ambiguous SA key registration transport failure ({transport_err}); kept prewritten 0600 private key file at '{p}' for kid={}",
                                kp.kid
                            );
                            return Err(format!(
                                "{transport_err} (registration status is ambiguous; kept private key file at '{p}' for kid={})",
                                kp.kid
                            ));
                        }
                        let (stderr_hint, err_summary) =
                            format_ambiguous_stdout_sa_key_hint(&transport_err, &kp.kid);
                        eprintln!("{stderr_hint}");
                        return Err(err_summary);
                    }
                };
                let bundle = json!({
                    "sa_id": resp["sa_id"],
                    "sa_email": resp["sa_email"],
                    "kid": kp.kid,
                    "algorithm": "ML-DSA-87",
                    "key": resp["key"],
                    "public_jwk": kp.public_jwk,
                    "private_jwk": kp.private_jwk,
                    "kem_public_key_b64": kp.kem_public_key_b64,
                    "kem_seed_b64": kp.kem_seed_b64,
                });
                if let Some((p, mut f)) = out_file.take() {
                    if let Err(e) = write_and_sync_sa_key_file(&mut f, &p, &bundle, true) {
                        // Compensating remote revoke on post-registration metadata-write failure.
                        // ONLY unlink the already-fsynced `0600` private key file if remote
                        // revocation EXPLICITLY succeeded (`2xx` or `404`); otherwise KEEP it
                        // intact on disk so the active remote key is NEVER stranded without its
                        // local private key!
                        let revoke_res = cloud_api("DELETE", &revoke_path, None);
                        drop(f);
                        return match revoke_res {
                            Ok(r) if (200..300).contains(&r.status) || r.status == 404 => {
                                let _ = std::fs::remove_file(&p);
                                Err(format!(
                                    "{e} (revoked newly registered remote SA key {})",
                                    kp.kid
                                ))
                            }
                            Ok(r) => {
                                let revoke_err = check_status(r).unwrap_err();
                                eprintln!(
                                    "iamctl: compensating revoke of remote SA key {} failed ({revoke_err}); kept prewritten 0600 private key file intact at '{p}'",
                                    kp.kid
                                );
                                Err(format!(
                                    "{e} (compensating revoke of remote SA key {} failed: {revoke_err}; kept private key file at '{p}')",
                                    kp.kid
                                ))
                            }
                            Err(revoke_err) => {
                                eprintln!(
                                    "iamctl: compensating revoke of remote SA key {} failed ({revoke_err}); kept prewritten 0600 private key file intact at '{p}'",
                                    kp.kid
                                );
                                Err(format!(
                                    "{e} (compensating revoke of remote SA key {} failed: {revoke_err}; kept private key file at '{p}')",
                                    kp.kid
                                ))
                            }
                        };
                    }
                    // When `--out` is passed (even with `--json`), output ONLY public metadata
                    // and the output path on stdout — NEVER emit private key fields (H8).
                    if as_json {
                        let public_out = sa_key_create_public_summary(&resp, &kp, &p);
                        return print_json(&public_out);
                    }
                    println!(
                        "Registered client-generated ML-DSA-87 SA key kid={} (saved private bundle to {})",
                        kp.kid, p
                    );
                    return Ok(());
                }
                print_json(&bundle)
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
                println!("{:<20} {:<14} {:<10} {:<28} SUBJECT", "ID", "KIND", "ALLOW_RSA", "ISSUER");
                for w in body["workload_identities"].as_array().into_iter().flatten() {
                    println!(
                        "{:<20} {:<14} {:<10} {:<28} {}",
                        w["id"].as_str().unwrap_or(""),
                        w["provider_kind"].as_str().unwrap_or(""),
                        w["allow_classical_rsa"].as_bool().unwrap_or(false),
                        w["issuer"].as_str().unwrap_or(""),
                        w["subject_pattern"].as_str().unwrap_or(""),
                    );
                }
                Ok(())
            }
            Some("bind") => {
                let org = args.get(2).ok_or("usage: iamctl sa wi bind <ORG> <SA> --kind <k8s|cf_container|oidc> --issuer <URL> --subject <PAT> [--aud <AUD>] [--jwks-url <URL>] [--allow-classical-rsa <bool>]")?;
                let sa = args.get(3).ok_or("missing SA slug")?;
                let mut kind = String::new();
                let mut issuer = String::new();
                let mut subject = String::new();
                let mut audience = String::new();
                let mut jwks_url: Option<String> = None;
                let mut allow_classical_rsa = false;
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
                        "--allow-classical-rsa" => {
                            let raw = args
                                .get(i + 1)
                                .ok_or("--allow-classical-rsa requires true|false")?;
                            allow_classical_rsa = parse_bool_flag(raw, "--allow-classical-rsa")?;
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
                        "allow_classical_rsa": allow_classical_rsa,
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
            println!(
                "{:<18} {:<28} {:<18} {:<11} ALLOW_RSA",
                "SLUG", "ISSUER", "DOMAIN", "SYNC_GROUPS"
            );
            for p in body["providers"].as_array().into_iter().flatten() {
                println!(
                    "{:<18} {:<28} {:<18} {:<11} {}",
                    p["slug"].as_str().unwrap_or(""),
                    p["issuer"].as_str().unwrap_or(""),
                    p["verified_domain"].as_str().unwrap_or("-"),
                    p["sync_groups"].as_bool().unwrap_or(false),
                    p["allow_classical_rsa"].as_bool().unwrap_or(false),
                );
            }
            Ok(())
        }
        Some("create") => {
            let org = args.get(1).ok_or("usage: iamctl oidc create <ORG> <SLUG> --issuer <URL> --client-id <ID> [--aud <AUD>] [--jwks-url <URL>] [--verified-domain <DOM>] [--group-claim <CLAIM>] [--sync-groups <bool>] [--auto-provision <bool>] [--allow-classical-rsa <bool>] [--name <DISPLAY>]")?;
            let slug = args.get(2).ok_or("missing OIDC provider slug")?;
            let mut display_name = String::new();
            let mut issuer = String::new();
            let mut client_id = String::new();
            let mut audience: Option<String> = None;
            let mut jwks_url: Option<String> = None;
            let mut verified_domain: Option<String> = None;
            let mut group_claim: Option<String> = None;
            let mut sync_groups = true;
            let mut auto_provision = true;
            let mut allow_classical_rsa = false;
            let mut enabled = true;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        display_name = args.get(i + 1).ok_or("--name requires a value")?.clone();
                        i += 2;
                    }
                    "--issuer" => {
                        issuer = args.get(i + 1).ok_or("--issuer requires a value")?.clone();
                        i += 2;
                    }
                    "--client-id" => {
                        client_id = args.get(i + 1).ok_or("--client-id requires a value")?.clone();
                        i += 2;
                    }
                    "--aud" => {
                        audience = Some(args.get(i + 1).ok_or("--aud requires a value")?.clone());
                        i += 2;
                    }
                    "--jwks-url" => {
                        jwks_url = Some(args.get(i + 1).ok_or("--jwks-url requires a value")?.clone());
                        i += 2;
                    }
                    "--verified-domain" => {
                        verified_domain =
                            Some(args.get(i + 1).ok_or("--verified-domain requires a value")?.clone());
                        i += 2;
                    }
                    "--group-claim" => {
                        group_claim =
                            Some(args.get(i + 1).ok_or("--group-claim requires a value")?.clone());
                        i += 2;
                    }
                    "--sync-groups" => {
                        let raw = args.get(i + 1).ok_or("--sync-groups requires true|false")?;
                        sync_groups = parse_bool_flag(raw, "--sync-groups")?;
                        i += 2;
                    }
                    "--auto-provision" => {
                        let raw = args.get(i + 1).ok_or("--auto-provision requires true|false")?;
                        auto_provision = parse_bool_flag(raw, "--auto-provision")?;
                        i += 2;
                    }
                    "--allow-classical-rsa" => {
                        let raw = args
                            .get(i + 1)
                            .ok_or("--allow-classical-rsa requires true|false")?;
                        allow_classical_rsa = parse_bool_flag(raw, "--allow-classical-rsa")?;
                        i += 2;
                    }
                    "--enabled" => {
                        let raw = args.get(i + 1).ok_or("--enabled requires true|false")?;
                        enabled = parse_bool_flag(raw, "--enabled")?;
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            if issuer.is_empty() || client_id.is_empty() {
                return Err("--issuer and --client-id are required".into());
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "oidc", "providers"])?,
                Some(json!({
                    "slug": slug,
                    "display_name": display_name,
                    "issuer": issuer,
                    "client_id": client_id,
                    "audience": audience,
                    "jwks_url": jwks_url,
                    "verified_domain": verified_domain,
                    "group_claim": group_claim,
                    "sync_groups": sync_groups,
                    "auto_provision": auto_provision,
                    "allow_classical_rsa": allow_classical_rsa,
                    "enabled": enabled,
                })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "Created OIDC provider {} (allow_classical_rsa={})",
                body["provider"]["slug"].as_str().unwrap_or(slug),
                body["provider"]["allow_classical_rsa"].as_bool().unwrap_or(allow_classical_rsa),
            );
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
        _ => Err("usage: iamctl oidc <list|create|delete> <ORG> ...".into()),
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
    println!("{:<6} {:<24} {:<26} {:<24} {:<7} DETAIL", "SEQ", "ACTOR", "ACTION", "RESOURCE", "RESULT");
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

// ---------------------------------------------------------------------------
// Phase 2 (#133): Orgs, Invites, Invite Links, Join Requests, Claims,
// Dual Publisher Keys & Pins, and Volume DEK Requests
// ---------------------------------------------------------------------------

const MAX_CLI_INPUT_FILE_BYTES: u64 = 256 * 1024;

fn read_bounded_text(path: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot stat '{path}': {e}"))?;
    if meta.len() > MAX_CLI_INPUT_FILE_BYTES {
        return Err(format!(
            "file '{path}' exceeds maximum allowed size ({MAX_CLI_INPUT_FILE_BYTES} bytes)"
        ));
    }
    std::fs::read_to_string(path).map_err(|e| format!("cannot read '{path}': {e}"))
}

fn load_b64url_pubkey(raw_or_path: &str, expected_len: usize, label: &str) -> Result<(String, Vec<u8>), String> {
    let trimmed = raw_or_path.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    let candidate = if std::path::Path::new(trimmed).is_file() {
        read_bounded_text(trimmed)?.trim().to_owned()
    } else {
        trimmed.to_owned()
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(&candidate)
        .map_err(|_| format!("{label} must be canonical unpadded base64url"))?;
    if bytes.len() != expected_len {
        return Err(format!(
            "invalid {label} length: expected {expected_len} bytes, got {}",
            bytes.len()
        ));
    }
    Ok((candidate, bytes))
}

fn volume_dek_path(volume: &str, extra: &[&str]) -> Result<String, String> {
    validate_segment(volume)?;
    let mut path = format!("/api/volumes/{}/dek-requests", url_encode_param(volume));
    for seg in extra {
        validate_segment(seg)?;
        path.push('/');
        path.push_str(&url_encode_param(seg));
    }
    Ok(path)
}

fn cmd_org(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let body = check_status(cloud_api("GET", &cloud_path(&["context"])?, None)?)?;
            if as_json {
                return print_json(&json!({ "orgs": body["orgs"] }));
            }
            for o in body["orgs"].as_array().into_iter().flatten() {
                let kind = if o["is_personal"].as_bool().unwrap_or(false) {
                    "personal"
                } else {
                    "org"
                };
                let disc = if o["discoverable"].as_bool().unwrap_or(false) {
                    "discoverable"
                } else {
                    "private"
                };
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    o["slug"].as_str().unwrap_or(""),
                    o["id"].as_str().unwrap_or(""),
                    kind,
                    disc,
                    o["display_name"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Some("create") => {
            let slug = args
                .get(1)
                .ok_or("usage: iamctl org create <SLUG> [--name <DISPLAY>]")?;
            let mut display_name = String::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        display_name = args.get(i + 1).ok_or("--name requires a value")?.clone();
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs"])?,
                Some(json!({ "slug": slug, "display_name": display_name })),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "created org {} ({})",
                    body["org"]["slug"].as_str().unwrap_or(slug),
                    body["org"]["id"].as_str().unwrap_or("")
                );
                Ok(())
            }
        }
        Some("delete") => {
            let org = args.get(1).ok_or("usage: iamctl org delete <ORG>")?;
            let body = check_status(cloud_api("DELETE", &cloud_path(&["orgs", org])?, None)?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("deleted org {org}");
                Ok(())
            }
        }
        Some("leave") => {
            let org = args.get(1).ok_or("usage: iamctl org leave <ORG>")?;
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "leave"])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("left org {org}");
                Ok(())
            }
        }
        Some("transfer-owner") => {
            let (Some(org), Some(raw_uid)) = (args.get(1), args.get(2)) else {
                return Err("usage: iamctl org transfer-owner <ORG> <TARGET_UID>".into());
            };
            let target_uid: u32 = raw_uid
                .parse()
                .map_err(|_| format!("invalid TARGET_UID '{raw_uid}' (expected integer uid)"))?;
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "transfer-owner"])?,
                Some(json!({ "target_uid": target_uid })),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("transferred ownership of org {org} to uid {target_uid}");
                Ok(())
            }
        }
        Some("set-discoverable") => {
            let (Some(org), Some(raw_flag)) = (args.get(1), args.get(2)) else {
                return Err(
                    "usage: iamctl org set-discoverable <ORG> <true|false> [--name <DISPLAY>]"
                        .into(),
                );
            };
            let discoverable = parse_bool_flag(raw_flag, "discoverable")?;
            let mut display_name: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        display_name = Some(args.get(i + 1).ok_or("--name requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut payload = json!({ "discoverable": discoverable });
            if let Some(name) = display_name {
                payload["display_name"] = json!(name);
            }
            let body = check_status(cloud_api(
                "PATCH",
                &cloud_path(&["orgs", org])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("updated org {org}: discoverable={discoverable}");
                Ok(())
            }
        }
        Some("discoverable") => {
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", "discoverable"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            for o in body["orgs"].as_array().into_iter().flatten() {
                println!(
                    "{}\t{}\tmember={}\tpending={}\t{}",
                    o["slug"].as_str().unwrap_or(""),
                    o["id"].as_str().unwrap_or(""),
                    o["is_member"].as_bool().unwrap_or(false),
                    o["pending_join_request"].as_bool().unwrap_or(false),
                    o["display_name"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        _ => Err(
            "usage: iamctl org <list|create|delete|leave|transfer-owner|set-discoverable|discoverable> ..."
                .into(),
        ),
    }
}

fn cmd_invite(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("send") => {
            let (Some(org), Some(username)) = (args.get(1), args.get(2)) else {
                return Err(
                    "usage: iamctl invite send <ORG> <USERNAME> [--role <ROLE>] [--ttl <SECS>]"
                        .into(),
                );
            };
            let mut role: Option<String> = None;
            let mut ttl_secs: Option<u64> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--role" => {
                        role = Some(args.get(i + 1).ok_or("--role requires a value")?.clone());
                        i += 2;
                    }
                    "--ttl" => {
                        let raw = args.get(i + 1).ok_or("--ttl requires seconds")?;
                        ttl_secs = Some(raw.parse().map_err(|_| format!("invalid --ttl '{raw}'"))?);
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut payload = json!({ "username": username });
            if let Some(r) = role {
                payload["role"] = json!(r);
            }
            if let Some(t) = ttl_secs {
                payload["ttl_secs"] = json!(t);
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "invites"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "sent invite id={} to {} for org {} (zero volume DEKs exchanged)",
                    body["invite"]["id"].as_str().unwrap_or(""),
                    username,
                    org
                );
                Ok(())
            }
        }
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl invite list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "invites"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            for inv in body["invites"].as_array().into_iter().flatten() {
                println!(
                    "{}\t{}\t{}\t{}",
                    inv["id"].as_str().unwrap_or(""),
                    inv["invitee_username"].as_str().unwrap_or(""),
                    inv["role"].as_str().unwrap_or(""),
                    inv["status"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Some("inbox") => {
            let body = check_status(cloud_api("GET", &cloud_path(&["invites"])?, None)?)?;
            if as_json {
                return print_json(&body);
            }
            for inv in body["invites"].as_array().into_iter().flatten() {
                println!(
                    "{}\t{}\t{}\t{}\tfrom={}",
                    inv["id"].as_str().unwrap_or(""),
                    inv["org_slug"].as_str().unwrap_or(""),
                    inv["role"].as_str().unwrap_or(""),
                    inv["status"].as_str().unwrap_or(""),
                    inv["invited_by_username"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Some("accept") => {
            let id = args.get(1).ok_or("usage: iamctl invite accept <INVITE_ID>")?;
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["invites", id, "accept"])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "accepted invite {} (org={}, role={}, zero volume DEKs exchanged)",
                    id,
                    body["org_slug"].as_str().unwrap_or(""),
                    body["role"].as_str().unwrap_or("")
                );
                Ok(())
            }
        }
        Some("decline") => {
            let id = args.get(1).ok_or("usage: iamctl invite decline <INVITE_ID>")?;
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["invites", id, "decline"])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("declined invite {id}");
                Ok(())
            }
        }
        Some("revoke") => {
            let (Some(org), Some(id)) = (args.get(1), args.get(2)) else {
                return Err("usage: iamctl invite revoke <ORG> <INVITE_ID>".into());
            };
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "invites", id])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("revoked invite {id} in org {org}");
                Ok(())
            }
        }
        _ => Err("usage: iamctl invite <send|list|inbox|accept|decline|revoke> ...".into()),
    }
}

fn cmd_invite_link(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("create") => {
            let org = args.get(1).ok_or(
                "usage: iamctl invite-link create <ORG> [--role <ROLE>] [--ttl <SECS>] [--max-uses <N>]",
            )?;
            let mut role: Option<String> = None;
            let mut ttl_secs: Option<u64> = None;
            let mut max_uses: Option<u64> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--role" => {
                        role = Some(args.get(i + 1).ok_or("--role requires a value")?.clone());
                        i += 2;
                    }
                    "--ttl" => {
                        let raw = args.get(i + 1).ok_or("--ttl requires seconds")?;
                        ttl_secs = Some(raw.parse().map_err(|_| format!("invalid --ttl '{raw}'"))?);
                        i += 2;
                    }
                    "--max-uses" => {
                        let raw = args.get(i + 1).ok_or("--max-uses requires an integer")?;
                        max_uses =
                            Some(raw.parse().map_err(|_| format!("invalid --max-uses '{raw}'"))?);
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut payload = json!({});
            if let Some(r) = role {
                payload["role"] = json!(r);
            }
            if let Some(t) = ttl_secs {
                payload["ttl_secs"] = json!(t);
            }
            if let Some(m) = max_uses {
                payload["max_uses"] = json!(m);
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "invite-links"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "created invite-link id={} token={} (shown once; zero DEKs exchanged on redeem)",
                    body["invite_link"]["id"].as_str().unwrap_or(""),
                    body["token"].as_str().unwrap_or("")
                );
                Ok(())
            }
        }
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl invite-link list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "invite-links"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            for link in body["invite_links"].as_array().into_iter().flatten() {
                println!(
                    "{}\trole={}\tuses={}/{}\trevoked={}\texpired={}",
                    link["id"].as_str().unwrap_or(""),
                    link["role"].as_str().unwrap_or(""),
                    link["uses_count"].as_u64().unwrap_or(0),
                    link["max_uses"].as_u64().unwrap_or(0),
                    link["revoked"].as_bool().unwrap_or(false),
                    link["expired"].as_bool().unwrap_or(false)
                );
            }
            Ok(())
        }
        Some("revoke") => {
            let (Some(org), Some(id)) = (args.get(1), args.get(2)) else {
                return Err("usage: iamctl invite-link revoke <ORG> <LINK_ID>".into());
            };
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "invite-links", id])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("revoked invite-link {id} in org {org}");
                Ok(())
            }
        }
        Some("redeem") => {
            let token = args
                .get(1)
                .ok_or("usage: iamctl invite-link redeem <TOKEN>")?;
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["invites", "redeem"])?,
                Some(json!({ "token": token })),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "redeemed invite token for org={} role={} (zero volume DEKs exchanged)",
                    body["org_slug"].as_str().unwrap_or(""),
                    body["role"].as_str().unwrap_or("")
                );
                Ok(())
            }
        }
        _ => Err("usage: iamctl invite-link <create|list|revoke|redeem> ...".into()),
    }
}

fn cmd_join_request(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("create") => {
            let org = args.get(1).ok_or(
                "usage: iamctl join-request create <ORG> [--role <ROLE>] [--note <TEXT>]",
            )?;
            let mut role: Option<String> = None;
            let mut note: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--role" => {
                        role = Some(args.get(i + 1).ok_or("--role requires a value")?.clone());
                        i += 2;
                    }
                    "--note" => {
                        note = Some(args.get(i + 1).ok_or("--note requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut payload = json!({});
            if let Some(r) = role {
                payload["requested_role"] = json!(r);
            }
            if let Some(n) = note {
                payload["note"] = json!(n);
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "join-requests"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "submitted join-request id={} for org {}",
                    body["join_request"]["id"].as_str().unwrap_or(""),
                    org
                );
                Ok(())
            }
        }
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl join-request list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "join-requests"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            for r in body["join_requests"].as_array().into_iter().flatten() {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    r["id"].as_str().unwrap_or(""),
                    r["requester_username"].as_str().unwrap_or(""),
                    r["requested_role"].as_str().unwrap_or(""),
                    r["status"].as_str().unwrap_or(""),
                    r["note"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Some("approve") => {
            let (Some(org), Some(id)) = (args.get(1), args.get(2)) else {
                return Err("usage: iamctl join-request approve <ORG> <REQ_ID> [--role <ROLE>]".into());
            };
            let mut role: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--role" => {
                        role = Some(args.get(i + 1).ok_or("--role requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let payload = role.map(|r| json!({ "role": r }));
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "join-requests", id, "approve"])?,
                payload,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "approved join-request {} in org {} (role={}, zero volume DEKs exchanged)",
                    id,
                    org,
                    body["role"].as_str().unwrap_or("")
                );
                Ok(())
            }
        }
        Some("deny") => {
            let (Some(org), Some(id)) = (args.get(1), args.get(2)) else {
                return Err("usage: iamctl join-request deny <ORG> <REQ_ID>".into());
            };
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "join-requests", id, "deny"])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("denied join-request {id} in org {org}");
                Ok(())
            }
        }
        _ => Err("usage: iamctl join-request <create|list|approve|deny> ...".into()),
    }
}

fn cmd_claim(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let body = if args.len() == 1 {
                let ctx = check_status(cloud_api("GET", &cloud_path(&["context"])?, None)?)?;
                json!({ "sysroots": ctx["sysroots"] })
            } else if args.len() == 3 {
                check_status(cloud_api(
                    "GET",
                    &cloud_path(&["orgs", &args[1], "namespaces", &args[2], "sysroots"])?,
                    None,
                )?)?
            } else {
                return Err("usage: iamctl claim list [<ORG> <NS>]".into());
            };
            if as_json {
                return print_json(&body);
            }
            for s in body["sysroots"].as_array().into_iter().flatten() {
                let backing = s["backing"].as_str().unwrap_or("");
                let sc = storage_class_label(backing, s["storage_class"].as_str());
                let claim_gen = s["claim_generation"].as_u64().unwrap_or(0);
                println!(
                    "{}/{}/{}\t{}\tgen={}\t{}",
                    s["org_slug"].as_str().unwrap_or(""),
                    s["namespace_slug"].as_str().unwrap_or(""),
                    s["slug"].as_str().unwrap_or(""),
                    sc,
                    claim_gen,
                    s["id"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Some("create") => {
            let (Some(org), Some(ns), Some(slug)) = (args.get(1), args.get(2), args.get(3)) else {
                return Err(
                    "usage: iamctl claim create <ORG> <NS> <SLUG> --backing <cowfs|cloudfs|oci> [--catalog-id <ID>] [--image-ref <REF>] [--name <DISPLAY>] [--label K=V]..."
                        .into(),
                );
            };
            validate_segment(slug)?;
            let mut backing: Option<SysrootBacking> = None;
            let mut catalog_id: Option<String> = None;
            let mut image_ref: Option<String> = None;
            let mut display_name = String::new();
            let mut labels: BTreeMap<String, String> = BTreeMap::new();
            let mut i = 4;
            while i < args.len() {
                match args[i].as_str() {
                    "--backing" => {
                        let raw = args
                            .get(i + 1)
                            .ok_or("--backing requires cowfs, cloudfs, or oci")?;
                        backing = Some(SysrootBacking::parse(raw).ok_or_else(|| {
                            format!("invalid --backing '{raw}' (expected cowfs|cloudfs|oci)")
                        })?);
                        i += 2;
                    }
                    "--catalog-id" => {
                        catalog_id =
                            Some(args.get(i + 1).ok_or("--catalog-id requires a value")?.clone());
                        i += 2;
                    }
                    "--image-ref" | "--image" => {
                        image_ref =
                            Some(args.get(i + 1).ok_or("--image-ref requires a value")?.clone());
                        i += 2;
                    }
                    "--name" => {
                        display_name = args.get(i + 1).ok_or("--name requires a value")?.clone();
                        i += 2;
                    }
                    "--label" => {
                        let pair = args.get(i + 1).ok_or("--label requires KEY=VALUE")?;
                        let (k, v) = pair
                            .split_once('=')
                            .ok_or("--label must be formatted as KEY=VALUE")?;
                        labels.insert(k.to_owned(), v.to_owned());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let backing = backing.ok_or("missing required --backing <cowfs|cloudfs|oci>")?;
            if backing == SysrootBacking::Oci && catalog_id.is_none() && image_ref.is_none() {
                return Err(
                    "--backing oci requires --catalog-id <ID> or --image-ref <REF> referencing a verified dual-signed catalog entry"
                        .into(),
                );
            }
            if backing != SysrootBacking::Oci && catalog_id.is_some() {
                return Err("--catalog-id is only valid with --backing oci".into());
            }
            let mut payload = json!({
                "slug": slug,
                "display_name": display_name,
                "backing": backing,
                "labels": labels,
                "bootable": false,
            });
            if let Some(cid) = catalog_id {
                payload["catalog_id"] = json!(cid);
            }
            if let Some(img) = image_ref {
                payload["image_ref"] = json!(img);
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "namespaces", ns, "sysroots"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                let sc = storage_class_label(
                    backing.as_str(),
                    body["sysroot"]["storage_class"].as_str(),
                );
                let claim_gen = body["sysroot"]["claim_generation"].as_u64().unwrap_or(0);
                println!(
                    "created claim {org}/{ns}/{slug} ({}, gen={}) id={}",
                    sc,
                    claim_gen,
                    body["sysroot"]["id"].as_str().unwrap_or("")
                );
                Ok(())
            }
        }
        Some("clone") => {
            let (Some(org), Some(ns), Some(slug), Some(target_slug)) =
                (args.get(1), args.get(2), args.get(3), args.get(4))
            else {
                return Err(
                    "usage: iamctl claim clone <ORG> <NS> <SLUG> <TARGET_SLUG> [--target-ns <NS>] [--snapshot <SNAP>] [--name <DISPLAY>]"
                        .into(),
                );
            };
            let mut target_ns: Option<String> = None;
            let mut source_snapshot: Option<String> = None;
            let mut display_name = String::new();
            let mut i = 5;
            while i < args.len() {
                match args[i].as_str() {
                    "--target-ns" => {
                        target_ns =
                            Some(args.get(i + 1).ok_or("--target-ns requires a value")?.clone());
                        i += 2;
                    }
                    "--snapshot" => {
                        let snap = args.get(i + 1).ok_or("--snapshot requires a value")?.trim();
                        if snap.is_empty() {
                            return Err("--snapshot must not be empty".into());
                        }
                        source_snapshot = Some(snap.to_owned());
                        i += 2;
                    }
                    "--name" => {
                        display_name = args.get(i + 1).ok_or("--name requires a value")?.clone();
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut payload = json!({
                "target_slug": target_slug,
                "display_name": display_name,
            });
            if let Some(tns) = target_ns {
                payload["target_namespace"] = json!(tns);
            }
            if let Some(snap) = source_snapshot {
                payload["source_snapshot"] = json!(snap);
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "namespaces", ns, "sysroots", slug, "fork"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "cloned claim {org}/{ns}/{slug} -> {}",
                    body["sysroot"]["id"].as_str().unwrap_or(target_slug)
                );
                Ok(())
            }
        }
        Some("delete") => {
            let (Some(org), Some(ns), Some(slug)) = (args.get(1), args.get(2), args.get(3)) else {
                return Err("usage: iamctl claim delete <ORG> <NS> <SLUG>".into());
            };
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "namespaces", ns, "sysroots", slug])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("deleted claim {org}/{ns}/{slug}");
                Ok(())
            }
        }
        _ => Err("usage: iamctl claim <list|create|clone|delete> ...".into()),
    }
}

fn cmd_catalog(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let mut scope: Option<String> = None;
            let mut kind: Option<String> = None;
            let mut org: Option<String> = None;
            let mut include_revoked = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--scope" => {
                        let raw = args.get(i + 1).ok_or("--scope requires a value")?;
                        if !matches!(raw.as_str(), "official_public" | "private" | "org") {
                            return Err(format!(
                                "disallowed catalog scope '{raw}' (only official_public, private, org are permitted; 3rd-party public images are disabled)"
                            ));
                        }
                        scope = Some(raw.clone());
                        i += 2;
                    }
                    "--kind" => {
                        let raw = args.get(i + 1).ok_or("--kind requires a value")?;
                        if !matches!(raw.as_str(), "rootfs" | "boot" | "sysext" | "confext" | "home")
                        {
                            return Err(format!(
                                "invalid --kind '{raw}' (expected rootfs|boot|sysext|confext|home)"
                            ));
                        }
                        kind = Some(raw.clone());
                        i += 2;
                    }
                    "--org" => {
                        let raw = args.get(i + 1).ok_or("--org requires a value")?;
                        validate_segment(raw)?;
                        org = Some(raw.clone());
                        i += 2;
                    }
                    "--include-revoked" => {
                        include_revoked = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut q = Vec::new();
            if let Some(ref s) = scope {
                q.push(format!("scope={s}"));
            }
            if let Some(ref k) = kind {
                q.push(format!("kind={k}"));
            }
            if let Some(ref o) = org {
                q.push(format!("org={}", url_encode_param(o)));
            }
            if include_revoked {
                q.push("include_revoked=1".into());
            }
            let path = if q.is_empty() {
                "/api/cloud/catalog".to_owned()
            } else {
                format!("/api/cloud/catalog?{}", q.join("&"))
            };
            let body = check_status(cloud_api("GET", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            println!("{:<36} {:<16} {:<8} {:<18} ROOT", "ID", "SCOPE", "KIND", "ENCRYPTION");
            for it in body["items"].as_array().into_iter().flatten() {
                let root = it["root_digest_sha384"].as_str().unwrap_or("");
                let short_root = if root.len() >= 16 { &root[..16] } else { root };
                let rev = if matches!(it.get("revoked_at"), Some(v) if !v.is_null()) {
                    " [revoked]"
                } else {
                    ""
                };
                println!(
                    "{:<36} {:<16} {:<8} {:<18} {}{}",
                    it["id"].as_str().unwrap_or(""),
                    it["scope"].as_str().unwrap_or(""),
                    it["kind"].as_str().unwrap_or(""),
                    it["encryption_mode"].as_str().unwrap_or(""),
                    short_root,
                    rev,
                );
            }
            Ok(())
        }
        Some("get") => {
            let id = args.get(1).ok_or("usage: iamctl catalog get <ID>")?;
            let body = check_status(cloud_api("GET", &cloud_path(&["catalog", id])?, None)?)?;
            if as_json {
                return print_json(&body);
            }
            let it = &body["item"];
            println!(
                "id={} scope={} kind={} key={} epoch={} enc={} root={}",
                it["id"].as_str().unwrap_or(""),
                it["scope"].as_str().unwrap_or(""),
                it["kind"].as_str().unwrap_or(""),
                it["publisher_key_id"].as_str().unwrap_or(""),
                it["key_epoch"].as_u64().unwrap_or(0),
                it["encryption_mode"].as_str().unwrap_or(""),
                it["root_digest_sha384"].as_str().unwrap_or(""),
            );
            Ok(())
        }
        Some("claim") => {
            let (Some(id), Some(org), Some(ns), Some(slug)) =
                (args.get(1), args.get(2), args.get(3), args.get(4))
            else {
                return Err(
                    "usage: iamctl catalog claim <ID> <ORG> <NS> <SLUG> [--name <DISPLAY>] [--bootable] [--label K=V]..."
                        .into(),
                );
            };
            validate_segment(org)?;
            validate_segment(ns)?;
            validate_segment(slug)?;
            let mut display_name = String::new();
            let mut bootable = false;
            let mut labels: BTreeMap<String, String> = BTreeMap::new();
            let mut i = 5;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        display_name = args.get(i + 1).ok_or("--name requires a value")?.clone();
                        i += 2;
                    }
                    "--bootable" => {
                        bootable = true;
                        i += 1;
                    }
                    "--label" => {
                        let pair = args.get(i + 1).ok_or("--label requires KEY=VALUE")?;
                        let (k, v) = pair
                            .split_once('=')
                            .ok_or("--label must be formatted as KEY=VALUE")?;
                        labels.insert(k.to_owned(), v.to_owned());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["catalog", id, "claim"])?,
                Some(json!({
                    "org": org,
                    "namespace": ns,
                    "slug": slug,
                    "display_name": display_name,
                    "labels": labels,
                    "bootable": bootable,
                })),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "claimed catalog {id} as {org}/{ns}/{slug} id={}",
                body["sysroot"]["id"].as_str().unwrap_or("")
            );
            Ok(())
        }
        Some("delete") => {
            let id = args.get(1).ok_or("usage: iamctl catalog delete <ID>")?;
            let body = check_status(cloud_api("DELETE", &cloud_path(&["catalog", id])?, None)?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "revoked catalog entry {} at {}",
                body["revoked"].as_str().unwrap_or(id),
                body["revoked_at"].as_u64().unwrap_or(0)
            );
            Ok(())
        }
        _ => Err(
            "usage: iamctl catalog <list|get|claim|delete> ... (run with sudo for 0600 /dev/cloud-ctl)"
                .into(),
        ),
    }
}

fn cmd_delegation(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let mut include_revoked = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--include-revoked" => {
                        include_revoked = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let path = if include_revoked {
                "/api/cloud/trust/delegations?include_revoked=1"
            } else {
                "/api/cloud/trust/delegations"
            };
            let body = check_status(cloud_api("GET", path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "trust_sha384={} min_revocation_seq={}",
                body["trust_sha384"].as_str().unwrap_or("(unset)"),
                body["min_delegation_revocation_seq"].as_u64().unwrap_or(0)
            );
            for d in body["delegations"].as_array().into_iter().flatten() {
                let rev = if matches!(d.get("revoked_at"), Some(v) if !v.is_null()) {
                    " [revoked]"
                } else {
                    ""
                };
                println!(
                    "  {} key={} epoch={} seq={} valid={}..{}{}",
                    d["delegation_id"].as_str().unwrap_or(""),
                    d["publisher_key_id"].as_str().unwrap_or(""),
                    d["key_epoch"].as_u64().unwrap_or(0),
                    d["revocation_seq"].as_u64().unwrap_or(0),
                    d["not_before"].as_u64().unwrap_or(0),
                    d["expires_at"].as_u64().unwrap_or(0),
                    rev,
                );
            }
            Ok(())
        }
        Some("add") => {
            let mut trust_file: Option<String> = None;
            let mut delegation_file: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--trust" => {
                        trust_file =
                            Some(args.get(i + 1).ok_or("--trust requires a file path")?.clone());
                        i += 2;
                    }
                    "--delegation" => {
                        delegation_file = Some(
                            args.get(i + 1)
                                .ok_or("--delegation requires a file path")?
                                .clone(),
                        );
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            if trust_file.is_none() && delegation_file.is_none() {
                return Err(
                    "usage: iamctl delegation add [--trust <TRUST_JSON>] [--delegation <DELEGATION_JSON>]"
                        .into(),
                );
            }
            let mut payload = serde_json::Map::new();
            if let Some(tf) = trust_file {
                let raw = std::fs::read_to_string(&tf)
                    .map_err(|e| format!("cannot read trust file '{tf}': {e}"))?;
                payload.insert("trust_json".into(), json!(raw));
            }
            if let Some(df) = delegation_file {
                let raw = std::fs::read_to_string(&df)
                    .map_err(|e| format!("cannot read delegation file '{df}': {e}"))?;
                payload.insert("delegation_json".into(), json!(raw));
            }
            let body = check_status(cloud_api(
                "POST",
                "/api/cloud/trust/delegations",
                Some(Value::Object(payload)),
            )?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "registered cold-root delegation (trust_sha384={} min_seq={})",
                body["trust_sha384"].as_str().unwrap_or(""),
                body["min_delegation_revocation_seq"].as_u64().unwrap_or(0),
            );
            Ok(())
        }
        Some("revoke") => {
            let id = args
                .get(1)
                .ok_or("usage: iamctl delegation revoke <ID> [--bump-min-seq]")?;
            let mut bump = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--bump-min-seq" => {
                        bump = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut path = cloud_path(&["trust", "delegations", id])?;
            if bump {
                path.push_str("?bump_min_seq=1");
            }
            let body = check_status(cloud_api("DELETE", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            println!(
                "revoked delegation {} (min_seq={})",
                body["revoked"].as_str().unwrap_or(id),
                body["min_delegation_revocation_seq"].as_u64().unwrap_or(0),
            );
            Ok(())
        }
        _ => Err(
            "usage: iamctl delegation <list|add|revoke> ... (requires root sudo over 0600 /dev/cloud-ctl)"
                .into(),
        ),
    }
}

fn cmd_publisher_key(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: iamctl publisher-key list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "publisher-keys"])?,
                None,
            )?)?;
            if as_json {
                return print_json(&body);
            }
            for k in body["publisher_keys"].as_array().into_iter().flatten() {
                let rot = if k["rotation_required"].as_bool().unwrap_or(false) {
                    "rotation_required"
                } else {
                    "ok"
                };
                println!(
                    "{}\t{}\t{}\tv{}\t{}\t{}\tdsa={}\tslh={}",
                    k["id"].as_str().unwrap_or(""),
                    k["slug"].as_str().unwrap_or(""),
                    k["custody_mode"].as_str().unwrap_or(""),
                    k["key_version"].as_u64().unwrap_or(1),
                    k["status"].as_str().unwrap_or(""),
                    rot,
                    k["dsa_kid_hex"].as_str().unwrap_or(""),
                    k["slh_kid_hex"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Some("generate-offline") => {
            let (Some(org), Some(slug)) = (args.get(1), args.get(2)) else {
                return Err(
                    "usage: iamctl publisher-key generate-offline <ORG> <SLUG> --out <PATH> [--id <KEY_ID>]"
                        .into(),
                );
            };
            validate_segment(slug)?;
            let mut out_path: Option<String> = None;
            let mut key_id: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" => {
                        out_path = Some(args.get(i + 1).ok_or("--out requires a path")?.clone());
                        i += 2;
                    }
                    "--id" => {
                        key_id = Some(args.get(i + 1).ok_or("--id requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let out_path = out_path.ok_or("--out <PATH> is required for generate-offline")?;
            let api_path = cloud_path(&["orgs", org, "publisher-keys"])?;
            // Exclusively create the `0600` secret file BEFORE generating or registering remotely.
            let mut file = create_new_private_key_file(&out_path)?;
            let generated = match pqc_auth::generate_publisher_key_offline() {
                Ok(g) => g,
                Err(e) => {
                    drop(file);
                    let _ = std::fs::remove_file(&out_path);
                    return Err(e);
                }
            };
            let local_bundle = json!({
                "format": "os.publisher-key-offline.v1",
                "org": org,
                "slug": slug,
                "custody_mode": "offline_ci",
                "ml_dsa_87_pk_b64": generated.ml_dsa_87_pk_b64,
                "dsa_kid_hex": generated.dsa_kid_hex,
                "slh_dsa_sha2_256s_pk_b64": generated.slh_dsa_sha2_256s_pk_b64,
                "slh_kid_hex": generated.slh_kid_hex,
                "offline_bundle_b64": generated.offline_bundle_b64,
            });
            if let Err(e) = write_and_sync_sa_key_file(&mut file, &out_path, &local_bundle, false) {
                drop(file);
                let _ = std::fs::remove_file(&out_path);
                return Err(e);
            }
            drop(file);

            // Upload PUBLIC keys only (`offline_bundle_b64` NEVER leaves local `0600` file!).
            let mut payload = json!({
                "slug": slug,
                "custody_mode": "offline_ci",
                "ml_dsa_87_pk_b64": generated.ml_dsa_87_pk_b64,
                "dsa_kid_hex": generated.dsa_kid_hex,
                "slh_dsa_sha2_256s_pk_b64": generated.slh_dsa_sha2_256s_pk_b64,
                "slh_kid_hex": generated.slh_kid_hex,
                "key_version": 1,
                "wraps": [],
            });
            if let Some(id) = key_id {
                payload["publisher_key_id"] = json!(id);
            }
            let body = match cloud_api("POST", &api_path, Some(payload)) {
                Ok(raw_resp) if (200..300).contains(&raw_resp.status) => raw_resp.body,
                Ok(raw_resp)
                    if (400..500).contains(&raw_resp.status) && raw_resp.status != 408 =>
                {
                    // Explicit pre-commit 4xx HTTP rejection proves the server did NOT register
                    // the public key, so removing the prewritten `0600` bundle file is safe.
                    let _ = std::fs::remove_file(&out_path);
                    return Err(check_status(raw_resp).unwrap_err());
                }
                Ok(raw_resp) => {
                    // Ambiguous HTTP 408/5xx failure: server may have committed the public key
                    // before returning the error. KEEP the sole `0600` offline-CI bundle file
                    // intact on disk (matching `sa key create`).
                    let err = check_status(raw_resp).unwrap_err();
                    eprintln!(
                        "iamctl: ambiguous offline publisher key registration failure ({err}); kept prewritten 0600 bundle at '{out_path}' (dsa={}, slh={})",
                        generated.dsa_kid_hex, generated.slh_kid_hex
                    );
                    return Err(format!(
                        "{err} (registration status is ambiguous; kept private bundle file at '{out_path}' — inspect server publisher keys before deleting manually)"
                    ));
                }
                Err(transport_err) => {
                    // Ambiguous network/timeout failure: response may have been lost after commit.
                    // KEEP the sole `0600` offline-CI bundle file intact on disk.
                    eprintln!(
                        "iamctl: ambiguous offline publisher key registration failure ({transport_err}); kept prewritten 0600 bundle at '{out_path}' (dsa={}, slh={})",
                        generated.dsa_kid_hex, generated.slh_kid_hex
                    );
                    return Err(format!(
                        "{transport_err} (registration status is ambiguous; kept private bundle file at '{out_path}' — inspect server publisher keys before deleting manually)"
                    ));
                }
            };
            if as_json {
                print_json(&json!({
                    "publisher_key": body["publisher_key"],
                    "bundle_path": out_path,
                    "dsa_kid_hex": generated.dsa_kid_hex,
                    "slh_kid_hex": generated.slh_kid_hex,
                }))
            } else {
                println!(
                    "generated offline CI publisher key {} (dsa={}, slh={}); private bundle written to {} (0600)",
                    slug, generated.dsa_kid_hex, generated.slh_kid_hex, out_path
                );
                Ok(())
            }
        }
        Some("register-offline") => {
            let (Some(org), Some(slug)) = (args.get(1), args.get(2)) else {
                return Err(
                    "usage: iamctl publisher-key register-offline <ORG> <SLUG> --dsa-pk <B64|PATH> --slh-pk <B64|PATH> [--id <KEY_ID>] [--version <N>]"
                        .into(),
                );
            };
            validate_segment(slug)?;
            let mut dsa_pk_arg: Option<String> = None;
            let mut slh_pk_arg: Option<String> = None;
            let mut key_id: Option<String> = None;
            let mut key_version: u32 = 1;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--dsa-pk" => {
                        dsa_pk_arg = Some(args.get(i + 1).ok_or("--dsa-pk requires a value")?.clone());
                        i += 2;
                    }
                    "--slh-pk" => {
                        slh_pk_arg = Some(args.get(i + 1).ok_or("--slh-pk requires a value")?.clone());
                        i += 2;
                    }
                    "--id" => {
                        key_id = Some(args.get(i + 1).ok_or("--id requires a value")?.clone());
                        i += 2;
                    }
                    "--version" => {
                        let raw = args.get(i + 1).ok_or("--version requires a u32")?;
                        key_version = raw
                            .parse()
                            .map_err(|_| format!("invalid --version '{raw}'"))?;
                        if key_version == 0 {
                            return Err("--version must be >= 1".into());
                        }
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let (dsa_b64, dsa_bytes) = load_b64url_pubkey(
                dsa_pk_arg.as_deref().ok_or("--dsa-pk is required")?,
                pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN,
                "ml_dsa_87_pk_b64",
            )?;
            let (slh_b64, slh_bytes) = load_b64url_pubkey(
                slh_pk_arg.as_deref().ok_or("--slh-pk is required")?,
                pqc_auth::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
                "slh_dsa_sha2_256s_pk_b64",
            )?;
            let dsa_kid_hex = pqc_auth::publisher_dsa_kid_hex(&dsa_bytes);
            let slh_kid_hex = pqc_auth::publisher_slh_kid_hex(&slh_bytes);
            let mut payload = json!({
                "slug": slug,
                "custody_mode": "offline_ci",
                "ml_dsa_87_pk_b64": dsa_b64,
                "dsa_kid_hex": dsa_kid_hex,
                "slh_dsa_sha2_256s_pk_b64": slh_b64,
                "slh_kid_hex": slh_kid_hex,
                "key_version": key_version,
                "wraps": [],
            });
            if let Some(id) = key_id {
                payload["publisher_key_id"] = json!(id);
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "publisher-keys"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "registered offline publisher key {} in org {} (dsa={}, slh={})",
                    slug, org, dsa_kid_hex, slh_kid_hex
                );
                Ok(())
            }
        }
        Some("rotate") => {
            let (Some(org), Some(key_id)) = (args.get(1), args.get(2)) else {
                return Err(
                    "usage: iamctl publisher-key rotate <ORG> <KEY_ID> [--version <N>] [--dsa-pk <B64|PATH>] [--slh-pk <B64|PATH>] [--wraps-file <PATH>]"
                        .into(),
                );
            };
            let mut key_version: Option<u32> = None;
            let mut dsa_pk_arg: Option<String> = None;
            let mut slh_pk_arg: Option<String> = None;
            let mut wraps_file: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--version" => {
                        let raw = args.get(i + 1).ok_or("--version requires a u32")?;
                        let v: u32 = raw
                            .parse()
                            .map_err(|_| format!("invalid --version '{raw}'"))?;
                        if v == 0 {
                            return Err("--version must be >= 1".into());
                        }
                        key_version = Some(v);
                        i += 2;
                    }
                    "--dsa-pk" => {
                        dsa_pk_arg = Some(args.get(i + 1).ok_or("--dsa-pk requires a value")?.clone());
                        i += 2;
                    }
                    "--slh-pk" => {
                        slh_pk_arg = Some(args.get(i + 1).ok_or("--slh-pk requires a value")?.clone());
                        i += 2;
                    }
                    "--wraps-file" => {
                        wraps_file =
                            Some(args.get(i + 1).ok_or("--wraps-file requires a path")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut payload = json!({});
            if let Some(v) = key_version {
                payload["key_version"] = json!(v);
            }
            if let Some(dsa_raw) = dsa_pk_arg.as_deref() {
                let (b64, bytes) = load_b64url_pubkey(
                    dsa_raw,
                    pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN,
                    "ml_dsa_87_pk_b64",
                )?;
                payload["ml_dsa_87_pk_b64"] = json!(b64);
                payload["dsa_kid_hex"] = json!(pqc_auth::publisher_dsa_kid_hex(&bytes));
            }
            if let Some(slh_raw) = slh_pk_arg.as_deref() {
                let (b64, bytes) = load_b64url_pubkey(
                    slh_raw,
                    pqc_auth::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
                    "slh_dsa_sha2_256s_pk_b64",
                )?;
                payload["slh_dsa_sha2_256s_pk_b64"] = json!(b64);
                payload["slh_kid_hex"] = json!(pqc_auth::publisher_slh_kid_hex(&bytes));
            }
            if let Some(path) = wraps_file.as_deref() {
                let text = read_bounded_text(path)?;
                let raw_val: Value = serde_json::from_str(&text)
                    .map_err(|e| format!("invalid JSON in '{path}': {e}"))?;
                let wraps_val = if raw_val.is_array() {
                    raw_val
                } else if raw_val.get("wraps").is_some_and(Value::is_array) {
                    raw_val["wraps"].clone()
                } else {
                    return Err(format!(
                        "'{path}' must be a JSON array of PublisherKeyWrapV1 or {{\"wraps\": [...]}}"
                    ));
                };
                let parsed: Vec<pqc_auth::PublisherKeyWrapV1> = serde_json::from_value(wraps_val)
                    .map_err(|e| format!("invalid PublisherKeyWrapV1 in '{path}': {e}"))?;
                payload["wraps"] = serde_json::to_value(parsed).map_err(|e| e.to_string())?;
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "publisher-keys", key_id, "rotate"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "rotated publisher key {} in org {} (v{})",
                    key_id,
                    org,
                    body["publisher_key"]["key_version"].as_u64().unwrap_or(0)
                );
                Ok(())
            }
        }
        Some("revoke") => {
            let (Some(org), Some(key_id)) = (args.get(1), args.get(2)) else {
                return Err("usage: iamctl publisher-key revoke <ORG> <KEY_ID>".into());
            };
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "publisher-keys", key_id])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("revoked publisher key {key_id} in org {org}");
                Ok(())
            }
        }
        Some("pins") => {
            let mut scope_org: Option<String> = None;
            let mut include_revoked = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--scope-org" => {
                        scope_org =
                            Some(args.get(i + 1).ok_or("--scope-org requires a value")?.clone());
                        i += 2;
                    }
                    "--include-revoked" => {
                        include_revoked = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut q = Vec::new();
            if let Some(ref s) = scope_org {
                q.push(format!("scope_org={}", url_encode_param(s)));
            }
            if include_revoked {
                q.push("include_revoked=1".to_owned());
            }
            let base = cloud_path(&["trust", "publisher-pins"])?;
            let path = if q.is_empty() {
                base
            } else {
                format!("{base}?{}", q.join("&"))
            };
            let body = check_status(cloud_api("GET", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            for p in body["pins"].as_array().into_iter().flatten() {
                println!(
                    "{}\tsubject={}\tkey={}\tdsa={}\tslh={}\t{}",
                    p["id"].as_str().unwrap_or(""),
                    p["subject_org_id"].as_str().unwrap_or(""),
                    p["publisher_key_id"].as_str().unwrap_or(""),
                    p["dsa_kid_hex"].as_str().unwrap_or(""),
                    p["slh_kid_hex"].as_str().unwrap_or(""),
                    p["label"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Some("pin") => {
            let (Some(subject_org_id), Some(publisher_key_id)) = (args.get(1), args.get(2)) else {
                return Err(
                    "usage: iamctl publisher-key pin <SUBJECT_ORG_ID> <KEY_ID> --dsa-pk <B64|PATH> --slh-pk <B64|PATH> [--scope-org <ORG>] [--label <LABEL>]"
                        .into(),
                );
            };
            let mut dsa_pk_arg: Option<String> = None;
            let mut slh_pk_arg: Option<String> = None;
            let mut scope_org: Option<String> = None;
            let mut label: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--dsa-pk" => {
                        dsa_pk_arg = Some(args.get(i + 1).ok_or("--dsa-pk requires a value")?.clone());
                        i += 2;
                    }
                    "--slh-pk" => {
                        slh_pk_arg = Some(args.get(i + 1).ok_or("--slh-pk requires a value")?.clone());
                        i += 2;
                    }
                    "--scope-org" => {
                        scope_org =
                            Some(args.get(i + 1).ok_or("--scope-org requires a value")?.clone());
                        i += 2;
                    }
                    "--label" => {
                        label = Some(args.get(i + 1).ok_or("--label requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let (dsa_b64, dsa_bytes) = load_b64url_pubkey(
                dsa_pk_arg.as_deref().ok_or("--dsa-pk is required")?,
                pqc_auth::ML_DSA_87_PUBLIC_KEY_LEN,
                "ml_dsa_87_pk_b64",
            )?;
            let (slh_b64, slh_bytes) = load_b64url_pubkey(
                slh_pk_arg.as_deref().ok_or("--slh-pk is required")?,
                pqc_auth::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
                "slh_dsa_sha2_256s_pk_b64",
            )?;
            let mut payload = json!({
                "subject_org_id": subject_org_id,
                "publisher_key_id": publisher_key_id,
                "ml_dsa_87_pk_b64": dsa_b64,
                "dsa_kid_hex": pqc_auth::publisher_dsa_kid_hex(&dsa_bytes),
                "slh_dsa_sha2_256s_pk_b64": slh_b64,
                "slh_kid_hex": pqc_auth::publisher_slh_kid_hex(&slh_bytes),
            });
            if let Some(s) = scope_org {
                payload["scope_org"] = json!(s);
            }
            if let Some(l) = label {
                payload["label"] = json!(l);
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["trust", "publisher-pins"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "pinned publisher key {} for {} (id={}, independent trust store)",
                    publisher_key_id,
                    subject_org_id,
                    body["pin"]["id"].as_str().unwrap_or("")
                );
                Ok(())
            }
        }
        Some("unpin") => {
            let id = args
                .get(1)
                .ok_or("usage: iamctl publisher-key unpin <PIN_ID>")?;
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["trust", "publisher-pins", id])?,
                None,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("removed publisher key pin {id}");
                Ok(())
            }
        }
        _ => Err(
            "usage: iamctl publisher-key <list|generate-offline|register-offline|rotate|revoke|pins|pin|unpin> ..."
                .into(),
        ),
    }
}

fn cmd_dek(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("request") => {
            let volume = args.get(1).ok_or(
                "usage: iamctl dek request <VOLUME> [--tenant <TENANT>] [--role <reader|writer|admin>]",
            )?;
            let mut tenant: Option<String> = None;
            let mut role: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--tenant" => {
                        tenant = Some(args.get(i + 1).ok_or("--tenant requires a value")?.clone());
                        i += 2;
                    }
                    "--role" => {
                        let r = args.get(i + 1).ok_or("--role requires reader|writer|admin")?;
                        if !matches!(r.as_str(), "reader" | "writer" | "admin") {
                            return Err(format!("invalid --role '{r}' (expected reader|writer|admin)"));
                        }
                        role = Some(r.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut payload = json!({});
            if let Some(t) = tenant {
                payload["tenant"] = json!(t);
            }
            if let Some(r) = role {
                payload["requested_role"] = json!(r);
            }
            let body = check_status(cloud_api(
                "POST",
                &volume_dek_path(volume, &[])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!(
                    "submitted DEK access request id={} for volume {}",
                    body["request"]["id"].as_str().unwrap_or(""),
                    volume
                );
                Ok(())
            }
        }
        Some("requests") => {
            let volume = args.get(1).ok_or(
                "usage: iamctl dek requests <VOLUME> [--tenant <TENANT>] [--status <pending|approved|denied|all>]",
            )?;
            let mut tenant: Option<String> = None;
            let mut status: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--tenant" => {
                        tenant = Some(args.get(i + 1).ok_or("--tenant requires a value")?.clone());
                        i += 2;
                    }
                    "--status" => {
                        let s = args.get(i + 1).ok_or("--status requires pending|approved|denied|all")?;
                        if !matches!(s.as_str(), "pending" | "approved" | "denied" | "all") {
                            return Err(format!(
                                "invalid --status '{s}' (expected pending|approved|denied|all)"
                            ));
                        }
                        status = Some(s.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let mut q = Vec::new();
            if let Some(ref t) = tenant {
                q.push(format!("tenant={}", url_encode_param(t)));
            }
            if let Some(ref s) = status {
                q.push(format!("status={}", url_encode_param(s)));
            }
            let base = volume_dek_path(volume, &[])?;
            let path = if q.is_empty() {
                base
            } else {
                format!("{base}?{}", q.join("&"))
            };
            let body = check_status(cloud_api("GET", &path, None)?)?;
            if as_json {
                return print_json(&body);
            }
            for r in body["requests"].as_array().into_iter().flatten() {
                println!(
                    "{}\t{}\t{}\t{}\tkid={}{}",
                    r["id"].as_str().unwrap_or(""),
                    r["username"].as_str().unwrap_or(""),
                    r["requested_role"].as_str().unwrap_or(""),
                    r["status"].as_str().unwrap_or(""),
                    r["requester_kem_kid_hex"].as_str().unwrap_or(""),
                    if r["key_stale"].as_bool().unwrap_or(false) {
                        "\t[key_stale]"
                    } else {
                        ""
                    }
                );
            }
            Ok(())
        }
        Some("approve") => {
            let (Some(volume), Some(req_id)) = (args.get(1), args.get(2)) else {
                return Err(
                    "usage: iamctl dek approve <VOLUME> <REQ_ID> --wrap-file <PATH> [--tenant <TENANT>]"
                        .into(),
                );
            };
            let mut wrap_file: Option<String> = None;
            let mut tenant: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--wrap-file" => {
                        wrap_file =
                            Some(args.get(i + 1).ok_or("--wrap-file requires a path")?.clone());
                        i += 2;
                    }
                    "--tenant" => {
                        tenant = Some(args.get(i + 1).ok_or("--tenant requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let path = wrap_file.ok_or("--wrap-file <PATH> (JSON DekWrapV2) is required")?;
            let text = read_bounded_text(&path)?;
            let raw_val: Value = serde_json::from_str(&text)
                .map_err(|e| format!("invalid JSON in '{path}': {e}"))?;
            let wrap: pqc_auth::DekWrapV2 = if let Some(inner) = raw_val.get("wrap") {
                serde_json::from_value(inner.clone())
            } else if let Some(wj) = raw_val.get("wrap_json").and_then(Value::as_str) {
                serde_json::from_str(wj)
            } else {
                serde_json::from_value(raw_val)
            }
            .map_err(|e| format!("invalid DekWrapV2 JSON in '{path}': {e}"))?;
            let mut payload = json!({
                "wrap": serde_json::to_value(wrap).map_err(|e| e.to_string())?,
            });
            if let Some(t) = tenant {
                payload["tenant"] = json!(t);
            }
            let body = check_status(cloud_api(
                "POST",
                &volume_dek_path(volume, &[req_id, "approve"])?,
                Some(payload),
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("approved DEK request {req_id} for volume {volume}");
                Ok(())
            }
        }
        Some("deny") => {
            let (Some(volume), Some(req_id)) = (args.get(1), args.get(2)) else {
                return Err("usage: iamctl dek deny <VOLUME> <REQ_ID> [--tenant <TENANT>]".into());
            };
            let mut tenant: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--tenant" => {
                        tenant = Some(args.get(i + 1).ok_or("--tenant requires a value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
            }
            let payload = tenant.map(|t| json!({ "tenant": t }));
            let body = check_status(cloud_api(
                "POST",
                &volume_dek_path(volume, &[req_id, "deny"])?,
                payload,
            )?)?;
            if as_json {
                print_json(&body)
            } else {
                println!("denied DEK request {req_id} for volume {volume}");
                Ok(())
            }
        }
        _ => Err("usage: iamctl dek <request|requests|approve|deny> ...".into()),
    }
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
            assert!(parse_bool_flag(t, "--flag").unwrap());
        }
        for f in ["false", "0", "off", "no"] {
            assert!(!parse_bool_flag(f, "--flag").unwrap());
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

    #[test]
    fn sa_key_create_is_client_generated_and_sa_token_signs_rfc9964_ml_dsa_87() {
        let out_file = std::env::temp_dir().join(format!(
            "iamctl-sa-key-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&out_file);
        let out_str = out_file.to_string_lossy().into_owned();
        let reqs = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({
                        "sa_id": "sa:acme:bot",
                        "sa_email": "bot@acme.sa.os",
                        "key": { "kid": "placeholder", "algorithm": "ML-DSA-87" }
                    }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({
                        "access_token": "ossa_test123",
                        "principal": "serviceAccount:bot@acme.sa.os",
                        "instance_id": "sa-inst",
                        "expires_in": 300
                    }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "workload_identity": { "id": "wi-1" } }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "provider": { "slug": "corp", "allow_classical_rsa": false } }),
                }),
            ],
            || {
                assert_eq!(
                    run(&s(&[
                        "sa",
                        "keys",
                        "create",
                        "acme",
                        "bot",
                        "--label",
                        "ci-signer",
                        "--ttl",
                        "86400",
                        "--out",
                        &out_str,
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&[
                        "sa",
                        "token",
                        "acme",
                        "bot",
                        "--key-file",
                        &out_str,
                        "--aud",
                        "https://os.example.test",
                        "--ttl",
                        "300",
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&[
                        "sa",
                        "wi",
                        "bind",
                        "acme",
                        "bot",
                        "--kind",
                        "oidc",
                        "--issuer",
                        "https://idp.example.com",
                        "--subject",
                        "repo:org/app:*",
                        "--aud",
                        "https://os.example.test",
                        "--jwks-url",
                        "https://idp.example.com/.well-known/jwks.json",
                        "--allow-classical-rsa",
                        "true",
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&[
                        "oidc",
                        "create",
                        "acme",
                        "corp",
                        "--issuer",
                        "https://sso.example.com",
                        "--client-id",
                        "cid-1",
                        "--jwks-url",
                        "https://sso.example.com/jwks.json",
                        "--allow-classical-rsa",
                        "false",
                    ])),
                    0
                );
            },
        );
        let _ = std::fs::remove_file(&out_file);

        assert_eq!(reqs.len(), 4);
        // 1. sa key create uploaded ONLY public fields (NO priv, NO kem_seed_b64)
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].path, "/api/cloud/orgs/acme/service-accounts/bot/keys");
        let create_body = reqs[0].body.as_ref().unwrap();
        assert!(create_body.get("private_jwk").is_none());
        assert!(create_body.get("kem_seed_b64").is_none());
        assert!(create_body["public_jwk"].get("priv").is_none());
        let pub_jwk: pqc_auth::SaPublicJwk =
            serde_json::from_value(create_body["public_jwk"].clone()).unwrap();
        pqc_auth::validate_sa_public_jwk(&pub_jwk).unwrap();
        assert_eq!(create_body["label"], json!("ci-signer"));

        // 2. sa token --key-file signed a real RFC 9964 ML-DSA-87 JWS verifiable with the uploaded public JWK!
        assert_eq!(reqs[1].method, "POST");
        assert_eq!(reqs[1].path, "/api/cloud/auth/sa-token");
        let tok_body = reqs[1].body.as_ref().unwrap();
        let assertion = tok_body["assertion"].as_str().unwrap();
        let parsed = os_cloud_iam::identity::parse_jwt_unverified(assertion).unwrap();
        assert_eq!(parsed.header.alg, "ML-DSA-87");
        assert_eq!(parsed.header.kid.as_deref(), Some(pub_jwk.kid.as_str()));
        assert_eq!(parsed.claims["iss"], json!("bot@acme.sa.os"));
        assert_eq!(parsed.claims["aud"], json!("https://os.example.test"));
        assert!(pqc_auth::verify_jws_ml_dsa_87(
            &pub_jwk.pub_b64,
            &parsed.signing_input,
            &parsed.signature_b64,
        ));

        // 3. sa wi bind forwarded allow_classical_rsa=true
        assert_eq!(
            reqs[2].body.as_ref().unwrap()["allow_classical_rsa"],
            json!(true)
        );
        // 4. oidc create forwarded allow_classical_rsa=false
        assert_eq!(
            reqs[3].body.as_ref().unwrap()["allow_classical_rsa"],
            json!(false)
        );
    }

    #[test]
    fn h8_sa_key_out_creates_0600_exclusively_before_rpc_cleans_up_on_error_and_hides_secrets() {
        let base = std::env::temp_dir().join(format!(
            "iamctl-h8-test-{}",
            std::process::id()
        ));
        let existing = base.with_extension("existing.json");
        let failed = base.with_extension("failed.json");
        let ok_out = base.with_extension("ok.json");
        for p in [&existing, &failed, &ok_out] {
            let _ = std::fs::remove_file(p);
        }

        // 1. Existing file MUST fail before sending any RPC and MUST NOT be overwritten!
        std::fs::write(&existing, b"keep-me").unwrap();
        let existing_str = existing.to_string_lossy().into_owned();
        let reqs_existing = with_mock(vec![], || {
            let err = dispatch(
                &s(&["sa", "key", "create", "acme", "bot", "--out", &existing_str]),
                true,
            )
            .unwrap_err();
            assert!(err.contains("cannot create SA key file"));
        });
        assert!(reqs_existing.is_empty(), "existing --out must fail BEFORE RPC");
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep-me");

        // 2. Server registration failure MUST remove the newly created `--out` file!
        let failed_str = failed.to_string_lossy().into_owned();
        let reqs_failed = with_mock(
            vec![Ok(CloudApiIoctlResp {
                status: 403,
                body: json!({ "error": "disable_sa_key_creation" }),
            })],
            || {
                let err = dispatch(
                    &s(&["sa", "key", "create", "acme", "bot", "--out", &failed_str]),
                    true,
                )
                .unwrap_err();
                assert!(err.contains("403"));
            },
        );
        assert_eq!(reqs_failed.len(), 1);
        assert!(
            !failed.exists(),
            "newly created --out file must be removed when registration fails"
        );

        // 3. Successful `--out --json` creates file with mode 0600 containing private bundle,
        //    while public summary payload omits all private key fields!
        let ok_str = ok_out.to_string_lossy().into_owned();
        let mock_resp = json!({
            "sa_id": "sa:acme:bot",
            "sa_email": "bot@acme.sa.os",
            "key": { "kid": "k1", "algorithm": "ML-DSA-87" }
        });
        let reqs_ok = with_mock(
            vec![Ok(CloudApiIoctlResp {
                status: 201,
                body: mock_resp.clone(),
            })],
            || {
                dispatch(
                    &s(&["sa", "key", "create", "acme", "bot", "--out", &ok_str]),
                    true,
                )
                .unwrap();
            },
        );
        assert_eq!(reqs_ok.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&ok_out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "private key file must be created with mode 0600");
        }
        let written: Value =
            serde_json::from_str(&std::fs::read_to_string(&ok_out).unwrap()).unwrap();
        assert!(written.get("private_jwk").is_some());
        assert!(written.get("kem_seed_b64").is_some());

        // Verify stdout JSON summary for `--out --json` NEVER includes private key fields.
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let summary = sa_key_create_public_summary(&mock_resp, &kp, &ok_str);
        assert_eq!(summary["out"], json!(ok_str));
        assert_eq!(summary["kid"], json!(kp.kid));
        assert!(summary.get("private_jwk").is_none());
        assert!(summary.get("kem_seed_b64").is_none());
        assert!(summary["public_jwk"].get("priv").is_none());

        for p in [&existing, &failed, &ok_out] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn sa_key_create_write_failure_aborts_before_post_or_revokes_remote_key() {
        let base = std::env::temp_dir().join(format!(
            "iamctl-write-fail-test-{}",
            std::process::id()
        ));
        let pre_fail = base.with_extension("pre-fail.json");
        let post_fail = base.with_extension("post-fail.json");
        for p in [&pre_fail, &post_fail] {
            let _ = std::fs::remove_file(p);
        }

        // 1. Pre-registration write/fsync failure MUST abort BEFORE sending any remote RPC
        //    and MUST remove the newly created local file!
        let pre_str = pre_fail.to_string_lossy().into_owned();
        TEST_FAIL_PRE_WRITE.with(|cell| *cell.borrow_mut() = Some("simulated ENOSPC".into()));
        let reqs_pre = with_mock(vec![], || {
            let err = dispatch(
                &s(&["sa", "key", "create", "acme", "bot", "--out", &pre_str]),
                true,
            )
            .unwrap_err();
            assert!(err.contains("simulated ENOSPC"));
        });
        assert!(
            reqs_pre.is_empty(),
            "pre-write failure must not send remote registration POST"
        );
        assert!(
            !pre_fail.exists(),
            "pre-write failure must remove the local key file"
        );

        // 2. Post-registration write/flush/fsync failure MUST immediately send a compensating
        //    DELETE for the exact newly registered `kid` BEFORE removing the local file!
        let post_str = post_fail.to_string_lossy().into_owned();
        TEST_FAIL_POST_WRITE.with(|cell| *cell.borrow_mut() = Some("simulated EIO".into()));
        let reqs_post = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({
                        "sa_id": "sa:acme:bot",
                        "sa_email": "bot@acme.sa.os",
                        "key": { "kid": "server-echo", "algorithm": "ML-DSA-87" }
                    }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({ "revoked_kid": "revoked" }),
                }),
            ],
            || {
                let err = dispatch(
                    &s(&["sa", "key", "create", "acme", "bot", "--out", &post_str]),
                    true,
                )
                .unwrap_err();
                assert!(err.contains("simulated EIO"));
                assert!(err.contains("revoked newly registered remote SA key"));
            },
        );
        assert_eq!(
            reqs_post.len(),
            2,
            "post-write failure must issue compensating remote DELETE after POST"
        );
        assert_eq!(reqs_post[0].method, "POST");
        assert_eq!(reqs_post[0].path, "/api/cloud/orgs/acme/service-accounts/bot/keys");
        let registered_kid = reqs_post[0].body.as_ref().unwrap()["public_jwk"]["kid"]
            .as_str()
            .expect("registered kid");
        assert_eq!(reqs_post[1].method, "DELETE");
        assert_eq!(
            reqs_post[1].path,
            format!("/api/cloud/orgs/acme/service-accounts/bot/keys/{registered_kid}")
        );
        assert!(
            !post_fail.exists(),
            "post-write failure must clean up the local key file after compensating revoke"
        );
    }

    #[test]
    fn sa_key_create_keeps_prewritten_private_key_on_ambiguous_post_and_failed_revoke() {
        let base = std::env::temp_dir().join(format!(
            "iamctl-med2-keep-test-{}",
            std::process::id()
        ));
        let transport_out = base.with_extension("transport.json");
        let server500_out = base.with_extension("http500.json");
        let revoke_fail_out = base.with_extension("revoke-fail.json");
        let revoke_404_out = base.with_extension("revoke-404.json");
        for p in [&transport_out, &server500_out, &revoke_fail_out, &revoke_404_out] {
            let _ = std::fs::remove_file(p);
        }

        // 1. Ambiguous transport error on registration POST MUST KEEP the prewritten 0600 file!
        let transport_str = transport_out.to_string_lossy().into_owned();
        let reqs_transport = with_mock(
            vec![Err("connection reset while reading response".into())],
            || {
                let err = dispatch(
                    &s(&["sa", "key", "create", "acme", "bot", "--out", &transport_str]),
                    true,
                )
                .unwrap_err();
                assert!(err.contains("connection reset"));
                assert!(err.contains(&transport_str));
            },
        );
        assert_eq!(reqs_transport.len(), 1);
        assert!(
            transport_out.exists(),
            "prewritten 0600 private key file must be KEPT on ambiguous transport failure"
        );
        let posted_kid_1 = reqs_transport[0].body.as_ref().unwrap()["public_jwk"]["kid"]
            .as_str()
            .unwrap();
        let (kept_priv_1, kept_email_1) = load_sa_private_jwk(&transport_str).unwrap();
        assert_eq!(kept_priv_1.kid, posted_kid_1);
        assert_eq!(kept_email_1.as_deref(), Some("bot@acme.sa.os"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&transport_out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Ambiguous HTTP 503 on registration POST MUST KEEP the prewritten 0600 file!
        let server500_str = server500_out.to_string_lossy().into_owned();
        let reqs_500 = with_mock(
            vec![Ok(CloudApiIoctlResp {
                status: 503,
                body: json!({ "error": "upstream gateway timeout" }),
            })],
            || {
                let err = dispatch(
                    &s(&["sa", "key", "create", "acme", "bot", "--out", &server500_str]),
                    true,
                )
                .unwrap_err();
                assert!(err.contains("503"));
                assert!(err.contains(&server500_str));
            },
        );
        assert_eq!(reqs_500.len(), 1);
        assert!(
            server500_out.exists(),
            "prewritten 0600 private key file must be KEPT on HTTP 5xx failure"
        );
        let posted_kid_2 = reqs_500[0].body.as_ref().unwrap()["public_jwk"]["kid"]
            .as_str()
            .unwrap();
        let (kept_priv_2, _) = load_sa_private_jwk(&server500_str).unwrap();
        assert_eq!(kept_priv_2.kid, posted_kid_2);

        // 3. Post-registration final write failure when compensating DELETE FAILS (500 or transport)
        //    MUST KEEP the already-fsynced 0600 private key file intact on disk!
        let revoke_fail_str = revoke_fail_out.to_string_lossy().into_owned();
        TEST_FAIL_POST_WRITE.with(|cell| *cell.borrow_mut() = Some("simulated ENOSPC".into()));
        let reqs_rev_fail = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({
                        "sa_id": "sa:acme:bot",
                        "sa_email": "bot@acme.sa.os",
                        "key": { "kid": "server-echo", "algorithm": "ML-DSA-87" }
                    }),
                }),
                Err("network unreachable during revoke".into()),
            ],
            || {
                let err = dispatch(
                    &s(&["sa", "key", "create", "acme", "bot", "--out", &revoke_fail_str]),
                    true,
                )
                .unwrap_err();
                assert!(err.contains("simulated ENOSPC"));
                assert!(err.contains("network unreachable"));
                assert!(err.contains(&revoke_fail_str));
            },
        );
        assert_eq!(reqs_rev_fail.len(), 2);
        assert_eq!(reqs_rev_fail[1].method, "DELETE");
        assert!(
            revoke_fail_out.exists(),
            "prewritten 0600 private key file must be KEPT when compensating remote revoke fails"
        );
        let posted_kid_3 = reqs_rev_fail[0].body.as_ref().unwrap()["public_jwk"]["kid"]
            .as_str()
            .unwrap();
        let (kept_priv_3, _) = load_sa_private_jwk(&revoke_fail_str).unwrap();
        assert_eq!(kept_priv_3.kid, posted_kid_3);

        // 4. Post-registration final write failure when compensating DELETE returns 404 (confirmed absent)
        //    DOES unlink the local file cleanly.
        let revoke_404_str = revoke_404_out.to_string_lossy().into_owned();
        TEST_FAIL_POST_WRITE.with(|cell| *cell.borrow_mut() = Some("simulated EIO".into()));
        let reqs_rev_404 = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({
                        "sa_id": "sa:acme:bot",
                        "sa_email": "bot@acme.sa.os",
                        "key": { "kid": "server-echo", "algorithm": "ML-DSA-87" }
                    }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 404,
                    body: json!({ "error": "not found" }),
                }),
            ],
            || {
                let err = dispatch(
                    &s(&["sa", "key", "create", "acme", "bot", "--out", &revoke_404_str]),
                    true,
                )
                .unwrap_err();
                assert!(err.contains("revoked newly registered remote SA key"));
            },
        );
        assert_eq!(reqs_rev_404.len(), 2);
        assert!(
            !revoke_404_out.exists(),
            "local file should be unlinked when compensating remote DELETE explicitly returns 404"
        );

        for p in [&transport_out, &server500_out, &revoke_fail_out, &revoke_404_out] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn m2_r5_ambiguous_stdout_sa_key_failure_never_leaks_secrets_to_stderr() {
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let (stderr_hint, err_summary) = format_ambiguous_stdout_sa_key_hint("HTTP 503", &kp.kid);
        assert!(stderr_hint.contains(&kp.kid));
        assert!(stderr_hint.contains("--out <path>"));
        assert!(err_summary.contains(&kp.kid));
        assert!(err_summary.contains("--out <path>"));
        for secret_needle in [
            "private_jwk",
            "kem_seed_b64",
            kp.private_jwk.priv_b64.as_str(),
            kp.kem_seed_b64.as_str(),
        ] {
            assert!(
                !stderr_hint.contains(secret_needle) && !err_summary.contains(secret_needle),
                "Codex Add. M2: stdout-mode ambiguous failure MUST NEVER leak private key material to stderr or error summary"
            );
        }

        // Stdout mode (`--out` omitted): ambiguous HTTP 503 and transport failure emit only a
        // concise `--out <path>` hint (NO private key material); explicit 403 returns plain error!
        let _ = with_mock(
            vec![Ok(CloudApiIoctlResp {
                status: 503,
                body: json!({ "error": "upstream timeout" }),
            })],
            || {
                let err = dispatch(&s(&["sa", "key", "create", "acme", "bot"]), true).unwrap_err();
                assert!(err.contains("503"));
                assert!(err.contains("--out <path>"));
                assert!(!err.contains("private_jwk"));
                assert!(!err.contains("kem_seed_b64"));
            },
        );
        let _ = with_mock(vec![Err("connection reset by peer".into())], || {
            let err = dispatch(&s(&["sa", "key", "create", "acme", "bot"]), true).unwrap_err();
            assert!(err.contains("connection reset by peer"));
            assert!(err.contains("--out <path>"));
            assert!(!err.contains("private_jwk"));
            assert!(!err.contains("kem_seed_b64"));
        });
        let _ = with_mock(
            vec![Ok(CloudApiIoctlResp {
                status: 403,
                body: json!({ "error": "forbidden" }),
            })],
            || {
                let err = dispatch(&s(&["sa", "key", "create", "acme", "bot"]), true).unwrap_err();
                assert!(err.contains("403"));
                assert!(
                    !err.contains("registration status is ambiguous"),
                    "explicit 4xx rejection proves key was not committed"
                );
            },
        );
    }

    #[test]
    fn phase2_org_invite_link_join_request_and_claim_routes() {
        let reqs = with_mock(
            vec![
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "orgs": [] }) }),
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "org": { "slug": "acme", "id": "org:acme" } }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "org": { "discoverable": true } }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "orgs": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "ok": true }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "left": true }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "deleted": true }) }),
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "invite": { "id": "inv-1" }, "dek_exchanged": false }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "invites": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "invites": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "accepted": true, "org_slug": "acme", "role": "member" }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "declined": true }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "revoked": true }) }),
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "invite_link": { "id": "lnk-1" }, "token": "tok-once" }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "invite_links": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "redeemed": true, "org_slug": "acme", "role": "viewer" }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "revoked": true }) }),
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "join_request": { "id": "jr-1" } }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "join_requests": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "approved": true, "role": "member" }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "denied": true }) }),
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "sysroot": { "id": "sr:acme:prod:nfs", "storage_class": "cloudfs-rwx-non-zk", "claim_generation": 1 } }) }),
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "sysroot": { "id": "sr:acme:prod:clone" } }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "sysroots": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "deleted": true }) }),
            ],
            || {
                assert_eq!(run(&s(&["org", "list"])), 0);
                assert_eq!(run(&s(&["org", "create", "acme", "--name", "Acme"])), 0);
                assert_eq!(run(&s(&["org", "set-discoverable", "acme", "true"])), 0);
                assert_eq!(run(&s(&["org", "discoverable"])), 0);
                assert_eq!(run(&s(&["org", "transfer-owner", "acme", "1001"])), 0);
                assert_eq!(run(&s(&["org", "leave", "acme"])), 0);
                assert_eq!(run(&s(&["org", "delete", "acme"])), 0);

                assert_eq!(run(&s(&["invite", "send", "acme", "bob", "--role", "member", "--ttl", "3600"])), 0);
                assert_eq!(run(&s(&["invite", "list", "acme"])), 0);
                assert_eq!(run(&s(&["invite", "inbox"])), 0);
                assert_eq!(run(&s(&["invite", "accept", "inv-1"])), 0);
                assert_eq!(run(&s(&["invite", "decline", "inv-2"])), 0);
                assert_eq!(run(&s(&["invite", "revoke", "acme", "inv-1"])), 0);

                assert_eq!(run(&s(&["invite-link", "create", "acme", "--role", "viewer", "--ttl", "600", "--max-uses", "5"])), 0);
                assert_eq!(run(&s(&["invite-link", "list", "acme"])), 0);
                assert_eq!(run(&s(&["invite-link", "redeem", "tok-once"])), 0);
                assert_eq!(run(&s(&["invite-link", "revoke", "acme", "lnk-1"])), 0);

                assert_eq!(run(&s(&["join-request", "create", "acme", "--role", "member", "--note", "hi"])), 0);
                assert_eq!(run(&s(&["join-request", "list", "acme"])), 0);
                assert_eq!(run(&s(&["join-request", "approve", "acme", "jr-1", "--role", "member"])), 0);
                assert_eq!(run(&s(&["join-request", "deny", "acme", "jr-2"])), 0);

                // Reject `oci` claim missing `--catalog-id` / `--image-ref` before issuing any HTTP request.
                let err = dispatch(&s(&["claim", "create", "acme", "prod", "img", "--backing", "oci"]), false).unwrap_err();
                assert!(err.contains("--catalog-id"), "unexpected error: {err}");

                assert_eq!(run(&s(&["claim", "create", "acme", "prod", "nfs", "--backing", "cloudfs"])), 0);
                assert_eq!(run(&s(&["claim", "clone", "acme", "prod", "vol", "clone", "--snapshot", "s1"])), 0);
                assert_eq!(run(&s(&["claim", "list", "acme", "prod"])), 0);
                assert_eq!(run(&s(&["claim", "delete", "acme", "prod", "clone"])), 0);
            },
        );
        assert_eq!(reqs.len(), 25);
        assert_eq!((reqs[2].method.as_str(), reqs[2].path.as_str()), ("PATCH", "/api/cloud/orgs/acme"));
        assert_eq!(reqs[2].body, Some(json!({ "discoverable": true })));
        assert_eq!(reqs[4].path, "/api/cloud/orgs/acme/transfer-owner");
        assert_eq!(reqs[4].body, Some(json!({ "target_uid": 1001 })));
        assert_eq!(reqs[15].path, "/api/cloud/invites/redeem");
        assert_eq!(reqs[22].path, "/api/cloud/orgs/acme/namespaces/prod/sysroots/vol/fork");
        assert_eq!(reqs[22].body.as_ref().unwrap()["source_snapshot"], json!("s1"));
    }

    #[test]
    fn phase2_publisher_key_offline_and_dek_approve_commands() {
        let dir = std::env::temp_dir().join(format!("iamctl-p2-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let offline_out = dir.join("pub-offline.json");
        let wrap_in = dir.join("dek-wrap.json");
        let _ = std::fs::remove_file(&offline_out);
        let _ = std::fs::remove_file(&wrap_in);

        // Produce a real signed DekWrapV2 for `--wrap-file`.
        let recipient_ek = pqc_auth::ml_kem_1024_public_from_seed(&[0x12u8; 64]);
        let granter_dsa_seed = [0x34u8; 32];
        let lineage = [0x56u8; 16];
        let dek = [0x78u8; 32];
        let wrap = pqc_auth::wrap_volume_dek_v2(&lineage, 1, &dek, &recipient_ek, &granter_dsa_seed)
            .expect("wrap dek");
        std::fs::write(&wrap_in, serde_json::to_string(&wrap).unwrap()).unwrap();

        let offline_str = offline_out.to_string_lossy().into_owned();
        let wrap_str = wrap_in.to_string_lossy().into_owned();
        let reqs = with_mock(
            vec![
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "publisher_key": { "id": "pk-1", "slug": "ci-key" } }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "publisher_keys": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "revoked": true }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "pins": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "deleted": true }) }),
                Ok(CloudApiIoctlResp { status: 201, body: json!({ "request": { "id": "dr-1" } }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "requests": [] }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "request": { "id": "dr-1", "status": "approved" } }) }),
                Ok(CloudApiIoctlResp { status: 200, body: json!({ "request": { "id": "dr-2", "status": "denied" } }) }),
            ],
            || {
                assert_eq!(run(&s(&["publisher-key", "generate-offline", "acme", "ci-key", "--out", &offline_str])), 0);
                assert_eq!(run(&s(&["publisher-key", "list", "acme"])), 0);
                assert_eq!(run(&s(&["publisher-key", "revoke", "acme", "pk-1"])), 0);
                assert_eq!(run(&s(&["publisher-key", "pins", "--scope-org", "acme"])), 0);
                assert_eq!(run(&s(&["publisher-key", "unpin", "pin-1"])), 0);

                assert_eq!(run(&s(&["dek", "request", "vol-1", "--tenant", "org-acme", "--role", "writer"])), 0);
                assert_eq!(run(&s(&["dek", "requests", "vol-1", "--tenant", "org-acme", "--status", "pending"])), 0);
                assert_eq!(run(&s(&["dek", "approve", "vol-1", "dr-1", "--wrap-file", &wrap_str, "--tenant", "org-acme"])), 0);
                assert_eq!(run(&s(&["dek", "deny", "vol-1", "dr-2", "--tenant", "org-acme"])), 0);
            },
        );
        assert_eq!(reqs.len(), 9);
        // Server upload MUST contain pubkeys only and NEVER `offline_bundle_b64`!
        let pub_upload = reqs[0].body.as_ref().unwrap();
        assert_eq!(pub_upload["custody_mode"], json!("offline_ci"));
        assert!(pub_upload.get("offline_bundle_b64").is_none());
        assert_eq!(pub_upload["wraps"], json!([]));

        // Local file contains `offline_bundle_b64` and is mode 0600 on Unix.
        let saved: Value = serde_json::from_str(&std::fs::read_to_string(&offline_out).unwrap()).unwrap();
        assert!(saved["offline_bundle_b64"].as_str().is_some_and(|s| !s.is_empty()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&offline_out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // DEK routes & parsed wrap.
        assert_eq!(reqs[5].path, "/api/volumes/vol-1/dek-requests");
        assert_eq!(reqs[6].path, "/api/volumes/vol-1/dek-requests?tenant=org-acme&status=pending");
        assert_eq!(reqs[7].path, "/api/volumes/vol-1/dek-requests/dr-1/approve");
        assert_eq!(reqs[7].body.as_ref().unwrap()["wrap"]["version"], json!(2));
        assert_eq!(reqs[8].path, "/api/volumes/vol-1/dek-requests/dr-2/deny");

        let _ = std::fs::remove_file(&offline_out);
        let _ = std::fs::remove_file(&wrap_in);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn phase2_offline_publisher_key_kept_on_ambiguous_failure_and_unlinked_on_4xx() {
        let dir = std::env::temp_dir().join(format!("iamctl-p2-ambig-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let keep_502 = dir.join("keep-502.json");
        let keep_408 = dir.join("keep-408.json");
        let keep_net = dir.join("keep-net.json");
        let drop_409 = dir.join("drop-409.json");
        for p in [&keep_502, &keep_408, &keep_net, &drop_409] {
            let _ = std::fs::remove_file(p);
        }
        let _ = with_mock(
            vec![
                Ok(CloudApiIoctlResp { status: 502, body: json!({ "error": "gateway timeout" }) }),
                Ok(CloudApiIoctlResp { status: 408, body: json!({ "error": "request timeout" }) }),
                Err("connection reset by peer".into()),
                Ok(CloudApiIoctlResp { status: 409, body: json!({ "error": "slug already exists" }) }),
            ],
            || {
                assert_ne!(
                    run(&s(&["publisher-key", "generate-offline", "acme", "k502", "--out", &keep_502.to_string_lossy()])),
                    0
                );
                assert_ne!(
                    run(&s(&["publisher-key", "generate-offline", "acme", "k408", "--out", &keep_408.to_string_lossy()])),
                    0
                );
                assert_ne!(
                    run(&s(&["publisher-key", "generate-offline", "acme", "knet", "--out", &keep_net.to_string_lossy()])),
                    0
                );
                assert_ne!(
                    run(&s(&["publisher-key", "generate-offline", "acme", "k409", "--out", &drop_409.to_string_lossy()])),
                    0
                );
            },
        );
        assert!(keep_502.exists(), "502 ambiguous error must preserve 0600 offline bundle");
        assert!(keep_408.exists(), "408 ambiguous error must preserve 0600 offline bundle");
        assert!(keep_net.exists(), "transport error must preserve 0600 offline bundle");
        assert!(!drop_409.exists(), "explicit 409 pre-commit rejection should unlink unaccepted bundle");
        for p in [&keep_502, &keep_408, &keep_net, &drop_409] {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn phase3_oci_claim_catalog_and_delegation_subcommands() {
        // OCI claim requires --catalog-id or --image-ref.
        assert_ne!(
            run(&s(&["claim", "create", "acme", "prod", "img", "--backing", "oci"])),
            0
        );
        // 3rd-party public scope rejected on catalog list.
        assert_ne!(run(&s(&["catalog", "list", "--scope", "public"])), 0);

        let dir = std::env::temp_dir().join(format!("iamctl-p3-del-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let del_file = dir.join("del.json");
        std::fs::write(&del_file, r#"{"delegation":{},"signature":{}}"#).unwrap();

        let calls = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({
                        "sysroot": {
                            "id": "sr-oci-1",
                            "storage_class": "os-cowfs-ddi-public",
                            "claim_generation": 1
                        }
                    }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({ "items": [] }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({ "item": { "id": "ddi:acme:app:1.0.0", "scope": "org", "kind": "rootfs" } }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "sysroot": { "id": "sr-claimed-1" } }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({ "revoked": "ddi:acme:app:1.0.0", "revoked_at": 1700000001 }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({ "delegations": [], "min_delegation_revocation_seq": 1 }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "trust_sha384": "aa", "min_delegation_revocation_seq": 1 }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({ "revoked": "del-1", "min_delegation_revocation_seq": 2 }),
                }),
            ],
            || {
                assert_eq!(
                    run(&s(&[
                        "claim",
                        "create",
                        "acme",
                        "prod",
                        "img",
                        "--backing",
                        "oci",
                        "--catalog-id",
                        "ddi:official_public:base:1.0.0",
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&["catalog", "list", "--scope", "official_public", "--kind", "rootfs"])),
                    0
                );
                assert_eq!(run(&s(&["catalog", "get", "ddi:acme:app:1.0.0"])), 0);
                assert_eq!(
                    run(&s(&[
                        "catalog",
                        "claim",
                        "ddi:acme:app:1.0.0",
                        "acme",
                        "prod",
                        "app-sr",
                        "--bootable",
                    ])),
                    0
                );
                assert_eq!(run(&s(&["catalog", "delete", "ddi:acme:app:1.0.0"])), 0);
                assert_eq!(run(&s(&["delegation", "list", "--include-revoked"])), 0);
                assert_eq!(
                    run(&s(&[
                        "delegation",
                        "add",
                        "--delegation",
                        del_file.to_str().unwrap(),
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&["delegation", "revoke", "del-1", "--bump-min-seq"])),
                    0
                );
            },
        );
        assert_eq!(calls.len(), 8);
        assert_eq!(calls[0].body.as_ref().unwrap()["backing"], json!("oci"));
        assert_eq!(
            calls[0].body.as_ref().unwrap()["catalog_id"],
            json!("ddi:official_public:base:1.0.0")
        );
        assert_eq!(
            calls[1].path,
            "/api/cloud/catalog?scope=official_public&kind=rootfs"
        );
        assert_eq!(calls[3].method, "POST");
        assert!(calls[3].path.ends_with("/claim"));
        assert_eq!(calls[4].method, "DELETE");
        assert_eq!(calls[5].path, "/api/cloud/trust/delegations?include_revoked=1");
        assert_eq!(calls[6].method, "POST");
        assert_eq!(calls[6].path, "/api/cloud/trust/delegations");
        assert_eq!(calls[7].path, "/api/cloud/trust/delegations/del-1?bump_min_seq=1");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
