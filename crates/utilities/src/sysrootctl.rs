//! `sysrootctl` — Multi-Sysroot Cloud & Organization/Namespace CLI (`#116` Track B Phase B1).
//!
//! Communicates with the kernel-mediated `/dev/cloud-ctl` device (`CLOUD_CTL_IOCTL` and
//! `CLOUD_ATTACH_IOCTL`), inheriting the calling process's real `ServiceAuth v2` credential.
use abi::sysroot::{
    CLOUD_ATTACH_IOCTL, CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp,
    CloudAttachSysrootReq, CloudAttachSysrootResp, LABEL_OS_BOOTABLE, LABEL_OS_USR, OrgRole,
    SysrootBacking, SysrootRecord,
};
use abi::{Call, Errno};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Component, Path};

const USAGE: &str = "\
Usage:
  sysrootctl context [--json]
  sysrootctl org list [--json]
  sysrootctl org create <SLUG> [--name <DISPLAY>] [--json]
  sysrootctl member list <ORG> [--json]
  sysrootctl member set <ORG> <USER> <owner|admin|member|viewer> [--json]
  sysrootctl member remove <ORG> <USER> [--json]
  sysrootctl group list <ORG> [--json]
  sysrootctl group create <ORG> <SLUG> [--name <DISPLAY>] [--json]
  sysrootctl group add-member <ORG> <GROUP> <USER> [--json]
  sysrootctl group remove-member <ORG> <GROUP> <USER> [--json]
  sysrootctl ns list <ORG> [--json]
  sysrootctl ns create <ORG> <SLUG> [--name <DISPLAY>] [--json]
  sysrootctl list [<ORG> <NS>] [--json]
  sysrootctl create <ORG> <NS> <SLUG> --backing <cowfs|cloudfs|oci> [--catalog-id <ID>] [--image <REF>] [--bootable] [--usr <SPEC|none>] [--no-strap] [--label K=V]... [--name <DISPLAY>] [--json]
  sysrootctl bootstrap <ORG> <NS> <SLUG> [--usr <SPEC|none>] [--mountpoint <PATH>] [--add-boot-entry] [--set-default] [--force] [--json]
  sysrootctl init-root <TARGET_DIR> [--root <SPEC>] [--fstype <TYPE>] [--subvol <NAME>] [--usr <SPEC|none>] [--hostname <NAME>] [--boot-entry <ID>] [--title <TITLE>] [--esp-path <PATH>] [--set-default] [--ro] [--force] [--verify-bootable] [--json]
  sysrootctl fork <ORG> <NS> <SLUG> <TARGET_SLUG> [--target-ns <NS>] [--snapshot <SNAP>] [--name <DISPLAY>] [--json]
  sysrootctl delete <ORG> <NS> <SLUG> [--json]
  sysrootctl attach <ORG> <NS> <SLUG> [--ro] [--mountpoint <PATH>] [--generation <N>] [--json]
  sysrootctl break-glass <disable|enable> [--json]
";

pub(super) const OCI_IMMUTABLE_BOOTSTRAP_MSG: &str =
    "immutable image-backed (oci) sysroots cannot be bootstrapped";

pub(super) fn format_cloud_ctl_open_error(err: abi::Error) -> String {
    if matches!(err.errno, Errno::EACCES | Errno::EPERM) {
        format!("permission denied on {CLOUD_CTL_DEVICE} (0600 root:root); re-run with sudo")
    } else {
        format!("cannot open {CLOUD_CTL_DEVICE}: {err}")
    }
}

pub(super) fn storage_class_label(backing: &str, raw_class: Option<&str>) -> &'static str {
    // Check backing first so stale `os-cowfs-zk` storage_class metadata can NEVER mislabel a
    // non-ZK `cloudfs` claim (or deferred `oci` claim) as ZK-encrypted.
    match backing {
        "cloudfs" => return "cloudfs-rwx-non-zk (non-ZK server-mediated RWX Filestore/NFS)",
        "oci" => {
            return match raw_class {
                Some("os-cowfs-ddi-public") => {
                    "oci / os-cowfs-ddi-public (official_public EROFS)"
                }
                Some("os-cowfs-ddi-zk") => "oci / os-cowfs-ddi-zk (ZK-encrypted DDI)",
                _ => "oci (dual-signed image-backed DDI)",
            };
        }
        _ => {}
    }
    if let Some(class) = raw_class {
        match class {
            "os-cowfs-zk" => return "os-cowfs-zk (ZK RWO/ROX)",
            "cloudfs-rwx-non-zk" => return "cloudfs-rwx-non-zk (non-ZK server-mediated RWX Filestore/NFS)",
            _ => {}
        }
    }
    match backing {
        "cowfs" => "os-cowfs-zk (ZK RWO/ROX)",
        _ => "unknown",
    }
}

pub(super) fn url_encode_param(raw: &str) -> String {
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

pub(super) fn validate_segment(segment: &str) -> Result<(), String> {
    if matches!(segment, "" | "." | "..")
        || segment.contains(['/', '\\'])
        || segment.chars().any(char::is_control)
    {
        return Err(format!("invalid cloud path segment {segment:?}"));
    }
    Ok(())
}

pub(super) fn cloud_path(segments: &[&str]) -> Result<String, String> {
    let mut path = String::from("/api/cloud");
    for segment in segments {
        validate_segment(segment)?;
        path.push('/');
        path.push_str(&url_encode_param(segment));
    }
    Ok(path)
}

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

fn cloud_attach(req: CloudAttachSysrootReq) -> Result<CloudAttachSysrootResp, String> {
    #[cfg(test)]
    if let Some(res) = tests::mock_cloud_attach(req.clone()) {
        return res;
    }
    with_cloud_ctl(|fd| {
        let raw = batch_call(Call::Ioctl {
            fd: fd.into(),
            request: CLOUD_ATTACH_IOCTL,
            arg: serde_json::to_value(req).map_err(|e| e.to_string())?,
        })
        .map_err(|e| e.to_string())?;
        serde_json::from_value::<CloudAttachSysrootResp>(raw).map_err(|e| e.to_string())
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
        .unwrap_or("cloud request failed");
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
    let res = match args[0].as_str() {
        "context" => cmd_context(as_json),
        "org" => cmd_org(&args[1..], as_json),
        "member" => cmd_member(&args[1..], as_json),
        "group" => cmd_group(&args[1..], as_json),
        "ns" | "namespace" => cmd_ns(&args[1..], as_json),
        "list" => cmd_list(&args[1..], as_json),
        "create" => cmd_create(&args[1..], as_json),
        "bootstrap" => cmd_bootstrap(&args[1..], as_json),
        "init-root" => cmd_init_root(&args[1..], as_json),
        "fork" => cmd_fork(&args[1..], as_json),
        "delete" => cmd_delete(&args[1..], as_json),
        "attach" => cmd_attach(&args[1..], as_json),
        "break-glass" => cmd_break_glass(&args[1..], as_json),
        other => {
            eprintln!("sysrootctl: unknown subcommand '{other}'\n{USAGE}");
            return 2;
        }
    };
    match res {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("sysrootctl: {msg}");
            1
        }
    }
}

fn print_json(v: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
    );
}

fn cmd_context(as_json: bool) -> Result<(), String> {
    let body = check_status(cloud_api("GET", &cloud_path(&["context"])?, None)?)?;
    if as_json {
        print_json(&body);
        return Ok(());
    }
    let signed = body["signed_in"].as_bool().unwrap_or(false);
    if !signed {
        println!("Cloud: signed out");
        return Ok(());
    }
    println!(
        "Cloud user: {} (uid={})  break_glass_disabled={}",
        body["username"].as_str().unwrap_or("?"),
        body["uid"].as_u64().unwrap_or(0),
        body["break_glass_disabled"].as_bool().unwrap_or(false)
    );
    if let Some(orgs) = body["orgs"].as_array() {
        println!("Organizations ({}):", orgs.len());
        for o in orgs {
            println!(
                "  {} ({})",
                o["slug"].as_str().unwrap_or("?"),
                o["display_name"].as_str().unwrap_or("")
            );
        }
    }
    if let Some(srs) = body["sysroots"].as_array() {
        println!("Sysroots ({}):", srs.len());
        for s in srs {
            let bootable = s["labels"]
                .get(LABEL_OS_BOOTABLE)
                .and_then(Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            println!(
                "  {}/{}/{}  backing={}  kind={}  id={}",
                s["org_slug"].as_str().unwrap_or("?"),
                s["namespace_slug"].as_str().unwrap_or("?"),
                s["slug"].as_str().unwrap_or("?"),
                s["backing"].as_str().unwrap_or("?"),
                if bootable { "bootable-os" } else { "data" },
                s["id"].as_str().unwrap_or("?"),
            );
        }
    }
    Ok(())
}

fn cmd_org(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let body = check_status(cloud_api("GET", &cloud_path(&["orgs"])?, None)?)?;
            if as_json {
                print_json(&body);
            } else if let Some(orgs) = body["orgs"].as_array() {
                for o in orgs {
                    println!(
                        "{}\t{}\t{}",
                        o["slug"].as_str().unwrap_or(""),
                        o["id"].as_str().unwrap_or(""),
                        o["display_name"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        Some("create") => {
            let slug = args.get(1).ok_or("usage: sysrootctl org create <SLUG> [--name <DISPLAY>]")?;
            let mut display_name = String::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--name" {
                    i += 1;
                    display_name = args.get(i).ok_or("missing value for --name")?.clone();
                } else {
                    return Err(format!("unexpected argument '{}'", args[i]));
                }
                i += 1;
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs"])?,
                Some(json!({ "slug": slug, "display_name": display_name })),
            )?)?;
            if as_json {
                print_json(&body);
            } else {
                println!(
                    "created org {} ({})",
                    body["org"]["slug"].as_str().unwrap_or(slug),
                    body["org"]["id"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        _ => Err("usage: sysrootctl org <list|create> ...".into()),
    }
}

fn cmd_member(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: sysrootctl member list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "members"])?,
                None,
            )?)?;
            if as_json {
                print_json(&body);
            } else if let Some(members) = body["members"].as_array() {
                for m in members {
                    println!(
                        "{}\tuid={}\trole={}",
                        m["username"].as_str().unwrap_or(""),
                        m["uid"].as_u64().unwrap_or(0),
                        m["role"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        Some("set") => {
            let (Some(org), Some(user), Some(role_raw)) = (args.get(1), args.get(2), args.get(3))
            else {
                return Err("usage: sysrootctl member set <ORG> <USER> <owner|admin|member|viewer>".into());
            };
            let role = OrgRole::parse(role_raw)
                .ok_or_else(|| format!("invalid role '{role_raw}' (expected owner|admin|member|viewer)"))?;
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "members"])?,
                Some(json!({ "username": user, "role": role })),
            )?)?;
            if as_json {
                print_json(&body);
            } else {
                println!("member {user} in org:{org} set to {}", role.as_str());
            }
            Ok(())
        }
        Some("remove") => {
            let (Some(org), Some(user)) = (args.get(1), args.get(2)) else {
                return Err("usage: sysrootctl member remove <ORG> <USER>".into());
            };
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "members", user])?,
                None,
            )?)?;
            if as_json {
                print_json(&body);
            } else {
                println!("removed {user} from org:{org}");
            }
            Ok(())
        }
        _ => Err("usage: sysrootctl member <list|set|remove> ...".into()),
    }
}

fn cmd_group(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: sysrootctl group list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "groups"])?,
                None,
            )?)?;
            if as_json {
                print_json(&body);
            } else if let Some(groups) = body["groups"].as_array() {
                for g in groups {
                    println!(
                        "{}\t{}\tmembers={}",
                        g["slug"].as_str().unwrap_or(""),
                        g["id"].as_str().unwrap_or(""),
                        g["member_uids"].as_array().map_or(0, Vec::len)
                    );
                }
            }
            Ok(())
        }
        Some("create") => {
            let (Some(org), Some(slug)) = (args.get(1), args.get(2)) else {
                return Err("usage: sysrootctl group create <ORG> <SLUG> [--name <DISPLAY>]".into());
            };
            let mut display_name = String::new();
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--name" {
                    i += 1;
                    display_name = args.get(i).ok_or("missing value for --name")?.clone();
                } else {
                    return Err(format!("unexpected argument '{}'", args[i]));
                }
                i += 1;
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "groups"])?,
                Some(json!({ "slug": slug, "display_name": display_name })),
            )?)?;
            if as_json {
                print_json(&body);
            } else {
                println!("created group {slug} in org:{org}");
            }
            Ok(())
        }
        Some("add-member") => {
            let (Some(org), Some(group), Some(user)) = (args.get(1), args.get(2), args.get(3))
            else {
                return Err("usage: sysrootctl group add-member <ORG> <GROUP> <USER>".into());
            };
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "groups", group, "members"])?,
                Some(json!({ "username": user })),
            )?)?;
            if as_json {
                print_json(&body);
            } else {
                println!("added {user} to group {org}/{group}");
            }
            Ok(())
        }
        Some("remove-member") => {
            let (Some(org), Some(group), Some(user)) = (args.get(1), args.get(2), args.get(3))
            else {
                return Err("usage: sysrootctl group remove-member <ORG> <GROUP> <USER>".into());
            };
            let body = check_status(cloud_api(
                "DELETE",
                &cloud_path(&["orgs", org, "groups", group, "members", user])?,
                None,
            )?)?;
            if as_json {
                print_json(&body);
            } else {
                println!("removed {user} from group {org}/{group}");
            }
            Ok(())
        }
        _ => Err("usage: sysrootctl group <list|create|add-member|remove-member> ...".into()),
    }
}

fn cmd_ns(args: &[String], as_json: bool) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            let org = args.get(1).ok_or("usage: sysrootctl ns list <ORG>")?;
            let body = check_status(cloud_api(
                "GET",
                &cloud_path(&["orgs", org, "namespaces"])?,
                None,
            )?)?;
            if as_json {
                print_json(&body);
            } else if let Some(nss) = body["namespaces"].as_array() {
                for n in nss {
                    println!(
                        "{}\t{}\t{}",
                        n["slug"].as_str().unwrap_or(""),
                        n["id"].as_str().unwrap_or(""),
                        n["display_name"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        Some("create") => {
            let (Some(org), Some(slug)) = (args.get(1), args.get(2)) else {
                return Err("usage: sysrootctl ns create <ORG> <SLUG> [--name <DISPLAY>]".into());
            };
            let mut display_name = String::new();
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--name" {
                    i += 1;
                    display_name = args.get(i).ok_or("missing value for --name")?.clone();
                } else {
                    return Err(format!("unexpected argument '{}'", args[i]));
                }
                i += 1;
            }
            let body = check_status(cloud_api(
                "POST",
                &cloud_path(&["orgs", org, "namespaces"])?,
                Some(json!({ "slug": slug, "display_name": display_name })),
            )?)?;
            if as_json {
                print_json(&body);
            } else {
                println!("created namespace {org}/{slug}");
            }
            Ok(())
        }
        _ => Err("usage: sysrootctl ns <list|create> ...".into()),
    }
}

fn cmd_list(args: &[String], as_json: bool) -> Result<(), String> {
    let body = if args.is_empty() {
        let ctx = check_status(cloud_api("GET", &cloud_path(&["context"])?, None)?)?;
        json!({ "sysroots": ctx["sysroots"] })
    } else if args.len() == 2 {
        check_status(cloud_api(
            "GET",
            &cloud_path(&["orgs", &args[0], "namespaces", &args[1], "sysroots"])?,
            None,
        )?)?
    } else {
        return Err("usage: sysrootctl list [<ORG> <NS>] [--json]".into());
    };
    if as_json {
        print_json(&body);
    } else if let Some(srs) = body["sysroots"].as_array() {
        for s in srs {
            let bootable = s["labels"]
                .get(LABEL_OS_BOOTABLE)
                .and_then(Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            let backing = s["backing"].as_str().unwrap_or("");
            let storage_class = storage_class_label(backing, s["storage_class"].as_str());
            let claim_gen = s["claim_generation"].as_u64().unwrap_or(0);
            println!(
                "{}/{}/{}\t{}\t{}\tgen={}\t{}\t{}",
                s["org_slug"].as_str().unwrap_or(""),
                s["namespace_slug"].as_str().unwrap_or(""),
                s["slug"].as_str().unwrap_or(""),
                backing,
                storage_class,
                claim_gen,
                if bootable { "bootable-os" } else { "data" },
                s["id"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

fn cmd_create(args: &[String], as_json: bool) -> Result<(), String> {
    let (Some(org), Some(ns), Some(slug)) = (args.first(), args.get(1), args.get(2)) else {
        return Err("usage: sysrootctl create <ORG> <NS> <SLUG> --backing <cowfs|cloudfs|oci> [--catalog-id <ID>] [--image <REF>] [--bootable] [--usr <SPEC|none>] [--no-strap] [--label K=V]...".into());
    };
    let mut backing: Option<SysrootBacking> = None;
    let mut catalog_id: Option<String> = None;
    let mut image_ref: Option<String> = None;
    let mut display_name = String::new();
    let mut labels = BTreeMap::new();
    let mut bootable = false;
    let mut usr_spec: Option<String> = Some(abi::boot::OS_USR_IMAGE_CURRENT.into());
    let mut no_strap = false;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--backing" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --backing")?;
                backing = Some(
                    SysrootBacking::parse(raw)
                        .ok_or_else(|| format!("invalid backing '{raw}' (expected cowfs|cloudfs|oci)"))?,
                );
            }
            "--catalog-id" => {
                i += 1;
                catalog_id = Some(args.get(i).ok_or("missing value for --catalog-id")?.clone());
            }
            "--image" | "--image-ref" => {
                i += 1;
                image_ref = Some(args.get(i).ok_or("missing value for --image-ref")?.clone());
            }
            "--name" => {
                i += 1;
                display_name = args.get(i).ok_or("missing value for --name")?.clone();
            }
            "--bootable" => {
                bootable = true;
            }
            "--no-strap" => {
                no_strap = true;
            }
            "--usr" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --usr")?;
                if raw.eq_ignore_ascii_case("none") {
                    usr_spec = None;
                } else {
                    crate::sysroot_bootstrap::validate_usr_spec(raw)?;
                    usr_spec = Some(raw.clone());
                }
            }
            "--label" => {
                i += 1;
                let pair = args.get(i).ok_or("missing value for --label")?;
                let (k, v) = pair
                    .split_once('=')
                    .ok_or("label must be formatted as KEY=VALUE")?;
                if k == LABEL_OS_BOOTABLE {
                    return Err(
                        "the os.bootable label is managed by --bootable and bootstrap".into(),
                    );
                }
                labels.insert(k.to_owned(), v.to_owned());
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }
    let backing = backing.ok_or("missing required --backing <cowfs|cloudfs|oci>")?;
    if backing == SysrootBacking::Oci && catalog_id.is_none() && image_ref.is_none() {
        return Err(
            "--backing oci requires --catalog-id <ID> or --image-ref <REF> referencing a verified dual-signed catalog DDI"
                .into(),
        );
    }
    if backing != SysrootBacking::Oci && catalog_id.is_some() {
        return Err("--catalog-id is only valid with --backing oci".into());
    }
    validate_segment(slug)?;
    if bootable && backing != SysrootBacking::Oci {
        labels.insert(
            LABEL_OS_USR.into(),
            usr_spec.as_deref().unwrap_or("none").into(),
        );
    }
    let initial_bootable = bootable && backing == SysrootBacking::Oci;
    let mut payload = json!({
        "slug": slug,
        "display_name": display_name,
        "backing": backing,
        "labels": labels,
        "bootable": initial_bootable,
    });
    if let Some(cid) = catalog_id {
        payload["catalog_id"] = json!(cid);
    }
    if let Some(img) = image_ref {
        payload["image_ref"] = json!(img);
    }
    let mut body = check_status(cloud_api(
        "POST",
        &cloud_path(&["orgs", org, "namespaces", ns, "sysroots"])?,
        Some(payload),
    )?)?;
    let sr = response_record(&body)?;
    if sr.org_slug != *org
        || sr.namespace_slug != *ns
        || sr.slug != *slug
        || sr.backing != backing
        || (backing != SysrootBacking::Oci && sr.is_bootable())
    {
        return Err("cloud returned an unexpected newly created sysroot".into());
    }
    let claim_generation = body["sysroot"]["claim_generation"].as_u64().unwrap_or(0);
    let strapped = bootable && !no_strap && backing != SysrootBacking::Oci;
    if strapped {
        let opts = crate::sysroot_bootstrap::BootstrapOptions {
            usr_spec,
            ..Default::default()
        };
        let (updated, mountpoint, _) = bootstrap_record(&sr, claim_generation, None, opts)?;
        body["sysroot"] = updated;
        body["bootstrapped"] = json!(true);
        body["mountpoint"] = json!(mountpoint);
    }
    if as_json {
        print_json(&body);
    } else {
        let sc = storage_class_label(
            backing.as_str(),
            body["sysroot"]["storage_class"].as_str(),
        );
        println!(
            "created sysroot {org}/{ns}/{slug} ({}, {}, gen={}{}) id={}",
            backing.as_str(),
            sc,
            body["sysroot"]["claim_generation"]
                .as_u64()
                .unwrap_or(claim_generation),
            if strapped {
                ", bootable+strapped"
            } else if bootable {
                ", bootstrap deferred"
            } else {
                ""
            },
            body["sysroot"]["id"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

fn response_record(body: &Value) -> Result<SysrootRecord, String> {
    let record: SysrootRecord = serde_json::from_value(body["sysroot"].clone())
        .map_err(|e| format!("invalid sysroot response: {e}"))?;
    if record.id.is_empty() {
        return Err("missing sysroot id in response".into());
    }
    Ok(record)
}

fn bootstrap_record(
    sr: &SysrootRecord,
    claim_generation: u64,
    mountpoint: Option<String>,
    mut opts: crate::sysroot_bootstrap::BootstrapOptions,
) -> Result<(Value, String, Vec<String>), String> {
    let path = cloud_path(&[
        "orgs",
        &sr.org_slug,
        "namespaces",
        &sr.namespace_slug,
        "sysroots",
        &sr.slug,
    ])?;
    if sr.backing == SysrootBacking::Oci {
        return Err(OCI_IMMUTABLE_BOOTSTRAP_MSG.into());
    }
    if sr.backing == SysrootBacking::Cloudfs && claim_generation == 0 {
        return Err(format!(
            "cloudfs claim '{}/{}/{}' did not report a positive claim_generation",
            sr.org_slug, sr.namespace_slug, sr.slug
        ));
    }
    opts.root_spec = Some(format!(
        "{}:sr:{}:{}:{}",
        sr.backing.as_str(),
        sr.org_slug,
        sr.namespace_slug,
        sr.slug
    ));
    opts.hostname = sr.slug.clone();
    let attached = cloud_attach(CloudAttachSysrootReq {
        sysroot_id: sr.id.clone(),
        org_slug: sr.org_slug.clone(),
        namespace_slug: sr.namespace_slug.clone(),
        slug: sr.slug.clone(),
        backing: sr.backing,
        tenant: sr.tenant.clone(),
        volume_id: sr.volume_id.clone(),
        read_only: false,
        mountpoint: mountpoint.clone(),
        claim_generation,
    })?;
    let dir = Path::new(&attached.mountpoint);
    if attached.sysroot_id != sr.id
        || attached.backing != sr.backing
        || attached.read_only
        || mountpoint
            .as_deref()
            .is_some_and(|requested| Path::new(requested) != dir)
        || !dir.is_absolute()
        || dir.parent().is_none()
        || dir.components().any(|c| c == Component::ParentDir)
    {
        return Err("cloud attach returned an invalid writable sysroot mount".into());
    }
    opts.target_dir = dir.into();
    let steps = crate::sysroot_bootstrap::bootstrap_bootable_sysroot(&opts)?;
    let usr = opts.usr_spec.as_deref().unwrap_or("none");
    let updated = check_status(cloud_api(
        "PATCH",
        &path,
        Some(json!({
            "labels": { (LABEL_OS_BOOTABLE): "true", (LABEL_OS_USR): usr }
        })),
    )?)?;
    let record = response_record(&updated)?;
    if record.id != sr.id
        || record.slug != sr.slug
        || record.org_slug != sr.org_slug
        || record.namespace_slug != sr.namespace_slug
        || record.backing != sr.backing
        || !record.is_bootable()
        || record.labels.get(LABEL_OS_USR).map(String::as_str) != Some(usr)
    {
        return Err("cloud did not confirm the verified sysroot's boot labels".into());
    }
    Ok((updated["sysroot"].clone(), attached.mountpoint, steps))
}

fn cmd_bootstrap(args: &[String], as_json: bool) -> Result<(), String> {
    let (Some(org), Some(ns), Some(slug)) = (args.first(), args.get(1), args.get(2)) else {
        return Err("usage: sysrootctl bootstrap <ORG> <NS> <SLUG> [--usr <SPEC|none>] [--mountpoint <PATH>] [--add-boot-entry] [--set-default] [--force]".into());
    };
    validate_segment(slug)?;
    let mut usr_spec: Option<String> = Some(abi::boot::OS_USR_IMAGE_CURRENT.into());
    let mut mountpoint: Option<String> = None;
    let mut add_boot_entry = false;
    let mut set_default = false;
    let mut force = false;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--usr" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --usr")?;
                if raw.eq_ignore_ascii_case("none") {
                    usr_spec = None;
                } else {
                    crate::sysroot_bootstrap::validate_usr_spec(raw)?;
                    usr_spec = Some(raw.clone());
                }
            }
            "--mountpoint" => {
                i += 1;
                mountpoint = Some(args.get(i).ok_or("missing value for --mountpoint")?.clone());
            }
            "--add-boot-entry" => add_boot_entry = true,
            "--set-default" => {
                add_boot_entry = true;
                set_default = true;
            }
            "--force" => force = true,
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let list = check_status(cloud_api(
        "GET",
        &cloud_path(&["orgs", org, "namespaces", ns, "sysroots"])?,
        None,
    )?)?;
    let raw_items = list["sysroots"]
        .as_array()
        .ok_or_else(|| "invalid sysroots list response".to_owned())?;
    let raw_match = raw_items
        .iter()
        .find(|v| {
            v["org_slug"].as_str() == Some(org.as_str())
                && v["namespace_slug"].as_str() == Some(ns.as_str())
                && v["slug"].as_str() == Some(slug.as_str())
        })
        .ok_or_else(|| format!("sysroot '{org}/{ns}/{slug}' not found"))?;
    let claim_generation = raw_match["claim_generation"].as_u64().unwrap_or(0);
    let sr: SysrootRecord = serde_json::from_value(raw_match.clone()).map_err(|e| e.to_string())?;

    let boot_entry_id = if add_boot_entry {
        Some(format!("os-cloud-{org}-{ns}-{slug}.conf"))
    } else {
        None
    };
    let strap_opts = crate::sysroot_bootstrap::BootstrapOptions {
        usr_spec,
        boot_entry: boot_entry_id.clone(),
        title: Some(format!("OS Cloud ({org}/{ns}/{slug})")),
        set_default,
        force,
        ..crate::sysroot_bootstrap::BootstrapOptions::default()
    };
    let (updated, mountpoint, steps) =
        bootstrap_record(&sr, claim_generation, mountpoint, strap_opts)?;

    if as_json {
        print_json(&json!({
            "sysroot": updated,
            "mountpoint": mountpoint,
            "boot_entry": boot_entry_id,
            "steps": steps,
        }));
    } else {
        println!(
            "bootstrapped {org}/{ns}/{slug} at {} (bootable-os)",
            mountpoint
        );
        for line in steps {
            println!("  {line}");
        }
    }
    Ok(())
}

fn cmd_init_root(args: &[String], as_json: bool) -> Result<(), String> {
    let steps = crate::sysroot_bootstrap::run_init_root(args)?;
    if as_json {
        print_json(&json!({ "steps": steps }));
    } else {
        for line in steps {
            println!("{line}");
        }
    }
    Ok(())
}

fn cmd_fork(args: &[String], as_json: bool) -> Result<(), String> {
    let (Some(org), Some(ns), Some(slug), Some(target_slug)) =
        (args.first(), args.get(1), args.get(2), args.get(3))
    else {
        return Err("usage: sysrootctl fork <ORG> <NS> <SLUG> <TARGET_SLUG> [--target-ns <NS>] [--snapshot <SNAP>] [--name <DISPLAY>]".into());
    };
    let mut target_ns: Option<String> = None;
    let mut source_snapshot: Option<String> = None;
    let mut display_name = String::new();
    let mut i = 4;
    while i < args.len() {
        match args[i].as_str() {
            "--target-ns" => {
                i += 1;
                target_ns = Some(args.get(i).ok_or("missing value for --target-ns")?.clone());
            }
            "--snapshot" => {
                i += 1;
                let snap = args.get(i).ok_or("missing value for --snapshot")?.trim();
                if snap.is_empty() {
                    return Err("--snapshot must not be empty".into());
                }
                source_snapshot = Some(snap.to_owned());
            }
            "--name" => {
                i += 1;
                display_name = args.get(i).ok_or("missing value for --name")?.clone();
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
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
        print_json(&body);
    } else {
        println!(
            "forked {org}/{ns}/{slug} -> {}",
            body["sysroot"]["id"].as_str().unwrap_or(target_slug)
        );
    }
    Ok(())
}

fn cmd_delete(args: &[String], as_json: bool) -> Result<(), String> {
    let (Some(org), Some(ns), Some(slug)) = (args.first(), args.get(1), args.get(2)) else {
        return Err("usage: sysrootctl delete <ORG> <NS> <SLUG>".into());
    };
    let body = check_status(cloud_api(
        "DELETE",
        &cloud_path(&["orgs", org, "namespaces", ns, "sysroots", slug])?,
        None,
    )?)?;
    if as_json {
        print_json(&body);
    } else {
        println!("deleted {}", body["deleted"].as_str().unwrap_or(slug));
    }
    Ok(())
}

fn cmd_attach(args: &[String], as_json: bool) -> Result<(), String> {
    let (Some(org), Some(ns), Some(slug)) = (args.first(), args.get(1), args.get(2)) else {
        return Err("usage: sysrootctl attach <ORG> <NS> <SLUG> [--ro] [--mountpoint <PATH>] [--generation <N>]".into());
    };
    let mut read_only = false;
    let mut mountpoint: Option<String> = None;
    let mut generation_override: Option<u64> = None;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--ro" => read_only = true,
            "--mountpoint" => {
                i += 1;
                mountpoint = Some(args.get(i).ok_or("missing value for --mountpoint")?.clone());
            }
            "--generation" => {
                i += 1;
                let raw = args.get(i).ok_or("missing value for --generation")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --generation '{raw}' (expected positive integer)"))?;
                if parsed == 0 {
                    return Err("--generation must be >= 1".into());
                }
                generation_override = Some(parsed);
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }
    let list = check_status(cloud_api(
        "GET",
        &cloud_path(&["orgs", org, "namespaces", ns, "sysroots"])?,
        None,
    )?)?;
    let raw_items = list["sysroots"]
        .as_array()
        .ok_or_else(|| "invalid sysroots list response".to_owned())?;
    let raw_match = raw_items
        .iter()
        .find(|v| {
            v["org_slug"].as_str() == Some(org.as_str())
                && v["namespace_slug"].as_str() == Some(ns.as_str())
                && v["slug"].as_str() == Some(slug.as_str())
        })
        .ok_or_else(|| format!("sysroot '{org}/{ns}/{slug}' not found"))?;
    let server_generation = raw_match["claim_generation"].as_u64().unwrap_or(0);
    let storage_class = raw_match["storage_class"].as_str().map(str::to_owned);
    let sr: SysrootRecord = serde_json::from_value(raw_match.clone()).map_err(|e| e.to_string())?;
    let claim_generation = generation_override.unwrap_or(server_generation);
    if sr.backing == SysrootBacking::Cloudfs && claim_generation == 0 {
        return Err(format!(
            "cloudfs claim '{org}/{ns}/{slug}' did not report a positive claim_generation"
        ));
    }
    let resp = cloud_attach(CloudAttachSysrootReq {
        sysroot_id: sr.id,
        org_slug: sr.org_slug,
        namespace_slug: sr.namespace_slug,
        slug: sr.slug,
        backing: sr.backing,
        tenant: sr.tenant,
        volume_id: sr.volume_id,
        read_only,
        mountpoint,
        claim_generation,
    })?;
    if as_json {
        print_json(&serde_json::to_value(&resp).map_err(|e| e.to_string())?);
    } else {
        let sc = storage_class_label(resp.backing.as_str(), storage_class.as_deref());
        println!(
            "attached {} at {} ({}, {}, gen={}{})",
            resp.sysroot_id,
            resp.mountpoint,
            resp.backing.as_str(),
            sc,
            claim_generation,
            if resp.read_only { ", ro" } else { "" }
        );
    }
    Ok(())
}

fn cmd_break_glass(args: &[String], as_json: bool) -> Result<(), String> {
    let disabled = match args.first().map(String::as_str) {
        Some("disable") => true,
        Some("enable") => false,
        _ => return Err("usage: sysrootctl break-glass <disable|enable>".into()),
    };
    let body = check_status(cloud_api(
        "POST",
        &cloud_path(&["admin", "break-glass"])?,
        Some(json!({ "disabled": disabled })),
    )?)?;
    if as_json {
        print_json(&body);
    } else {
        println!(
            "break-glass root cloud sign-in: {}",
            if disabled { "disabled" } else { "enabled" }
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
    struct RecordedApi {
        method: String,
        path: String,
        body: Option<Value>,
    }

    struct MockTransport {
        apis: Vec<RecordedApi>,
        attaches: Vec<CloudAttachSysrootReq>,
        api_responses: VecDeque<Result<CloudApiIoctlResp, String>>,
        attach_responses: VecDeque<Result<CloudAttachSysrootResp, String>>,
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
            mock.apis.push(RecordedApi {
                method: method.to_owned(),
                path: path.to_owned(),
                body,
            });
            Some(mock.api_responses.pop_front().unwrap_or_else(|| {
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({}),
                })
            }))
        })
    }

    pub(super) fn mock_cloud_attach(
        req: CloudAttachSysrootReq,
    ) -> Option<Result<CloudAttachSysrootResp, String>> {
        MOCK.with(|cell| {
            let mut slot = cell.borrow_mut();
            let mock = slot.as_mut()?;
            mock.attaches.push(req);
            Some(mock.attach_responses.pop_front().unwrap_or_else(|| {
                Err("unexpected cloud_attach call".into())
            }))
        })
    }

    fn with_mock<F: FnOnce()>(
        api_responses: Vec<Result<CloudApiIoctlResp, String>>,
        attach_responses: Vec<Result<CloudAttachSysrootResp, String>>,
        f: F,
    ) -> (Vec<RecordedApi>, Vec<CloudAttachSysrootReq>) {
        MOCK.with(|cell| {
            *cell.borrow_mut() = Some(MockTransport {
                apis: Vec::new(),
                attaches: Vec::new(),
                api_responses: api_responses.into(),
                attach_responses: attach_responses.into(),
            });
        });
        f();
        let m = MOCK.with(|cell| cell.borrow_mut().take().unwrap());
        (m.apis, m.attaches)
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn strip_json_flag_and_check_status_helpers() {
        let (as_json, rest) = strip_json_flag(&s(&["--json", "org", "list"]));
        assert!(as_json);
        assert_eq!(rest, s(&["org", "list"]));

        assert!(
            check_status(CloudApiIoctlResp {
                status: 204,
                body: json!(null)
            })
            .is_ok()
        );
        assert_eq!(
            check_status(CloudApiIoctlResp {
                status: 404,
                body: json!({"error": "sysroot not found"})
            })
            .unwrap_err(),
            "HTTP 404: sysroot not found"
        );
        assert_eq!(
            check_status(CloudApiIoctlResp {
                status: 502,
                body: json!({})
            })
            .unwrap_err(),
            "HTTP 502: cloud request failed"
        );
    }

    #[test]
    fn sysrootctl_create_fork_attach_member_and_break_glass_encoding() {
        let sr_record = json!({
            "id": "sr-1",
            "org_id": "org-1",
            "org_slug": "acme",
            "namespace_id": "ns-1",
            "namespace_slug": "prod",
            "slug": "web",
            "display_name": "Web",
            "backing": "cowfs",
            "tenant": "t-acme",
            "volume_id": "vol-web-1",
            "image_ref": null,
            "do_name": null,
            "labels": {},
            "created_by": 1000,
            "created_at": 100
        });
        let mut cloudfs_record = sr_record.clone();
        cloudfs_record["backing"] = json!("cloudfs");
        cloudfs_record["storage_class"] = json!("cloudfs-rwx-non-zk");
        cloudfs_record["claim_generation"] = json!(3);
        let (apis, attaches) = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({"sysroot": sr_record}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({"sysroot": {"id": "sr-2"}}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"sysroots": [cloudfs_record]}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"ok": true}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"disabled": true}),
                }),
            ],
            vec![Ok(CloudAttachSysrootResp {
                sysroot_id: "sr-1".into(),
                mountpoint: "/mnt/sysroots/web-ro".into(),
                backing: SysrootBacking::Cloudfs,
                read_only: true,
            })],
            || {
                // Phase 2 (#133): `oci` backing rejected cleanly before issuing HTTP call.
                assert_eq!(
                    run(&s(&["create", "acme", "prod", "web", "--backing", "oci"])),
                    1
                );
                assert_eq!(
                    run(&s(&[
                        "create",
                        "acme",
                        "prod",
                        "web",
                        "--backing",
                        "cowfs",
                        "--label",
                        "env=prod",
                        "--label",
                        "tier=frontend",
                        "--name",
                        "Web Root",
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&[
                        "fork",
                        "acme",
                        "prod",
                        "web",
                        "web-canary",
                        "--target-ns",
                        "staging",
                        "--snapshot",
                        "snap-2026",
                        "--name",
                        "Canary",
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&[
                        "attach",
                        "acme",
                        "prod",
                        "web",
                        "--ro",
                        "--mountpoint",
                        "/mnt/sysroots/web-ro",
                        "--json",
                    ])),
                    0
                );
                assert_eq!(run(&s(&["member", "set", "acme", "alice", "admin"])), 0);
                assert_eq!(run(&s(&["break-glass", "disable"])), 0);
            },
        );

        assert_eq!(apis.len(), 5);
        assert_eq!(apis[0].method, "POST");
        assert_eq!(apis[0].path, "/api/cloud/orgs/acme/namespaces/prod/sysroots");
        assert_eq!(
            apis[0].body,
            Some(json!({
                "slug": "web",
                "display_name": "Web Root",
                "backing": "cowfs",
                "bootable": false,
                "labels": {"env": "prod", "tier": "frontend"},
            }))
        );

        assert_eq!(apis[1].method, "POST");
        assert_eq!(
            apis[1].path,
            "/api/cloud/orgs/acme/namespaces/prod/sysroots/web/fork"
        );
        assert_eq!(
            apis[1].body,
            Some(json!({
                "target_slug": "web-canary",
                "display_name": "Canary",
                "target_namespace": "staging",
                "source_snapshot": "snap-2026",
            }))
        );

        assert_eq!(attaches.len(), 1);
        assert_eq!(attaches[0].sysroot_id, "sr-1");
        assert_eq!(attaches[0].claim_generation, 3);
        assert!(attaches[0].read_only);
        assert!(
            format_cloud_ctl_open_error(abi::Error::from(Errno::EACCES))
                .contains("re-run with sudo")
        );
        assert_eq!(
            attaches[0].mountpoint.as_deref(),
            Some("/mnt/sysroots/web-ro")
        );

        assert_eq!(apis[3].path, "/api/cloud/orgs/acme/members");
        assert_eq!(
            apis[3].body,
            Some(json!({"username": "alice", "role": "admin"}))
        );

        assert_eq!(apis[4].path, "/api/cloud/admin/break-glass");
        assert_eq!(apis[4].body, Some(json!({"disabled": true})));
    }

    #[test]
    fn member_routes_validate_and_encode_each_segment() {
        let (apis, _) = with_mock(vec![], vec![], || {
            for bad in ["", ".", "..", "a/b", "a\\b", "a\rb"] {
                assert!(cmd_group(&s(&["remove-member", "org", bad, "user"]), true).is_err());
            }
            cmd_group(&s(&["remove-member", "org?", "g#1", "a%2Fb é"]), true).unwrap();
        });
        assert_eq!(apis.len(), 1);
        assert_eq!(
            apis[0].path,
            "/api/cloud/orgs/org%3F/groups/g%231/members/a%252Fb%20%C3%A9"
        );
    }

    #[test]
    fn create_bootable_requires_the_created_record_attachment_and_verified_files() {
        let tmp = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("sysrootctl-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir(&tmp).unwrap();
        let sr = json!({"id":"1","slug":"dev","org_id":"o","org_slug":"org",
            "namespace_id":"n","namespace_slug":"ns","display_name":"Dev","backing":"cowfs",
            "created_at":1,"created_by":1});
        let response = |body| Ok(CloudApiIoctlResp { status: 200, body });
        let args = s(&["org", "ns", "dev", "--backing", "cowfs", "--bootable"]);
        let attached = CloudAttachSysrootResp {
            sysroot_id: "1".into(),
            backing: SysrootBacking::Cowfs,
            read_only: false,
            mountpoint: tmp.to_str().unwrap().into(),
        };
        for body in [json!({}), json!({"sysroot":{"id":"1"}})] {
            let (apis, attaches) = with_mock(vec![response(body)], vec![], || {
                assert!(cmd_create(&args, true).is_err());
            });
            assert_eq!(apis.len(), 1);
            assert_eq!(apis[0].body.as_ref().unwrap()["bootable"], false);
            assert!(attaches.is_empty());
        }
        let created = json!({"sysroot":sr});
        let (apis, _) = with_mock(
            vec![response(created.clone())],
            vec![Err("attach failed".into())],
            || {
                assert!(cmd_create(&args, true).is_err());
            },
        );
        assert_eq!(apis.len(), 1);
        // A retained fstab without a /usr declaration cannot qualify a data volume.
        std::fs::create_dir(tmp.join("etc")).unwrap();
        std::fs::write(tmp.join("etc/fstab"), "tmpfs /tmp tmpfs defaults 0 0\n").unwrap();
        let (apis, _) = with_mock(
            vec![response(created.clone())],
            vec![Ok(attached.clone())],
            || {
                assert!(cmd_create(&args, true).is_err());
            },
        );
        assert_eq!(apis.len(), 1);
        std::fs::remove_file(tmp.join("etc/fstab")).unwrap();
        for reply in [
            Err("PATCH failed".into()),
            response(json!({})),
            response(created.clone()),
        ] {
            let (apis, _) = with_mock(
                vec![response(created.clone()), reply],
                vec![Ok(attached.clone())],
                || assert!(cmd_create(&args, true).is_err()),
            );
            assert_eq!(apis.len(), 2);
            assert_eq!(apis[1].method, "PATCH");
        }
        let mut confirmed = sr;
        confirmed["labels"] = json!({"os.bootable":"true","os.usr":"current"});
        let (apis, attaches) = with_mock(
            vec![response(created), response(json!({"sysroot":confirmed}))],
            vec![Ok(attached)],
            || assert!(cmd_create(&args, true).is_ok()),
        );
        assert_eq!(attaches.len(), 1);
        assert_eq!(apis.len(), 2);
        assert_eq!(apis[0].body.as_ref().unwrap()["bootable"], false);
        assert_eq!(apis[1].method, "PATCH");
        assert_eq!(
            apis[1].body.as_ref().unwrap()["labels"]["os.bootable"],
            "true"
        );
        std::fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn sysrootctl_help_and_argument_validation_errors_make_no_rpc() {
        let (apis, attaches) = with_mock(vec![], vec![], || {
            assert_eq!(run(&[]), 0);
            assert_eq!(run(&s(&["--help"])), 0);
            assert_eq!(run(&s(&["unknown-cmd"])), 2);
            // Missing `--backing`, invalid `--backing`, malformed `--label`
            assert_eq!(run(&s(&["create", "acme", "prod", "s1"])), 1);
            assert_eq!(
                run(&s(&["create", "acme", "prod", "s1", "--backing", "ext9"])),
                1
            );
            assert_eq!(
                run(&s(&[
                    "create",
                    "acme",
                    "prod",
                    "s1",
                    "--backing",
                    "cowfs",
                    "--label",
                    "no-equals",
                ])),
                1
            );
            // Invalid org role and invalid break-glass verb
            assert_eq!(run(&s(&["member", "set", "acme", "alice", "superuser"])), 1);
            assert_eq!(run(&s(&["break-glass", "toggle"])), 1);
            // `list` with 1 arg is invalid (requires 0 or 2 args)
            assert_eq!(run(&s(&["list", "acme"])), 1);
        });
        assert!(apis.is_empty());
        assert!(attaches.is_empty());
    }

    #[test]
    fn sysrootctl_create_bootable_and_bootstrap_patches_labels_and_straps_root() {
        let tmp = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("os-sysrootctl-strap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let sr_record = json!({
            "id": "sr-cloud-1",
            "org_id": "org-1",
            "org_slug": "acme",
            "namespace_id": "ns-1",
            "namespace_slug": "prod",
            "slug": "dev",
            "display_name": "Dev OS",
            "backing": "cloudfs",
            "claim_generation": 1,
            "tenant": "t-acme",
            "volume_id": "sr-cloud-1",
            "image_ref": null,
            "do_name": "sr-cloud-1",
            "labels": {},
            "created_by": 1000,
            "created_at": 100
        });
        let mut patched = sr_record.clone();
        patched["labels"] = json!({"os.bootable":"true", "os.usr":"current"});
        let (apis, attaches) = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({"sysroot": sr_record}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"sysroots": [sr_record]}),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({"sysroot": patched}),
                }),
            ],
            vec![Ok(CloudAttachSysrootResp {
                sysroot_id: "sr-cloud-1".into(),
                mountpoint: tmp.to_string_lossy().into_owned(),
                backing: SysrootBacking::Cloudfs,
                read_only: false,
            })],
            || {
                assert_eq!(
                    run(&s(&[
                        "create",
                        "acme",
                        "prod",
                        "dev",
                        "--backing",
                        "cloudfs",
                        "--bootable",
                        "--no-strap",
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&["bootstrap", "acme", "prod", "dev"])),
                    0
                );
            },
        );
        assert_eq!(apis.len(), 3);
        assert_eq!(apis[0].method, "POST");
        assert_eq!(apis[0].body.as_ref().unwrap()["bootable"], json!(false));
        assert_eq!(apis[2].method, "PATCH");
        assert_eq!(
            apis[2].path,
            "/api/cloud/orgs/acme/namespaces/prod/sysroots/dev"
        );
        assert_eq!(
            apis[2].body,
            Some(json!({"labels": {"os.bootable": "true", "os.usr": "current"}}))
        );
        assert_eq!(attaches.len(), 1);
        assert!(!attaches[0].read_only);
        let fstab = std::fs::read_to_string(tmp.join("etc/fstab")).unwrap();
        let parsed = abi::boot::parse_fstab(&fstab);
        assert!(parsed.iter().any(|e| e.spec == "sr:acme:prod:dev" && e.file == "/" && e.vfstype == "cloudfs"));
        assert!(parsed.iter().any(|e| e.file == "/usr" && e.vfstype == "image" && e.options.contains("os.usr=current")));
        assert!(parsed.iter().any(|e| e.file == "/boot" && e.spec.contains(abi::boot::ESP_VOLUME_ID)));
        assert!(tmp.join("etc/os-release").exists());
        let _ = std::fs::remove_dir_all(&tmp);
        // Low #12: backing takes precedence over stale storage_class metadata.
        assert!(storage_class_label("cloudfs", Some("os-cowfs-zk")).starts_with("cloudfs-rwx-non-zk"));
        assert!(storage_class_label("oci", Some("os-cowfs-zk")).starts_with("oci"));
        assert!(
            storage_class_label("oci", Some("os-cowfs-ddi-public"))
                .contains("os-cowfs-ddi-public")
        );
        assert!(
            storage_class_label("oci", Some("os-cowfs-ddi-zk")).contains("os-cowfs-ddi-zk")
        );
        assert!(storage_class_label("cowfs", Some("os-cowfs-zk")).starts_with("os-cowfs-zk"));
    }

    #[test]
    fn phase3_oci_create_and_attach_unlocked() {
        assert_ne!(
            run(&s(&["create", "acme", "prod", "img", "--backing", "oci"])),
            0
        );
        let sr_json = json!({
            "id": "sr-oci-1",
            "org_id": "org:acme",
            "org_slug": "acme",
            "namespace_id": "ns-1",
            "namespace_slug": "prod",
            "slug": "img",
            "display_name": "Base Image",
            "backing": "oci",
            "storage_class": "os-cowfs-ddi-zk",
            "tenant": "org-acme",
            "volume_id": "vol-ddi-1",
            "image_ref": "ddi:acme:base:1.0.0",
            "catalog_id": "ddi:acme:base:1.0.0",
            "labels": {},
            "claim_generation": 1,
            "created_by": 1000,
            "created_at": 1700000000,
            "updated_at": 1700000000,
        });
        let (apis, attaches) = with_mock(
            vec![
                Ok(CloudApiIoctlResp {
                    status: 201,
                    body: json!({ "sysroot": sr_json }),
                }),
                Ok(CloudApiIoctlResp {
                    status: 200,
                    body: json!({ "sysroots": [sr_json] }),
                }),
            ],
            vec![Ok(CloudAttachSysrootResp {
                sysroot_id: "sr-oci-1".into(),
                backing: SysrootBacking::Oci,
                mountpoint: "/mnt/sysroots/acme/prod/img".into(),
                read_only: true,
            })],
            || {
                assert_eq!(
                    run(&s(&[
                        "create",
                        "acme",
                        "prod",
                        "img",
                        "--backing",
                        "oci",
                        "--catalog-id",
                        "ddi:acme:base:1.0.0",
                    ])),
                    0
                );
                assert_eq!(
                    run(&s(&["attach", "acme", "prod", "img", "--ro"])),
                    0
                );
            },
        );
        assert_eq!(
            apis[0].body.as_ref().unwrap()["catalog_id"],
            json!("ddi:acme:base:1.0.0")
        );
        assert_eq!(attaches.len(), 1);
        assert_eq!(attaches[0].backing, SysrootBacking::Oci);
    }
}
