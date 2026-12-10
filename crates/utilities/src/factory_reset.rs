#![forbid(unsafe_code)]
//! `systemd-factory-reset` CLI applet (Phase 5 #136).
//!
//! Invokes `/dev/boot-ctl` `BOOT_IOC_FACTORY_RESET` (`0x5457_0606`) to cryptographically shred
//! local (and optionally Cloud) `/var` while strictly preserving out-of-`/var` `SecurityStateRecord`
//! (`min_release_seq`, key/delegation revocations) and monotonic `next_attempt_id`.

use crate::bless_boot::{BootCtlBackend, JsonMode, OsBootCtlBackend, format_boot_ctl_err};
use crate::service;
use abi::boot_ctl::{
    BootFactoryResetReq, BootFactoryResetResp, BootFactoryResetScope, CloudVarTarget,
    FACTORY_RESET_CONFIRM,
};
use std::io;

pub const USAGE: &str = "\
Usage: systemd-factory-reset --confirm FACTORY-RESET [OPTIONS]

Cryptographically shred resettable /var (local LUKS2/CowFS and optional Cloud /var wraps
and snapshots) while preserving out-of-/var min_release_seq, revocations, and boot identity.

Options:
  --confirm FACTORY-RESET  required explicit confirmation token (exact match)
  --scope local|all        reset scope: local (default) or all (local + Cloud /var)
  --cloud-var TENANT/VOL   Cloud /var target required when --scope all is used
  --reboot                 arm reboot and trigger ordered PID 1 reboot after reset
  --json[=pretty|short]    emit structured JSON output
  -h, --help               display this help and exit";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactoryResetOptions {
    pub req: BootFactoryResetReq,
    pub json: JsonMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactoryResetAction {
    Help(String),
    Run(FactoryResetOptions),
}

pub trait FactoryResetBackend {
    fn factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp>;
    fn trigger_reboot(&mut self) -> Result<(), String>;
}

struct OsFactoryResetBackend {
    ctl: OsBootCtlBackend<'static>,
}

impl OsFactoryResetBackend {
    fn new() -> Self {
        Self {
            ctl: OsBootCtlBackend::new(),
        }
    }
}

impl FactoryResetBackend for OsFactoryResetBackend {
    fn factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp> {
        self.ctl.factory_reset(req)
    }

    fn trigger_reboot(&mut self) -> Result<(), String> {
        let _ = std::fs::create_dir_all("/run/os");
        let _ = std::fs::write("/run/os/reboot-factory-reset", "1\n");
        let code = service::run(&["reboot".to_owned()]);
        if code == 0 {
            Ok(())
        } else {
            Err(format!("PID 1 reboot request exited with status {code}"))
        }
    }
}

pub(crate) fn parse_cloud_var_target(raw: &str) -> Result<CloudVarTarget, String> {
    let Some((tenant, volume_id)) = raw.split_once('/') else {
        return Err(format!(
            "invalid --cloud-var '{raw}' (expected TENANT/VOLUME_ID)"
        ));
    };
    if volume_id.contains('/') {
        return Err(format!(
            "invalid --cloud-var '{raw}' (expected single '/' separating TENANT/VOLUME_ID)"
        ));
    }
    let target = CloudVarTarget {
        tenant: tenant.to_owned(),
        volume_id: volume_id.to_owned(),
    };
    target.validate()?;
    Ok(target)
}

pub(crate) fn parse_scope(raw: &str) -> Result<BootFactoryResetScope, String> {
    match raw.to_ascii_lowercase().as_str() {
        "local" | "local_var_only" | "local-var-only" => Ok(BootFactoryResetScope::LocalVarOnly),
        "all" | "local_and_cloud_var" | "local-and-cloud-var" | "cloud" => {
            Ok(BootFactoryResetScope::LocalAndCloudVar)
        }
        other => Err(format!(
            "invalid --scope '{other}' (expected local|all)"
        )),
    }
}

pub fn parse_args(args: &[String]) -> Result<FactoryResetAction, (String, i32)> {
    const PROG: &str = "systemd-factory-reset";
    let mut confirm: Option<String> = None;
    let mut explicit_scope: Option<BootFactoryResetScope> = None;
    let mut cloud_var: Option<CloudVarTarget> = None;
    let mut reboot = false;
    let mut json = JsonMode::Off;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => return Ok(FactoryResetAction::Help(USAGE.to_owned())),
            "--reboot" => reboot = true,
            "--json" | "--json=pretty" => json = JsonMode::Pretty,
            "--json=short" => json = JsonMode::Short,
            "--json=off" => json = JsonMode::Off,
            s if s.starts_with("--json=") => {
                return Err((
                    format!(
                        "{PROG}: invalid --json mode '{}' (expected pretty|short|off)",
                        &s["--json=".len()..]
                    ),
                    2,
                ));
            }
            "--confirm" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((
                        format!("{PROG}: --confirm requires '{FACTORY_RESET_CONFIRM}'"),
                        2,
                    ));
                };
                confirm = Some(val.clone());
            }
            s if s.starts_with("--confirm=") => {
                confirm = Some(s["--confirm=".len()..].to_owned());
            }
            "--scope" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((format!("{PROG}: --scope requires local|all"), 2));
                };
                explicit_scope = Some(parse_scope(val).map_err(|e| (format!("{PROG}: {e}"), 2))?);
            }
            s if s.starts_with("--scope=") => {
                explicit_scope = Some(
                    parse_scope(&s["--scope=".len()..]).map_err(|e| (format!("{PROG}: {e}"), 2))?,
                );
            }
            "--cloud-var" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((format!("{PROG}: --cloud-var requires TENANT/VOLUME_ID"), 2));
                };
                cloud_var =
                    Some(parse_cloud_var_target(val).map_err(|e| (format!("{PROG}: {e}"), 2))?);
            }
            s if s.starts_with("--cloud-var=") => {
                cloud_var = Some(
                    parse_cloud_var_target(&s["--cloud-var=".len()..])
                        .map_err(|e| (format!("{PROG}: {e}"), 2))?,
                );
            }
            other => {
                return Err((format!("{PROG}: unsupported argument '{other}'"), 2));
            }
        }
        i += 1;
    }

    let Some(confirm) = confirm else {
        return Err((
            format!("{PROG}: explicit --confirm {FACTORY_RESET_CONFIRM} is required"),
            2,
        ));
    };
    if confirm != FACTORY_RESET_CONFIRM {
        return Err((
            format!("{PROG}: --confirm must exactly equal '{FACTORY_RESET_CONFIRM}'"),
            2,
        ));
    }

    let scope = match (explicit_scope, &cloud_var) {
        (Some(s), _) => s,
        (None, Some(_)) => BootFactoryResetScope::LocalAndCloudVar,
        (None, None) => BootFactoryResetScope::LocalVarOnly,
    };

    let req = BootFactoryResetReq {
        confirm,
        scope,
        cloud_var,
        reboot,
    };
    req.validate()
        .map_err(|e| (format!("{PROG}: {e}"), 2))?;

    Ok(FactoryResetAction::Run(FactoryResetOptions { req, json }))
}

fn format_resp_text(resp: &BootFactoryResetResp) -> String {
    let mut lines = vec![
        format!("Factory reset completed (scope={})", resp.scope),
        format!(
            "  Local /var shredded:      {}",
            if resp.local_var_shredded { "yes" } else { "no" }
        ),
        format!(
            "  Cloud /var purged:        {}",
            if resp.cloud_var_purged { "yes" } else { "no" }
        ),
    ];
    if resp.cloud_var_purged || resp.scope == BootFactoryResetScope::LocalAndCloudVar {
        lines.push(format!(
            "  Purged Cloud DEK wraps:   {}",
            resp.purged_cloud_wraps
        ));
        lines.push(format!(
            "  Purged Cloud snapshots:   {}",
            resp.purged_cloud_snapshots
        ));
    }
    lines.push(format!(
        "  Security state preserved: {} (min_release_seq={}, next_attempt_id={})",
        if resp.security_state_preserved {
            "yes"
        } else {
            "no"
        },
        resp.preserved_min_release_seq,
        resp.preserved_next_attempt_id
    ));
    if resp.reboot_armed {
        lines.push("  Reboot armed:             yes".to_owned());
    }
    lines.join("\n")
}

pub fn run_with(
    args: &[String],
    backend: &mut impl FactoryResetBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(FactoryResetAction::Help(h)) => return (Some(h), None, 0),
        Ok(FactoryResetAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    let resp = match backend.factory_reset(&opts.req) {
        Ok(r) => r,
        Err(err) => {
            return (
                None,
                Some(format_boot_ctl_err("systemd-factory-reset", &err)),
                1,
            );
        }
    };

    let output = match opts.json {
        JsonMode::Pretty => serde_json::to_string_pretty(&resp).unwrap_or_default(),
        JsonMode::Short => serde_json::to_string(&resp).unwrap_or_default(),
        JsonMode::Off => format_resp_text(&resp),
    };

    if opts.req.reboot
        && let Err(err) = backend.trigger_reboot()
    {
        return (
            Some(output),
            Some(format!(
                "systemd-factory-reset: reset completed, but reboot failed: {err}"
            )),
            1,
        );
    }

    (Some(output), None, 0)
}

pub fn run(args: &[String]) -> i32 {
    let mut backend = OsFactoryResetBackend::new();
    let (out, err, code) = run_with(args, &mut backend);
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

    struct MockReset {
        last_req: Option<BootFactoryResetReq>,
        reboot_triggered: bool,
        fail_reboot: bool,
    }

    impl FactoryResetBackend for MockReset {
        fn factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp> {
            self.last_req = Some(req.clone());
            let cloud = req.scope == BootFactoryResetScope::LocalAndCloudVar;
            Ok(BootFactoryResetResp {
                scope: req.scope,
                local_var_shredded: true,
                cloud_var_purged: cloud,
                purged_cloud_wraps: if cloud { 3 } else { 0 },
                purged_cloud_snapshots: if cloud { 2 } else { 0 },
                security_state_preserved: true,
                preserved_min_release_seq: 5,
                preserved_next_attempt_id: 12,
                reboot_armed: req.reboot,
            })
        }

        fn trigger_reboot(&mut self) -> Result<(), String> {
            if self.fail_reboot {
                return Err("socket unavailable".into());
            }
            self.reboot_triggered = true;
            Ok(())
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn factory_reset_enforces_exact_confirm_and_scope_rules() {
        let mut mock = MockReset {
            last_req: None,
            reboot_triggered: false,
            fail_reboot: false,
        };
        assert_eq!(run_with(&s(&[]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["--confirm", "factory-reset"]), &mut mock).2, 2);
        assert_eq!(
            run_with(&s(&["--confirm", "FACTORY-RESET", "--scope", "all"]), &mut mock).2,
            2
        );
        assert_eq!(
            run_with(
                &s(&[
                    "--confirm",
                    "FACTORY-RESET",
                    "--scope",
                    "local",
                    "--cloud-var",
                    "acme/var-1"
                ]),
                &mut mock
            )
            .2,
            2
        );
        assert!(mock.last_req.is_none());
    }

    #[test]
    fn factory_reset_local_and_cloud_with_reboot_and_json() {
        let mut mock = MockReset {
            last_req: None,
            reboot_triggered: false,
            fail_reboot: false,
        };

        let (out, err, code) = run_with(
            &s(&[
                "--confirm=FACTORY-RESET",
                "--scope=all",
                "--cloud-var=acme/var-1",
                "--reboot",
                "--json=short",
            ]),
            &mut mock,
        );
        assert_eq!((err, code), (None, 0));
        assert!(mock.reboot_triggered);
        let resp: BootFactoryResetResp = serde_json::from_str(&out.unwrap()).unwrap();
        assert!(resp.local_var_shredded);
        assert!(resp.cloud_var_purged);
        assert_eq!(resp.purged_cloud_wraps, 3);
        assert_eq!(resp.purged_cloud_snapshots, 2);
        assert!(resp.security_state_preserved);
        assert_eq!(resp.preserved_min_release_seq, 5);
        assert_eq!(resp.preserved_next_attempt_id, 12);
        assert!(resp.reboot_armed);
        assert_eq!(
            mock.last_req.unwrap().cloud_var,
            Some(CloudVarTarget {
                tenant: "acme".into(),
                volume_id: "var-1".into(),
            })
        );
    }
}
