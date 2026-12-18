#![forbid(unsafe_code)]
//! `systemd-bless-boot` CLI applet and shared `/dev/boot-ctl` ioctl client (Phase 5 #136).
//!
//! Speaks `abi::boot_ctl::BOOT_IOC_{STATUS,BLESS}` against instance-local `/dev/boot-ctl`
//! (`O_RDONLY | O_NOFOLLOW` for status, `O_RDWR | O_NOFOLLOW` for mutating blessing actions).
//! Also provides [`OsBootCtlBackend`] reused by `systemd-factory-reset`, `systemctl soft-reboot`,
//! `reboot --factory-reset`, and `updatectl` / `systemd-sysupdate`.

use abi::Errno;
use abi::boot_ctl::{
    BOOT_CTL_DEVICE, BOOT_IOC_ADVANCE_REPO_GENERATION, BOOT_IOC_BLESS, BOOT_IOC_FACTORY_RESET,
    BOOT_IOC_GET_SECURITY_STATE, BOOT_IOC_REGISTER_TRIES, BOOT_IOC_SOFT_REBOOT_CHECK,
    BOOT_IOC_SOFT_REBOOT_PREPARE, BOOT_IOC_STATUS, BOOT_IOC_SYNC_SECURITY_STATE,
    BootAdvanceRepoGenReq, BootBlessAction, BootBlessReq, BootBlessResp, BootEntryAttemptRecord,
    BootFactoryResetReq, BootFactoryResetResp, BootRegisterTriesReq, BootSoftRebootCheckReq,
    BootSoftRebootCheckResp, BootSoftRebootPrepareReq, BootSoftRebootPrepareResp, BootStatusResp,
    BootSyncSecurityStateReq, SecurityStateRecord,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fmt::Write as _;
use std::io;

pub const USAGE: &str = "\
Usage: systemd-bless-boot [COMMAND] [OPTIONS]

Query or update the active per-install boot attempt status via /dev/boot-ctl.
Commands:
  status                 show active boot attempt status and per-entry counters (default)
  good                   mark the exact active boot attempt good (root)
  bad                    mark the exact active boot attempt bad and zero remaining tries (root)
  indeterminate          mark the exact active boot attempt indeterminate (root)

Options:
  --attempt-id N         require exact active attempt_id N (fails ESTALE on mismatch)
  --json[=pretty|short]  emit structured JSON output
  -h, --help             display this help and exit";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonMode {
    Off,
    Pretty,
    Short,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlessCommand {
    Status,
    Bless(BootBlessAction),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlessOptions {
    pub command: BlessCommand,
    pub attempt_id: Option<u64>,
    pub json: JsonMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlessAction {
    Help(String),
    Run(BlessOptions),
}

type BatchFn<'a> = dyn Fn(&[abi::Call]) -> io::Result<abi::Results> + 'a;

pub(crate) fn errno_io(errno: Errno, detail: &str) -> io::Error {
    let kind = match errno {
        Errno::EPERM | Errno::EACCES => io::ErrorKind::PermissionDenied,
        Errno::ENOENT => io::ErrorKind::NotFound,
        Errno::EINVAL => io::ErrorKind::InvalidInput,
        Errno::EEXIST => io::ErrorKind::AlreadyExists,
        _ => io::ErrorKind::Other,
    };
    let msg = if detail.is_empty() {
        errno.text()
    } else {
        detail
    };
    io::Error::new(
        kind,
        os_posix::OsCallError(abi::Error::because(errno, msg)),
    )
}

pub(crate) fn abi_err_io(err: abi::Error) -> io::Error {
    let detail = err
        .detail
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| err.errno.text());
    errno_io(err.errno, detail)
}

pub(crate) fn format_boot_ctl_err(prog: &str, err: &io::Error) -> String {
    match os_posix::errno_of(err) {
        Some(Errno::EPERM | Errno::EACCES) => {
            format!("{prog}: permission denied (root privileges required): {err}")
        }
        Some(Errno::ESTALE) => format!("{prog}: boot attempt_id mismatch (ESTALE): {err}"),
        Some(Errno::EXDEV) => {
            format!("{prog}: kernel or initrd digest mismatch (EXDEV; full reboot required): {err}")
        }
        Some(Errno::ENOENT) => format!("{prog}: not found (ENOENT): {err}"),
        Some(errno) => format!("{prog}: {} ({err})", errno.text()),
        None => format!("{prog}: {err}"),
    }
}

/// Shared `/dev/boot-ctl` ioctl backend trait used by Phase 5 CLI applets.
pub trait BootCtlBackend {
    fn status(&mut self) -> io::Result<BootStatusResp>;
    fn bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp>;
    fn register_tries(&mut self, req: &BootRegisterTriesReq) -> io::Result<BootEntryAttemptRecord>;
    fn get_security_state(&mut self) -> io::Result<SecurityStateRecord>;
    fn sync_security_state(
        &mut self,
        req: &BootSyncSecurityStateReq,
    ) -> io::Result<SecurityStateRecord>;
    fn factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp>;
    fn soft_reboot_check(
        &mut self,
        req: &BootSoftRebootCheckReq,
    ) -> io::Result<BootSoftRebootCheckResp>;
    fn soft_reboot_prepare(
        &mut self,
        req: &BootSoftRebootPrepareReq,
    ) -> io::Result<BootSoftRebootPrepareResp>;
    fn advance_repo_generation(
        &mut self,
        req: &BootAdvanceRepoGenReq,
    ) -> io::Result<SecurityStateRecord> {
        let mut sec = self.get_security_state()?;
        sec.advance_repo_generation(&req.repo_id, req.repo_generation, sec.updated_at_sec)
            .map_err(|e| errno_io(Errno::EPERM, &e))?;
        Ok(sec)
    }
}

/// Concrete `/dev/boot-ctl` ioctl client backed by `os_posix::batch`.
pub struct OsBootCtlBackend<'a> {
    batch: &'a BatchFn<'a>,
}

impl Default for OsBootCtlBackend<'static> {
    fn default() -> Self {
        Self::new()
    }
}

impl OsBootCtlBackend<'static> {
    pub fn new() -> Self {
        Self {
            batch: &os_posix::batch,
        }
    }
}

impl<'a> OsBootCtlBackend<'a> {
    pub fn with_batch(batch: &'a BatchFn<'a>) -> Self {
        Self { batch }
    }

    fn close_fd(&self, fd: u32) {
        let _ = (self.batch)(&[abi::Call::Close { fd: fd.into() }]);
    }

    fn open_ctl(&self, writable: bool) -> io::Result<u32> {
        let flags = if writable {
            abi::O_RDWR | abi::O_NOFOLLOW
        } else {
            abi::O_RDONLY | abi::O_NOFOLLOW
        };
        let mut reply = (self.batch)(&[abi::Call::Open {
            path: BOOT_CTL_DEVICE.to_string(),
            flags,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }])?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)?;
        let fd = val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| errno_io(Errno::EIO, "invalid /dev/boot-ctl descriptor"))?;
        let stat = serde_json::from_value::<abi::Stat>(val["stat"].clone());
        let is_boot_ctl = stat.is_ok_and(|st| {
            (st.mode & abi::S_IFMT) == abi::S_IFCHR && st.rdev.as_deref() == Some("boot-ctl")
        });
        if !is_boot_ctl {
            self.close_fd(fd);
            return Err(errno_io(
                Errno::ENOTTY,
                "/dev/boot-ctl is not the boot-ctl character device",
            ));
        }
        Ok(fd)
    }

    fn call_ioctl<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        writable: bool,
        request: u32,
        req: &Req,
    ) -> io::Result<Resp> {
        let arg: Value =
            serde_json::to_value(req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let fd = self.open_ctl(writable)?;
        let res = (self.batch)(&[abi::Call::Ioctl {
            fd: fd.into(),
            request,
            arg,
        }]);
        self.close_fd(fd);
        let mut reply = res?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }
}

impl BootCtlBackend for OsBootCtlBackend<'_> {
    fn status(&mut self) -> io::Result<BootStatusResp> {
        self.call_ioctl(false, BOOT_IOC_STATUS, &serde_json::json!({}))
    }

    fn bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp> {
        req.validate()
            .map_err(|e| errno_io(Errno::EINVAL, &e))?;
        self.call_ioctl(true, BOOT_IOC_BLESS, req)
    }

    fn register_tries(&mut self, req: &BootRegisterTriesReq) -> io::Result<BootEntryAttemptRecord> {
        req.validate()
            .map_err(|e| errno_io(Errno::EINVAL, &e))?;
        self.call_ioctl(true, BOOT_IOC_REGISTER_TRIES, req)
    }

    fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
        self.call_ioctl(false, BOOT_IOC_GET_SECURITY_STATE, &serde_json::json!({}))
    }

    fn sync_security_state(
        &mut self,
        req: &BootSyncSecurityStateReq,
    ) -> io::Result<SecurityStateRecord> {
        req.validate()
            .map_err(|e| errno_io(Errno::EINVAL, &e))?;
        self.call_ioctl(true, BOOT_IOC_SYNC_SECURITY_STATE, req)
    }

    fn factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp> {
        req.validate()
            .map_err(|e| errno_io(Errno::EINVAL, &e))?;
        self.call_ioctl(true, BOOT_IOC_FACTORY_RESET, req)
    }

    fn soft_reboot_check(
        &mut self,
        req: &BootSoftRebootCheckReq,
    ) -> io::Result<BootSoftRebootCheckResp> {
        req.validate()
            .map_err(|e| errno_io(Errno::EINVAL, &e))?;
        self.call_ioctl(false, BOOT_IOC_SOFT_REBOOT_CHECK, req)
    }

    fn soft_reboot_prepare(
        &mut self,
        req: &BootSoftRebootPrepareReq,
    ) -> io::Result<BootSoftRebootPrepareResp> {
        req.validate()
            .map_err(|e| errno_io(Errno::EINVAL, &e))?;
        self.call_ioctl(true, BOOT_IOC_SOFT_REBOOT_PREPARE, req)
    }

    fn advance_repo_generation(
        &mut self,
        req: &BootAdvanceRepoGenReq,
    ) -> io::Result<SecurityStateRecord> {
        req.validate()
            .map_err(|e| errno_io(Errno::EINVAL, &e))?;
        self.call_ioctl(true, BOOT_IOC_ADVANCE_REPO_GENERATION, req)
    }
}

pub fn parse_args(args: &[String]) -> Result<BlessAction, (String, i32)> {
    const PROG: &str = "systemd-bless-boot";
    let mut command: Option<BlessCommand> = None;
    let mut attempt_id: Option<u64> = None;
    let mut json = JsonMode::Off;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(BlessAction::Help(USAGE.to_owned())),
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
            "--attempt-id" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((format!("{PROG}: --attempt-id requires a positive integer"), 2));
                };
                attempt_id = Some(parse_attempt_id(val)?);
            }
            s if s.starts_with("--attempt-id=") => {
                let val = &s["--attempt-id=".len()..];
                attempt_id = Some(parse_attempt_id(val)?);
            }
            other if other.starts_with('-') => {
                return Err((format!("{PROG}: unsupported option '{other}'"), 2));
            }
            word => {
                if command.is_some() {
                    return Err((format!("{PROG}: unexpected extra argument '{word}'"), 2));
                }
                command = Some(match word {
                    "status" => BlessCommand::Status,
                    "good" => BlessCommand::Bless(BootBlessAction::Good),
                    "bad" => BlessCommand::Bless(BootBlessAction::Bad),
                    "indeterminate" => BlessCommand::Bless(BootBlessAction::Indeterminate),
                    _ => {
                        return Err((
                            format!(
                                "{PROG}: unknown subcommand '{word}' (expected status|good|bad|indeterminate)"
                            ),
                            2,
                        ));
                    }
                });
            }
        }
        i += 1;
    }

    let command = command.unwrap_or(BlessCommand::Status);
    if attempt_id.is_some() && matches!(command, BlessCommand::Status) {
        return Err((
            format!("{PROG}: --attempt-id is only valid with good|bad|indeterminate"),
            2,
        ));
    }

    Ok(BlessAction::Run(BlessOptions {
        command,
        attempt_id,
        json,
    }))
}

fn parse_attempt_id(raw: &str) -> Result<u64, (String, i32)> {
    let parsed = raw.parse::<u64>().map_err(|_| {
        (
            format!("systemd-bless-boot: invalid --attempt-id '{raw}' (expected integer >= 1)"),
            2,
        )
    })?;
    if parsed == 0 {
        return Err((
            "systemd-bless-boot: --attempt-id must be >= 1".to_owned(),
            2,
        ));
    }
    Ok(parsed)
}

fn format_json<T: Serialize>(mode: JsonMode, value: &T) -> String {
    match mode {
        JsonMode::Pretty => serde_json::to_string_pretty(value).unwrap_or_default(),
        JsonMode::Short => serde_json::to_string(value).unwrap_or_default(),
        JsonMode::Off => String::new(),
    }
}

fn format_status_text(resp: &BootStatusResp) -> String {
    let mut out = String::new();
    match &resp.active_attempt {
        Some(active) => {
            let _ = writeln!(out, "{}", active.status);
            let _ = writeln!(out, "  Attempt ID:   {}", active.attempt_id);
            let _ = writeln!(out, "  Entry:        {}", active.qualified_id);
            if let Some(seq) = active.release_seq {
                let _ = writeln!(out, "  Release Seq:  {seq}");
            }
            let _ = writeln!(
                out,
                "  Fallback:     {}",
                if active.fallback_used { "yes" } else { "no" }
            );
        }
        None => {
            let _ = writeln!(out, "none");
        }
    }
    let _ = writeln!(out, "  Soft Reboots: {}", resp.soft_reboot_count);
    let _ = writeln!(
        out,
        "  Reset Armed:  {}",
        if resp.factory_reset_pending {
            "yes"
        } else {
            "no"
        }
    );
    if !resp.entries.is_empty() {
        let _ = writeln!(
            out,
            "\n{:<36} {:<14} {:<10} {:<10} LAST_ATTEMPT",
            "ENTRY", "STATUS", "TRIES_LEFT", "TRIES_DONE"
        );
        for rec in resp.entries.values() {
            let _ = writeln!(
                out,
                "{:<36} {:<14} {:<10} {:<10} {}",
                rec.qualified_id, rec.status, rec.tries_left, rec.tries_done, rec.last_attempt_id
            );
        }
    }
    out.trim_end_matches('\n').to_owned()
}

fn format_bless_text(resp: &BootBlessResp) -> String {
    format!(
        "Marked boot attempt {} ({}) as {} (tries_left={}, tries_done={})",
        resp.attempt.attempt_id,
        resp.attempt.qualified_id,
        resp.attempt.status,
        resp.entry.tries_left,
        resp.entry.tries_done
    )
}

pub fn run_with(
    args: &[String],
    backend: &mut impl BootCtlBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(BlessAction::Help(h)) => return (Some(h), None, 0),
        Ok(BlessAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    match opts.command {
        BlessCommand::Status => match backend.status() {
            Ok(resp) => {
                let text = if opts.json != JsonMode::Off {
                    format_json(opts.json, &resp)
                } else {
                    format_status_text(&resp)
                };
                (Some(text), None, 0)
            }
            Err(err) => (None, Some(format_boot_ctl_err("systemd-bless-boot", &err)), 1),
        },
        BlessCommand::Bless(action) => {
            let req = BootBlessReq {
                action,
                expected_attempt_id: opts.attempt_id,
            };
            match backend.bless(&req) {
                Ok(resp) => {
                    let text = if opts.json != JsonMode::Off {
                        format_json(opts.json, &resp)
                    } else {
                        format_bless_text(&resp)
                    };
                    (Some(text), None, 0)
                }
                Err(err) => (None, Some(format_boot_ctl_err("systemd-bless-boot", &err)), 1),
            }
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut backend = OsBootCtlBackend::new();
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
    use abi::boot::BlsEntrySource;
    use abi::boot_ctl::{ActiveBootAttempt, BootAttemptStatus, BootStateStore};
    use std::collections::BTreeMap;

    struct MockBootCtl {
        store: BootStateStore,
        soft_reboot_count: u64,
        factory_reset_pending: bool,
        last_bless_req: Option<BootBlessReq>,
    }

    impl MockBootCtl {
        fn with_active(attempt_id: u64, qid: &str) -> Self {
            let sha = os_sha256::sha384_hex(b"uki-kernel");
            let active = ActiveBootAttempt {
                attempt_id,
                qualified_id: qid.to_owned(),
                source: BlsEntrySource::Local,
                release_seq: Some(3),
                uki_sha384: sha,
                initrd_sha384: None,
                started_at_sec: 1_700_000_000,
                status: BootAttemptStatus::Unblessed,
                fallback_used: false,
            };
            let mut entries = BTreeMap::new();
            entries.insert(
                qid.to_owned(),
                BootEntryAttemptRecord {
                    qualified_id: qid.to_owned(),
                    tries_left: 2,
                    tries_done: 1,
                    status: BootAttemptStatus::Unblessed,
                    release_seq: Some(3),
                    last_attempt_id: attempt_id,
                    last_blessed_attempt_id: None,
                    updated_at_sec: 1_700_000_000,
                },
            );
            Self {
                store: BootStateStore {
                    version: abi::boot_ctl::BOOT_STATE_VERSION,
                    next_attempt_id: attempt_id + 1,
                    active_attempt: Some(active),
                    entries,
                },
                soft_reboot_count: 1,
                factory_reset_pending: false,
                last_bless_req: None,
            }
        }
    }

    impl BootCtlBackend for MockBootCtl {
        fn status(&mut self) -> io::Result<BootStatusResp> {
            Ok(BootStatusResp {
                active_attempt: self.store.active_attempt.clone(),
                entries: self.store.entries.clone(),
                soft_reboot_count: self.soft_reboot_count,
                factory_reset_pending: self.factory_reset_pending,
            })
        }

        fn bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp> {
            self.last_bless_req = Some(req.clone());
            let target_id = req.expected_attempt_id.unwrap_or_else(|| {
                self.store
                    .active_attempt
                    .as_ref()
                    .map_or(0, |a| a.attempt_id)
            });
            let (attempt, entry) = self
                .store
                .bless_attempt(req.action, target_id, 1_700_000_010)
                .map_err(|e| errno_io(e.to_errno(), &e.to_string()))?;
            Ok(BootBlessResp { attempt, entry })
        }

        fn register_tries(
            &mut self,
            _req: &BootRegisterTriesReq,
        ) -> io::Result<BootEntryAttemptRecord> {
            Err(errno_io(Errno::ENOSYS, "unused"))
        }

        fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(SecurityStateRecord::new())
        }

        fn sync_security_state(
            &mut self,
            _req: &BootSyncSecurityStateReq,
        ) -> io::Result<SecurityStateRecord> {
            Err(errno_io(Errno::ENOSYS, "unused"))
        }

        fn factory_reset(&mut self, _req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp> {
            Err(errno_io(Errno::ENOSYS, "unused"))
        }

        fn soft_reboot_check(
            &mut self,
            _req: &BootSoftRebootCheckReq,
        ) -> io::Result<BootSoftRebootCheckResp> {
            Err(errno_io(Errno::ENOSYS, "unused"))
        }

        fn soft_reboot_prepare(
            &mut self,
            _req: &BootSoftRebootPrepareReq,
        ) -> io::Result<BootSoftRebootPrepareResp> {
            Err(errno_io(Errno::ENOSYS, "unused"))
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn bless_boot_status_good_bad_and_stale_attempt_id() {
        let mut mock = MockBootCtl::with_active(7, "local:os-local.conf");

        let (out, err, code) = run_with(&s(&["status", "--json=short"]), &mut mock);
        assert_eq!((err, code), (None, 0));
        let parsed: BootStatusResp = serde_json::from_str(&out.unwrap()).unwrap();
        assert_eq!(parsed.active_attempt.as_ref().unwrap().attempt_id, 7);
        assert_eq!(parsed.soft_reboot_count, 1);

        // Wrong attempt_id fails closed with ESTALE.
        let (_, err, code) = run_with(&s(&["good", "--attempt-id", "6"]), &mut mock);
        assert_eq!(code, 1);
        assert!(err.unwrap().contains("ESTALE"));

        // Exact attempt_id succeeds and marks Good.
        let (out, err, code) = run_with(&s(&["good", "--attempt-id=7", "--json"]), &mut mock);
        assert_eq!((err, code), (None, 0));
        let blessed: BootBlessResp = serde_json::from_str(&out.unwrap()).unwrap();
        assert_eq!(blessed.attempt.status, BootAttemptStatus::Good);
        assert_eq!(blessed.entry.last_blessed_attempt_id, Some(7));

        // Bad zeroes remaining tries.
        let (out, err, code) = run_with(&s(&["bad"]), &mut mock);
        assert_eq!((err, code), (None, 0));
        assert!(out.unwrap().contains("tries_left=0"));

        // Indeterminate works cleanly.
        let (out, err, code) = run_with(&s(&["indeterminate"]), &mut mock);
        assert_eq!((err, code), (None, 0));
        assert!(out.unwrap().contains("indeterminate"));
    }

    #[test]
    fn bless_boot_rejects_invalid_flags_and_zero_attempt_id() {
        let mut mock = MockBootCtl::with_active(1, "local:os-local.conf");
        assert_eq!(run_with(&s(&["good", "--attempt-id", "0"]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["status", "--attempt-id", "1"]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["unblessed"]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["--bogus"]), &mut mock).2, 2);
        assert_eq!(run_with(&s(&["--help"]), &mut mock).2, 0);
    }
}
