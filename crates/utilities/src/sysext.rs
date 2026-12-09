//! Shared CLI implementation for `systemd-sysext` and `systemd-confext` (Phase 4 #135).
//!
//! Dispatches typed JSON ioctls (`abi::ext_ctl::EXT_IOC_{STATUS,LIST,MERGE,UNMERGE,REFRESH}`)
//! against instance-local `/dev/ext-ctl` (`O_RDONLY | O_NOFOLLOW` for read-only queries,
//! `O_RDWR | O_NOFOLLOW` for mutating operations). Strictly rejects any flag attempting to
//! bypass dual-signature, trust, immutability, or `os-release` version checks.

use abi::Errno;
use abi::boot::{ExtSelector, MAX_EXT_SELECTORS};
use abi::ext_ctl::{
    ActiveExtInfo, EXT_CTL_DEVICE, EXT_IOC_LIST, EXT_IOC_MERGE, EXT_IOC_REFRESH, EXT_IOC_STATUS,
    EXT_IOC_UNMERGE, ExtCandidateInfo, ExtListReq, ExtListResp, ExtMergeReq, ExtMergeResp,
    ExtRefreshReq, ExtRefreshResp, ExtStatusReq, ExtStatusResp, ExtUnmergeReq, ExtUnmergeResp,
    ExtensionClass, ExtensionScope,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::fmt::Write as _;
use std::io;

/// Flags that attempt to weaken or bypass signature, trust, immutability, or `os-release`
/// version checks and are unconditionally refused with exit code 2.
const FORBIDDEN_BYPASS_FLAGS: &[&str] = &[
    "-f",
    "--force",
    "--force-merge",
    "--no-verify",
    "--skip-verify",
    "--no-signature",
    "--skip-signature",
    "--allow-unsigned",
    "--unsigned",
    "--insecure",
    "--unsafe",
    "--ignore-version",
    "--ignore-release",
    "--no-check",
    "--bypass-verify",
    "--bypass-signature",
    "--mutable",
    "--image-policy",
    "--relaxed",
    "--no-validate",
];

fn program_name(class: ExtensionClass) -> &'static str {
    match class {
        ExtensionClass::Sysext => "systemd-sysext",
        ExtensionClass::Confext => "systemd-confext",
    }
}

pub fn usage(class: ExtensionClass) -> String {
    let prog = program_name(class);
    let hierarchies = class.hierarchies().join(", ");
    format!(
        "\
Usage: {prog} [COMMAND] [OPTIONS]

Manage dual-signed read-only {class} extension overlays ({hierarchies}).
Commands:
  status                 show merge state, active extensions, and host os-release (default)
  list                   list discovered {class} candidates and verification status
  merge                  verify and merge {class} extensions (root)
  unmerge                unmerge active {class} extensions and restore base mounts (root)
  refresh                atomically re-discover, verify, and swap {class} overlays (root)

Options:
  --image <SELECTOR>     repeatable selector (name, name@version, -name, or none) for merge/refresh
  --no-reload            suppress manager reload notice on merge/unmerge/refresh
  --json[=pretty|short]  emit structured JSON output
  -h, --help             display this help and exit

Security:
  Dual PQC signatures (ML-DSA-87 + SLH-DSA-SHA2-256s), trust anchors, forbidden-path checks,
  and host os-release compatibility are always enforced and cannot be bypassed.\n"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonMode {
    Off,
    Pretty,
    Short,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtSubcommand {
    Status,
    List,
    Merge,
    Unmerge,
    Refresh,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtAction {
    Help(String),
    Run(ExtOptions),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtOptions {
    pub class: ExtensionClass,
    pub command: ExtSubcommand,
    pub json: JsonMode,
    pub no_reload: bool,
    pub selectors: Vec<String>,
}

fn is_forbidden_bypass_flag(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    FORBIDDEN_BYPASS_FLAGS.contains(&key)
}

pub fn parse_args(class: ExtensionClass, args: &[String]) -> Result<ExtAction, (String, i32)> {
    let prog = program_name(class);
    let mut command: Option<ExtSubcommand> = None;
    let mut json = JsonMode::Off;
    let mut no_reload = false;
    let mut selectors: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if matches!(arg.as_str(), "-h" | "--help" | "help") {
            return Ok(ExtAction::Help(usage(class)));
        }
        if is_forbidden_bypass_flag(arg) {
            return Err((
                format!(
                    "{prog}: option '{arg}' is forbidden (dual-signature, trust, immutability, and os-release checks cannot be bypassed)"
                ),
                2,
            ));
        }
        match arg.as_str() {
            "--json" | "--json=pretty" => {
                json = JsonMode::Pretty;
            }
            "--json=short" => {
                json = JsonMode::Short;
            }
            "--json=off" => {
                json = JsonMode::Off;
            }
            s if s.starts_with("--json=") => {
                return Err((
                    format!(
                        "{prog}: invalid --json mode '{}' (expected pretty|short|off)",
                        &s["--json=".len()..]
                    ),
                    2,
                ));
            }
            "--no-reload" => {
                no_reload = true;
            }
            "--image" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((format!("{prog}: --image requires a selector argument"), 2));
                };
                if selectors.len() >= MAX_EXT_SELECTORS {
                    return Err((
                        format!("{prog}: too many --image selectors (max {MAX_EXT_SELECTORS})"),
                        2,
                    ));
                }
                ExtSelector::parse(val)
                    .map_err(|e| (format!("{prog}: invalid --image selector: {e}"), 2))?;
                selectors.push(val.clone());
            }
            s if s.starts_with("--image=") => {
                let val = &s["--image=".len()..];
                if selectors.len() >= MAX_EXT_SELECTORS {
                    return Err((
                        format!("{prog}: too many --image selectors (max {MAX_EXT_SELECTORS})"),
                        2,
                    ));
                }
                ExtSelector::parse(val)
                    .map_err(|e| (format!("{prog}: invalid --image selector: {e}"), 2))?;
                selectors.push(val.to_string());
            }
            other if other.starts_with('-') => {
                return Err((format!("{prog}: unsupported option '{other}'"), 2));
            }
            word => {
                if command.is_some() {
                    return Err((format!("{prog}: unexpected extra argument '{word}'"), 2));
                }
                command = Some(match word {
                    "status" => ExtSubcommand::Status,
                    "list" => ExtSubcommand::List,
                    "merge" => ExtSubcommand::Merge,
                    "unmerge" => ExtSubcommand::Unmerge,
                    "refresh" => ExtSubcommand::Refresh,
                    _ => {
                        return Err((
                            format!(
                                "{prog}: unknown subcommand '{word}' (expected status|list|merge|unmerge|refresh)"
                            ),
                            2,
                        ));
                    }
                });
            }
        }
        i += 1;
    }

    let command = command.unwrap_or(ExtSubcommand::Status);
    if !selectors.is_empty() && !matches!(command, ExtSubcommand::Merge | ExtSubcommand::Refresh) {
        return Err((
            format!("{prog}: --image is only valid with 'merge' or 'refresh'"),
            2,
        ));
    }
    if no_reload
        && !matches!(
            command,
            ExtSubcommand::Merge | ExtSubcommand::Unmerge | ExtSubcommand::Refresh
        )
    {
        return Err((
            format!("{prog}: --no-reload is only valid with 'merge', 'unmerge', or 'refresh'"),
            2,
        ));
    }

    Ok(ExtAction::Run(ExtOptions {
        class,
        command,
        json,
        no_reload,
        selectors,
    }))
}

pub trait ExtCtlBackend {
    fn status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp>;
    fn list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp>;
    fn merge(&mut self, req: &ExtMergeReq) -> io::Result<ExtMergeResp>;
    fn unmerge(&mut self, req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp>;
    fn refresh(&mut self, req: &ExtRefreshReq) -> io::Result<ExtRefreshResp>;
}

type BatchFn<'a> = dyn Fn(&[abi::Call]) -> io::Result<abi::Results> + 'a;

fn errno_io(errno: Errno, detail: &str) -> io::Error {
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

fn abi_err_io(err: abi::Error) -> io::Error {
    let detail = err
        .detail
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| err.errno.text());
    errno_io(err.errno, detail)
}

pub struct OsExtCtlBackend<'a> {
    batch: &'a BatchFn<'a>,
}

impl Default for OsExtCtlBackend<'static> {
    fn default() -> Self {
        Self::new()
    }
}

impl OsExtCtlBackend<'static> {
    pub fn new() -> Self {
        Self {
            batch: &os_posix::batch,
        }
    }
}

impl<'a> OsExtCtlBackend<'a> {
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
            path: EXT_CTL_DEVICE.to_string(),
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
            .ok_or_else(|| errno_io(Errno::EIO, "invalid /dev/ext-ctl descriptor"))?;
        let stat = serde_json::from_value::<abi::Stat>(val["stat"].clone());
        let is_ext_ctl = stat.is_ok_and(|st| {
            (st.mode & abi::S_IFMT) == abi::S_IFCHR && st.rdev.as_deref() == Some("ext-ctl")
        });
        if !is_ext_ctl {
            self.close_fd(fd);
            return Err(errno_io(
                Errno::ENOTTY,
                "/dev/ext-ctl is not the ext-ctl character device",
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

impl ExtCtlBackend for OsExtCtlBackend<'_> {
    fn status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp> {
        self.call_ioctl(false, EXT_IOC_STATUS, req)
    }

    fn list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp> {
        self.call_ioctl(false, EXT_IOC_LIST, req)
    }

    fn merge(&mut self, req: &ExtMergeReq) -> io::Result<ExtMergeResp> {
        self.call_ioctl(true, EXT_IOC_MERGE, req)
    }

    fn unmerge(&mut self, req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp> {
        self.call_ioctl(true, EXT_IOC_UNMERGE, req)
    }

    fn refresh(&mut self, req: &ExtRefreshReq) -> io::Result<ExtRefreshResp> {
        self.call_ioctl(true, EXT_IOC_REFRESH, req)
    }
}

/// Query active extension merge status via `/dev/ext-ctl` (`O_RDONLY`, `EXT_IOC_STATUS`).
///
/// Reused by `importctl remove` to enforce fail-closed `EBUSY` checks on active extensions.
pub fn query_status(class: ExtensionClass) -> io::Result<ExtStatusResp> {
    let mut backend = OsExtCtlBackend::new();
    backend.status(&ExtStatusReq { class })
}

fn format_scopes(scopes: &[ExtensionScope]) -> String {
    if scopes.is_empty() {
        "-".to_string()
    } else {
        scopes
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn format_json<T: Serialize>(value: &T, mode: JsonMode) -> String {
    match mode {
        JsonMode::Pretty => {
            serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string()) + "\n"
        }
        JsonMode::Short => serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string()) + "\n",
        JsonMode::Off => String::new(),
    }
}

fn format_active_lines(out: &mut String, active: &[ActiveExtInfo]) {
    for ext in active {
        let _ = writeln!(
            out,
            "  {}  version={}  publisher={}  scope={}  reload_manager={}  root={}  path={}",
            ext.name,
            ext.version,
            ext.publisher,
            format_scopes(&ext.scope),
            ext.reload_manager,
            ext.root_digest_sha384,
            ext.path,
        );
    }
}

fn format_rejected_lines(out: &mut String, rejected: &[ExtCandidateInfo]) {
    if rejected.is_empty() {
        return;
    }
    let _ = writeln!(out, "Rejected ({}):", rejected.len());
    for cand in rejected {
        let ver = cand.version.as_deref().unwrap_or("-");
        let reason = cand.rejection_reason.as_deref().unwrap_or("rejected");
        let _ = writeln!(
            out,
            "  {}  version={}  path={}  reason={}",
            cand.name, ver, cand.path, reason
        );
    }
}

fn format_status_human(resp: &ExtStatusResp) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Class: {}  State: {}  Hierarchies: {}  Volatile: {}",
        resp.class,
        if resp.merged { "merged" } else { "unmerged" },
        if resp.hierarchies.is_empty() {
            "-".to_string()
        } else {
            resp.hierarchies.join(", ")
        },
        if resp.volatile { "yes" } else { "no" },
    );
    if let Some(ref host) = resp.host_os_release {
        let ver = host.version_id.as_deref().unwrap_or("-");
        let level = match resp.class {
            ExtensionClass::Sysext => host.sysext_level.as_deref(),
            ExtensionClass::Confext => host.confext_level.as_deref(),
        };
        if let Some(lvl) = level {
            let _ = writeln!(out, "Host OS: ID={} VERSION_ID={} LEVEL={}", host.id, ver, lvl);
        } else {
            let _ = writeln!(out, "Host OS: ID={} VERSION_ID={}", host.id, ver);
        }
    }
    if resp.active.is_empty() {
        let _ = writeln!(out, "Active extensions: none");
    } else {
        let _ = writeln!(out, "Active extensions ({}):", resp.active.len());
        format_active_lines(&mut out, &resp.active);
    }
    out
}

fn format_list_human(resp: &ExtListResp) -> String {
    if resp.candidates.is_empty() {
        return format!("(no {} candidates found)\n", resp.class);
    }
    let mut out = String::new();
    for c in &resp.candidates {
        let ver = c.version.as_deref().unwrap_or("-");
        let publisher = c.publisher.as_deref().unwrap_or("-");
        let digest = c.root_digest_sha384.as_deref().unwrap_or("-");
        let state = if c.merged {
            "merged"
        } else if !c.verified {
            "rejected"
        } else if c.selected {
            "selected"
        } else {
            "available"
        };
        let _ = write!(
            out,
            "{}\t{}\t{}\tpublisher={}\tscope={}\troot={}\tsource={}\tpath={}",
            c.name,
            ver,
            state,
            publisher,
            format_scopes(&c.scope),
            digest,
            c.source_dir,
            c.path,
        );
        if let Some(ref reason) = c.rejection_reason {
            let _ = write!(out, "\treason={reason}");
        }
        out.push('\n');
    }
    out
}

fn format_merge_like_human(
    verb: &str,
    class: ExtensionClass,
    active: &[ActiveExtInfo],
    rejected: &[ExtCandidateInfo],
    reload_manager_requested: bool,
    no_reload: bool,
) -> String {
    let mut out = String::new();
    let suppressed = if reload_manager_requested && no_reload {
        " (suppressed by --no-reload)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "{verb} {} {class} extension(s); reload_manager_requested={reload_manager_requested}{suppressed}",
        active.len()
    );
    format_active_lines(&mut out, active);
    format_rejected_lines(&mut out, rejected);
    out
}

fn format_unmerge_human(resp: &ExtUnmergeResp, no_reload: bool) -> String {
    let names = if resp.unmerged.is_empty() {
        "none".to_string()
    } else {
        resp.unmerged.join(", ")
    };
    let suppressed = if resp.reload_manager_requested && no_reload {
        " (suppressed by --no-reload)"
    } else {
        ""
    };
    format!(
        "Unmerged {} extensions: {names}; reload_manager_requested={}{suppressed}\n",
        resp.class, resp.reload_manager_requested
    )
}

fn format_io_error(prog: &str, op: &str, err: &io::Error) -> String {
    if let Some(errno) = os_posix::errno_of(err) {
        format!("{prog}: {op}: {errno:?}: {err}")
    } else {
        format!("{prog}: {op}: {err}")
    }
}

pub fn run_with(
    class: ExtensionClass,
    args: &[String],
    backend: &mut impl ExtCtlBackend,
) -> (String, Vec<String>, i32) {
    let prog = program_name(class);
    let opts = match parse_args(class, args) {
        Ok(ExtAction::Help(text)) => return (text, Vec::new(), 0),
        Ok(ExtAction::Run(opts)) => opts,
        Err((msg, code)) => return (String::new(), vec![msg], code),
    };

    let selector = (!opts.selectors.is_empty()).then_some(opts.selectors);
    match opts.command {
        ExtSubcommand::Status => match backend.status(&ExtStatusReq { class }) {
            Ok(resp) => {
                let out = if opts.json != JsonMode::Off {
                    format_json(&resp, opts.json)
                } else {
                    format_status_human(&resp)
                };
                (out, Vec::new(), 0)
            }
            Err(err) => (String::new(), vec![format_io_error(prog, "status", &err)], 1),
        },
        ExtSubcommand::List => match backend.list(&ExtListReq { class }) {
            Ok(resp) => {
                let out = if opts.json != JsonMode::Off {
                    format_json(&resp, opts.json)
                } else {
                    format_list_human(&resp)
                };
                (out, Vec::new(), 0)
            }
            Err(err) => (String::new(), vec![format_io_error(prog, "list", &err)], 1),
        },
        ExtSubcommand::Merge => match backend.merge(&ExtMergeReq { class, selector }) {
            Ok(resp) => {
                let all_rejected = resp.active.is_empty() && !resp.rejected.is_empty();
                let out = if opts.json != JsonMode::Off {
                    format_json(&resp, opts.json)
                } else {
                    format_merge_like_human(
                        "Merged",
                        resp.class,
                        &resp.active,
                        &resp.rejected,
                        resp.reload_manager_requested,
                        opts.no_reload,
                    )
                };
                if all_rejected {
                    (
                        out,
                        vec![format!(
                            "{prog}: merge: all {} discovered {class} candidate(s) were rejected",
                            resp.rejected.len()
                        )],
                        1,
                    )
                } else {
                    (out, Vec::new(), 0)
                }
            }
            Err(err) => (String::new(), vec![format_io_error(prog, "merge", &err)], 1),
        },
        ExtSubcommand::Unmerge => match backend.unmerge(&ExtUnmergeReq { class }) {
            Ok(resp) => {
                let out = if opts.json != JsonMode::Off {
                    format_json(&resp, opts.json)
                } else {
                    format_unmerge_human(&resp, opts.no_reload)
                };
                (out, Vec::new(), 0)
            }
            Err(err) => (
                String::new(),
                vec![format_io_error(prog, "unmerge", &err)],
                1,
            ),
        },
        ExtSubcommand::Refresh => match backend.refresh(&ExtRefreshReq { class, selector }) {
            Ok(resp) => {
                let all_rejected = resp.active.is_empty() && !resp.rejected.is_empty();
                let out = if opts.json != JsonMode::Off {
                    format_json(&resp, opts.json)
                } else {
                    format_merge_like_human(
                        "Refreshed",
                        resp.class,
                        &resp.active,
                        &resp.rejected,
                        resp.reload_manager_requested,
                        opts.no_reload,
                    )
                };
                if all_rejected {
                    (
                        out,
                        vec![format!(
                            "{prog}: refresh: all {} discovered {class} candidate(s) were rejected",
                            resp.rejected.len()
                        )],
                        1,
                    )
                } else {
                    (out, Vec::new(), 0)
                }
            }
            Err(err) => (
                String::new(),
                vec![format_io_error(prog, "refresh", &err)],
                1,
            ),
        },
    }
}

pub fn run_for_class(class: ExtensionClass, args: &[String]) -> i32 {
    let mut backend = OsExtCtlBackend::new();
    let (out, errs, code) = run_with(class, args, &mut backend);
    if !out.is_empty() {
        print!("{out}");
    }
    for err in errs {
        eprintln!("{err}");
    }
    code
}

pub fn run_sysext(args: &[String]) -> i32 {
    run_for_class(ExtensionClass::Sysext, args)
}

pub fn run_confext(args: &[String]) -> i32 {
    run_for_class(ExtensionClass::Confext, args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ext_ctl::OsRelease;
    use std::cell::RefCell;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn sample_active(class: ExtensionClass) -> ActiveExtInfo {
        ActiveExtInfo {
            name: "netcfg".into(),
            version: "2.1.0".into(),
            path: "/var/lib/confexts/netcfg.v/netcfg_2.1.0.raw".into(),
            source_dir: "/var/lib/confexts".into(),
            hierarchies: class.hierarchies().iter().map(|h| (*h).into()).collect(),
            scope: vec![ExtensionScope::System, ExtensionScope::Portable],
            reload_manager: true,
            root_digest_sha384: "a".repeat(96),
            publisher: "org:personal-0".into(),
        }
    }

    fn sample_rejected() -> ExtCandidateInfo {
        ExtCandidateInfo {
            name: "badext".into(),
            version: Some("3.0.0".into()),
            path: "/var/lib/confexts/badext.v/badext_3.0.0.raw".into(),
            source_dir: "/var/lib/confexts".into(),
            selected: false,
            merged: false,
            verified: false,
            rejection_reason: Some("dual signature verification failed".into()),
            scope: vec![ExtensionScope::System],
            reload_manager: false,
            root_digest_sha384: Some("b".repeat(96)),
            publisher: Some("org:evil".into()),
        }
    }

    struct MockExtBackend {
        calls: Vec<String>,
        fail_errno: Option<Errno>,
    }

    impl MockExtBackend {
        fn ok() -> Self {
            Self {
                calls: Vec::new(),
                fail_errno: None,
            }
        }
    }

    impl ExtCtlBackend for MockExtBackend {
        fn status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp> {
            self.calls.push(format!("status:{}", req.class));
            if let Some(e) = self.fail_errno {
                return Err(errno_io(e, "mock fail"));
            }
            Ok(ExtStatusResp {
                class: req.class,
                merged: true,
                hierarchies: req.class.hierarchies().iter().map(|h| (*h).into()).collect(),
                volatile: false,
                active: vec![sample_active(req.class)],
                host_os_release: Some(OsRelease::parse("ID=os\nVERSION_ID=3\n").unwrap()),
            })
        }

        fn list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp> {
            self.calls.push(format!("list:{}", req.class));
            if let Some(e) = self.fail_errno {
                return Err(errno_io(e, "mock fail"));
            }
            Ok(ExtListResp {
                class: req.class,
                candidates: vec![sample_rejected()],
            })
        }

        fn merge(&mut self, req: &ExtMergeReq) -> io::Result<ExtMergeResp> {
            self.calls.push(format!("merge:{}:{:?}", req.class, req.selector));
            if let Some(e) = self.fail_errno {
                return Err(errno_io(e, "mock fail"));
            }
            Ok(ExtMergeResp {
                class: req.class,
                active: vec![sample_active(req.class)],
                rejected: vec![sample_rejected()],
                reload_manager_requested: true,
            })
        }

        fn unmerge(&mut self, req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp> {
            self.calls.push(format!("unmerge:{}", req.class));
            if let Some(e) = self.fail_errno {
                return Err(errno_io(e, "mock fail"));
            }
            Ok(ExtUnmergeResp {
                class: req.class,
                unmerged: vec!["netcfg".into()],
                reload_manager_requested: true,
            })
        }

        fn refresh(&mut self, req: &ExtRefreshReq) -> io::Result<ExtRefreshResp> {
            self.calls.push(format!("refresh:{}:{:?}", req.class, req.selector));
            if let Some(e) = self.fail_errno {
                return Err(errno_io(e, "mock fail"));
            }
            Ok(ExtRefreshResp {
                class: req.class,
                active: vec![sample_active(req.class)],
                rejected: vec![sample_rejected()],
                reload_manager_requested: true,
            })
        }
    }

    #[test]
    fn rejects_all_signature_and_version_bypass_flags() {
        for flag in [
            "-f",
            "--force",
            "--no-verify",
            "--skip-verify",
            "--insecure",
            "--allow-unsigned",
            "--ignore-version",
            "--no-check",
            "--mutable",
            "--mutable=yes",
            "--image-policy=allow",
            "--bypass-signature",
        ] {
            for class in [ExtensionClass::Sysext, ExtensionClass::Confext] {
                let err = parse_args(class, &s(&["merge", flag])).unwrap_err();
                assert_eq!(err.1, 2, "flag={flag} class={class}");
                assert!(err.0.contains("forbidden"), "msg={}", err.0);
            }
        }
    }

    #[test]
    fn parses_repeatable_image_selectors_and_validates_syntax() {
        let act = parse_args(
            ExtensionClass::Confext,
            &s(&[
                "refresh",
                "--image",
                "netcfg@2.1.0",
                "--image=-badext",
                "--no-reload",
                "--json=short",
            ]),
        )
        .unwrap();
        assert_eq!(
            act,
            ExtAction::Run(ExtOptions {
                class: ExtensionClass::Confext,
                command: ExtSubcommand::Refresh,
                json: JsonMode::Short,
                no_reload: true,
                selectors: vec!["netcfg@2.1.0".into(), "-badext".into()],
            })
        );

        // Invalid selector syntax rejected fast.
        assert_eq!(
            parse_args(ExtensionClass::Sysext, &s(&["merge", "--image", "../evil"])).unwrap_err().1,
            2
        );
        // --image disallowed on status/list/unmerge.
        assert_eq!(
            parse_args(ExtensionClass::Sysext, &s(&["status", "--image", "foo"])).unwrap_err().1,
            2
        );
        assert_eq!(
            parse_args(ExtensionClass::Sysext, &s(&["unmerge", "--image", "foo"])).unwrap_err().1,
            2
        );
        // --no-reload disallowed on status/list.
        assert_eq!(
            parse_args(ExtensionClass::Sysext, &s(&["list", "--no-reload"])).unwrap_err().1,
            2
        );
    }

    #[test]
    fn human_and_json_outputs_include_all_required_fields() {
        let mut mock = MockExtBackend::ok();

        // Default subcommand is status.
        let (out, errs, code) = run_with(ExtensionClass::Confext, &s(&[]), &mut mock);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("netcfg"));
        assert!(out.contains("2.1.0"));
        assert!(out.contains("org:personal-0"));
        assert!(out.contains("system,portable"));
        assert!(out.contains(&"a".repeat(96)));
        assert!(out.contains("VERSION_ID=3"));

        // JSON status round-trips cleanly.
        let (out_j, _, code_j) = run_with(ExtensionClass::Sysext, &s(&["status", "--json"]), &mut mock);
        assert_eq!(code_j, 0);
        let parsed: ExtStatusResp = serde_json::from_str(&out_j).unwrap();
        assert_eq!(parsed.class, ExtensionClass::Sysext);
        assert_eq!(parsed.active.len(), 1);

        // List prints rejection reason.
        let (out_l, _, code_l) = run_with(ExtensionClass::Confext, &s(&["list"]), &mut mock);
        assert_eq!(code_l, 0);
        assert!(out_l.contains("badext"));
        assert!(out_l.contains("dual signature verification failed"));

        // Merge & refresh print active, rejected, reload_manager_requested & --no-reload note.
        let (out_m, _, code_m) = run_with(
            ExtensionClass::Confext,
            &s(&["merge", "--image", "netcfg@2.1.0", "--no-reload"]),
            &mut mock,
        );
        assert_eq!(code_m, 0);
        assert!(out_m.contains("reload_manager_requested=true (suppressed by --no-reload)"));
        assert!(out_m.contains("dual signature verification failed"));

        let (out_r, _, code_r) =
            run_with(ExtensionClass::Sysext, &s(&["refresh", "--json"]), &mut mock);
        assert_eq!(code_r, 0);
        let parsed_r: ExtRefreshResp = serde_json::from_str(&out_r).unwrap();
        assert!(parsed_r.reload_manager_requested);
        assert_eq!(parsed_r.rejected.len(), 1);

        let (out_u, _, code_u) = run_with(
            ExtensionClass::Confext,
            &s(&["unmerge", "--no-reload"]),
            &mut mock,
        );
        assert_eq!(code_u, 0);
        assert!(out_u.contains("netcfg"));
        assert!(out_u.contains("suppressed by --no-reload"));

        // Permission error surfaced cleanly.
        mock.fail_errno = Some(Errno::EPERM);
        let (_, errs_p, code_p) = run_with(ExtensionClass::Confext, &s(&["merge"]), &mut mock);
        assert_eq!(code_p, 1);
        assert!(errs_p[0].contains("EPERM"));
    }

    #[test]
    fn r2_m33_merge_and_refresh_exit_nonzero_when_all_candidates_rejected() {
        struct AllRejectedBackend;
        impl ExtCtlBackend for AllRejectedBackend {
            fn status(&mut self, req: &ExtStatusReq) -> io::Result<ExtStatusResp> {
                Ok(ExtStatusResp {
                    class: req.class,
                    merged: false,
                    hierarchies: vec![],
                    volatile: false,
                    active: vec![],
                    host_os_release: None,
                })
            }
            fn list(&mut self, req: &ExtListReq) -> io::Result<ExtListResp> {
                Ok(ExtListResp {
                    class: req.class,
                    candidates: vec![sample_rejected()],
                })
            }
            fn merge(&mut self, req: &ExtMergeReq) -> io::Result<ExtMergeResp> {
                Ok(ExtMergeResp {
                    class: req.class,
                    active: vec![],
                    rejected: vec![sample_rejected()],
                    reload_manager_requested: false,
                })
            }
            fn unmerge(&mut self, req: &ExtUnmergeReq) -> io::Result<ExtUnmergeResp> {
                Ok(ExtUnmergeResp {
                    class: req.class,
                    unmerged: vec![],
                    reload_manager_requested: false,
                })
            }
            fn refresh(&mut self, req: &ExtRefreshReq) -> io::Result<ExtRefreshResp> {
                Ok(ExtRefreshResp {
                    class: req.class,
                    active: vec![],
                    rejected: vec![sample_rejected()],
                    reload_manager_requested: false,
                })
            }
        }
        let mut backend = AllRejectedBackend;
        for verb in ["merge", "refresh"] {
            let (out, errs, code) =
                run_with(ExtensionClass::Confext, &s(&[verb, "--json"]), &mut backend);
            assert_eq!(code, 1, "verb={verb} must exit non-zero when all rejected");
            assert!(
                errs.iter().any(|e| e.contains("rejected")),
                "verb={verb} errs={errs:?}"
            );
            let parsed: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(parsed["active"].as_array().unwrap().len(), 0);
            assert_eq!(parsed["rejected"].as_array().unwrap().len(), 1);
        }
    }

    #[test]
    fn os_backend_uses_readonly_for_queries_rdwr_for_mutations_and_checks_chrdev() {
        let log = RefCell::new(Vec::<(u32, u32)>::new());
        let batch = |calls: &[abi::Call]| {
            let value = match calls {
                [abi::Call::Open { path, flags, .. }] => {
                    assert_eq!(path, EXT_CTL_DEVICE);
                    assert_ne!(flags & abi::O_NOFOLLOW, 0);
                    log.borrow_mut().push((*flags, 0));
                    let stat = abi::Stat {
                        mode: abi::S_IFCHR | 0o644,
                        rdev: Some("ext-ctl".into()),
                        ..Default::default()
                    };
                    serde_json::json!({ "fd": 9, "stat": stat })
                }
                [
                    abi::Call::Ioctl {
                        fd: abi::FdRef::Fd(9),
                        request,
                        arg,
                    },
                ] => {
                    log.borrow_mut().last_mut().unwrap().1 = *request;
                    match *request {
                        EXT_IOC_STATUS => {
                            let req: ExtStatusReq = serde_json::from_value(arg.clone()).unwrap();
                            serde_json::to_value(ExtStatusResp {
                                class: req.class,
                                merged: false,
                                hierarchies: vec!["/etc".into()],
                                volatile: false,
                                active: vec![],
                                host_os_release: None,
                            })
                            .unwrap()
                        }
                        EXT_IOC_LIST => {
                            let req: ExtListReq = serde_json::from_value(arg.clone()).unwrap();
                            serde_json::to_value(ExtListResp {
                                class: req.class,
                                candidates: vec![],
                            })
                            .unwrap()
                        }
                        EXT_IOC_MERGE => {
                            let req: ExtMergeReq = serde_json::from_value(arg.clone()).unwrap();
                            serde_json::to_value(ExtMergeResp {
                                class: req.class,
                                active: vec![],
                                rejected: vec![],
                                reload_manager_requested: false,
                            })
                            .unwrap()
                        }
                        EXT_IOC_UNMERGE => {
                            let req: ExtUnmergeReq = serde_json::from_value(arg.clone()).unwrap();
                            serde_json::to_value(ExtUnmergeResp {
                                class: req.class,
                                unmerged: vec![],
                                reload_manager_requested: false,
                            })
                            .unwrap()
                        }
                        EXT_IOC_REFRESH => {
                            let req: ExtRefreshReq = serde_json::from_value(arg.clone()).unwrap();
                            serde_json::to_value(ExtRefreshResp {
                                class: req.class,
                                active: vec![],
                                rejected: vec![],
                                reload_manager_requested: false,
                            })
                            .unwrap()
                        }
                        other => panic!("unexpected ioctl 0x{other:x}"),
                    }
                }
                [abi::Call::Close { fd: abi::FdRef::Fd(9) }] => Value::Null,
                other => panic!("unexpected syscall {other:?}"),
            };
            Ok(abi::Results {
                results: vec![abi::Return::Ok(value)],
            })
        };

        let mut backend = OsExtCtlBackend::with_batch(&batch);
        backend
            .status(&ExtStatusReq {
                class: ExtensionClass::Confext,
            })
            .unwrap();
        backend
            .list(&ExtListReq {
                class: ExtensionClass::Sysext,
            })
            .unwrap();
        backend
            .merge(&ExtMergeReq {
                class: ExtensionClass::Confext,
                selector: None,
            })
            .unwrap();
        backend
            .unmerge(&ExtUnmergeReq {
                class: ExtensionClass::Confext,
            })
            .unwrap();
        backend
            .refresh(&ExtRefreshReq {
                class: ExtensionClass::Sysext,
                selector: Some(vec!["dev".into()]),
            })
            .unwrap();

        assert_eq!(
            *log.borrow(),
            vec![
                (abi::O_RDONLY | abi::O_NOFOLLOW, EXT_IOC_STATUS),
                (abi::O_RDONLY | abi::O_NOFOLLOW, EXT_IOC_LIST),
                (abi::O_RDWR | abi::O_NOFOLLOW, EXT_IOC_MERGE),
                (abi::O_RDWR | abi::O_NOFOLLOW, EXT_IOC_UNMERGE),
                (abi::O_RDWR | abi::O_NOFOLLOW, EXT_IOC_REFRESH),
            ]
        );

        // Non-char-device or wrong rdev fails closed with ENOTTY and closes fd.
        let closed = RefCell::new(false);
        let bad_dev = |calls: &[abi::Call]| {
            let value = match calls {
                [abi::Call::Open { .. }] => {
                    let stat = abi::Stat {
                        mode: abi::S_IFREG | 0o644,
                        rdev: None,
                        ..Default::default()
                    };
                    serde_json::json!({ "fd": 12, "stat": stat })
                }
                [abi::Call::Close { fd: abi::FdRef::Fd(12) }] => {
                    *closed.borrow_mut() = true;
                    Value::Null
                }
                other => panic!("unexpected syscall {other:?}"),
            };
            Ok(abi::Results {
                results: vec![abi::Return::Ok(value)],
            })
        };
        let mut bad_backend = OsExtCtlBackend::with_batch(&bad_dev);
        let err = bad_backend
            .status(&ExtStatusReq {
                class: ExtensionClass::Sysext,
            })
            .unwrap_err();
        assert_eq!(os_posix::errno_of(&err), Some(Errno::ENOTTY));
        assert!(*closed.borrow());
    }
}
