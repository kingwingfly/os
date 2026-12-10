//! `mount` and `umount` utilities.
use crate::findmnt::parse_mountinfo;
use abi::{mount_flags, umount_flags};
use os_core::cli::{
    parse,
    system::{Mount, Umount},
};
use std::io::{self, Write};
use std::path::Path;

pub(crate) trait MountBackend {
    fn read_mountinfo(&self) -> io::Result<String>;
    fn read_fstab(&self, path: &str) -> io::Result<String> {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "fstab not available",
        ))
    }
    fn resolve_mountpoint(&self, target: &str) -> String {
        normalize_mountpoint_target(target)
    }
    fn mount(
        &mut self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> io::Result<()>;
    fn umount2(&mut self, target: &str, flags: u32) -> io::Result<()>;
}

fn normalize_mountpoint_target(target: &str) -> String {
    let trimmed = target.trim_end_matches('/');
    if trimmed.is_empty() && target.starts_with('/') {
        "/".to_string()
    } else if trimmed.is_empty() {
        target.to_string()
    } else {
        trimmed.to_string()
    }
}

fn should_route_mount_via_mountd(
    uid: u32,
    source: Option<&str>,
    fstype: Option<&str>,
    flags: u64,
) -> bool {
    const TOPOLOGY_OR_REMOUNT: u64 =
        mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT;
    uid != 0
        || source.is_some_and(|s| s.starts_with("src:"))
        || (matches!(fstype, Some("hostfs" | "helperfs")) && (flags & TOPOLOGY_OR_REMOUNT) == 0)
}

struct OsMountBackend;

impl MountBackend for OsMountBackend {
    fn read_mountinfo(&self) -> io::Result<String> {
        std::fs::read_to_string("/proc/self/mountinfo")
    }

    fn read_fstab(&self, path: &str) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn resolve_mountpoint(&self, target: &str) -> String {
        if let Ok(canon) = Path::new(target).canonicalize() {
            return canon.to_string_lossy().into_owned();
        }
        if !target.starts_with('/')
            && let Ok(cwd) = std::env::current_dir()
        {
            return normalize_mountpoint_target(&cwd.join(target).to_string_lossy());
        }
        normalize_mountpoint_target(target)
    }

    fn mount(
        &mut self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> io::Result<()> {
        use abi::mount_ctl::MountRequest;
        let uid = crate::mountctl::current_uid().map_err(io::Error::other)?;
        if should_route_mount_via_mountd(uid, source, fstype, flags) {
            let target = crate::mountctl::absolute(target);
            let options = data.map(str::to_owned);
            let request = if flags & mount_flags::MS_REMOUNT != 0 {
                MountRequest::Remount {
                    target,
                    flags,
                    options,
                }
            } else {
                MountRequest::Attach {
                    source_id: source.filter(|s| s.starts_with("src:")).map(str::to_owned),
                    source: source.unwrap_or_default().into(),
                    target,
                    fstype: fstype.unwrap_or_default().into(),
                    flags,
                    options,
                    target_pid: None,
                }
            };
            return crate::mountctl::mutate(uid, &request);
        }
        os_posix::mount(
            source.map(Path::new),
            Path::new(target),
            fstype,
            flags,
            data,
        )
    }

    fn umount2(&mut self, target: &str, flags: u32) -> io::Result<()> {
        use abi::mount_ctl::{MountErrorKind, MountRequest, MountResponse};
        let uid = crate::mountctl::current_uid().map_err(io::Error::other)?;
        if uid != 0 {
            // A no-follow path is resolved by exact mountpoint in mountd.
            let target = if flags & umount_flags::UMOUNT_NOFOLLOW != 0 {
                crate::mountctl::absolute(target)
            } else {
                self.resolve_mountpoint(target)
            };
            return crate::mountctl::mutate(
                uid,
                &MountRequest::Detach {
                    target,
                    lazy: flags & umount_flags::MNT_DETACH != 0,
                    force: flags & umount_flags::MNT_FORCE != 0,
                    target_pid: None,
                },
            );
        }
        os_posix::umount2(Path::new(target), flags).map_err(|e| {
            if os_posix::errno_of(&e) == Some(abi::Errno::EBUSY) {
                let req = MountRequest::BusyProcesses {
                    target: self.resolve_mountpoint(target),
                };
                let processes = match crate::mountctl::request(uid, &req) {
                    Ok(MountResponse::Busy { processes }) => processes,
                    _ => vec![],
                };
                return io::Error::other(crate::mountctl::diagnostic(
                    abi::Errno::EBUSY,
                    &MountErrorKind::Busy { processes },
                    "",
                ));
            }
            e
        })
    }
}

pub(crate) fn parse_mount_options(options: &[String]) -> (u64, String) {
    parse_mount_options_with_base(0, options)
}

pub(crate) fn parse_mount_options_with_base(
    initial_flags: u64,
    options: &[String],
) -> (u64, String) {
    let mut flags: u64 = initial_flags;
    let mut fs_data: Vec<String> = Vec::new();
    for group in options {
        for raw in group.split(',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            match token {
                "ro" | "rdonly" => flags |= mount_flags::MS_RDONLY,
                "rw" => flags &= !mount_flags::MS_RDONLY,
                "nosuid" => flags |= mount_flags::MS_NOSUID,
                "suid" => flags &= !mount_flags::MS_NOSUID,
                "nodev" => flags |= mount_flags::MS_NODEV,
                "dev" => flags &= !mount_flags::MS_NODEV,
                "noexec" => flags |= mount_flags::MS_NOEXEC,
                "exec" => flags &= !mount_flags::MS_NOEXEC,
                "nosymfollow" => flags |= mount_flags::MS_NOSYMFOLLOW,
                "symfollow" => flags &= !mount_flags::MS_NOSYMFOLLOW,
                "sync" => flags |= mount_flags::MS_SYNCHRONOUS,
                "async" => flags &= !mount_flags::MS_SYNCHRONOUS,
                "dirsync" => flags |= mount_flags::MS_DIRSYNC,
                "nodirsync" => flags &= !mount_flags::MS_DIRSYNC,
                "remount" => flags |= mount_flags::MS_REMOUNT,
                "bind" => flags |= mount_flags::MS_BIND,
                "rbind" => flags |= mount_flags::MS_BIND | mount_flags::MS_REC,
                "move" => flags |= mount_flags::MS_MOVE,
                "noatime" => {
                    flags = (flags & !(mount_flags::MS_RELATIME | mount_flags::MS_STRICTATIME))
                        | mount_flags::MS_NOATIME;
                }
                "atime" => flags &= !mount_flags::MS_NOATIME,
                "nodiratime" => flags |= mount_flags::MS_NODIRATIME,
                "diratime" => flags &= !mount_flags::MS_NODIRATIME,
                "relatime" => {
                    flags = (flags & !(mount_flags::MS_NOATIME | mount_flags::MS_STRICTATIME))
                        | mount_flags::MS_RELATIME;
                }
                "norelatime" => flags &= !mount_flags::MS_RELATIME,
                "strictatime" => {
                    flags = (flags & !(mount_flags::MS_NOATIME | mount_flags::MS_RELATIME))
                        | mount_flags::MS_STRICTATIME;
                }
                "nostrictatime" => flags &= !mount_flags::MS_STRICTATIME,
                "lazytime" => flags |= mount_flags::MS_LAZYTIME,
                "nolazytime" => flags &= !mount_flags::MS_LAZYTIME,
                "silent" => flags |= mount_flags::MS_SILENT,
                "loud" => flags &= !mount_flags::MS_SILENT,
                "private" => flags |= mount_flags::MS_PRIVATE,
                "rprivate" => flags |= mount_flags::MS_PRIVATE | mount_flags::MS_REC,
                "shared" => flags |= mount_flags::MS_SHARED,
                "rshared" => flags |= mount_flags::MS_SHARED | mount_flags::MS_REC,
                "slave" => flags |= mount_flags::MS_SLAVE,
                "rslave" => flags |= mount_flags::MS_SLAVE | mount_flags::MS_REC,
                "unbindable" => flags |= mount_flags::MS_UNBINDABLE,
                "runbindable" => flags |= mount_flags::MS_UNBINDABLE | mount_flags::MS_REC,
                "defaults" => {
                    flags &= !(mount_flags::MS_RDONLY
                        | mount_flags::MS_NOSUID
                        | mount_flags::MS_NODEV
                        | mount_flags::MS_NOEXEC
                        | mount_flags::MS_SYNCHRONOUS);
                }
                other => fs_data.push(other.to_string()),
            }
        }
    }
    (flags, fs_data.join(","))
}

fn apply_cli_mount_modifiers(mut flags: u64, parsed: &Mount) -> u64 {
    if parsed.read_only {
        flags |= mount_flags::MS_RDONLY;
    }
    if parsed.read_write {
        flags &= !mount_flags::MS_RDONLY;
    }
    if parsed.bind {
        flags |= mount_flags::MS_BIND;
    }
    if parsed.rbind {
        flags |= mount_flags::MS_BIND | mount_flags::MS_REC;
    }
    if parsed.move_mount {
        flags |= mount_flags::MS_MOVE;
    }
    if parsed.make_private {
        flags |= mount_flags::MS_PRIVATE;
    }
    if parsed.make_shared {
        flags |= mount_flags::MS_SHARED;
    }
    if parsed.make_slave {
        flags |= mount_flags::MS_SLAVE;
    }
    if parsed.make_unbindable {
        flags |= mount_flags::MS_UNBINDABLE;
    }
    if parsed.make_rprivate {
        flags |= mount_flags::MS_PRIVATE | mount_flags::MS_REC;
    }
    if parsed.make_rshared {
        flags |= mount_flags::MS_SHARED | mount_flags::MS_REC;
    }
    if parsed.make_rslave {
        flags |= mount_flags::MS_SLAVE | mount_flags::MS_REC;
    }
    if parsed.make_runbindable {
        flags |= mount_flags::MS_UNBINDABLE | mount_flags::MS_REC;
    }
    flags
}

fn check_unsupported_mount_flags(args: &[String]) -> Result<(), String> {
    for arg in args {
        if arg == "--" {
            break;
        }
        for bad in ["-L", "--label", "-U", "--uuid", "-N", "--namespace", "-f", "--fake"] {
            if arg == bad
                || (bad.starts_with("--") && arg.starts_with(&format!("{bad}=")))
                || (bad.len() == 2
                    && arg.starts_with('-')
                    && !arg.starts_with("--")
                    && arg[1..].starts_with(&bad[1..]))
            {
                return Err(format!("mount: unsupported option '{arg}'"));
            }
        }
    }
    Ok(())
}

fn check_unsupported_umount_flags(args: &[String]) -> Result<(), String> {
    for arg in args {
        if arg == "--" {
            break;
        }
        for bad in [
            "-a",
            "--all",
            "-R",
            "--recursive",
            "-O",
            "--test-opts",
            "-t",
            "--types",
            "-N",
            "--namespace",
        ] {
            if arg == bad
                || (bad.starts_with("--") && arg.starts_with(&format!("{bad}=")))
                || (bad.len() == 2
                    && arg.starts_with('-')
                    && !arg.starts_with("--")
                    && arg[1..].starts_with(&bad[1..]))
            {
                return Err(format!("umount: unsupported option '{arg}'"));
            }
        }
    }
    Ok(())
}

fn matches_type_filter(fstype: &str, filter: &str) -> bool {
    let mut positive = Vec::new();
    let mut negative = Vec::new();
    for item in filter.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(neg) = item.strip_prefix("no")
            && !neg.is_empty()
        {
            negative.push(neg);
        } else {
            positive.push(item);
        }
    }
    if negative.contains(&fstype) {
        return false;
    }
    positive.is_empty() || positive.contains(&fstype)
}

fn mount_fstab_entry(
    entry: &abi::boot::FstabEntry,
    extra_options: &[String],
    parsed_cli: &Mount,
    backend: &mut impl MountBackend,
) -> io::Result<()> {
    let fopts = entry.parsed_options();
    let (merged_flags, extra_data) = parse_mount_options_with_base(fopts.mount_flags, extra_options);
    let flags = apply_cli_mount_modifiers(merged_flags, parsed_cli);
    let mut data_parts = Vec::new();
    if !fopts.fs_data.is_empty() {
        data_parts.push(fopts.fs_data);
    }
    if !extra_data.is_empty() {
        data_parts.push(extra_data);
    }
    let data = data_parts.join(",");
    let data_opt = (!data.is_empty()).then_some(data.as_str());
    let resolved_src = abi::boot::resolve_fstab_source(&entry.spec, &entry.vfstype);
    let is_bind = (flags & mount_flags::MS_BIND) != 0;
    let fstype = if is_bind || entry.vfstype == "none" || entry.vfstype == "auto" {
        None
    } else {
        Some(entry.vfstype.as_str())
    };
    backend.mount(Some(&resolved_src), &entry.file, fstype, flags, data_opt)
}

pub(crate) fn run_mount_with(
    args: &[String],
    backend: &mut impl MountBackend,
) -> (String, Vec<String>, i32) {
    if let Err(msg) = check_unsupported_mount_flags(args) {
        return (String::new(), vec![msg], 2);
    }
    let parsed = match parse::<Mount>(args) {
        Ok(m) => m,
        Err(msg) => return (String::new(), vec![msg], 2),
    };

    let fstab_path = parsed.fstab.as_deref().unwrap_or(abi::boot::FSTAB_PATH);

    // `mount -a` (`--all`): mount every non-`noauto` entry from fstab that is not yet mounted.
    if parsed.all {
        if !parsed.operands.is_empty() {
            return (
                String::new(),
                vec!["mount: -a cannot be combined with explicit operands".into()],
                2,
            );
        }
        let text = match backend.read_fstab(fstab_path) {
            Ok(t) => t,
            Err(err) => {
                return (
                    String::new(),
                    vec![format!("mount: cannot read {fstab_path}: {err}")],
                    1,
                );
            }
        };
        let mounted_targets: std::collections::BTreeSet<String> = backend
            .read_mountinfo()
            .map(|mi| parse_mountinfo(&mi).into_iter().map(|r| r.target).collect())
            .unwrap_or_default();
        let mut errs = Vec::new();
        let mut exit_code = 0;
        for entry in abi::boot::parse_fstab(&text) {
            if entry.is_swap_or_ignore() {
                continue;
            }
            let fopts = entry.parsed_options();
            if fopts.noauto {
                continue;
            }
            if let Some(ref tf) = parsed.types
                && !matches_type_filter(&entry.vfstype, tf)
            {
                continue;
            }
            if let Some(ref topts) = parsed.test_opts
                && !abi::boot::matches_test_opts(&entry, topts)
            {
                continue;
            }
            let norm_target = normalize_mountpoint_target(&entry.file);
            if mounted_targets.contains(&norm_target) {
                continue;
            }
            if let Err(err) = mount_fstab_entry(&entry, &parsed.options, &parsed, backend)
                && !fopts.nofail
            {
                errs.push(format!("mount: {}: {err}", entry.file));
                exit_code = 32;
            }
        }
        return (String::new(), errs, exit_code);
    }

    let (prelim_flags, data) = parse_mount_options(&parsed.options);
    let mut flags = apply_cli_mount_modifiers(prelim_flags, &parsed);

    let propagation_mask = mount_flags::MS_PRIVATE
        | mount_flags::MS_SHARED
        | mount_flags::MS_SLAVE
        | mount_flags::MS_UNBINDABLE;
    let has_action = flags != 0
        || !parsed.options.is_empty()
        || parsed.read_only
        || parsed.read_write
        || parsed.bind
        || parsed.rbind
        || parsed.move_mount;

    // Listing mode: `mount` or `mount -t <fstype>` with zero operands and no action flags.
    if parsed.operands.is_empty() && !has_action {
        let text = match backend.read_mountinfo() {
            Ok(t) => t,
            Err(err) => {
                return (
                    String::new(),
                    vec![format!("mount: cannot read /proc/self/mountinfo: {err}")],
                    1,
                );
            }
        };
        let mut out = String::new();
        for rec in parse_mountinfo(&text) {
            if let Some(filter) = parsed.types.as_deref()
                && !matches_type_filter(&rec.fstype, filter)
            {
                continue;
            }
            out.push_str(&format!(
                "{} on {} type {} ({})\n",
                rec.display_source(),
                rec.target,
                rec.fstype,
                rec.combined_options()
            ));
        }
        return (out, Vec::new(), 0);
    }

    let data_opt = (!data.is_empty()).then_some(data.as_str());
    let is_propagation_only = (flags & propagation_mask) != 0
        && (flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE | mount_flags::MS_REMOUNT)) == 0
        && parsed.types.is_none();

    let (source, target, fstype): (Option<&str>, &str, Option<&str>) = if is_propagation_only {
        if parsed.operands.len() != 1 {
            return (
                String::new(),
                vec!["mount: propagation operations require a single TARGET".into()],
                2,
            );
        }
        (None, &parsed.operands[0], None)
    } else if (flags & (mount_flags::MS_BIND | mount_flags::MS_MOVE)) != 0
        && (flags & mount_flags::MS_REMOUNT) == 0
    {
        if parsed.operands.len() != 2 {
            return (
                String::new(),
                vec!["mount: bind and move operations require SOURCE and TARGET".into()],
                2,
            );
        }
        (Some(&parsed.operands[0]), &parsed.operands[1], None)
    } else if (flags & mount_flags::MS_REMOUNT) != 0 && parsed.operands.len() == 1 {
        (None, &parsed.operands[0], parsed.types.as_deref())
    } else {
        match parsed.operands.as_slice() {
            [src, tgt] => {
                let inferred = parsed.types.as_deref().or_else(|| {
                    (abi::contract::FsType::parse(src).is_ok() || src == "sysfs")
                        .then_some(src.as_str())
                });
                let inferred = inferred.or_else(|| {
                    (src.starts_with("volume:")
                        || src.starts_with("remote:volume:")
                        || src.starts_with("remote:snapshot:")
                        || src.starts_with("snapshot:")
                        || src.starts_with("oci:")
                        || src.starts_with("/dev/loop"))
                    .then_some("cowfs")
                });
                (Some(src.as_str()), tgt.as_str(), inferred)
            }
            [target] if parsed.types.is_some() => (None, target, parsed.types.as_deref()),
            [only] => {
                // Single-operand fstab lookup (`mount /mnt/target` or `mount UUID=...`).
                if let Ok(text) = backend.read_fstab(fstab_path) {
                    let norm = normalize_mountpoint_target(only);
                    let entries = abi::boot::parse_fstab(&text);
                    if let Some(entry) = entries.into_iter().find(|e| {
                        normalize_mountpoint_target(&e.file) == norm || e.spec == *only
                    }) {
                        return match mount_fstab_entry(&entry, &parsed.options, &parsed, backend) {
                            Ok(()) => (String::new(), Vec::new(), 0),
                            Err(err) => (
                                String::new(),
                                vec![format!("mount: {}: {err}", entry.file)],
                                32,
                            ),
                        };
                    }
                }
                return (
                    String::new(),
                    vec![format!(
                        "mount: {only}: can't find in {fstab_path} (specify SOURCE and TARGET)"
                    )],
                    1,
                );
            }
            _ => {
                return (
                    String::new(),
                    vec![
                        "mount: missing mount source and target; mount -h shows how to use it"
                            .into(),
                    ],
                    2,
                );
            }
        }
    };

    if (flags & mount_flags::MS_REMOUNT) != 0
        && let Ok(text) = backend.read_mountinfo()
    {
        let norm_target = backend.resolve_mountpoint(target);
        if let Some(rec) = parse_mountinfo(&text)
            .into_iter()
            .rev()
            .find(|r| r.target == norm_target)
        {
            let (seed_flags, _) = parse_mount_options(std::slice::from_ref(&rec.mount_opts));
            let (recomputed, _) = parse_mount_options_with_base(seed_flags, &parsed.options);
            flags = apply_cli_mount_modifiers(recomputed, &parsed);
        }
    }

    if let Err(err) = backend.mount(source, target, fstype, flags, data_opt) {
        return (String::new(), vec![format!("mount: {target}: {err}")], 32);
    }
    (String::new(), Vec::new(), 0)
}

pub(crate) fn run_umount_with(
    args: &[String],
    backend: &mut impl MountBackend,
) -> (Vec<String>, i32) {
    if let Err(msg) = check_unsupported_umount_flags(args) {
        return (vec![msg], 2);
    }
    let parsed = match parse::<Umount>(args) {
        Ok(u) => u,
        Err(msg) => return (vec![msg], 2),
    };
    let mut flags: u32 = 0;
    if parsed.lazy {
        flags |= umount_flags::MNT_DETACH;
    }
    if parsed.force {
        flags |= umount_flags::MNT_FORCE;
    }
    if parsed.no_canonicalize {
        flags |= umount_flags::UMOUNT_NOFOLLOW;
    }
    let mut errs = Vec::new();
    let mut status = 0;
    for target in &parsed.targets {
        if let Err(err) = backend.umount2(target, flags) {
            errs.push(format!("umount: {target}: {err}"));
            status = 32;
        }
    }
    (errs, status)
}

pub fn run_mount(args: &[String]) -> i32 {
    let mut backend = OsMountBackend;
    let (out, errs, code) = run_mount_with(args, &mut backend);
    if !out.is_empty() && io::stdout().write_all(out.as_bytes()).is_err() {
        return 1;
    }
    for err in errs {
        eprintln!("{err}");
    }
    code
}

pub fn run_umount(args: &[String]) -> i32 {
    let mut backend = OsMountBackend;
    let (errs, code) = run_umount_with(args, &mut backend);
    for err in errs {
        eprintln!("{err}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedMount {
        source: Option<String>,
        target: String,
        fstype: Option<String>,
        flags: u64,
        data: Option<String>,
    }

    #[derive(Default)]
    struct MockMountBackend {
        mountinfo: String,
        mounts: Vec<RecordedMount>,
        umounts: Vec<(String, u32)>,
        fail_errno: Option<i32>,
    }

    impl MountBackend for MockMountBackend {
        fn read_mountinfo(&self) -> io::Result<String> {
            Ok(self.mountinfo.clone())
        }

        fn mount(
            &mut self,
            source: Option<&str>,
            target: &str,
            fstype: Option<&str>,
            flags: u64,
            data: Option<&str>,
        ) -> io::Result<()> {
            if let Some(code) = self.fail_errno {
                return Err(io::Error::from_raw_os_error(code));
            }
            self.mounts.push(RecordedMount {
                source: source.map(ToOwned::to_owned),
                target: target.to_string(),
                fstype: fstype.map(ToOwned::to_owned),
                flags,
                data: data.map(ToOwned::to_owned),
            });
            Ok(())
        }

        fn umount2(&mut self, target: &str, flags: u32) -> io::Result<()> {
            if let Some(code) = self.fail_errno {
                return Err(io::Error::from_raw_os_error(code));
            }
            self.umounts.push((target.to_string(), flags));
            Ok(())
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn mount_option_parser_combines_vfs_flags_and_fs_data_in_order() {
        let (flags, data) = parse_mount_options(&s(&[
            "ro,nosuid,nodev,noexec,size=64m,rw,ro,mode=0755,nosymfollow",
        ]));
        assert_eq!(
            flags,
            mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC
                | mount_flags::MS_NOSYMFOLLOW
        );
        assert_eq!(data, "size=64m,mode=0755");
    }

    #[test]
    fn mount_dispatches_list_tmpfs_bind_remount_propagation_and_rejects_unsupported_flags() {
        let mut backend = MockMountBackend {
            mountinfo: "1 1 0:1 / / rw - r2 r2 rw\n2 1 0:2 / /mnt rw - tmpfs scratch rw,size=4m\n"
                .into(),
            ..Default::default()
        };

        let (listed, errs, code) = run_mount_with(&s(&["-t", "tmpfs"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(listed, "scratch on /mnt type tmpfs (rw,size=4m)\n");

        let (_, errs, code) = run_mount_with(
            &s(&["-t", "tmpfs", "-o", "noexec,size=16m", "scratch", "/mnt"]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(
            backend.mounts.pop().unwrap(),
            RecordedMount {
                source: Some("scratch".into()),
                target: "/mnt".into(),
                fstype: Some("tmpfs".into()),
                flags: mount_flags::MS_NOEXEC,
                data: Some("size=16m".into()),
            }
        );

        let (_, _, code) = run_mount_with(&s(&["--rbind", "/src", "/dst"]), &mut backend);
        assert_eq!(code, 0);
        assert_eq!(
            backend.mounts.pop().unwrap(),
            RecordedMount {
                source: Some("/src".into()),
                target: "/dst".into(),
                fstype: None,
                flags: mount_flags::MS_BIND | mount_flags::MS_REC,
                data: None,
            }
        );

        let (_, _, code) = run_mount_with(&s(&["-o", "remount,ro", "/mnt"]), &mut backend);
        assert_eq!(code, 0);
        assert_eq!(
            backend.mounts.pop().unwrap(),
            RecordedMount {
                source: None,
                target: "/mnt".into(),
                fstype: None,
                flags: mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY,
                data: None,
            }
        );

        let (_, _, code) = run_mount_with(&s(&["--make-shared", "/mnt"]), &mut backend);
        assert_eq!(code, 0);
        assert_eq!(
            backend.mounts.pop().unwrap(),
            RecordedMount {
                source: None,
                target: "/mnt".into(),
                fstype: None,
                flags: mount_flags::MS_SHARED,
                data: None,
            }
        );

        for unsupported in ["-L", "-U", "-N", "-f"] {
            let (_, errs, bad_code) = run_mount_with(&s(&[unsupported]), &mut backend);
            assert_eq!(bad_code, 2, "flag {unsupported}");
            assert!(errs[0].contains("unsupported option"), "errs={errs:?}");
        }
    }

    #[test]
    fn mount_supports_fstab_all_single_target_nofail_noauto_and_netdev() {
        #[derive(Default)]
        struct FstabMock {
            mountinfo: String,
            fstab: String,
            mounts: Vec<RecordedMount>,
            fail_targets: Vec<String>,
        }
        impl MountBackend for FstabMock {
            fn read_mountinfo(&self) -> io::Result<String> {
                Ok(self.mountinfo.clone())
            }
            fn read_fstab(&self, _path: &str) -> io::Result<String> {
                Ok(self.fstab.clone())
            }
            fn mount(
                &mut self,
                source: Option<&str>,
                target: &str,
                fstype: Option<&str>,
                flags: u64,
                data: Option<&str>,
            ) -> io::Result<()> {
                if self.fail_targets.iter().any(|t| t == target) {
                    return Err(io::Error::other("simulated unavailable device"));
                }
                self.mounts.push(RecordedMount {
                    source: source.map(str::to_string),
                    target: target.to_string(),
                    fstype: fstype.map(str::to_string),
                    flags,
                    data: data.map(str::to_string),
                });
                Ok(())
            }
            fn umount2(&mut self, _target: &str, _flags: u32) -> io::Result<()> {
                Ok(())
            }
        }

        let mut mock = FstabMock {
            mountinfo: "1 1 0:1 / / rw - cowfs volume:root rw\n".into(),
            fstab: "\
UUID=root        /            cowfs    rw,relatime,subvol=@       0 1
tmpfs            /tmp/scratch tmpfs    rw,nosuid,nodev,mode=1777  0 0
tmpfs            /tmp/manual  tmpfs    rw,noauto                  0 0
cloud-public     /mnt/public  sharefs  ro,nofail,_netdev          0 0
tmpfs            /tmp/optfail tmpfs    rw,nofail                  0 0
"
            .into(),
            mounts: Vec::new(),
            fail_targets: vec!["/tmp/optfail".into()],
        };

        // `mount -a -O no_netdev`: skips `/`, skips `noauto`, skips `_netdev`, tolerates `nofail`.
        let (_, errs, code) = run_mount_with(&s(&["-a", "-O", "no_netdev"]), &mut mock);
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(mock.mounts.len(), 1);
        assert_eq!(mock.mounts[0].target, "/tmp/scratch");
        assert_eq!(mock.mounts[0].data.as_deref(), Some("mode=1777"));

        // Explicit single-target lookup mounts a `noauto` entry!
        let (_, errs, code) = run_mount_with(&s(&["/tmp/manual"]), &mut mock);
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(mock.mounts.last().unwrap().target, "/tmp/manual");
    }

    #[test]
    fn mount_fstab_strict_error_custom_fstab_path_and_missing_target() {
        #[derive(Default)]
        struct CustomFstabMock {
            mountinfo: String,
            fstabs: std::collections::BTreeMap<String, String>,
            mounts: Vec<RecordedMount>,
            fail_targets: Vec<String>,
        }
        impl MountBackend for CustomFstabMock {
            fn read_mountinfo(&self) -> io::Result<String> {
                Ok(self.mountinfo.clone())
            }
            fn read_fstab(&self, path: &str) -> io::Result<String> {
                self.fstabs
                    .get(path)
                    .cloned()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such fstab"))
            }
            fn mount(
                &mut self,
                source: Option<&str>,
                target: &str,
                fstype: Option<&str>,
                flags: u64,
                data: Option<&str>,
            ) -> io::Result<()> {
                if self.fail_targets.iter().any(|t| t == target) {
                    return Err(io::Error::other("simulated strict failure"));
                }
                self.mounts.push(RecordedMount {
                    source: source.map(str::to_string),
                    target: target.to_string(),
                    fstype: fstype.map(str::to_string),
                    flags,
                    data: data.map(str::to_string),
                });
                Ok(())
            }
            fn umount2(&mut self, _target: &str, _flags: u32) -> io::Result<()> {
                Ok(())
            }
        }

        let mut mock = CustomFstabMock {
            mountinfo: "1 1 0:1 / / rw - cowfs volume:root rw\n".into(),
            fstabs: std::collections::BTreeMap::from([
                (
                    abi::boot::FSTAB_PATH.to_string(),
                    "\
tmpfs /mnt/strict-fail tmpfs rw 0 0
tmpfs /mnt/still-runs  tmpfs rw 0 0
"
                    .to_string(),
                ),
                (
                    "/etc/fstab.alt".to_string(),
                    "tmpfs /mnt/from-alt tmpfs rw,noexec 0 0\n".to_string(),
                ),
            ]),
            mounts: Vec::new(),
            fail_targets: vec!["/mnt/strict-fail".into()],
        };

        // `mount -a` fails with exit 32 on strict non-`nofail` failure (still mounts remaining).
        let (_, errs, code) = run_mount_with(&s(&["-a"]), &mut mock);
        assert_eq!(code, 32);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("/mnt/strict-fail"), "errs={errs:?}");
        assert_eq!(mock.mounts.len(), 1);
        assert_eq!(mock.mounts[0].target, "/mnt/still-runs");

        // `mount -a --fstab /etc/fstab.alt` reads the custom fstab file.
        mock.mounts.clear();
        let (_, errs, code) =
            run_mount_with(&s(&["-a", "--fstab", "/etc/fstab.alt"]), &mut mock);
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(mock.mounts.len(), 1);
        assert_eq!(mock.mounts[0].target, "/mnt/from-alt");
        assert_eq!(mock.mounts[0].flags, mount_flags::MS_NOEXEC);

        // `mount -a --fstab /etc/missing` fails with exit 1.
        let (_, errs, code) = run_mount_with(&s(&["-a", "--fstab", "/etc/missing"]), &mut mock);
        assert_eq!(code, 1);
        assert!(errs[0].contains("/etc/missing"), "errs={errs:?}");

        // `mount <missing-target>` (single operand not present in fstab) exits 1 cleanly.
        let (_, errs, code) = run_mount_with(&s(&["/mnt/not-in-fstab"]), &mut mock);
        assert_eq!(code, 1);
        assert!(errs[0].contains("can't find in"), "errs={errs:?}");

        // `mount -a` combined with operands exits 2.
        let (_, errs, code) = run_mount_with(&s(&["-a", "/mnt/extra"]), &mut mock);
        assert_eq!(code, 2);
        assert!(errs[0].contains("cannot be combined"), "errs={errs:?}");
    }

    #[test]
    fn umount_supports_lazy_force_no_canonicalize_multiple_targets_and_rejects_unsupported() {
        let mut backend = MockMountBackend::default();
        let (errs, code) =
            run_umount_with(&s(&["-l", "-f", "-c", "/mnt/a", "/mnt/b"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        let expected_flags =
            umount_flags::MNT_DETACH | umount_flags::MNT_FORCE | umount_flags::UMOUNT_NOFOLLOW;
        assert_eq!(
            backend.umounts,
            vec![
                ("/mnt/a".into(), expected_flags),
                ("/mnt/b".into(), expected_flags),
            ]
        );

        for unsupported in ["-a", "-R", "-O", "-t", "-N"] {
            let (errs, bad_code) = run_umount_with(&s(&[unsupported, "/mnt"]), &mut backend);
            assert_eq!(bad_code, 2, "flag {unsupported}");
            assert!(errs[0].contains("unsupported option"), "errs={errs:?}");
        }
    }

    #[test]
    fn remount_seeds_current_mountinfo_vfs_flags_and_applies_explicit_overrides() {
        let mut backend = MockMountBackend {
            mountinfo: "\
1 1 0:1 / / rw,relatime - cloud cloud rw
2 1 0:2 / /mnt/local/proj rw,nosuid,nodev,relatime - hostfs proj rw,user_id=1000
3 1 0:3 / /srv ro,nosuid,nodev,noexec,noatime,nosymfollow - tmpfs srv rw
4 3 0:4 / /srv rw,nodev,relatime - tmpfs top rw
"
            .into(),
            ..Default::default()
        };

        // User remount (`mount -o remount,ro /mnt/local/proj/`) preserves locked `nosuid,nodev`
        // and `relatime` instead of clearing them (which would fail with EPERM).
        let (_, errs, code) =
            run_mount_with(&s(&["-o", "remount,ro", "/mnt/local/proj/"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(
            backend.mounts.pop().unwrap().flags,
            mount_flags::MS_REMOUNT
                | mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_RELATIME
        );

        // Stacked mounts at `/srv`: picks the topmost visible mount (id 4: `rw,nodev,relatime`),
        // preserves `nodev`, overrides `relatime` -> `strictatime`, and applies `-r`.
        let (_, errs, code) = run_mount_with(
            &s(&["-r", "-o", "remount,strictatime,noexec", "/srv"]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(
            backend.mounts.pop().unwrap().flags,
            mount_flags::MS_REMOUNT
                | mount_flags::MS_RDONLY
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC
                | mount_flags::MS_STRICTATIME
        );

        // Explicit clearing (`exec`, `suid`, `-w`) clears previously set flags while preserving `nodev`.
        backend.mountinfo = "3 1 0:3 / /srv ro,nosuid,nodev,noexec,noatime - tmpfs srv rw\n".into();
        let (_, errs, code) = run_mount_with(
            &s(&["-w", "-o", "remount,exec,suid,relatime", "/srv"]),
            &mut backend,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert_eq!(
            backend.mounts.pop().unwrap().flags,
            mount_flags::MS_REMOUNT | mount_flags::MS_NODEV | mount_flags::MS_RELATIME
        );
    }

    #[test]
    fn root_hostfs_and_helperfs_mounts_route_via_mountd_unless_topology_or_remount() {
        let mut backend = MockMountBackend::default();
        let (_, errs, code) =
            run_mount_with(&s(&["-t", "hostfs", "/mnt/local/project"]), &mut backend);
        assert_eq!(code, 0, "errs={errs:?}");
        let rec = backend.mounts.pop().unwrap();
        assert_eq!(rec.source, None);
        assert_eq!(rec.target, "/mnt/local/project");
        assert_eq!(rec.fstype.as_deref(), Some("hostfs"));
        assert_eq!(rec.flags, 0);
        assert!(should_route_mount_via_mountd(
            0,
            rec.source.as_deref(),
            rec.fstype.as_deref(),
            rec.flags,
        ));

        // `hostfs` and `helperfs` attachments route through `mountd` even for uid 0 so ungranted
        // CLI attempts receive `mountd`'s `"Choose a folder in Mounts..."` / `EACCES` error.
        assert!(should_route_mount_via_mountd(0, None, Some("hostfs"), 0));
        assert!(should_route_mount_via_mountd(
            0,
            Some("dir"),
            Some("helperfs"),
            mount_flags::MS_RDONLY,
        ));
        // Topology/remount flags keep direct root kernel dispatch unless a `src:` handle is used.
        assert!(!should_route_mount_via_mountd(
            0,
            None,
            Some("hostfs"),
            mount_flags::MS_REMOUNT,
        ));
        assert!(!should_route_mount_via_mountd(
            0,
            Some("/src"),
            Some("hostfs"),
            mount_flags::MS_BIND,
        ));
        assert!(!should_route_mount_via_mountd(
            0,
            Some("/src"),
            Some("helperfs"),
            mount_flags::MS_MOVE,
        ));
        // Non-grant root filesystems still go directly to `os_posix::mount`; `src:` and non-root
        // always route through `mountd`.
        assert!(!should_route_mount_via_mountd(
            0,
            Some("scratch"),
            Some("tmpfs"),
            0,
        ));
        assert!(should_route_mount_via_mountd(
            0,
            Some("src:saved-1"),
            Some("opfs"),
            0,
        ));
        assert!(should_route_mount_via_mountd(
            60001,
            None,
            Some("hostfs"),
            mount_flags::MS_REMOUNT,
        ));
        assert!(should_route_mount_via_mountd(
            60001,
            Some("scratch"),
            Some("tmpfs"),
            0,
        ));
    }
}
