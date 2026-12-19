//! `cowfs` volume, subvolume, snapshot, fork, Merkle delta stream (`send`/`receive`), and GC
//! administrative CLI (`docs/architecture/contract.md` §2.15, §2.16, §5; Blueprint §3.1).

use abi::Errno;
use abi::contract::{Durability, cowfs_ioctl};
use abi::registry::{
    CowfsOciExportReq, CowfsOciExportResp, CowfsOciImportReq, CowfsOciImportResp, CowfsOciPullReq,
    CowfsOciPullResp, CowfsOciPushReq, CowfsOciPushResp,
};
use abi::volume::{
    BlkInfoResp, BlkLeaseResp, CowfsForkReq, CowfsForkResp, CowfsGcReq, CowfsGcResp, CowfsInfoResp,
    CowfsReceiveReq, CowfsReceiveResp, CowfsSendReq, CowfsSendResp, CowfsSnapDeleteReq,
    CowfsSnapListResp, CowfsSnapshotReq, CowfsSnapshotResp, CowfsSubvolReq, CowfsSubvolResp,
};
use std::io;
#[cfg(unix)]
use std::os::fd::{FromRawFd, IntoRawFd};
#[cfg(target_os = "wasi")]
use std::os::wasi::io::{FromRawFd, IntoRawFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const USAGE: &str = "Usage: cowfs <command> [options] ...\n\n\
Commands:\n\
  info [--json] [TARGET]                                   Show volume metadata\n\
  subvol list [--json] [TARGET]                            List subvolumes\n\
  subvol create [--json] [TARGET] <NAME>                   Create subvolume\n\
  subvol delete [--json] [TARGET] <NAME>                   Delete subvolume (refuses @)\n\
  snapshot list [--json] [TARGET]                          List named snapshots\n\
  snapshot create [--json] [TARGET] <NAME>                 Create O(1) snapshot\n\
  snapshot delete [TARGET] <NAME>                          Delete named snapshot\n\
  fork [--snapshot SNAP] [--ephemeral] [--json] [TARGET] <NEW_VOLUME>\n\
                                                           Create O(1) volume fork\n\
  send [--parent SNAP] [--archive] [-o FILE] [-v] [TARGET] [SNAP]\n\
                                                           Emit OSCOWS1 stream or .cowpack archive\n\
  receive [--snapshot|--name NAME] [--volume VOL] [-i FILE] [--json] [TARGET]\n\
                                                           Verify and atomically receive OSCOWS1 stream\n\
  gc [--grace SECS] [--json] [TARGET]                      Run reachability mark-and-sweep GC\n\
  push [--snapshot SNAP] [--tar] [--shard-max N] [--json] [TARGET] <OCI_REF>\n\
                                                           Push cowfs snapshot or OCI tar image to registry\n\
  pull [--snapshot NAME] [--volume VOL] [--trust FILE] [--initial-epoch FILE] [--json] <OCI_REF> [TARGET]\n\
                                                           Pull cowfs snapshot artifact from registry\n\
  import-oci [--snapshot NAME] [--volume VOL] [--strip-setuid] [-i FILE] [--json] [TARGET]\n\
                                                           Import OCI tar/tar+gzip layer into cowfs\n\
  export-oci [--snapshot SNAP] [--uncompressed] [-o FILE] [--json] [TARGET]\n\
                                                           Export reproducible OCI tar/tar+gzip layer\n\
  re-encrypt --store DIR --volume VOL --key KEY_FILE [--from-public | --source-wrap FILE | --dek-file FILE]\n\
             [--source-keyring FILE] [--granter-vk FILE|B64] (--recipient-ek FILE|B64 | --recipients-file FILE)...\n\
             --out-update FILE [--out-keyring FILE] [--force] [--json]\n\
                                                           Re-encrypt all reachable nodes & blocks under fresh lineage/epoch=1 DEK\n";

static OUTPUT_SEQ: AtomicU64 = AtomicU64::new(1);

fn errno_io(errno: Errno, detail: &str) -> io::Error {
    let kind = match errno {
        Errno::EPERM | Errno::EACCES => io::ErrorKind::PermissionDenied,
        Errno::ENOENT => io::ErrorKind::NotFound,
        Errno::EEXIST => io::ErrorKind::AlreadyExists,
        Errno::EINVAL => io::ErrorKind::InvalidInput,
        Errno::EPIPE => io::ErrorKind::BrokenPipe,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        os_posix::OsCallError(abi::Error::because(errno, detail)),
    )
}

pub(super) fn call_one(call: abi::Call) -> io::Result<serde_json::Value> {
    #[cfg(test)]
    if let Some(reply) = tests::device_call(&call) {
        return reply;
    }
    let mut reply = os_posix::batch(&[call])?;
    reply
        .results
        .remove(0)
        .into_result()
        .map_err(|e| errno_io(e.errno, e.detail.as_deref().unwrap_or("")))
}

pub(super) fn open_fd(path: &str, flags: u32, mode: u16) -> io::Result<u32> {
    let val = call_one(abi::Call::Open {
        path: path.to_string(),
        flags,
        mode,
        size: None,
        sha256: None,
        version: None,
    })?;
    val["fd"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| errno_io(Errno::EIO, "open returned invalid descriptor"))
}

pub(super) fn close_fd(fd: u32) {
    let _ = call_one(abi::Call::Close { fd: fd.into() });
}

fn current_uid() -> io::Result<u32> {
    let val = call_one(abi::Call::Getcreds)?;
    let creds: abi::Creds =
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))?;
    Ok(creds.uid)
}

fn send_ioctl_on_fd(
    fd: u32,
    request: u32,
    arg: serde_json::Value,
) -> io::Result<serde_json::Value> {
    call_one(abi::Call::Ioctl {
        fd: fd.into(),
        request,
        arg,
    })
}

fn registered_devices() -> io::Result<Vec<String>> {
    let entries: Vec<abi::Dirent> = serde_json::from_value(call_one(abi::Call::Getdents {
        path: "/dev".into(),
        cookie: 0,
        count: None,
    })?)
    .map_err(|_| errno_io(Errno::EIO, "invalid /dev listing"))?;
    Ok(entries
        .into_iter()
        .filter(|entry| {
            entry
                .name
                .strip_prefix("vd")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                && entry.stat.as_ref().is_some_and(|st| {
                    st.is_device() && st.rdev.as_deref().is_some_and(|r| r.starts_with("vblk:"))
                })
        })
        .map(|entry| format!("/dev/{}", entry.name))
        .collect())
}

fn backend(remote: bool) -> Durability {
    if remote {
        Durability::FencedCommit
    } else {
        Durability::TreeCommit
    }
}

fn device_info<T: serde::de::DeserializeOwned>(fd: u32, request: u32) -> Option<T> {
    serde_json::from_value(send_ioctl_on_fd(fd, request, serde_json::Value::Null).ok()?).ok()
}

fn writer_rank(read_only: bool, lease: Option<BlkLeaseResp>) -> u8 {
    if read_only {
        1
    } else if lease.is_some_and(|l| l.held && !l.fenced) {
        3
    } else {
        2
    }
}

fn find_vblk_for_volume(
    volume: &str,
    snapshot: Option<&str>,
    remote: bool,
) -> io::Result<Option<u32>> {
    let mut best = None;
    for path in registered_devices()? {
        let Ok(fd) = open_fd(&path, abi::O_RDONLY, 0) else {
            continue;
        };
        if let Some(info) = device_info::<CowfsInfoResp>(fd, cowfs_ioctl::COWFS_IOC_INFO)
            && info.volume == volume
            && info.snapshot.as_deref() == snapshot
            && info.durability == backend(remote)
        {
            let rank = writer_rank(info.read_only, device_info(fd, cowfs_ioctl::BLK_LEASE));
            if best.is_none_or(|(old, _)| old < rank) {
                if let Some((_, old)) = best.replace((rank, fd)) {
                    close_fd(old);
                }
                if rank == 3 || snapshot.is_some() {
                    break;
                }
                continue;
            }
        }
        close_fd(fd);
    }
    Ok(best.map(|(_, fd)| fd))
}

fn local_receive_device() -> io::Result<u32> {
    for path in registered_devices()? {
        let Ok(fd) = open_fd(&path, abi::O_RDONLY, 0) else {
            continue;
        };
        if device_info::<BlkInfoResp>(fd, cowfs_ioctl::BLK_INFO)
            .is_some_and(|info| info.durability == backend(false))
        {
            return Ok(fd);
        }
        close_fd(fd);
    }
    Err(errno_io(
        Errno::ENODEV,
        "no local cowfs device available for receive",
    ))
}
fn find_any_vblk() -> Option<String> {
    registered_devices().ok()?.into_iter().next()
}

/// Resolve a `TARGET` (`None` -> `/` falling back to `/dev/vd0`, `/dev/vdN`, mounted cowfs dir,
/// or `volume:<uuid>`) and open an `O_RDONLY` fd on it. Returns `(fd, explicit_volume_override)`.
///
/// When `allow_unattached` is `false`, an unattached `volume:<uuid>` fails closed with `ENODEV`
/// instead of silently targeting `/dev/vd0`. Only `cowfs receive` passes `allow_unattached = true`
/// because `COWFS_IOC_RECEIVE` explicitly carries `target_volume` to create/update volumes in the
/// store.
fn open_target(target: Option<&str>, allow_unattached: bool) -> io::Result<(u32, Option<String>)> {
    match target {
        None => {
            if let Ok(fd) = open_fd("/", abi::O_RDONLY | abi::O_DIRECTORY, 0) {
                if send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_INFO, serde_json::Value::Null)
                    .is_ok()
                {
                    return Ok((fd, None));
                }
                close_fd(fd);
            }
            let dev = find_any_vblk()
                .ok_or_else(|| errno_io(Errno::ENODEV, "no mounted cowfs or /dev/vdN target"))?;
            Ok((open_fd(&dev, abi::O_RDONLY, 0)?, None))
        }
        Some(t) => {
            let remote = t.starts_with("remote:");
            if let Some(vol) = t
                .strip_prefix("remote:volume:")
                .or_else(|| t.strip_prefix("remote:snapshot:"))
                .or_else(|| t.strip_prefix("volume:"))
            {
                if vol.is_empty() || vol.contains(['/', '\0']) {
                    return Err(errno_io(Errno::EINVAL, "invalid volume identifier"));
                }
                let (vol, snap) = vol
                    .split_once('@')
                    .map_or((vol, None), |(v, s)| (v, Some(s)));
                if vol.is_empty()
                    || snap == Some("")
                    || (t.starts_with("remote:snapshot:") && snap.is_none())
                {
                    return Err(errno_io(Errno::EINVAL, "invalid snapshot view"));
                }
                if let Some(fd) = find_vblk_for_volume(vol, snap, remote)? {
                    return Ok((fd, None));
                }
                if remote || snap.is_some() || !allow_unattached {
                    return Err(errno_io(
                        Errno::ENODEV,
                        &format!("volume:{vol} is not attached to any /dev/vdN device"),
                    ));
                }
                return Ok((local_receive_device()?, Some(vol.to_string())));
            }
            let fd = open_fd(t, abi::O_RDONLY, 0)?;
            Ok((fd, None))
        }
    }
}

fn looks_like_target(s: &str) -> bool {
    s == "."
        || s == ".."
        || s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("remote:snapshot:")
        || s.starts_with("remote:volume:")
        || s.starts_with("volume:")
}

fn current_pid_hint() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        if let Ok(reply) = os_posix::batch(&[abi::Call::Getpid])
            && let Some(Ok(val)) = reply.results.into_iter().next().map(|r| r.into_result())
            && let Some(pid) = val
                .as_u64()
                .or_else(|| val.get("pid").and_then(|p| p.as_u64()))
        {
            return pid;
        }
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        u64::from(std::process::id())
    }
}

/// Replace a regular backup only after the stream, fsync and close all succeed.
fn send_to_file<R>(path: &Path, send: impl FnOnce(u32) -> io::Result<R>) -> io::Result<R> {
    let mut output = path.to_owned();
    let mut links = 0;
    let existing = loop {
        match os_posix::stat(&output, false) {
            Ok(st) if st.kind() == abi::S_IFLNK => {
                if links == 40 {
                    return Err(errno_io(Errno::ELOOP, "too many output symlinks"));
                }
                let target = os_posix::readlinkat(None, &output)?;
                output = output.with_file_name(target);
                links += 1;
            }
            entry => break entry,
        }
    };
    let path = output.as_path();
    let parent = path.parent().unwrap_or(Path::new("."));
    let mode = match existing {
        Ok(st) if st.is_file() => {
            let fd = open_fd(
                path.to_str()
                    .ok_or_else(|| errno_io(Errno::EINVAL, "invalid output path"))?,
                abi::O_WRONLY | abi::O_NOFOLLOW,
                0,
            )?;
            call_one(abi::Call::Close { fd: fd.into() })?;
            Some((st.mode & 0o777) as u16)
        }
        Ok(st) if st.is_device() => {
            let fd = open_fd(
                path.to_str()
                    .ok_or_else(|| errno_io(Errno::EINVAL, "invalid path"))?,
                abi::O_WRONLY | abi::O_NOFOLLOW,
                0,
            )?;
            let result = send(fd);
            let closed = call_one(abi::Call::Close { fd: fd.into() });
            let resp = result?;
            closed?;
            return Ok(resp);
        }
        Ok(_) => return Err(errno_io(Errno::EINVAL, "invalid output file")),
        Err(err) if os_posix::errno_of(&err) == Some(Errno::ENOENT) => None,
        Err(err) => return Err(err),
    };
    let pid = current_pid_hint();
    let (tmp, fd) = loop {
        let seq = OUTPUT_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".cowfs-send-{pid}-{seq}"));
        let name = tmp
            .to_str()
            .ok_or_else(|| errno_io(Errno::EINVAL, "invalid output path"))?;
        match open_fd(
            name,
            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY,
            mode.map_or(0o644, |_| 0o600),
        ) {
            Ok(fd) => break (tmp, fd),
            Err(err) if os_posix::errno_of(&err) == Some(Errno::EEXIST) => continue,
            Err(err) => return Err(err),
        }
    };
    let result = (|| {
        // SAFETY: Open returned a new, owned descriptor in the process's WASI fd table.
        let file = unsafe { std::fs::File::from_raw_fd(fd as _) };
        let written = send(fd).and_then(|resp| {
            if let Some(mode) = mode {
                os_posix::fchmod(fd, u32::from(mode))?;
            }
            file.sync_all()?;
            Ok(resp)
        });
        let closed = call_one(abi::Call::Close {
            fd: (file.into_raw_fd() as u32).into(),
        });
        let resp = written?;
        closed?;
        os_posix::renameat(None, &tmp, None, path, false)?;
        Ok(resp)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

fn format_err(cmd: &str, err: &io::Error) -> String {
    if let Some(errno) = os_posix::errno_of(err) {
        format!("cowfs {cmd}: {errno:?}: {err}")
    } else {
        format!("cowfs {cmd}: {err}")
    }
}

fn run_info(args: &[String]) -> i32 {
    let mut json_out = false;
    let mut target: Option<String> = None;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            s if s.starts_with('-') => {
                eprintln!("cowfs info: unsupported option '{s}'");
                return 2;
            }
            t => {
                if target.is_some() {
                    eprintln!("cowfs info: expected at most one TARGET");
                    return 2;
                }
                target = Some(t.to_string());
            }
        }
    }
    let (fd, _) = match open_target(target.as_deref(), false) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("info", &e));
            return 1;
        }
    };
    let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_INFO, serde_json::Value::Null);
    close_fd(fd);
    let info: CowfsInfoResp = match res
        .and_then(|v| serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string())))
    {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", format_err("info", &e));
            return 1;
        }
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("volume:         {}", info.volume);
        println!("format_version: {}", info.format_version);
        println!("root:           {}", info.root);
        println!(
            "lease:          incarnation={} fence={} epoch={}",
            info.incarnation, info.fence, info.epoch
        );
        println!("read_only:      {}", info.read_only);
        if let Some(parent) = info.parent_volume {
            println!("parent_volume:  {parent}");
        }
    }
    0
}

fn parse_target_and_name(pos: &[String]) -> Result<(Option<String>, String), String> {
    match pos {
        [only] => Ok((None, only.clone())),
        [a, b] => {
            if looks_like_target(a) {
                Ok((Some(a.clone()), b.clone()))
            } else if looks_like_target(b) {
                Ok((Some(b.clone()), a.clone()))
            } else {
                Ok((Some(a.clone()), b.clone()))
            }
        }
        _ => Err("expected [TARGET] <NAME>".to_string()),
    }
}

fn run_subvol(args: &[String]) -> i32 {
    let Some((sub, rest)) = args.split_first() else {
        eprintln!("cowfs subvol: expected list|create|delete");
        return 2;
    };
    let mut json_out = false;
    let mut pos: Vec<String> = Vec::new();
    for a in rest {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            s if s.starts_with('-') => {
                eprintln!("cowfs subvol {sub}: unsupported option '{s}'");
                return 2;
            }
            v => pos.push(v.to_string()),
        }
    }
    let (target, req) = match sub.as_str() {
        "list" | "ls" => {
            if pos.len() > 1 {
                eprintln!("cowfs subvol list: expected at most one TARGET");
                return 2;
            }
            (pos.into_iter().next(), CowfsSubvolReq::List {})
        }
        "create" => match parse_target_and_name(&pos) {
            Ok((t, name)) => (t, CowfsSubvolReq::Create { name }),
            Err(m) => {
                eprintln!("cowfs subvol create: {m}");
                return 2;
            }
        },
        "delete" | "rm" => match parse_target_and_name(&pos) {
            Ok((t, name)) => (t, CowfsSubvolReq::Delete { name }),
            Err(m) => {
                eprintln!("cowfs subvol delete: {m}");
                return 2;
            }
        },
        "-h" | "--help" => {
            print!("{USAGE}");
            return 0;
        }
        other => {
            eprintln!("cowfs subvol: unknown subcommand '{other}'");
            return 2;
        }
    };
    if !matches!(req, CowfsSubvolReq::List {})
        && let Ok(uid) = current_uid()
        && uid != 0
    {
        eprintln!(
            "{}",
            format_err("subvol", &errno_io(Errno::EPERM, "Operation not permitted"))
        );
        return 1;
    }

    let (fd, _) = match open_target(target.as_deref(), false) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("subvol", &e));
            return 1;
        }
    };
    let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
    let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_SUBVOL, arg);
    close_fd(fd);
    let resp: CowfsSubvolResp = match res
        .and_then(|v| serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string())))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", format_err("subvol", &e));
            return 1;
        }
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
        );
    } else {
        for sv in &resp.subvols {
            println!("{}\t{}", sv.name, &sv.root[..sv.root.len().min(12)]);
        }
    }
    0
}

fn run_snapshot(args: &[String]) -> i32 {
    let Some((sub, rest)) = args.split_first() else {
        eprintln!("cowfs snapshot: expected list|create|delete");
        return 2;
    };
    let mut json_out = false;
    let mut ro = false;
    let mut pos: Vec<String> = Vec::new();
    for a in rest {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            "-r" | "--ro" => ro = true,
            s if s.starts_with('-') => {
                eprintln!("cowfs snapshot {sub}: unsupported option '{s}'");
                return 2;
            }
            v => pos.push(v.to_string()),
        }
    }
    match sub.as_str() {
        "list" | "ls" => {
            if pos.len() > 1 {
                eprintln!("cowfs snapshot list: expected at most one TARGET");
                return 2;
            }
            let target = pos.into_iter().next();
            let (fd, _) = match open_target(target.as_deref(), false) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("{}", format_err("snapshot", &e));
                    return 1;
                }
            };
            let res = send_ioctl_on_fd(
                fd,
                cowfs_ioctl::COWFS_IOC_SNAP_LIST,
                serde_json::Value::Null,
            );
            close_fd(fd);
            let resp: CowfsSnapListResp = match res.and_then(|v| {
                serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
            }) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{}", format_err("snapshot", &e));
                    return 1;
                }
            };
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
                );
            } else {
                for sn in &resp.snapshots {
                    println!(
                        "{}\tepoch={}\t{}",
                        sn.name,
                        sn.epoch,
                        &sn.root[..sn.root.len().min(12)]
                    );
                }
            }
            0
        }
        "create" => {
            let (target, name) = match parse_target_and_name(&pos) {
                Ok(pair) => pair,
                Err(m) => {
                    eprintln!("cowfs snapshot create: {m}");
                    return 2;
                }
            };
            if let Ok(uid) = current_uid()
                && uid != 0
            {
                eprintln!(
                    "{}",
                    format_err(
                        "snapshot",
                        &errno_io(Errno::EPERM, "Operation not permitted")
                    )
                );
                return 1;
            }
            let (fd, _) = match open_target(target.as_deref(), false) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("{}", format_err("snapshot", &e));
                    return 1;
                }
            };
            let req = CowfsSnapshotReq { name, ro };
            let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
            let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_SNAPSHOT, arg);
            close_fd(fd);
            let resp: CowfsSnapshotResp = match res.and_then(|v| {
                serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
            }) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{}", format_err("snapshot", &e));
                    return 1;
                }
            };
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "created snapshot {} on {} (epoch {}, root {})",
                    resp.name,
                    resp.volume,
                    resp.epoch,
                    &resp.root[..resp.root.len().min(12)]
                );
            }
            0
        }
        "delete" | "rm" => {
            let (target, name) = match parse_target_and_name(&pos) {
                Ok(pair) => pair,
                Err(m) => {
                    eprintln!("cowfs snapshot delete: {m}");
                    return 2;
                }
            };
            if let Ok(uid) = current_uid()
                && uid != 0
            {
                eprintln!(
                    "{}",
                    format_err(
                        "snapshot",
                        &errno_io(Errno::EPERM, "Operation not permitted")
                    )
                );
                return 1;
            }
            let (fd, _) = match open_target(target.as_deref(), false) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("{}", format_err("snapshot", &e));
                    return 1;
                }
            };
            let req = CowfsSnapDeleteReq { name: name.clone() };
            let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
            let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_SNAP_DELETE, arg);
            close_fd(fd);
            if let Err(e) = res {
                eprintln!("{}", format_err("snapshot", &e));
                return 1;
            }
            if json_out {
                println!("{}", serde_json::json!({ "deleted": name }));
            }
            0
        }
        "-h" | "--help" => {
            print!("{USAGE}");
            0
        }
        other => {
            eprintln!("cowfs snapshot: unknown subcommand '{other}'");
            2
        }
    }
}

fn run_fork(args: &[String]) -> i32 {
    let mut json_out = false;
    let mut ephemeral = false;
    let mut snapshot: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            "--ephemeral" => ephemeral = true,
            "--snapshot" | "-s" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs fork: --snapshot requires an argument");
                    return 2;
                };
                snapshot = Some(v.clone());
            }
            s if s.starts_with("--snapshot=") => {
                snapshot = Some(s["--snapshot=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs fork: unsupported option '{s}'");
                return 2;
            }
            v => pos.push(v.to_string()),
        }
    }
    let (target, new_volume) = match parse_target_and_name(&pos) {
        Ok(pair) => pair,
        Err(m) => {
            eprintln!("cowfs fork: {m}");
            return 2;
        }
    };
    if let Ok(uid) = current_uid()
        && uid != 0
    {
        eprintln!(
            "{}",
            format_err("fork", &errno_io(Errno::EPERM, "Operation not permitted"))
        );
        return 1;
    }
    let (fd, _) = match open_target(target.as_deref(), false) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("fork", &e));
            return 1;
        }
    };
    let req = CowfsForkReq {
        snapshot,
        new_volume,
        ephemeral_if_unmodified: ephemeral,
    };
    let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
    let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_FORK, arg);
    close_fd(fd);
    let resp: CowfsForkResp = match res
        .and_then(|v| serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string())))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", format_err("fork", &e));
            return 1;
        }
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "forked volume {} from {} (root {})",
            resp.volume,
            resp.parent_volume,
            &resp.root[..resp.root.len().min(12)]
        );
    }
    0
}

fn run_send(args: &[String]) -> i32 {
    let mut parent: Option<String> = None;
    let mut archive = false;
    let mut output: Option<String> = None;
    let mut json_stderr = false;
    let mut verbose = false;
    let mut pos: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--archive" => archive = true,
            "--json" => json_stderr = true,
            "-v" | "--verbose" => verbose = true,
            "-p" | "--parent" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs send: --parent requires a snapshot name");
                    return 2;
                };
                parent = Some(v.clone());
            }
            s if s.starts_with("--parent=") => {
                parent = Some(s["--parent=".len()..].to_string());
            }
            "-o" | "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs send: --output requires a file path");
                    return 2;
                };
                output = Some(v.clone());
            }
            s if s.starts_with("--output=") => {
                output = Some(s["--output=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs send: unsupported option '{s}'");
                return 2;
            }
            v => pos.push(v.to_string()),
        }
    }

    let (target, snapshot) = match pos.as_slice() {
        [] => (None, "@".to_string()),
        [only] => {
            if looks_like_target(only) {
                (Some(only.clone()), "@".to_string())
            } else {
                (None, only.clone())
            }
        }
        [a, b] => {
            if looks_like_target(a) {
                (Some(a.clone()), b.clone())
            } else if looks_like_target(b) {
                (Some(b.clone()), a.clone())
            } else {
                (Some(a.clone()), b.clone())
            }
        }
        _ => {
            eprintln!("cowfs send: expected [TARGET] [SNAPSHOT]");
            return 2;
        }
    };

    if archive && parent.is_some() {
        eprintln!("cowfs send: --archive and --parent cannot be combined");
        return 2;
    }
    let (dev_fd, _) = match open_target(target.as_deref(), false) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("send", &e));
            return 1;
        }
    };

    let send = |stream_fd| -> io::Result<CowfsSendResp> {
        let req = CowfsSendReq {
            snapshot,
            parent,
            stream_fd,
            archive,
        };
        let arg = serde_json::to_value(req)?;
        let value = send_ioctl_on_fd(dev_fd, cowfs_ioctl::COWFS_IOC_SEND, arg)?;
        serde_json::from_value(value).map_err(Into::into)
    };
    let resp_res = match output.as_deref() {
        Some(path) if path != "-" => send_to_file(Path::new(path), send),
        _ => send(1),
    };
    close_fd(dev_fd);

    match resp_res {
        Ok(resp) => {
            if json_stderr {
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
                );
            } else if verbose {
                eprintln!(
                    "sent {}@{}: {} bytes ({} nodes, {} blocks, {} subtrees skipped)",
                    resp.volume,
                    resp.snapshot,
                    resp.bytes_written,
                    resp.nodes_sent,
                    resp.blocks_sent,
                    resp.subtrees_skipped
                );
            }
            0
        }
        Err(e) => {
            eprintln!("{}", format_err("send", &e));
            1
        }
    }
}

fn run_receive(args: &[String]) -> i32 {
    let mut snapshot_name: Option<String> = None;
    let mut target_volume: Option<String> = None;
    let mut input: Option<String> = None;
    let mut json_out = false;
    let mut target: Option<String> = None;
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            "-s" | "--snapshot" | "--name" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs receive: {a} requires a name");
                    return 2;
                };
                snapshot_name = Some(v.clone());
            }
            s if s.starts_with("--snapshot=") => {
                snapshot_name = Some(s["--snapshot=".len()..].to_string());
            }
            s if s.starts_with("--name=") => {
                snapshot_name = Some(s["--name=".len()..].to_string());
            }
            "--volume" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs receive: --volume requires a volume UUID");
                    return 2;
                };
                target_volume = Some(v.clone());
            }
            s if s.starts_with("--volume=") => {
                target_volume = Some(s["--volume=".len()..].to_string());
            }
            "-i" | "--input" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs receive: --input requires a file path");
                    return 2;
                };
                input = Some(v.clone());
            }
            s if s.starts_with("--input=") => {
                input = Some(s["--input=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs receive: unsupported option '{s}'");
                return 2;
            }
            v => {
                if target.is_some() {
                    eprintln!("cowfs receive: expected at most one TARGET");
                    return 2;
                }
                target = Some(v.to_string());
            }
        }
    }

    if let Ok(uid) = current_uid()
        && uid != 0
    {
        eprintln!(
            "{}",
            format_err(
                "receive",
                &errno_io(Errno::EPERM, "Operation not permitted")
            )
        );
        return 1;
    }

    let (dev_fd, vol_from_target) = match open_target(target.as_deref(), true) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("receive", &e));
            return 1;
        }
    };
    let effective_target_vol = target_volume.or(vol_from_target);

    let resp_res: io::Result<CowfsReceiveResp> = if let Some(ref in_path) = input
        && in_path != "-"
    {
        let in_fd = match open_fd(in_path, abi::O_RDONLY, 0) {
            Ok(f) => f,
            Err(e) => {
                close_fd(dev_fd);
                eprintln!("{}", format_err("receive", &e));
                return 1;
            }
        };
        let req = CowfsReceiveReq {
            stream_fd: in_fd,
            snapshot_name,
            target_volume: effective_target_vol,
        };
        let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
        let r = send_ioctl_on_fd(dev_fd, cowfs_ioctl::COWFS_IOC_RECEIVE, arg).and_then(|v| {
            serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
        });
        close_fd(in_fd);
        r
    } else {
        // Direct kernel fd 0 streaming (zero-copy when stdin is redirected from a file!).
        let req = CowfsReceiveReq {
            stream_fd: 0,
            snapshot_name: snapshot_name.clone(),
            target_volume: effective_target_vol.clone(),
        };
        let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
        send_ioctl_on_fd(dev_fd, cowfs_ioctl::COWFS_IOC_RECEIVE, arg)
            .and_then(|value| serde_json::from_value(value).map_err(Into::into))
    };
    close_fd(dev_fd);

    match resp_res {
        Ok(resp) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "received volume {} epoch {} root {} ({} nodes, {} blocks, {} bytes)",
                    resp.volume,
                    resp.epoch,
                    &resp.root[..resp.root.len().min(12)],
                    resp.nodes_received,
                    resp.blocks_received,
                    resp.bytes_read
                );
            }
            0
        }
        Err(e) => {
            eprintln!("{}", format_err("receive", &e));
            1
        }
    }
}

fn run_gc(args: &[String]) -> i32 {
    let mut json_out = false;
    let mut grace_window_secs: Option<u64> = None;
    let mut target: Option<String> = None;
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            "--grace" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs gc: --grace requires seconds");
                    return 2;
                };
                match v.parse::<u64>() {
                    Ok(n) => grace_window_secs = Some(n),
                    Err(_) => {
                        eprintln!("cowfs gc: invalid --grace value '{v}'");
                        return 2;
                    }
                }
            }
            s if s.starts_with("--grace=") => {
                let v = &s["--grace=".len()..];
                match v.parse::<u64>() {
                    Ok(n) => grace_window_secs = Some(n),
                    Err(_) => {
                        eprintln!("cowfs gc: invalid --grace value '{v}'");
                        return 2;
                    }
                }
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs gc: unsupported option '{s}'");
                return 2;
            }
            v => {
                if target.is_some() {
                    eprintln!("cowfs gc: expected at most one TARGET");
                    return 2;
                }
                target = Some(v.to_string());
            }
        }
    }
    if let Ok(uid) = current_uid()
        && uid != 0
    {
        eprintln!(
            "{}",
            format_err("gc", &errno_io(Errno::EPERM, "Operation not permitted"))
        );
        return 1;
    }
    let (fd, _) = match open_target(target.as_deref(), false) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("gc", &e));
            return 1;
        }
    };
    let req = CowfsGcReq { grace_window_secs };
    let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
    let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_GC, arg);
    close_fd(fd);
    let resp: CowfsGcResp = match res
        .and_then(|v| serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string())))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", format_err("gc", &e));
            return 1;
        }
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "gc: live_roots={} live_nodes={} live_blocks={} live_packs={} swept_packs={}",
            resp.live_roots,
            resp.live_nodes,
            resp.live_blocks,
            resp.live_packs,
            resp.swept_packs.len()
        );
    }
    0
}

fn run_oci_push(args: &[String]) -> i32 {
    let mut snapshot: Option<String> = None;
    let mut tar = false;
    let mut max_layers_per_shard: Option<usize> = None;
    let mut allow_public_unencrypted = false;
    let mut json_out = false;
    let mut pos: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            "--tar" => tar = true,
            "-s" | "--snapshot" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs push: --snapshot requires a name");
                    return 2;
                };
                snapshot = Some(v.clone());
            }
            s if s.starts_with("--snapshot=") => {
                snapshot = Some(s["--snapshot=".len()..].to_string());
            }
            "--shard-max" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs push: --shard-max requires an integer");
                    return 2;
                };
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => max_layers_per_shard = Some(n),
                    _ => {
                        eprintln!("cowfs push: invalid --shard-max '{v}'");
                        return 2;
                    }
                }
            }
            s if s.starts_with("--shard-max=") => {
                let v = &s["--shard-max=".len()..];
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => max_layers_per_shard = Some(n),
                    _ => {
                        eprintln!("cowfs push: invalid --shard-max '{v}'");
                        return 2;
                    }
                }
            }
            "--allow-public-unencrypted" => allow_public_unencrypted = true,
            s if s.starts_with("--allow-public-unencrypted=") => {
                match &s["--allow-public-unencrypted=".len()..] {
                    "true" => allow_public_unencrypted = true,
                    "false" => allow_public_unencrypted = false,
                    other => {
                        eprintln!(
                            "cowfs push: invalid boolean for --allow-public-unencrypted: '{other}' (expected true or false)"
                        );
                        return 2;
                    }
                }
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs push: unsupported option '{s}'");
                return 2;
            }
            v => pos.push(v.to_string()),
        }
    }
    let (target, reference) = match pos.as_slice() {
        [oci_ref] => (None, oci_ref.clone()),
        [a, b] => {
            if looks_like_target(a) {
                (Some(a.clone()), b.clone())
            } else if looks_like_target(b) {
                (Some(b.clone()), a.clone())
            } else {
                (Some(a.clone()), b.clone())
            }
        }
        _ => {
            eprintln!("cowfs push: expected [TARGET] <OCI_REF>");
            return 2;
        }
    };
    let (fd, _) = match open_target(target.as_deref(), false) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("push", &e));
            return 1;
        }
    };
    let req = CowfsOciPushReq {
        reference,
        volume: None,
        snapshot,
        tar,
        max_layers_per_shard,
        allow_public_unencrypted,
        expected_root_sha384: None,
        tenant: None,
        attach_signature: None,
    };
    let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
    let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_OCI_PUSH, arg);
    close_fd(fd);
    let resp: CowfsOciPushResp = match res
        .and_then(|v| serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string())))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", format_err("push", &e));
            return 1;
        }
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "pushed {}:{} -> {} ({} shards, {} packs, {} bytes)",
            resp.repo,
            resp.reference,
            resp.manifest_digest,
            resp.shards,
            resp.packs_pushed,
            resp.bytes_pushed
        );
    }
    0
}

/// Maximum `COWFS_IOC_OCI_PULL` JSON payload / `--initial-epoch` manifest file size (`10 MiB`),
/// directly sourced from `vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX` to carry full 512-wrap PQC manifests.
const INITIAL_EPOCH_PAYLOAD_MAX_BYTES: usize = vfs::vblk::VBLK_IOCTL_PAYLOAD_MAX;

fn load_initial_epoch_manifest(path: &str) -> io::Result<abi::KeyEpochUpdate> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    let mut raw = Vec::new();
    file.take((INITIAL_EPOCH_PAYLOAD_MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > INITIAL_EPOCH_PAYLOAD_MAX_BYTES {
        return Err(errno_io(
            Errno::E2BIG,
            "initial-epoch manifest exceeds 10 MiB ioctl payload limit",
        ));
    }
    let update: abi::KeyEpochUpdate = serde_json::from_slice(&raw).map_err(|e| {
        errno_io(
            Errno::EINVAL,
            &format!("invalid initial-epoch manifest JSON: {e}"),
        )
    })?;
    update.validate().map_err(|errno| {
        errno_io(errno, "invalid initial-epoch KeyEpochUpdate manifest")
    })?;
    Ok(update)
}

fn run_oci_pull(args: &[String]) -> i32 {
    let mut snapshot_name: Option<String> = None;
    let mut target_volume: Option<String> = None;
    let mut trust_path: Option<String> = None;
    let mut initial_epoch_path: Option<String> = None;
    let mut allow_unsigned_dev = false;
    let mut allow_public_unencrypted = false;
    let mut json_out = false;
    let mut pos: Vec<String> = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            "-s" | "--snapshot" | "--name" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs pull: {a} requires a name");
                    return 2;
                };
                snapshot_name = Some(v.clone());
            }
            s if s.starts_with("--snapshot=") => {
                snapshot_name = Some(s["--snapshot=".len()..].to_string());
            }
            "--volume" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs pull: --volume requires a volume UUID");
                    return 2;
                };
                target_volume = Some(v.clone());
            }
            s if s.starts_with("--volume=") => {
                target_volume = Some(s["--volume=".len()..].to_string());
            }
            "--trust" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs pull: --trust requires a file path");
                    return 2;
                };
                trust_path = Some(v.clone());
            }
            s if s.starts_with("--trust=") => {
                trust_path = Some(s["--trust=".len()..].to_string());
            }
            "--initial-epoch" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs pull: --initial-epoch requires a manifest file path");
                    return 2;
                };
                if v.is_empty() {
                    eprintln!("cowfs pull: --initial-epoch path must not be empty");
                    return 2;
                }
                initial_epoch_path = Some(v.clone());
            }
            s if s.starts_with("--initial-epoch=") => {
                let v = &s["--initial-epoch=".len()..];
                if v.is_empty() {
                    eprintln!("cowfs pull: --initial-epoch path must not be empty");
                    return 2;
                }
                initial_epoch_path = Some(v.to_string());
            }
            "--allow-unsigned-dev" => allow_unsigned_dev = true,
            s if s.starts_with("--allow-unsigned-dev=") => {
                match &s["--allow-unsigned-dev=".len()..] {
                    "true" => allow_unsigned_dev = true,
                    "false" => allow_unsigned_dev = false,
                    other => {
                        eprintln!(
                            "cowfs pull: invalid boolean for --allow-unsigned-dev: '{other}' (expected true or false)"
                        );
                        return 2;
                    }
                }
            }
            "--allow-public-unencrypted" => allow_public_unencrypted = true,
            s if s.starts_with("--allow-public-unencrypted=") => {
                match &s["--allow-public-unencrypted=".len()..] {
                    "true" => allow_public_unencrypted = true,
                    "false" => allow_public_unencrypted = false,
                    other => {
                        eprintln!(
                            "cowfs pull: invalid boolean for --allow-public-unencrypted: '{other}' (expected true or false)"
                        );
                        return 2;
                    }
                }
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs pull: unsupported option '{s}'");
                return 2;
            }
            v => pos.push(v.to_string()),
        }
    }
    let (reference, target) = match pos.as_slice() {
        [oci_ref] => (oci_ref.clone(), None),
        [a, b] => {
            if looks_like_target(a) && !looks_like_target(b) {
                (b.clone(), Some(a.clone()))
            } else {
                (a.clone(), Some(b.clone()))
            }
        }
        _ => {
            eprintln!("cowfs pull: expected <OCI_REF> [TARGET]");
            return 2;
        }
    };
    if let Ok(uid) = current_uid()
        && uid != 0
    {
        eprintln!(
            "{}",
            format_err("pull", &errno_io(Errno::EPERM, "Operation not permitted"))
        );
        return 1;
    }
    let trust_json = match trust_path {
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("{}", format_err("pull", &e));
                return 1;
            }
        },
        None => None,
    };
    let initial_epoch = match initial_epoch_path {
        Some(path) => match load_initial_epoch_manifest(&path) {
            Ok(upd) => Some(upd),
            Err(e) => {
                eprintln!("{}", format_err("pull", &e));
                return 1;
            }
        },
        None => None,
    };
    let (fd, vol_from_target) = match open_target(target.as_deref(), true) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("pull", &e));
            return 1;
        }
    };
    let req = CowfsOciPullReq {
        reference,
        snapshot_name,
        target_volume: target_volume.or(vol_from_target),
        trust_json,
        allow_unsigned_dev,
        allow_public_unencrypted,
        initial_epoch,
    };
    let serialized_len = match serde_json::to_vec(&req) {
        Ok(bytes) => bytes.len(),
        Err(e) => {
            close_fd(fd);
            eprintln!("{}", format_err("pull", &errno_io(Errno::EINVAL, &e.to_string())));
            return 1;
        }
    };
    if serialized_len > INITIAL_EPOCH_PAYLOAD_MAX_BYTES {
        close_fd(fd);
        eprintln!(
            "{}",
            format_err(
                "pull",
                &errno_io(
                    Errno::E2BIG,
                    "pull request exceeds 10 MiB ioctl payload limit"
                )
            )
        );
        return 1;
    }
    let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
    let res = send_ioctl_on_fd(fd, cowfs_ioctl::COWFS_IOC_OCI_PULL, arg);
    close_fd(fd);
    let resp: CowfsOciPullResp = match res
        .and_then(|v| serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string())))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", format_err("pull", &e));
            return 1;
        }
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "pulled {} -> volume {} epoch {} root {} ({} packs, {} nodes)",
            resp.manifest_digest,
            resp.volume,
            resp.epoch,
            &resp.root[..resp.root.len().min(12)],
            resp.packs_pulled,
            resp.nodes_pulled
        );
    }
    0
}

fn run_oci_import(args: &[String]) -> i32 {
    let mut snapshot_name: Option<String> = None;
    let mut target_volume: Option<String> = None;
    let mut input: Option<String> = None;
    let mut expected_diff_id: Option<String> = None;
    let mut strip_setuid = false;
    let mut json_out = false;
    let mut target: Option<String> = None;
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--json" => json_out = true,
            "--strip-setuid" => strip_setuid = true,
            "-s" | "--snapshot" | "--name" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs import-oci: {a} requires a name");
                    return 2;
                };
                snapshot_name = Some(v.clone());
            }
            s if s.starts_with("--snapshot=") => {
                snapshot_name = Some(s["--snapshot=".len()..].to_string());
            }
            "--volume" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs import-oci: --volume requires a volume UUID");
                    return 2;
                };
                target_volume = Some(v.clone());
            }
            s if s.starts_with("--volume=") => {
                target_volume = Some(s["--volume=".len()..].to_string());
            }
            "--diff-id" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs import-oci: --diff-id requires a sha256 digest");
                    return 2;
                };
                expected_diff_id = Some(v.clone());
            }
            s if s.starts_with("--diff-id=") => {
                expected_diff_id = Some(s["--diff-id=".len()..].to_string());
            }
            "-i" | "--input" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs import-oci: --input requires a file path");
                    return 2;
                };
                input = Some(v.clone());
            }
            s if s.starts_with("--input=") => {
                input = Some(s["--input=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs import-oci: unsupported option '{s}'");
                return 2;
            }
            v => {
                if target.is_some() {
                    eprintln!("cowfs import-oci: expected at most one TARGET");
                    return 2;
                }
                target = Some(v.to_string());
            }
        }
    }
    if let Ok(uid) = current_uid()
        && uid != 0
    {
        eprintln!(
            "{}",
            format_err(
                "import-oci",
                &errno_io(Errno::EPERM, "Operation not permitted")
            )
        );
        return 1;
    }
    let (dev_fd, vol_from_target) = match open_target(target.as_deref(), true) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("import-oci", &e));
            return 1;
        }
    };
    let effective_target_vol = target_volume.or(vol_from_target);
    let resp_res: io::Result<CowfsOciImportResp> = if let Some(ref in_path) = input
        && in_path != "-"
    {
        let in_fd = match open_fd(in_path, abi::O_RDONLY, 0) {
            Ok(f) => f,
            Err(e) => {
                close_fd(dev_fd);
                eprintln!("{}", format_err("import-oci", &e));
                return 1;
            }
        };
        let req = CowfsOciImportReq {
            stream_fd: in_fd,
            snapshot_name,
            target_volume: effective_target_vol,
            strip_setuid,
            expected_diff_id,
            expected_root_sha384: None,
            stage_timestamp_secs: None,
            dry_run: false,
        };
        let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
        let r = send_ioctl_on_fd(dev_fd, cowfs_ioctl::COWFS_IOC_OCI_IMPORT, arg).and_then(|v| {
            serde_json::from_value(v).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
        });
        close_fd(in_fd);
        r
    } else {
        let req = CowfsOciImportReq {
            stream_fd: 0,
            snapshot_name,
            target_volume: effective_target_vol,
            strip_setuid,
            expected_diff_id,
            expected_root_sha384: None,
            stage_timestamp_secs: None,
            dry_run: false,
        };
        let arg = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
        send_ioctl_on_fd(dev_fd, cowfs_ioctl::COWFS_IOC_OCI_IMPORT, arg)
            .and_then(|value| serde_json::from_value(value).map_err(Into::into))
    };
    close_fd(dev_fd);
    match resp_res {
        Ok(resp) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "imported {} entries ({} bytes, diff_id {}) into volume {} epoch {}",
                    resp.entries_imported,
                    resp.uncompressed_bytes,
                    resp.diff_id,
                    resp.volume,
                    resp.epoch
                );
            }
            0
        }
        Err(e) => {
            eprintln!("{}", format_err("import-oci", &e));
            1
        }
    }
}

fn run_oci_export(args: &[String]) -> i32 {
    let mut snapshot: Option<String> = None;
    let mut uncompressed = false;
    let mut output: Option<String> = None;
    let mut json_stderr = false;
    let mut target: Option<String> = None;
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--uncompressed" => uncompressed = true,
            "--json" => json_stderr = true,
            "-s" | "--snapshot" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs export-oci: --snapshot requires a name");
                    return 2;
                };
                snapshot = Some(v.clone());
            }
            s if s.starts_with("--snapshot=") => {
                snapshot = Some(s["--snapshot=".len()..].to_string());
            }
            "-o" | "--output" => {
                let Some(v) = iter.next() else {
                    eprintln!("cowfs export-oci: --output requires a file path");
                    return 2;
                };
                output = Some(v.clone());
            }
            s if s.starts_with("--output=") => {
                output = Some(s["--output=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                eprintln!("cowfs export-oci: unsupported option '{s}'");
                return 2;
            }
            v => {
                if target.is_some() {
                    eprintln!("cowfs export-oci: expected at most one TARGET");
                    return 2;
                }
                target = Some(v.to_string());
            }
        }
    }
    let (dev_fd, _) = match open_target(target.as_deref(), false) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{}", format_err("export-oci", &e));
            return 1;
        }
    };
    let export = |stream_fd| -> io::Result<CowfsOciExportResp> {
        let req = CowfsOciExportReq {
            stream_fd,
            snapshot,
            uncompressed,
        };
        let arg = serde_json::to_value(req)?;
        let value = send_ioctl_on_fd(dev_fd, cowfs_ioctl::COWFS_IOC_OCI_EXPORT, arg)?;
        serde_json::from_value(value).map_err(Into::into)
    };
    let resp_res = match output.as_deref() {
        Some(path) if path != "-" => send_to_file(Path::new(path), export),
        _ => export(1),
    };
    close_fd(dev_fd);
    match resp_res {
        Ok(resp) => {
            if json_stderr {
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
                );
            }
            0
        }
        Err(e) => {
            eprintln!("{}", format_err("export-oci", &e));
            1
        }
    }
}

fn run_reencrypt(args: &[String]) -> i32 {
    let mut store_dir: Option<String> = None;
    let mut volume: Option<String> = None;
    let mut key_path: Option<String> = None;
    let mut from_public = false;
    let mut source_wrap: Option<String> = None;
    let mut source_keyring: Option<String> = None;
    let mut dek_file: Option<String> = None;
    let mut granter_vks: Vec<String> = Vec::new();
    let mut recipient_specs: Vec<String> = Vec::new();
    let mut recipients_files: Vec<String> = Vec::new();
    let mut out_update: Option<String> = None;
    let mut out_keyring: Option<String> = None;
    let mut force = false;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        let next_val = |flag: &str, it: &mut std::slice::Iter<'_, String>| -> Result<String, i32> {
            it.next().cloned().ok_or_else(|| {
                eprintln!("cowfs re-encrypt: {flag} requires a value");
                2
            })
        };
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--store" => match next_val("--store", &mut iter) {
                Ok(v) => store_dir = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--store=") => store_dir = Some(s["--store=".len()..].to_string()),
            "--volume" => match next_val("--volume", &mut iter) {
                Ok(v) => volume = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--volume=") => volume = Some(s["--volume=".len()..].to_string()),
            "--key" => match next_val("--key", &mut iter) {
                Ok(v) => key_path = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--key=") => key_path = Some(s["--key=".len()..].to_string()),
            "--from-public" => from_public = true,
            "--source-wrap" => match next_val("--source-wrap", &mut iter) {
                Ok(v) => source_wrap = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--source-wrap=") => {
                source_wrap = Some(s["--source-wrap=".len()..].to_string())
            }
            "--source-keyring" => match next_val("--source-keyring", &mut iter) {
                Ok(v) => source_keyring = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--source-keyring=") => {
                source_keyring = Some(s["--source-keyring=".len()..].to_string())
            }
            "--dek-file" => match next_val("--dek-file", &mut iter) {
                Ok(v) => dek_file = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--dek-file=") => {
                dek_file = Some(s["--dek-file=".len()..].to_string())
            }
            "--granter-vk" => match next_val("--granter-vk", &mut iter) {
                Ok(v) => granter_vks.push(v),
                Err(c) => return c,
            },
            s if s.starts_with("--granter-vk=") => {
                granter_vks.push(s["--granter-vk=".len()..].to_string())
            }
            "--recipient-ek" => match next_val("--recipient-ek", &mut iter) {
                Ok(v) => recipient_specs.push(v),
                Err(c) => return c,
            },
            s if s.starts_with("--recipient-ek=") => {
                recipient_specs.push(s["--recipient-ek=".len()..].to_string())
            }
            "--recipients-file" => match next_val("--recipients-file", &mut iter) {
                Ok(v) => recipients_files.push(v),
                Err(c) => return c,
            },
            s if s.starts_with("--recipients-file=") => {
                recipients_files.push(s["--recipients-file=".len()..].to_string())
            }
            "--out-update" => match next_val("--out-update", &mut iter) {
                Ok(v) => out_update = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--out-update=") => {
                out_update = Some(s["--out-update=".len()..].to_string())
            }
            "--out-keyring" => match next_val("--out-keyring", &mut iter) {
                Ok(v) => out_keyring = Some(v),
                Err(c) => return c,
            },
            s if s.starts_with("--out-keyring=") => {
                out_keyring = Some(s["--out-keyring=".len()..].to_string())
            }
            "--force" => force = true,
            "--json" => json_out = true,
            other => {
                eprintln!("cowfs re-encrypt: unsupported option '{other}'");
                return 2;
            }
        }
    }

    let Some(store_dir) = store_dir else {
        eprintln!("cowfs re-encrypt: --store DIR is required");
        return 2;
    };
    let Some(vol_name) = volume.filter(|v| !v.is_empty() && !v.contains(['/', '\0'])) else {
        eprintln!("cowfs re-encrypt: valid --volume VOL is required");
        return 2;
    };
    let Some(key_path) = key_path else {
        eprintln!("cowfs re-encrypt: --key KEY_FILE (0600) is required");
        return 2;
    };
    let Some(out_update) = out_update else {
        eprintln!("cowfs re-encrypt: --out-update FILE is required to persist signed DekWrapV2 wraps");
        return 2;
    };
    let src_modes = usize::from(from_public)
        + usize::from(source_wrap.is_some())
        + usize::from(dek_file.is_some());
    if src_modes != 1 {
        eprintln!(
            "cowfs re-encrypt: specify exactly one of --from-public, --source-wrap, or --dek-file"
        );
        return 2;
    }

    let caller = match crate::cowfs_crypto::load_caller_key_bundle_0600(&key_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cowfs re-encrypt: {e}");
            return 1;
        }
    };
    let mut recipients = Vec::new();
    let mut granters = std::collections::HashMap::new();
    for rf in &recipients_files {
        match crate::cowfs_crypto::load_members_keys_file(rf) {
            Ok((rs, gs)) => {
                recipients.extend(rs);
                granters.extend(gs);
            }
            Err(e) => {
                eprintln!("cowfs re-encrypt: {e}");
                return 1;
            }
        }
    }
    for spec in &recipient_specs {
        match crate::cowfs_crypto::parse_recipient_ek_spec(spec) {
            Ok(r) => recipients.push(r),
            Err(e) => {
                eprintln!("cowfs re-encrypt: {e}");
                return 1;
            }
        }
    }
    if recipients.is_empty() {
        eprintln!(
            "cowfs re-encrypt: specify at least one --recipient-ek or --recipients-file entry"
        );
        return 2;
    }
    for gv in &granter_vks {
        match crate::cowfs_crypto::parse_granter_vk_spec(gv) {
            Ok((kid, pk)) => {
                granters.insert(kid, pk);
            }
            Err(e) => {
                eprintln!("cowfs re-encrypt: {e}");
                return 1;
            }
        }
    }

    let source_crypto = if from_public {
        cowtree::VolumeCryptoContext::public_unencrypted()
    } else if let Some(ref wp) = source_wrap {
        match crate::cowfs_crypto::open_crypto_from_wrap_file(
            wp,
            &caller,
            &granters,
            source_keyring.as_deref(),
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cowfs re-encrypt: {e}");
                return 1;
            }
        }
    } else {
        match crate::cowfs_crypto::open_crypto_from_dek_file_0600(
            dek_file.as_deref().unwrap(),
            source_keyring.as_deref(),
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cowfs re-encrypt: {e}");
                return 1;
            }
        }
    };

    #[cfg(not(target_arch = "wasm32"))]
    {
        let vol_id = cowtree::VolumeId(vol_name);
        // Wave E B1: `run_reencrypt_native_store` durably creates (`O_CREAT | O_EXCL`, mode 0600),
        // writes, fsyncs, and parent-dir fsyncs `--out-update` (and optional `--out-keyring`)
        // strictly BEFORE publishing the rewritten volume head.
        let (report, _update) = match crate::cowfs_crypto::run_reencrypt_native_store(
            &store_dir,
            &vol_id,
            &source_crypto,
            &caller,
            &recipients,
            &out_update,
            out_keyring.as_deref(),
            force,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("cowfs re-encrypt: {e}");
                return 1;
            }
        };
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
            );
        } else {
            println!(
                "re-encrypted volume {} -> lineage {} epoch {} (root {}, {} nodes, {} blocks, {} packs, {} recipient wrap(s))",
                report.volume,
                report.new_lineage_id,
                report.new_key_epoch,
                &report.new_root[..report.new_root.len().min(12)],
                report.nodes_rewritten,
                report.blocks_rewritten,
                report.packs_written,
                report.recipient_kids.len()
            );
        }
        0
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (store_dir, vol_name, source_crypto, out_update, out_keyring, force, json_out);
        eprintln!(
            "cowfs re-encrypt: offline --store SQLite re-encryption requires the native binary"
        );
        1
    }
}

pub fn run(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        eprint!("{USAGE}");
        return 2;
    };
    match cmd.as_str() {
        "-h" | "--help" => {
            print!("{USAGE}");
            0
        }
        "info" => run_info(rest),
        "subvol" | "subvolume" => run_subvol(rest),
        "snapshot" | "snap" => run_snapshot(rest),
        "fork" => run_fork(rest),
        "send" => run_send(rest),
        "receive" | "recv" => run_receive(rest),
        "gc" => run_gc(rest),
        "push" => run_oci_push(rest),
        "pull" => run_oci_pull(rest),
        "import-oci" => run_oci_import(rest),
        "export-oci" => run_oci_export(rest),
        "re-encrypt" | "reencrypt" => run_reencrypt(rest),
        other => {
            eprintln!("cowfs: unknown command '{other}'\n{USAGE}");
            2
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn prefers_live_writer_over_standby() {
        let lease = |held, fenced| {
            Some(BlkLeaseResp {
                volume: "disk".into(),
                held,
                fenced,
                expired: false,
                lease_expires_at: None,
                incarnation: 1,
                fence: 2,
                epoch: 3,
                read_only: false,
            })
        };
        let active = writer_rank(false, lease(true, false));
        for standby in [
            lease(false, true),
            lease(true, true),
            lease(false, false),
            None,
        ] {
            assert!(active > writer_rank(false, standby));
        }
        assert!(active > writer_rank(true, lease(true, false)));
    }

    #[test]
    fn parse_target_and_name_handles_both_orders() {
        assert_eq!(
            parse_target_and_name(&s(&["@data"])).unwrap(),
            (None, "@data".to_string())
        );
        assert_eq!(
            parse_target_and_name(&s(&["/mnt/v", "@data"])).unwrap(),
            (Some("/mnt/v".to_string()), "@data".to_string())
        );
        assert_eq!(
            parse_target_and_name(&s(&["@data", "/dev/vd1"])).unwrap(),
            (Some("/dev/vd1".to_string()), "@data".to_string())
        );
        assert!(parse_target_and_name(&s(&[])).is_err());
    }

    thread_local! {
        static DEVICE_CALLS: std::cell::RefCell<Option<Vec<abi::Call>>> = const { std::cell::RefCell::new(None) };
    }

    pub(crate) fn trace_devices<T>(operation: impl FnOnce() -> T) -> (T, Vec<abi::Call>) {
        DEVICE_CALLS.set(Some(Vec::new()));
        let result = operation();
        (result, DEVICE_CALLS.take().unwrap())
    }

    pub(super) fn device_call(call: &abi::Call) -> Option<io::Result<serde_json::Value>> {
        use abi::Call;
        use serde_json::json;
        DEVICE_CALLS.with_borrow_mut(|calls| {
            calls.as_mut()?.push(call.clone());
            Some(Ok(match call {
                Call::Getcreds => json!(abi::Creds::default()),
                Call::Getdents { path, .. } if path == "/dev" => {
                    let stat = abi::Stat { mode: abi::S_IFCHR, rdev: Some("vblk:test".into()), ..Default::default() };
                    json!([
                        {"name":"vd7", "stat":stat}, {"name":"vd8", "stat":stat},
                        {"name":"vd8p128", "stat":stat}
                    ])
                }
                Call::Lstat { path } if matches!(path.as_str(), "/dev/vd7" | "/dev/vd8" | "/dev/vd8p128") =>
                    json!(abi::Stat { mode: abi::S_IFCHR, rdev: Some("vblk:test".into()), ..Default::default() }),
                Call::Lstat { .. } => return Some(Err(io::ErrorKind::NotFound.into())),
                Call::Ioctl { fd, request: cowfs_ioctl::COWFS_IOC_INFO, .. } => json!({
                    "volume": match fd.number() { 7 => "data", 9 => "last-partition", _ => "other" },
                    "format_version":abi::contract::COWFS_FORMAT_VERSION, "root":"aa", "epoch":1,
                    "incarnation":1, "fence":1, "writer_model":"local", "durability":"tree-commit", "read_only":false
                }),
                Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_FSCK, arg, .. } =>
                    json!(abi::volume::CowfsFsckResp { ok:true, volume:arg["volume"].as_str().unwrap().into(),
                        format_version:abi::contract::COWFS_FORMAT_VERSION, ..Default::default() }),
                Call::Open { path, .. } if path == "/dev/vd7" => json!({"fd":7}),
                Call::Open { path, .. } if path == "/dev/vd8" => json!({"fd":8}),
                Call::Open { path, .. } if path == "/dev/vd8p128" => json!({"fd":9}),
                Call::Close { .. } => json!(null),
                Call::Ioctl { fd, request: cowfs_ioctl::BLK_INFO, .. } => json!({
                    "device":"test", "volume":"data", "size":4096, "sector":512,
                    "writer_model": abi::contract::WriterModel::Local,
                    "durability": if fd.number() == 7 { Durability::FencedCommit } else { Durability::TreeCommit },
                    "read_only":false, "formatted":true
                }),
                Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_FORK, .. } =>
                    json!({"volume":"new", "parent_volume":"data", "root":"aa", "epoch":0}),
                Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_RECEIVE, .. } =>
                    json!({"volume":"data", "root":"aa", "epoch":1, "nodes_received":1, "blocks_received":1, "bytes_read":20}),
                Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_SEND, .. } =>
                    json!({"volume":"data", "snapshot":"s", "root":"aa", "bytes_written":20, "nodes_sent":1, "blocks_sent":1, "subtrees_skipped":0}),
                Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_OCI_PULL, .. } =>
                    json!({"volume":"data", "root":"aa", "epoch":1, "manifest_digest":"sha256:00", "packs_pulled":1, "nodes_pulled":2}),
                other => panic!("unexpected device call: {other:?}"),
            }))
        })
    }

    #[test]
    fn local_receive_selects_tree_commit_and_closes_rejected_devices() {
        DEVICE_CALLS.set(Some(Vec::new()));
        assert_eq!(local_receive_device().unwrap(), 8);
        let calls = DEVICE_CALLS.take().unwrap();
        let closed: Vec<_> = calls
            .iter()
            .filter_map(|call| match call {
                abi::Call::Close { fd } => Some(fd.number()),
                _ => None,
            })
            .collect();
        assert_eq!(closed, [7]);
    }

    #[test]
    fn dispatch_sends_fork_receive_and_send_options_to_the_device() {
        use serde_json::json;
        DEVICE_CALLS.set(Some(Vec::new()));
        assert_eq!(
            run(&s(&[
                "fork",
                "--ephemeral",
                "-s",
                "base",
                "/dev/vd7",
                "new"
            ])),
            0
        );
        assert_eq!(run(&s(&["recv", "--name", "backup", "/dev/vd7"])), 0);
        assert_eq!(run(&s(&["send", "-v", "--archive", "/dev/vd7", "s"])), 0);
        let requests: Vec<_> = DEVICE_CALLS
            .take()
            .unwrap()
            .into_iter()
            .filter_map(|c| match c {
                abi::Call::Ioctl { fd, request, arg } => Some((fd.number(), request, arg)),
                _ => None,
            })
            .collect();
        assert_eq!(
            requests,
            [
                (
                    7,
                    cowfs_ioctl::COWFS_IOC_FORK,
                    json!({"snapshot":"base","new_volume":"new","ephemeral_if_unmodified":true})
                ),
                (
                    7,
                    cowfs_ioctl::COWFS_IOC_RECEIVE,
                    json!({"snapshot_name":"backup","stream_fd":0})
                ),
                (
                    7,
                    cowfs_ioctl::COWFS_IOC_SEND,
                    json!({"snapshot":"s","stream_fd":1,"archive":true})
                ),
            ]
        );
    }

    #[test]
    fn h8_pull_initial_epoch_flag_validates_and_forwards_manifest() {
        let dir = std::env::temp_dir().join(format!(
            "os-util-cowfs-pull-h8-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let lin = abi::LineageId([0x33; 16]);
        let upd = abi::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 2,
            wraps: (0u16..12)
                .map(|i| abi::StoredDekWrap {
                    recipient_kid_hex: format!("{i:096x}"),
                    granter_kid_hex: "b".repeat(96),
                    origin_lineage_id: lin,
                    key_epoch: 2,
                    wrap_json: format!(r#"{{"v":2,"blob":"{}"}}"#, "y".repeat(8 * 1024)),
                })
                .collect(),
            sealed_keyring: vec![1, 2, 3, 4],
        };
        assert_eq!(INITIAL_EPOCH_PAYLOAD_MAX_BYTES, 10 * 1024 * 1024);
        let manifest_bytes = serde_json::to_vec(&upd).unwrap();
        assert!(
            manifest_bytes.len() > 64 * 1024 && manifest_bytes.len() < INITIAL_EPOCH_PAYLOAD_MAX_BYTES,
            "manifest should exercise >64 KiB within 10 MiB limit, got {}",
            manifest_bytes.len()
        );
        let valid_path = dir.join("epoch.json");
        std::fs::write(&valid_path, &manifest_bytes).unwrap();
        let valid_str = valid_path.to_str().unwrap();

        // Missing value or empty `--initial-epoch=` returns exit code 2.
        assert_eq!(run(&s(&["pull", "--initial-epoch"])), 2);
        assert_eq!(run(&s(&["pull", "--initial-epoch=", "org/app:v1", "/dev/vd7"])), 2);

        // Invalid JSON fails cleanly without issuing COWFS_IOC_OCI_PULL.
        let bad_json = dir.join("bad.json");
        std::fs::write(&bad_json, b"{not-json").unwrap();
        let (code, calls) = trace_devices(|| {
            run(&s(&["pull", "--initial-epoch", bad_json.to_str().unwrap(), "org/app:v1", "/dev/vd7"]))
        });
        assert_eq!(code, 1);
        assert!(!calls.iter().any(|c| matches!(c, abi::Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_OCI_PULL, .. })));

        // Structurally invalid KeyEpochUpdate (empty wraps) fails cleanly.
        let empty_wraps = dir.join("empty-wraps.json");
        std::fs::write(
            &empty_wraps,
            format!(r#"{{"origin_lineage_id":"{}","new_key_epoch":1,"wraps":[]}}"#, lin.to_hex()),
        )
        .unwrap();
        let (code, calls) = trace_devices(|| {
            run(&s(&["pull", "--initial-epoch", empty_wraps.to_str().unwrap(), "org/app:v1", "/dev/vd7"]))
        });
        assert_eq!(code, 1);
        assert!(!calls.iter().any(|c| matches!(c, abi::Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_OCI_PULL, .. })));

        // Oversized (> 10 MiB) manifest fails cleanly with E2BIG before ioctl.
        let huge = dir.join("huge.json");
        std::fs::write(&huge, vec![b' '; INITIAL_EPOCH_PAYLOAD_MAX_BYTES + 1]).unwrap();
        let huge_err = load_initial_epoch_manifest(huge.to_str().unwrap()).unwrap_err();
        assert_eq!(
            huge_err
                .get_ref()
                .and_then(|e| e.downcast_ref::<os_posix::OsCallError>())
                .map(|e| e.0.errno),
            Some(Errno::E2BIG)
        );
        let (code, calls) = trace_devices(|| {
            run(&s(&["pull", "--initial-epoch", huge.to_str().unwrap(), "org/app:v1", "/dev/vd7"]))
        });
        assert_eq!(code, 1);
        assert!(!calls.iter().any(|c| matches!(c, abi::Call::Ioctl { request: cowfs_ioctl::COWFS_IOC_OCI_PULL, .. })));

        // Both `--initial-epoch <path>` and `--initial-epoch=<path>` forward the manifest.
        let eq_flag = format!("--initial-epoch={valid_str}");
        let (code, calls) = trace_devices(|| {
            let c1 = run(&s(&["pull", "--initial-epoch", valid_str, "org/app:v1", "/dev/vd7"]));
            let c2 = run(&s(&["pull", &eq_flag, "org/app:v1", "/dev/vd7"]));
            let c3 = run(&s(&["pull", "org/app:v1", "/dev/vd7"]));
            (c1, c2, c3)
        });
        assert_eq!(code, (0, 0, 0));
        let pull_reqs: Vec<CowfsOciPullReq> = calls
            .into_iter()
            .filter_map(|c| match c {
                abi::Call::Ioctl {
                    request: cowfs_ioctl::COWFS_IOC_OCI_PULL,
                    arg,
                    ..
                } => Some(serde_json::from_value(arg).unwrap()),
                _ => None,
            })
            .collect();
        assert_eq!(pull_reqs.len(), 3);
        assert_eq!(pull_reqs[0].initial_epoch.as_ref(), Some(&upd));
        assert_eq!(pull_reqs[1].initial_epoch.as_ref(), Some(&upd));
        assert!(pull_reqs[2].initial_epoch.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h8_pull_initial_epoch_accepts_full_512_recipient_pqc_manifest_and_rejects_over_10mib() {
        let dir = std::env::temp_dir().join(format!(
            "os-util-cowfs-pull-h8-512-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let lin = abi::LineageId([0x5a; 16]);
        // Full 512-recipient manifest with real-sized ML-KEM-1024 ciphertext (1568 B -> 2092 B b64)
        // and ML-DSA-87 signature (4627 B -> 6172 B b64) wraps plus a sealed keyring (~4.5–5 MiB).
        let kem_ct_b64 = "k".repeat(2092);
        let sig_b64 = "s".repeat(6172);
        let wrap_json = format!(
            r#"{{"v":2,"alg":"ML-KEM-1024+AES-256-GCM+ML-DSA-87","ct":"{kem_ct_b64}","sig":"{sig_b64}","wrapped_dek":"{}"}}"#,
            "w".repeat(64)
        );
        let upd = abi::KeyEpochUpdate {
            origin_lineage_id: lin,
            new_key_epoch: 1,
            wraps: (0..abi::remote_volume::MAX_DEK_WRAPS_PER_UPDATE)
                .map(|i| abi::StoredDekWrap {
                    recipient_kid_hex: format!("{i:096x}"),
                    granter_kid_hex: "f".repeat(96),
                    origin_lineage_id: lin,
                    key_epoch: 1,
                    wrap_json: wrap_json.clone(),
                })
                .collect(),
            sealed_keyring: vec![0xcd; 32 * 1024],
        };
        let manifest_bytes = serde_json::to_vec(&upd).unwrap();
        assert!(
            manifest_bytes.len() > 4 * 1024 * 1024
                && manifest_bytes.len() < INITIAL_EPOCH_PAYLOAD_MAX_BYTES,
            "expected 512-wrap manifest in (4 MiB, 10 MiB), got {}",
            manifest_bytes.len()
        );
        let path_512 = dir.join("epoch-512.json");
        std::fs::write(&path_512, &manifest_bytes).unwrap();
        let path_512_str = path_512.to_str().unwrap();

        // Direct validation succeeds without E2BIG.
        let loaded = load_initial_epoch_manifest(path_512_str).unwrap();
        assert_eq!(loaded.wraps.len(), abi::remote_volume::MAX_DEK_WRAPS_PER_UPDATE);
        assert_eq!(loaded, upd);

        // End-to-end `cowfs pull --initial-epoch` forwards the full 512-recipient manifest.
        let (code, calls) = trace_devices(|| {
            run(&s(&[
                "pull",
                "--initial-epoch",
                path_512_str,
                "org/app:v1",
                "/dev/vd7",
            ]))
        });
        assert_eq!(code, 0);
        let pull_req = calls
            .into_iter()
            .find_map(|c| match c {
                abi::Call::Ioctl {
                    request: cowfs_ioctl::COWFS_IOC_OCI_PULL,
                    arg,
                    ..
                } => Some(serde_json::from_value::<CowfsOciPullReq>(arg).unwrap()),
                _ => None,
            })
            .expect("expected COWFS_IOC_OCI_PULL ioctl");
        assert_eq!(pull_req.initial_epoch.as_ref(), Some(&upd));

        // > 10 MiB still fails closed with E2BIG before issuing an ioctl.
        let over_path = dir.join("epoch-over-10mib.json");
        std::fs::write(&over_path, vec![b' '; INITIAL_EPOCH_PAYLOAD_MAX_BYTES + 1]).unwrap();
        let err = load_initial_epoch_manifest(over_path.to_str().unwrap()).unwrap_err();
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<os_posix::OsCallError>())
                .map(|e| e.0.errno),
            Some(Errno::E2BIG)
        );
        let (code, calls) = trace_devices(|| {
            run(&s(&[
                "pull",
                "--initial-epoch",
                over_path.to_str().unwrap(),
                "org/app:v1",
                "/dev/vd7",
            ]))
        });
        assert_eq!(code, 1);
        assert!(!calls.iter().any(|c| matches!(
            c,
            abi::Call::Ioctl {
                request: cowfs_ioctl::COWFS_IOC_OCI_PULL,
                ..
            }
        )));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_help_exits_zero_for_all_subcommands() {
        for cmd in [
            vec!["--help"],
            vec!["info", "--help"],
            vec!["subvol", "--help"],
            vec!["snapshot", "--help"],
            vec!["fork", "--ephemeral", "--help"],
            vec!["send", "-v", "--help"],
            vec!["receive", "--name", "s1", "--help"],
            vec!["gc", "--help"],
            vec!["push", "--help"],
            vec!["pull", "--help"],
            vec!["import-oci", "--help"],
            vec!["export-oci", "--help"],
        ] {
            assert_eq!(run(&s(&cmd)), 0, "failed help for {cmd:?}");
        }
    }
}
