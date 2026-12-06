//! AF_UNIX client for the userspace export service. Publication conveys an
//! already-open directory. Its display path is never a service-side lookup.
use abi::export_ctl::*;
use abi::{Call, Errno};
use os_posix::socket::{MSG_NOSIGNAL, UnixStream};
use serde::de::DeserializeOwned;
use std::fs::File;
use std::io::{self, Read};
#[cfg(not(target_os = "wasi"))]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(target_os = "wasi")]
use std::os::wasi::io::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Upper bound on share password length (matches `exportd.rs` limit).
const MAX_SHARE_PASSWORD_BYTES: usize = 256;

const USAGE: &str = "Usage: exportctl publish [--name NAME] [--rw] [--exec] [--seconds N] [--password-prompt | --password-file PATH|-] [--ipc-only] [--json] PATH
       exportctl list [--json]
       exportctl revoke ID
       exportctl status|clients [--json] ID";

#[derive(Clone, Debug, PartialEq, Eq)]
enum PasswordSource {
    None,
    Prompt,
    File(String),
}

fn read_password_stream_bounded<R: Read>(reader: R) -> Result<Zeroizing<String>, Errno> {
    let mut raw = Zeroizing::new(Vec::new());
    let limit = (MAX_SHARE_PASSWORD_BYTES as u64).saturating_add(3);
    reader
        .take(limit)
        .read_to_end(&mut raw)
        .map_err(|_| Errno::EIO)?;
    // Strip at most one trailing line ending (\n or \r\n) when reading from a file or stdin.
    if raw.last() == Some(&b'\n') {
        raw.pop();
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
    }
    if raw.is_empty() || raw.contains(&0) {
        return Err(Errno::EINVAL);
    }
    if raw.len() > MAX_SHARE_PASSWORD_BYTES {
        return Err(Errno::E2BIG);
    }
    let s = String::from_utf8(std::mem::take(&mut *raw)).map_err(|_| Errno::EINVAL)?;
    Ok(Zeroizing::new(s))
}

type PasswordPromptFn<'a> = &'a mut dyn FnMut(&str, usize) -> Result<Zeroizing<String>, String>;

fn resolve_password(
    src: PasswordSource,
    prompt_fn: PasswordPromptFn<'_>,
    stdin_reader: &mut dyn FnMut() -> Result<Zeroizing<String>, Errno>,
) -> Result<Option<String>, Errno> {
    match src {
        PasswordSource::None => Ok(None),
        PasswordSource::Prompt => {
            let pw = prompt_fn("Share password: ", MAX_SHARE_PASSWORD_BYTES)
                .map_err(|_| Errno::EINVAL)?;
            if pw.is_empty() || pw.contains('\0') {
                return Err(Errno::EINVAL);
            }
            if pw.len() > MAX_SHARE_PASSWORD_BYTES {
                return Err(Errno::E2BIG);
            }
            Ok(Some((*pw).clone()))
        }
        PasswordSource::File(path) => {
            let pw = if path == "-" {
                stdin_reader()?
            } else {
                let file = File::open(&path).map_err(|e| {
                    os_posix::errno_of(&e).unwrap_or(match e.kind() {
                        io::ErrorKind::NotFound => Errno::ENOENT,
                        io::ErrorKind::PermissionDenied => Errno::EACCES,
                        _ => Errno::EIO,
                    })
                })?;
                if let Ok(meta) = file.metadata()
                    && meta.is_file()
                    && meta.len() > (MAX_SHARE_PASSWORD_BYTES as u64).saturating_add(2)
                {
                    return Err(Errno::E2BIG);
                }
                read_password_stream_bounded(file)?
            };
            Ok(Some((*pw).clone()))
        }
    }
}

fn parse_with(
    args: &[String],
    prompt_fn: PasswordPromptFn<'_>,
    stdin_reader: &mut dyn FnMut() -> Result<Zeroizing<String>, Errno>,
) -> Result<(ExportRequest, bool), Errno> {
    let (command, rest) = args.split_first().ok_or(Errno::EINVAL)?;
    let publish = command == "publish";
    let (mut writable, mut execute, mut json) = (false, false, false);
    let (mut name, mut operand) = (None, None);
    let mut password_src = PasswordSource::None;
    let mut transports = vec![];
    let mut seconds = default_lease_secs();
    let mut words = rest.iter();
    let mut options = true;
    while let Some(word) = words.next() {
        let flag = if options { word.as_str() } else { "" };
        match flag {
            "--" => options = false,
            "--json" => json = true,
            "--name" if publish => name = Some(words.next().ok_or(Errno::EINVAL)?.clone()),
            "--password-prompt" if publish => {
                if password_src != PasswordSource::None {
                    return Err(Errno::EINVAL);
                }
                password_src = PasswordSource::Prompt;
            }
            "--password-file" if publish => {
                if password_src != PasswordSource::None {
                    return Err(Errno::EINVAL);
                }
                let path = words.next().ok_or(Errno::EINVAL)?.clone();
                if path.is_empty() {
                    return Err(Errno::EINVAL);
                }
                password_src = PasswordSource::File(path);
            }
            "--seconds" if publish => {
                seconds = words
                    .next()
                    .ok_or(Errno::EINVAL)?
                    .parse()
                    .map_err(|_| Errno::EINVAL)?
            }
            "--rw" if publish => writable = true,
            "--exec" if publish => execute = true,
            "--ipc-only" if publish => transports = vec![TransportKind::Ipc],
            s if s.starts_with('-') => return Err(Errno::EINVAL),
            _ => {
                if operand.replace(word.clone()).is_some() {
                    return Err(Errno::EINVAL);
                }
            }
        }
    }
    let req = match (command.as_str(), operand) {
        ("publish", Some(path)) => {
            let password = resolve_password(password_src, prompt_fn, stdin_reader)?;
            let name = name.unwrap_or_else(|| {
                std::path::Path::new(&path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("share")
                    .to_owned()
            });
            ExportRequest::Publish {
                name,
                source_path: path,
                writable,
                execute,
                seconds,
                password,
                transports,
            }
        }
        ("list", None) => ExportRequest::List {},
        (op, Some(id)) => {
            let id = id.strip_prefix("osfs:").unwrap_or(&id).to_owned();
            match op {
                "revoke" => ExportRequest::Revoke { id },
                "status" => ExportRequest::Status { id },
                "clients" => ExportRequest::ListClients { id },
                _ => return Err(Errno::EINVAL),
            }
        }
        _ => return Err(Errno::EINVAL),
    };
    Ok((req, json))
}

fn parse(args: &[String]) -> Result<(ExportRequest, bool), Errno> {
    parse_with(
        args,
        &mut |prompt, max| os_utilities::prompt_password_bounded(prompt, max),
        &mut || read_password_stream_bounded(io::stdin()),
    )
}
fn sys<T: DeserializeOwned>(call: Call) -> Result<T, Errno> {
    let value = os_posix::batch(&[call])
        .map_err(|e| os_posix::errno_of(&e).unwrap_or(Errno::EIO))?
        .results
        .pop()
        .ok_or(Errno::EIO)?
        .into_result()
        .map_err(|e| e.errno)?;
    serde_json::from_value(value).map_err(|_| Errno::EIO)
}
fn rpc(req: &ExportRequest) -> Result<ExportResponse, Errno> {
    let uid = sys::<abi::Creds>(Call::Getcreds)?.uid;
    let startup = Instant::now() + Duration::from_secs(1);
    let user = loop {
        if uid == 0 {
            break None;
        }
        match UnixStream::connect(&user_export_sock(uid)) {
            Ok(stream) if stream.peer_cred()?.uid == uid => break Some(stream),
            Ok(_) => return Err(Errno::EACCES),
            Err(Errno::ENOENT | Errno::ECONNREFUSED) => {
                if !matches!(req, ExportRequest::Publish { .. }) || Instant::now() >= startup {
                    break None;
                }
                // The session manager binds its socket asynchronously during login.
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(e),
        }
    };
    let Some(stream) = user else {
        return exchange(UnixStream::connect(SYSTEM_EXPORT_SOCK)?, req);
    };
    let first = exchange(stream, req)?;
    let needs_lookup = matches!(
        req,
        ExportRequest::Status { .. }
            | ExportRequest::ListClients { .. }
            | ExportRequest::Revoke { .. }
    ) && matches!(
        first,
        ExportResponse::Error {
            errno: Errno::EACCES
        }
    );
    if !needs_lookup && !matches!(first, ExportResponse::Exports { .. }) {
        return Ok(first);
    }
    // A grant published through the system socket remains there when the user service starts.
    let system = match UnixStream::connect(SYSTEM_EXPORT_SOCK) {
        Ok(stream) => exchange(stream, req)?,
        Err(Errno::ENOENT | Errno::ECONNREFUSED) => return Ok(first),
        Err(e) => return Err(e),
    };
    match (first, system) {
        (ExportResponse::Exports { mut exports }, ExportResponse::Exports { exports: others }) => {
            exports.extend(others);
            Ok(ExportResponse::Exports { exports })
        }
        (_, reply) => Ok(reply),
    }
}

fn exchange(stream: UnixStream, req: &ExportRequest) -> Result<ExportResponse, Errno> {
    let root = if let ExportRequest::Publish { source_path, .. } = req {
        let opened: abi::Opened = sys(Call::OpenAt {
            dirfd: (abi::OS_FD_CWD as u32).into(),
            path: source_path.clone(),
            flags: abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            mode: 0,
        })?;
        // SAFETY: OpenAt returned a newly owned guest descriptor.
        Some(unsafe { File::from_raw_fd(opened.fd as _) })
    } else {
        None
    };
    let frame = encode_control(req)?;
    let fds: Vec<_> = root.iter().map(|f| f.as_raw_fd() as u32).collect();
    let mut sent = 0;
    while sent < frame.len() {
        match stream.send_with_fds(
            &frame[sent..],
            if sent == 0 { &fds } else { &[] },
            MSG_NOSIGNAL,
        ) {
            Ok(0) => return Err(Errno::EPIPE),
            Ok(n) => sent += n,
            Err(Errno::EINTR) => {}
            Err(e) => return Err(e),
        }
    }
    let mut received = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = match stream.recv(&mut buf, 0) {
            Err(Errno::EINTR) => continue,
            other => other?,
        };
        if n == 0 {
            return Err(Errno::ENOTCONN);
        }
        if received.len() + n > CONTROL_MAX {
            return Err(Errno::E2BIG);
        }
        received.extend_from_slice(&buf[..n]);
        if buf[..n].contains(&b'\n') {
            return decode_control(&received);
        }
    }
}
fn render_line(entry: &ExportEntry) -> String {
    let transports = entry
        .transports
        .iter()
        .map(|t| match t {
            TransportKind::Ipc => "ipc",
            TransportKind::P2p => "p2p",
            TransportKind::Relay => "relay",
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{}\t{}\t{}\t{}",
        entry.address(),
        entry.name,
        entry.source_path,
        transports
    )
}
fn render(entry: &ExportEntry) {
    println!("{}", render_line(entry));
}
pub fn run(args: &[String]) -> i32 {
    if matches!(args,[s] if s=="--help"||s=="-h") {
        println!("{USAGE}");
        return 0;
    }
    let (req, json) = match parse(args) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let resp = rpc(&req).unwrap_or_else(|errno| ExportResponse::Error { errno });
    if json {
        println!("{}", serde_json::to_string(&resp).expect("export response"));
    }
    if let ExportResponse::Error { errno } = resp {
        if !json {
            eprintln!("exportctl: {errno:?} ({})", errno.text());
        }
        return 1;
    }
    if !json {
        match resp {
            ExportResponse::Published { export } | ExportResponse::Entry { export } => {
                render(&export)
            }
            ExportResponse::Exports { exports } => exports.iter().for_each(render),
            ExportResponse::Clients { clients } => {
                for c in clients {
                    println!("{}\t{}\t{:?}", c.id, c.peer_uid, c.transport);
                }
            }
            _ => {}
        }
    }
    0
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_publish_and_operands() {
        let args = [
            "publish",
            "--rw",
            "--exec",
            "--ipc-only",
            "--seconds",
            "33",
            "--json",
            "--",
            "-dir",
        ]
        .map(str::to_owned);
        let (req, json) = parse(&args).unwrap();
        assert!(json);
        assert!(
            matches!(req,ExportRequest::Publish{writable:true,execute:true,seconds:33,transports,name,..} if transports==[TransportKind::Ipc] && name=="-dir")
        );
        for args in [
            vec!["list", "extra"],
            vec!["publish", "--seconds"],
            vec!["revoke"],
            vec!["status", "--rw", "42"],
            vec!["publish", "--password", "secret", "/tmp"],
            vec!["publish", "--password-prompt", "--password-file", "-", "/tmp"],
            vec!["publish", "--password-file", "/tmp"],
        ] {
            assert!(parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).is_err());
        }
    }

    #[test]
    fn publish_password_prompt_and_password_file() {
        // 1. `--password-prompt` uses bounded prompt callback (never argv).
        let args = ["publish", "--password-prompt", "/srv/share"].map(str::to_owned);
        let (req, _) = parse_with(
            &args,
            &mut |prompt, max| {
                assert!(prompt.contains("password"));
                assert_eq!(max, MAX_SHARE_PASSWORD_BYTES);
                Ok(Zeroizing::new("prompt-secret".into()))
            },
            &mut || unreachable!(),
        )
        .unwrap();
        assert!(matches!(
            req,
            ExportRequest::Publish {
                password: Some(ref p),
                ..
            } if p == "prompt-secret"
        ));

        // 2. `--password-file -` reads bounded secret from stdin stream and trims single trailing CRLF.
        let args_stdin = ["publish", "--password-file", "-", "/srv/share"].map(str::to_owned);
        let (req, _) = parse_with(
            &args_stdin,
            &mut |_, _| unreachable!(),
            &mut || read_password_stream_bounded(&b"stdin-secret\r\n"[..]),
        )
        .unwrap();
        assert!(matches!(
            req,
            ExportRequest::Publish {
                password: Some(ref p),
                ..
            } if p == "stdin-secret"
        ));

        // 3. `--password-file PATH` reads secret from disk and rejects > 256 bytes.
        let dir = std::env::temp_dir().join(format!("os-exportctl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok_file = dir.join("ok.pw");
        std::fs::write(&ok_file, "file-secret-42\n").unwrap();
        let args_file = [
            "publish".to_string(),
            "--password-file".to_string(),
            ok_file.to_string_lossy().into_owned(),
            "/srv/share".to_string(),
        ];
        let (req, _) = parse_with(&args_file, &mut |_, _| unreachable!(), &mut || unreachable!())
            .unwrap();
        assert!(matches!(
            req,
            ExportRequest::Publish {
                password: Some(ref p),
                ..
            } if p == "file-secret-42"
        ));

        let big_file = dir.join("big.pw");
        std::fs::write(&big_file, "x".repeat(MAX_SHARE_PASSWORD_BYTES + 1)).unwrap();
        let args_big = [
            "publish".to_string(),
            "--password-file".to_string(),
            big_file.to_string_lossy().into_owned(),
            "/srv/share".to_string(),
        ];
        assert_eq!(
            parse_with(&args_big, &mut |_, _| unreachable!(), &mut || unreachable!()),
            Err(Errno::E2BIG)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_prints_pinned_address_when_exporter_key_id_present() {
        let kid = "ab".repeat(48);
        let remote = ExportEntry {
            id: "00000000-0000-4000-8000-000000000001".into(),
            name: "docs".into(),
            source_path: "/srv/docs".into(),
            owner_uid: 1000,
            rule: ExportRule {
                writable: false,
                execute: false,
            },
            password: false,
            transports: vec![TransportKind::Ipc, TransportKind::Relay],
            expires_at: 999_999,
            exporter_key_id: Some(kid.clone()),
        };
        assert_eq!(
            render_line(&remote),
            format!("osfs:00000000-0000-4000-8000-000000000001.{kid}\tdocs\t/srv/docs\tipc,relay")
        );
        let ipc_only = ExportEntry {
            transports: vec![TransportKind::Ipc],
            exporter_key_id: None,
            ..remote
        };
        assert_eq!(
            render_line(&ipc_only),
            "osfs:00000000-0000-4000-8000-000000000001\tdocs\t/srv/docs\tipc"
        );
    }
}
