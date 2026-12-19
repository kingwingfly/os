//! Portable `wasm32-wasip1`-compatible local account and Service Manager v2 CLI applets
//! (`#57` `L3d`, Contract v2 §2.4, §2.8).
//!
//! Exported as a library target so all 6 applets compile, lint, and unit-test cleanly in Wave 4A
//! without conflicting with Wave 4A Track 2 edits to `src/main.rs` or `crates/core/src/bin.rs`.
//! Wave 4B wires each `::run(&args[1..])` directly into the `utilities` multicall dispatcher.

use abi::Errno;
use serde_json::Value;
use std::io::{self, BufRead, Read as _, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub mod appctl;
pub mod bless_boot;
pub mod btrfs;
pub mod cfdisk;
pub mod cryptenroll;
pub mod deployment;
pub mod desktop_actions;
pub mod factory_reset;
pub mod fdisk;
pub mod genfstab;
pub mod homectl;
pub mod login;
pub mod lsblk;
pub mod mkfs_fat;
pub mod newgrp;
pub mod pacman;
pub mod pacstrap;
pub mod partition_editor;
pub mod passwd;
pub mod repart;
pub mod service;
pub mod su;
pub mod sudo;
pub mod sysext;
pub mod systemd_creds;
pub mod sysupdate;
pub mod tpm_ctl_client;
pub mod varlinkctl;
pub mod varlinkd;

const IOCTL_TCGETS: u32 = 0x5401;
const IOCTL_TCSETS: u32 = 0x5402;
const TERMIOS_ECHO_BIT: u64 = 8;

pub(crate) trait TermiosBackend {
    fn tcgets(&self, fd: u32) -> io::Result<Value>;
    fn tcsets(&self, fd: u32, termios: Value) -> io::Result<()>;
}

struct OsTermiosBackend;

impl TermiosBackend for OsTermiosBackend {
    fn tcgets(&self, fd: u32) -> io::Result<Value> {
        os_posix::process::ioctl(fd, IOCTL_TCGETS, Value::Null)
    }

    fn tcsets(&self, fd: u32, termios: Value) -> io::Result<()> {
        os_posix::process::ioctl(fd, IOCTL_TCSETS, termios).map(|_| ())
    }
}

struct EchoRestoreGuard<'a, T: TermiosBackend> {
    tty: &'a T,
    fd: u32,
    original: Option<Value>,
}

impl<T: TermiosBackend> Drop for EchoRestoreGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = self.tty.tcsets(self.fd, original);
        }
    }
}

pub(crate) fn prompt_password_with<T: TermiosBackend, R: BufRead, W: Write>(
    prompt: &str,
    tty: &T,
    reader: &mut R,
    writer: &mut W,
) -> Result<String, String> {
    let mut echo_disabled = false;
    let _guard = match tty.tcgets(0) {
        Ok(orig) => {
            let lflag = orig
                .get("lflag")
                .and_then(Value::as_u64)
                .filter(|&flags| u32::try_from(flags).is_ok())
                .ok_or("invalid lflag in terminal mode")?;
            if lflag & TERMIOS_ECHO_BIT != 0 {
                let mut muted = orig.clone();
                muted["lflag"] = Value::from(lflag & !TERMIOS_ECHO_BIT);
                tty.tcsets(0, muted)
                    .map_err(|err| format!("failed to disable terminal echo ({err})"))?;
                echo_disabled = true;
                Some(EchoRestoreGuard {
                    tty,
                    fd: 0,
                    original: Some(orig),
                })
            } else {
                None
            }
        }
        Err(err) if os_posix::errno_of(&err) == Some(Errno::ENOTTY) => None,
        Err(err) => return Err(format!("failed to query terminal mode ({err})")),
    };

    let _ = write!(writer, "{prompt}");
    let _ = writer.flush();
    let mut line = String::new();
    let read_res = reader.read_line(&mut line);
    if echo_disabled {
        let _ = writeln!(writer);
        let _ = writer.flush();
    }
    drop(_guard);

    let n = read_res.map_err(|e| format!("failed to read password: {e}"))?;
    if n == 0 {
        return Err("aborted (EOF)".into());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Prompt for a secret on stderr and read a bounded line from stdin with terminal `ECHO` disabled
/// when stdin (`fd 0`) is a TTY, restoring the original termios unconditionally via RAII.
pub(crate) fn prompt_password_bounded_with<T: TermiosBackend, R: BufRead, W: Write>(
    prompt: &str,
    max_bytes: usize,
    tty: &T,
    reader: &mut R,
    writer: &mut W,
) -> Result<Zeroizing<String>, String> {
    let mut echo_disabled = false;
    let _guard = match tty.tcgets(0) {
        Ok(orig) => {
            let lflag = orig
                .get("lflag")
                .and_then(Value::as_u64)
                .filter(|&flags| u32::try_from(flags).is_ok())
                .ok_or("invalid lflag in terminal mode")?;
            if lflag & TERMIOS_ECHO_BIT != 0 {
                let mut muted = orig.clone();
                muted["lflag"] = Value::from(lflag & !TERMIOS_ECHO_BIT);
                tty.tcsets(0, muted)
                    .map_err(|err| format!("failed to disable terminal echo ({err})"))?;
                echo_disabled = true;
                Some(EchoRestoreGuard {
                    tty,
                    fd: 0,
                    original: Some(orig),
                })
            } else {
                None
            }
        }
        Err(err) if os_posix::errno_of(&err) == Some(Errno::ENOTTY) => None,
        Err(err) => return Err(format!("failed to query terminal mode ({err})")),
    };

    let _ = write!(writer, "{prompt}");
    let _ = writer.flush();
    // Read at most `max_bytes + 2` (allowing `\r\n`) so unbounded input cannot exhaust memory.
    let mut raw = Zeroizing::new(Vec::new());
    let limit = (max_bytes as u64).saturating_add(3);
    let read_res = io::Read::take(reader, limit).read_until(b'\n', &mut raw);
    if echo_disabled {
        let _ = writeln!(writer);
        let _ = writer.flush();
    }
    drop(_guard);

    let n = read_res.map_err(|e| format!("failed to read password: {e}"))?;
    if n == 0 {
        return Err("aborted (EOF)".into());
    }
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }
    if raw.len() > max_bytes {
        return Err(format!("passphrase exceeds maximum size ({max_bytes} bytes)"));
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| "passphrase must be valid UTF-8".to_string())?;
    Ok(Zeroizing::new(text))
}

/// Prompt for a secret on stderr and read a line from stdin with terminal `ECHO` disabled
/// when stdin (`fd 0`) is a TTY, restoring the original termios unconditionally via RAII.
pub fn prompt_password_bounded(prompt: &str, max_bytes: usize) -> Result<Zeroizing<String>, String> {
    let tty = OsTermiosBackend;
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr();
    prompt_password_bounded_with(prompt, max_bytes, &tty, &mut reader, &mut stderr)
}

/// Prompt for a secret on stderr and read a line from stdin with terminal `ECHO` disabled
/// when stdin (`fd 0`) is a TTY, restoring the original termios unconditionally via RAII.
pub fn prompt_password(prompt: &str) -> Result<String, String> {
    let tty = OsTermiosBackend;
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr();
    prompt_password_with(prompt, &tty, &mut reader, &mut stderr)
}

/// Parsed record from local `/etc/passwd` shared by `su`, `login`, and `newgrp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalPasswdRecord {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub(crate) const TRUSTED_PATH: &str = "/usr/bin:/bin";

impl LocalPasswdRecord {
    fn login_shell(&self) -> &str {
        if self.shell.is_empty() {
            "/bin/sh"
        } else {
            &self.shell
        }
    }

    /// A new account always gets its own identity and executable search path.
    /// Preserve terminal and locale preferences only from this explicit list.
    fn environment(
        &self,
        shell: &str,
        preserve: bool,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Vec<String> {
        let mut env = vec![
            format!("HOME={}", self.home),
            format!("USER={}", self.name),
            format!("LOGNAME={}", self.name),
            format!("SHELL={shell}"),
            format!("PATH={TRUSTED_PATH}"),
        ];
        let mut keep = vec!["TERM"];
        if preserve {
            keep.extend([
                "COLORTERM",
                "COLUMNS",
                "LINES",
                "LANG",
                "LANGUAGE",
                "LC_ALL",
                "LC_COLLATE",
                "LC_CTYPE",
                "LC_MESSAGES",
                "LC_MONETARY",
                "LC_NUMERIC",
                "LC_TIME",
            ]);
        }
        for key in keep {
            if let Some(value) = lookup(key)
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.+:@".contains(&b))
            {
                env.push(format!("{key}={value}"));
            }
        }
        env
    }
}

/// Attempt execve directly at each trusted path so the executable is selected by exec itself.
fn exec_trusted(prog: &str, mut exec: impl FnMut(&str) -> io::Result<()>) -> io::Result<()> {
    if prog.contains('/') {
        return exec(prog);
    }
    let mut denied = None;
    for dir in TRUSTED_PATH.split(':') {
        match exec(&format!("{dir}/{prog}")) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => denied = Some(e),
            result => return result,
        }
    }
    Err(denied.unwrap_or_else(|| io::ErrorKind::NotFound.into()))
}

/// Parsed record from local `/etc/group` shared by `newgrp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalGroupRecord {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// Maximum byte size read from a static or dynamic userdb table (`1 MiB`).
const MAX_USERDB_FILE_BYTES: u64 = 1024 * 1024;

fn read_text_capped(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds maximum size ({max_bytes} bytes)", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not valid UTF-8", path.display()),
        )
    })
}

fn read_optional_dynamic_userdb(path: &Path) -> io::Result<String> {
    match read_text_capped(path, MAX_USERDB_FILE_BYTES) {
        Ok(text) => Ok(text),
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || matches!(
                    os_posix::errno_of(&err),
                    Some(Errno::ENOENT | Errno::ENOTDIR)
                ) =>
        {
            Ok(String::new())
        }
        Err(err) => Err(err),
    }
}

/// Read and deterministically merge a static `passwd` file with an optional dynamic
/// `systemd-homed` projection (safely ignoring `ENOENT` on the dynamic file and stripping all
/// password fields to `"x"` via [`os_core::userdb::merge_passwd`]).
pub fn read_merged_passwd_from(static_path: &Path, dynamic_path: &Path) -> io::Result<String> {
    let static_etc = read_text_capped(static_path, MAX_USERDB_FILE_BYTES)?;
    let dynamic_userdb = read_optional_dynamic_userdb(dynamic_path)?;
    Ok(os_core::userdb::merge_passwd(&static_etc, &dynamic_userdb))
}

/// Merge static `group` text with optional dynamic `systemd-homed` `group` text, unioning static
/// supplementary group memberships (e.g. `wheel`) for active `homed` users present in
/// `dynamic_passwd` (`60001..=60513`) when `(name, gid)` matches an existing non-reserved static
/// group.
pub fn merge_group_with_supplementary(
    static_group: &str,
    dynamic_group: &str,
    static_passwd: &str,
    dynamic_passwd: &str,
) -> String {
    let base_merged = os_core::userdb::merge_group(static_group, dynamic_group);
    if dynamic_group.is_empty() || dynamic_passwd.is_empty() {
        return base_merged;
    }

    let static_users: std::collections::BTreeSet<String> =
        os_core::userdb::parse_passwd(static_passwd)
            .into_iter()
            .map(|u| u.name)
            .collect();
    let active_homed_users: std::collections::BTreeSet<String> =
        os_core::userdb::merge_passwd(static_passwd, dynamic_passwd)
            .lines()
            .filter_map(os_core::userdb::parse_passwd_line)
            .filter(|u| abi::homed::valid_homed_uid(u.uid) && !static_users.contains(&u.name))
            .map(|u| u.name)
            .collect();
    if active_homed_users.is_empty() {
        return base_merged;
    }

    let static_groups: std::collections::BTreeSet<(String, u32)> =
        os_core::userdb::parse_group(static_group)
            .into_iter()
            .filter(|g| abi::homed::valid_homed_group_name(&g.name))
            .map(|g| (g.name, g.gid))
            .collect();

    let mut entries: Vec<os_core::userdb::GroupEntry> = os_core::userdb::parse_group(&base_merged);
    for dyn_row in os_core::userdb::parse_group(dynamic_group) {
        if !abi::homed::valid_homed_group_name(&dyn_row.name)
            || !static_groups.contains(&(dyn_row.name.clone(), dyn_row.gid))
        {
            continue;
        }
        if let Some(target) = entries
            .iter_mut()
            .find(|g| g.name == dyn_row.name && g.gid == dyn_row.gid)
        {
            for member in dyn_row.members {
                if active_homed_users.contains(&member) && !target.members.contains(&member) {
                    target.members.push(member);
                }
            }
        }
    }

    let mut out = String::new();
    for g in entries {
        out.push_str(&format!(
            "{}:x:{}:{}\n",
            g.name,
            g.gid,
            g.members.join(",")
        ));
    }
    out
}

/// Read and deterministically merge a static `group` file with an optional dynamic
/// `systemd-homed` projection (safely ignoring `ENOENT` on the dynamic file and stripping all
/// password fields to `"x"` via [`os_core::userdb::merge_group`]).
pub fn read_merged_group_from(static_path: &Path, dynamic_path: &Path) -> io::Result<String> {
    let static_etc = read_text_capped(static_path, MAX_USERDB_FILE_BYTES)?;
    let dynamic_userdb = read_optional_dynamic_userdb(dynamic_path)?;
    Ok(os_core::userdb::merge_group(&static_etc, &dynamic_userdb))
}

/// Read and merge `/etc/group` + `/run/systemd/userdb/group` while preserving static supplementary
/// group memberships (`wheel`, etc.) for active dynamic `homed` users from `passwd`.
pub fn read_merged_group_with_passwd_from(
    static_group_path: &Path,
    dynamic_group_path: &Path,
    static_passwd_path: &Path,
    dynamic_passwd_path: &Path,
) -> io::Result<String> {
    let static_group = read_text_capped(static_group_path, MAX_USERDB_FILE_BYTES)?;
    let dynamic_group = read_optional_dynamic_userdb(dynamic_group_path)?;
    let static_passwd = read_optional_dynamic_userdb(static_passwd_path)?;
    let dynamic_passwd = read_optional_dynamic_userdb(dynamic_passwd_path)?;
    Ok(merge_group_with_supplementary(
        &static_group,
        &dynamic_group,
        &static_passwd,
        &dynamic_passwd,
    ))
}

/// Read merged `/etc/passwd` + optional `/run/systemd/userdb/passwd` (zero writes to RO `/etc`).
pub fn read_merged_passwd() -> io::Result<String> {
    read_merged_passwd_from(
        Path::new("/etc/passwd"),
        Path::new(abi::homed::HOMED_USERDB_PASSWD),
    )
}

/// Read merged `/etc/group` + optional `/run/systemd/userdb/group` (zero writes to RO `/etc`),
/// preserving static supplementary group memberships (`wheel`, etc.) for active `homed` users.
pub fn read_merged_group() -> io::Result<String> {
    read_merged_group_with_passwd_from(
        Path::new("/etc/group"),
        Path::new(abi::homed::HOMED_USERDB_GROUP),
        Path::new("/etc/passwd"),
        Path::new(abi::homed::HOMED_USERDB_PASSWD),
    )
}

pub(crate) fn parse_passwd_line(line: &str) -> Option<LocalPasswdRecord> {
    let entry = os_core::userdb::parse_passwd_line(line)?;
    Some(LocalPasswdRecord {
        name: entry.name,
        uid: entry.uid,
        gid: entry.gid,
        home: entry.home,
        shell: entry.shell,
    })
}

pub(crate) fn parse_group_line(line: &str) -> Option<LocalGroupRecord> {
    let entry = os_core::userdb::parse_group_line(line)?;
    Some(LocalGroupRecord {
        name: entry.name,
        gid: entry.gid,
        members: entry.members,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::io::Cursor;

    struct MockTty {
        initial: Result<Value, Errno>,
        fail_set: Option<Errno>,
        current: RefCell<Option<Value>>,
        sets: RefCell<Vec<Value>>,
    }

    impl MockTty {
        fn tty_with_echo() -> Self {
            let termios = json!({
                "iflag": 256,
                "oflag": 5,
                "cflag": 176,
                "lflag": 1 | 2 | 8 | 16 | 32 | 512,
                "cc": vec![0u64; 32],
            });
            Self {
                initial: Ok(termios.clone()),
                fail_set: None,
                current: RefCell::new(Some(termios)),
                sets: RefCell::new(Vec::new()),
            }
        }

        fn pipe() -> Self {
            Self {
                initial: Err(Errno::ENOTTY),
                fail_set: None,
                current: RefCell::new(None),
                sets: RefCell::new(Vec::new()),
            }
        }
    }

    impl TermiosBackend for MockTty {
        fn tcgets(&self, fd: u32) -> io::Result<Value> {
            assert_eq!(fd, 0);
            self.initial
                .clone()
                .map_err(|e| io::Error::other(os_posix::OsCallError(e.into())))
        }

        fn tcsets(&self, fd: u32, termios: Value) -> io::Result<()> {
            assert_eq!(fd, 0);
            if let Some(errno) = self.fail_set {
                return Err(io::Error::other(os_posix::OsCallError(errno.into())));
            }
            *self.current.borrow_mut() = Some(termios.clone());
            self.sets.borrow_mut().push(termios);
            Ok(())
        }
    }

    struct FailingReader;
    impl io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "input closed"))
        }
    }
    impl BufRead for FailingReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "input closed"))
        }
        fn consume(&mut self, _amt: usize) {}
    }

    #[test]
    fn prompt_password_disables_echo_on_tty_and_restores_on_return_eof_and_error() {
        let tty = MockTty::tty_with_echo();
        let orig_lflag = tty.initial.as_ref().unwrap()["lflag"].as_u64().unwrap();
        assert_ne!(orig_lflag & TERMIOS_ECHO_BIT, 0);

        let mut reader = Cursor::new(b"super-secret\r\n".to_vec());
        let mut stderr = Vec::new();
        let pw = prompt_password_with("Password: ", &tty, &mut reader, &mut stderr).unwrap();
        assert_eq!(pw, "super-secret");
        assert_eq!(String::from_utf8(stderr).unwrap(), "Password: \n");
        let sets = tty.sets.borrow();
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0]["lflag"].as_u64().unwrap() & TERMIOS_ECHO_BIT, 0);
        assert_eq!(
            sets[0]["lflag"].as_u64().unwrap(),
            orig_lflag & !TERMIOS_ECHO_BIT
        );
        assert_eq!(sets[1], *tty.initial.as_ref().unwrap());
        drop(sets);

        // EOF still restores exact original termios via RAII Drop guard.
        let tty_eof = MockTty::tty_with_echo();
        let mut empty = Cursor::new(Vec::<u8>::new());
        let mut stderr_eof = Vec::new();
        let err =
            prompt_password_with("Password: ", &tty_eof, &mut empty, &mut stderr_eof).unwrap_err();
        assert!(err.contains("EOF"));
        assert_eq!(tty_eof.sets.borrow().len(), 2);
        assert_eq!(
            *tty_eof.current.borrow(),
            Some(tty_eof.initial.as_ref().unwrap().clone())
        );

        // Read error still restores exact original termios via RAII Drop guard.
        let tty_err = MockTty::tty_with_echo();
        let mut failing = FailingReader;
        let mut stderr_err = Vec::new();
        assert!(
            prompt_password_with("Password: ", &tty_err, &mut failing, &mut stderr_err).is_err()
        );
        assert_eq!(tty_err.sets.borrow().len(), 2);
        assert_eq!(
            *tty_err.current.borrow(),
            Some(tty_err.initial.as_ref().unwrap().clone())
        );
    }

    #[test]
    fn unconfirmed_terminal_mode_never_prompts_or_reads() {
        for initial in [
            Ok(json!({})),
            Ok(json!({"lflag": "8"})),
            Ok(json!({"lflag": -1})),
            Ok(json!({"lflag": u64::MAX})),
            Err(Errno::EIO),
            Err(Errno::ENOSYS),
            Err(Errno::EBADF),
            Err(Errno::EOPNOTSUPP),
        ] {
            let tty = MockTty {
                initial,
                ..MockTty::pipe()
            };
            let mut input = Cursor::new(b"secret");
            let mut output = Vec::new();
            assert!(prompt_password_with("pw", &tty, &mut input, &mut output).is_err());
            assert_eq!(input.position(), 0);
            assert!(output.is_empty());
        }
    }

    #[cfg(not(target_os = "wasi"))]
    #[test]
    fn transport_errors_keep_their_context_and_leave_input_unread() {
        let mut input = Cursor::new(b"secret");
        let mut output = Vec::new();
        let error =
            prompt_password_with("pw", &OsTermiosBackend, &mut input, &mut output).unwrap_err();
        assert!(error.contains(&OsTermiosBackend.tcgets(0).unwrap_err().to_string()));
        assert_eq!(input.position(), 0);
        assert!(output.is_empty());
    }

    #[test]
    fn trusted_search_retries_only_lookup_failures() {
        let mut tried = Vec::new();
        exec_trusted("cmd", |path| {
            tried.push(path.to_owned());
            if path == "/bin/cmd" {
                Ok(())
            } else {
                Err(io::ErrorKind::NotFound.into())
            }
        })
        .unwrap();
        assert_eq!(tried, ["/usr/bin/cmd", "/bin/cmd"]);
        let err = exec_trusted("cmd", |path| {
            Err(if path == "/usr/bin/cmd" {
                io::ErrorKind::PermissionDenied.into()
            } else {
                io::ErrorKind::NotFound.into()
            })
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn prompt_password_handles_non_tty_pipe_and_fails_closed_when_tcsets_fails() {
        let pipe = MockTty::pipe();
        let mut reader = Cursor::new(b"piped-pass\n".to_vec());
        let mut stderr = Vec::new();
        let pw = prompt_password_with("Password: ", &pipe, &mut reader, &mut stderr).unwrap();
        assert_eq!(pw, "piped-pass");
        assert_eq!(String::from_utf8(stderr).unwrap(), "Password: ");
        assert!(pipe.sets.borrow().is_empty());

        let mut broken_tty = MockTty::tty_with_echo();
        broken_tty.fail_set = Some(Errno::EIO);
        let mut reader2 = Cursor::new(b"leaked?\n".to_vec());
        let mut stderr2 = Vec::new();
        let err = prompt_password_with("Password: ", &broken_tty, &mut reader2, &mut stderr2)
            .unwrap_err();
        assert!(err.contains("echo"));
        assert!(stderr2.is_empty());
    }

    #[test]
    fn merged_userdb_readers_ignore_missing_dynamic_and_merge_valid_entries() {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let tag: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("os-util-userdb-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        let static_pw = dir.join("etc-passwd");
        let dyn_pw = dir.join("run-passwd");
        let static_gr = dir.join("etc-group");
        let dyn_gr = dir.join("run-group");

        std::fs::write(&static_pw, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        std::fs::write(&static_gr, "root:x:0:\nwheel:x:10:\n").unwrap();

        // Missing dynamic files are ignored safely.
        assert_eq!(
            read_merged_passwd_from(&static_pw, &dyn_pw).unwrap(),
            "root:x:0:0:root:/root:/bin/sh\n"
        );
        assert_eq!(
            read_merged_group_from(&static_gr, &dyn_gr).unwrap(),
            "root:x:0:\nwheel:x:10:\n"
        );

        // Present dynamic files merge valid 60001..=60513 entries, stripping password hashes
        // and rejecting collisions / reserved names / out-of-range IDs.
        std::fs::write(
            &dyn_pw,
            "alice:$argon2id$SECRET:60001:60001:Alice:/home/alice:/bin/sh\n\
             admin:x:60002:60002:Admin:/home/admin:/bin/sh\n\
             legacy:x:1000:1000:Legacy:/home/legacy:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(
            &dyn_gr,
            "alice:$argon2id$SECRET:60001:alice\n\
             wheel:x:10:alice\n",
        )
        .unwrap();
        let merged_pw = read_merged_passwd_from(&static_pw, &dyn_pw).unwrap();
        assert!(!merged_pw.contains("SECRET"));
        assert!(merged_pw.contains("alice:x:60001:60001:Alice:/home/alice:/bin/sh\n"));
        assert!(!merged_pw.contains("admin:"));
        assert!(!merged_pw.contains("legacy:"));

        let merged_gr = read_merged_group_from(&static_gr, &dyn_gr).unwrap();
        assert!(!merged_gr.contains("SECRET"));
        assert!(merged_gr.contains("alice:x:60001:alice\n"));
        assert_eq!(merged_gr.matches("wheel:").count(), 1);

        // R2-M30: `read_merged_group_with_passwd_from` preserves static supplementary groups
        // (`wheel`) for active homed users while blocking reserved groups (`root`), GID spoofs,
        // and non-homed usernames.
        std::fs::write(
            &dyn_gr,
            "alice:$argon2id$SECRET:60001:alice\n\
             wheel:x:10:alice,ghost\n\
             root:x:0:alice\n\
             wheel:x:99:alice\n",
        )
        .unwrap();
        let merged_supp =
            read_merged_group_with_passwd_from(&static_gr, &dyn_gr, &static_pw, &dyn_pw).unwrap();
        assert!(!merged_supp.contains("SECRET"));
        assert!(merged_supp.contains("wheel:x:10:alice\n"), "merged={merged_supp}");
        assert!(merged_supp.contains("root:x:0:\n"), "merged={merged_supp}");
        assert!(merged_supp.contains("alice:x:60001:alice\n"));
        assert!(!merged_supp.contains("ghost"));
        assert_eq!(merged_supp.matches("wheel:").count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
