//! Portable `wasm32-wasip1`-compatible local account and Service Manager v2 CLI applets
//! (`#57` `L3d`, Contract v2 §2.4, §2.8).
//!
//! Exported as a library target so all 6 applets compile, lint, and unit-test cleanly in Wave 4A
//! without conflicting with Wave 4A Track 2 edits to `src/main.rs` or `crates/core/src/bin.rs`.
//! Wave 4B wires each `::run(&args[1..])` directly into the `utilities` multicall dispatcher.

use abi::Errno;
use serde_json::Value;
use std::io::{self, BufRead, Write};
use zeroize::Zeroizing;

pub mod desktop_actions;
pub mod login;
pub mod newgrp;
pub mod passwd;
pub mod service;
pub mod su;
pub mod sudo;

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

pub(crate) fn parse_passwd_line(line: &str) -> Option<LocalPasswdRecord> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let fields: Vec<&str> = trimmed.split(':').collect();
    if fields.len() != 7 || fields[0].is_empty() {
        return None;
    }
    Some(LocalPasswdRecord {
        name: fields[0].to_owned(),
        uid: fields[2].parse().ok()?,
        gid: fields[3].parse().ok()?,
        home: fields[5].to_owned(),
        shell: fields[6].to_owned(),
    })
}

pub(crate) fn parse_group_line(line: &str) -> Option<LocalGroupRecord> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let fields: Vec<&str> = trimmed.split(':').collect();
    if fields.len() != 4 || fields[0].is_empty() {
        return None;
    }
    let members = fields[3]
        .split(',')
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
        .collect();
    Some(LocalGroupRecord {
        name: fields[0].to_owned(),
        gid: fields[2].parse().ok()?,
        members,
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
}
