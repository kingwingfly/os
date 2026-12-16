//! Local `login` applet: `login [-f] [-p] [USER]` (`#57` `L3d`).
//!
//! Authenticates strictly against local `/etc/passwd` + `/etc/shadow` via `abi::Call::Login`
//! with zero network RPCs, then chdirs into the user's home and execs their login shell.

use crate::{LocalPasswdRecord, parse_passwd_line};
use abi::{Call, Creds, Errno};
use std::io::{self, Write};
use std::path::Path;

pub const USAGE: &str = "\
Usage: login [-f] [-p] [USER]

Begin a local OS session as USER on this terminal.
  -f                 skip password prompt when already running as root
  -p                 preserve safe terminal and locale settings
  -h, --help         display this help and exit";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginAction {
    Help(String),
    Run(LoginOptions),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginOptions {
    pub user: Option<String>,
    pub force_no_auth: bool,
    pub preserve_env: bool,
}

pub fn parse_args(args: &[String]) -> Result<LoginAction, (String, i32)> {
    let mut force_no_auth = false;
    let mut preserve_env = false;
    let mut user: Option<String> = None;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(LoginAction::Help(USAGE.to_owned())),
            "-f" => force_no_auth = true,
            "-p" => preserve_env = true,
            other if other.starts_with('-') => {
                return Err((format!("login: unsupported option '{other}'"), 2));
            }
            operand => {
                if user.is_some() {
                    return Err((format!("login: unexpected extra operand '{operand}'"), 2));
                }
                user = Some(operand.to_owned());
            }
        }
    }

    Ok(LoginAction::Run(LoginOptions {
        user,
        force_no_auth,
        preserve_env,
    }))
}

pub trait LoginBackend {
    fn getcreds(&mut self) -> Result<Creds, abi::Error>;
    fn read_passwd(&mut self) -> Result<String, abi::Error>;
    fn prompt(&mut self, prompt: &str) -> Result<String, String>;
    fn prompt_password(&mut self, prompt: &str) -> Result<String, String>;
    fn login(&mut self, username: &str, password: &str, force: bool) -> Result<(), abi::Error>;
    fn chdir(&mut self, path: &str) -> io::Result<()>;
    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
    fn execvp(&mut self, prog: &str, argv: &[String]) -> io::Result<()> {
        crate::exec_trusted(prog, |path| self.execve(path, argv, &[]))
    }
    fn execve(&mut self, prog: &str, argv: &[String], env: &[String]) -> io::Result<()> {
        Err(os_posix::process::execve(prog, argv, env))
    }
}

struct OsLoginBackend;

impl LoginBackend for OsLoginBackend {
    fn getcreds(&mut self) -> Result<Creds, abi::Error> {
        let mut reply = os_posix::batch(&[Call::Getcreds])
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        let val = reply.results.remove(0).into_result()?;
        serde_json::from_value(val)
            .map_err(|e| abi::Error::because(Errno::EIO, format!("invalid creds reply: {e}")))
    }

    fn read_passwd(&mut self) -> Result<String, abi::Error> {
        crate::read_merged_passwd()
            .map_err(|e| abi::Error::because(os_posix::errno_of(&e).unwrap_or(Errno::EIO), e.to_string()))
    }

    fn prompt(&mut self, prompt: &str) -> Result<String, String> {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        let mut line = String::new();
        let n = io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("read failed: {e}"))?;
        if n == 0 {
            return Err("aborted (EOF)".into());
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }

    fn prompt_password(&mut self, prompt: &str) -> Result<String, String> {
        crate::prompt_password(prompt)
    }

    fn login(&mut self, username: &str, password: &str, force: bool) -> Result<(), abi::Error> {
        let mut reply = os_posix::batch(&[Call::Login {
            username: username.to_owned(),
            password: password.to_owned(),
            force,
        }])
        .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        reply.results.remove(0).into_result().map(|_| ())
    }

    fn chdir(&mut self, path: &str) -> io::Result<()> {
        os_posix::chdir(Path::new(path))
    }
}

fn find_user(passwd: &str, name: &str) -> Option<LocalPasswdRecord> {
    passwd
        .lines()
        .filter_map(parse_passwd_line)
        .find(|u| u.name == name)
}

pub fn run_with(
    args: &[String],
    backend: &mut impl LoginBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(LoginAction::Help(help)) => return (Some(help), None, 0),
        Ok(LoginAction::Run(opts)) => opts,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    let creds = match backend.getcreds() {
        Ok(c) => c,
        Err(err) => return (None, Some(format!("login: {err}")), 1),
    };

    if opts.force_no_auth && creds.uid != 0 {
        return (
            None,
            Some("login: -f is only permitted when running as root".into()),
            1,
        );
    }

    let username = match opts.user {
        Some(u) if !u.is_empty() => u,
        _ => match backend.prompt("login: ") {
            Ok(u) if !u.trim().is_empty() => u.trim().to_owned(),
            Ok(_) => return (None, Some("login: empty username".into()), 1),
            Err(err) => return (None, Some(format!("login: {err}")), 1),
        },
    };

    let force = opts.force_no_auth && creds.uid == 0;
    let password = if force {
        String::new()
    } else {
        match backend.prompt_password("Password: ") {
            Ok(pw) => pw,
            Err(err) => return (None, Some(format!("login: {err}")), 1),
        }
    };

    if let Err(err) = backend.login(&username, &password, force) {
        return (None, Some(format!("login: {err}")), 1);
    }

    let passwd = match backend.read_passwd() {
        Ok(passwd) => passwd,
        Err(e) => {
            return (
                None,
                Some(format!("login: cannot read /etc/passwd: {e}")),
                1,
            );
        }
    };
    let Some(target) = find_user(&passwd, &username) else {
        return (
            None,
            Some(format!("login: missing passwd record for '{username}'")),
            1,
        );
    };
    if let Err(e) = backend.chdir(&target.home) {
        return (
            None,
            Some(format!("login: cannot enter '{}': {e}", target.home)),
            1,
        );
    }
    let shell = target.login_shell();
    let env = target.environment(shell, opts.preserve_env, |key| backend.env_var(key));
    let argv = vec![shell.to_owned(), "-l".to_owned()];
    match crate::exec_trusted(shell, |path| backend.execve(path, &argv, &env)) {
        Ok(()) => (None, None, 0),
        Err(err) => (
            None,
            Some(format!("login: failed to execute '{shell}': {err}")),
            126,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut backend = OsLoginBackend;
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
    use std::collections::VecDeque;

    struct MockLogin {
        uid: u32,
        passwd: String,
        answers: VecDeque<String>,
        login_err: Option<Errno>,
        steps: Vec<String>,
        env: Vec<String>,
    }

    impl LoginBackend for MockLogin {
        fn env_var(&self, name: &str) -> Option<String> {
            Some(
                match name {
                    "TERM" => "xterm",
                    "LANG" => "en_US.UTF-8",
                    _ => "/tmp/caller-controlled",
                }
                .into(),
            )
        }

        fn getcreds(&mut self) -> Result<Creds, abi::Error> {
            Ok(Creds {
                uid: self.uid,
                ..Creds::default()
            })
        }

        fn read_passwd(&mut self) -> Result<String, abi::Error> {
            Ok(self.passwd.clone())
        }

        fn prompt(&mut self, prompt: &str) -> Result<String, String> {
            self.steps.push(format!("prompt:{prompt}"));
            self.answers.pop_front().ok_or_else(|| "eof".to_owned())
        }

        fn prompt_password(&mut self, prompt: &str) -> Result<String, String> {
            self.steps.push(format!("prompt_pw:{prompt}"));
            self.answers.pop_front().ok_or_else(|| "eof".to_owned())
        }

        fn login(&mut self, username: &str, password: &str, force: bool) -> Result<(), abi::Error> {
            self.steps
                .push(format!("login:{username}:{password}:force={force}"));
            if let Some(errno) = self.login_err {
                return Err(errno.into());
            }
            Ok(())
        }

        fn chdir(&mut self, path: &str) -> io::Result<()> {
            self.steps.push(format!("chdir:{path}"));
            if path == "/missing" {
                return Err(io::ErrorKind::NotFound.into());
            }
            Ok(())
        }

        fn execve(&mut self, prog: &str, argv: &[String], env: &[String]) -> io::Result<()> {
            self.env = env.to_vec();
            self.steps.push(format!("exec:{prog}:{}", argv.join(" ")));
            Ok(())
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn login_authenticates_prompts_and_refuses_non_root_force() {
        let mut non_root = MockLogin {
            uid: 1000,
            passwd: "user:x:1000:1000:Local User:/home/user:/bin/sh\n".into(),
            answers: VecDeque::from(["user".into(), "pw".into()]),
            login_err: None,
            steps: Vec::new(),
            env: Vec::new(),
        };
        assert_eq!(run_with(&s(&["-f", "root"]), &mut non_root).2, 1);

        let (_, err, code) = run_with(&s(&[]), &mut non_root);
        assert_eq!((err, code), (None, 0));
        assert_eq!(
            non_root.steps,
            vec![
                "prompt:login: ",
                "prompt_pw:Password: ",
                "login:user:pw:force=false",
                "chdir:/home/user",
                "exec:/bin/sh:/bin/sh -l",
            ]
        );
    }

    #[test]
    fn login_preserves_safe_preferences_only_on_request_and_requires_home() {
        let mut login = MockLogin {
            uid: 0,
            passwd: "u:x:1:1::/home/u:/bin/dash".into(),
            answers: VecDeque::new(),
            login_err: None,
            steps: Vec::new(),
            env: Vec::new(),
        };
        for (args, preserve) in [(s(&["-f", "u"]), false), (s(&["-f", "-p", "u"]), true)] {
            assert_eq!(run_with(&args, &mut login).2, 0);
            assert_eq!(login.env.contains(&"LANG=en_US.UTF-8".into()), preserve);
            for var in [
                "HOME=/home/u",
                "USER=u",
                "LOGNAME=u",
                "PATH=/usr/bin:/bin",
                "SHELL=/bin/dash",
                "TERM=xterm",
            ] {
                assert!(login.env.iter().any(|v| v == var));
            }
            assert!(login.env.iter().all(|v| !v.contains("caller-controlled")));
        }
        login.passwd = "u:x:1:1::/missing:/bin/sh".into();
        login.steps.clear();
        assert_eq!(run_with(&s(&["-f", "u"]), &mut login).2, 1);
        assert_eq!(login.steps, ["login:u::force=true", "chdir:/missing"]);
    }

    #[test]
    fn root_launched_ordinary_login_sets_force_false_and_only_dash_f_sets_force_true() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1000:User:/home/user:/bin/sh\n";

        // Ordinary `login root` launched by UID 0 MUST prompt and pass `force=false` (Finding #3).
        let mut root_ordinary = MockLogin {
            uid: 0,
            passwd: passwd.into(),
            answers: VecDeque::from(["wrong-pw".into()]),
            login_err: Some(Errno::EACCES),
            steps: Vec::new(),
            env: Vec::new(),
        };
        let (_, err, code) = run_with(&s(&["root"]), &mut root_ordinary);
        assert_eq!(code, 1);
        assert!(err.is_some());
        assert_eq!(
            root_ordinary.steps,
            vec!["prompt_pw:Password: ", "login:root:wrong-pw:force=false"]
        );

        // `login -f user` launched by UID 0 skips password prompt and passes `force=true`.
        let mut root_forced = MockLogin {
            uid: 0,
            passwd: passwd.into(),
            answers: VecDeque::new(),
            login_err: None,
            steps: Vec::new(),
            env: Vec::new(),
        };
        let (_, err, code) = run_with(&s(&["-f", "user"]), &mut root_forced);
        assert_eq!((err, code), (None, 0));
        assert_eq!(
            root_forced.steps,
            vec![
                "login:user::force=true",
                "chdir:/home/user",
                "exec:/bin/sh:/bin/sh -l",
            ]
        );
    }
}
