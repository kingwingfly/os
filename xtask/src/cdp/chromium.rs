use super::transport::Transport;
use super::{CLOSE_TIMEOUT, COMMAND_TIMEOUT, CdpError, Result, TempDir, fcntl};
use serde_json::json;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct BrowserConfig {
    pub headless_shell: bool,
}

fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn cached(cache: &Path, prefix: &str, binary: &str) -> Option<PathBuf> {
    fs::read_dir(cache)
        .ok()?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let revision = entry
                .file_name()
                .to_str()?
                .strip_prefix(prefix)?
                .parse::<u64>()
                .ok()?;
            let path = entry.path().join(binary);
            executable(&path).then_some((revision, path))
        })
        .max_by_key(|(revision, _)| *revision)
        .map(|(_, path)| path)
}

fn usable_path_binary(path: &Path) -> bool {
    if !executable(path) {
        return false;
    }
    let mut magic = [0; 2];
    if fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == *b"#!"
    {
        // Distro launchers can outlive their snap or installation directory.
        return Command::new(Path::new(".").join(path))
            .arg("--version")
            .env_remove("DISPLAY")
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|out| {
                out.status.success()
                    && String::from_utf8_lossy(&out.stdout)
                        .split_whitespace()
                        .any(|word| word.as_bytes().first().is_some_and(u8::is_ascii_digit))
            });
    }
    true
}

fn discover(
    explicit: Option<&Path>,
    home: Option<&Path>,
    path: Option<&OsStr>,
    shell: bool,
) -> Result<PathBuf> {
    if let Some(bin) = explicit.filter(|p| executable(p)) {
        return Ok(bin.to_owned());
    }
    if let Some(home) = home {
        let cache = home.join(".cache/ms-playwright");
        if shell
            && let Some(bin) = cached(
                &cache,
                "chromium_headless_shell-",
                "chrome-headless-shell-linux64/chrome-headless-shell",
            )
        {
            return Ok(bin);
        }
        if let Some(bin) = cached(&cache, "chromium-", "chrome-linux64/chrome") {
            return Ok(bin);
        }
    }
    if let Some(path) = path {
        for name in [
            "chromium",
            "chromium-browser",
            "google-chrome-stable",
            "google-chrome",
        ] {
            if let Some(bin) = std::env::split_paths(path)
                .map(|dir| dir.join(name))
                .find(|p| usable_path_binary(p))
            {
                return Ok(bin);
            }
        }
    }
    Err(CdpError::Message(
        "no executable Chromium found in OS_CHROMIUM_BIN, the Playwright cache, or PATH".into(),
    ))
}

pub fn write_directory_permissions_prefs(profile_dir: &Path) -> io::Result<()> {
    let default = profile_dir.join("Default");
    fs::create_dir_all(&default)?;
    let prefs = json!({"profile":{"default_content_setting_values":{
        "file_system_read_guard": 1, "file_system_write_guard": 1
    }}});
    fs::write(default.join("Preferences"), prefs.to_string())
}

unsafe extern "C" {
    fn dup2(oldfd: i32, newfd: i32) -> i32;
}

fn wire_pipe(command: &mut Command, child_read: RawFd, child_write: RawFd) {
    const F_DUPFD_CLOEXEC: i32 = 1030; // Linux
    const F_SETFD: i32 = 2;
    // SAFETY: the caller keeps both descriptors open through spawn. After fork
    // we call only async-signal-safe descriptor operations before exec.
    unsafe {
        command.pre_exec(move || {
            let relocate = |fd| {
                let result = if fd <= 4 {
                    fcntl(fd, F_DUPFD_CLOEXEC, 5)
                } else {
                    fd
                };
                if result < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(result)
                }
            };
            // Preserve both sources before replacing either destination (including 4 -> 3, 3 -> 4).
            let read = relocate(child_read)?;
            let write = relocate(child_write)?;
            for (source, destination) in [(read, 3), (write, 4)] {
                if dup2(source, destination) < 0 || fcntl(destination, F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

pub struct Browser {
    pub(super) transport: Arc<Transport>,
    child: Child,
    _profile: TempDir,
}

impl Browser {
    pub fn launch(config: BrowserConfig) -> Result<Self> {
        let bin = discover(
            std::env::var_os("OS_CHROMIUM_BIN")
                .as_deref()
                .map(Path::new),
            std::env::var_os("HOME").as_deref().map(Path::new),
            std::env::var_os("PATH").as_deref(),
            config.headless_shell,
        )?;
        let profile = TempDir::new("os-cdp-chromium")?;
        write_directory_permissions_prefs(profile.path())?;
        let mut command = Command::new(std::path::absolute(&bin)?);
        let resolved = bin.canonicalize().unwrap_or_else(|_| bin.clone());
        if ![&bin, &resolved]
            .iter()
            .any(|p| p.file_name() == Some(OsStr::new("chrome-headless-shell")))
        {
            command.arg("--headless=new");
        }
        let mut profile_arg = std::ffi::OsString::from("--user-data-dir=");
        profile_arg.push(profile.path());
        command
            .args([
                "--ozone-platform=headless",
                "--use-gl=angle",
                "--use-angle=swiftshader",
                "--enable-unsafe-swiftshader",
                "--allow-loopback-in-peer-connection",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--mute-audio",
                "--remote-debugging-pipe",
            ])
            .arg(profile_arg)
            .env_remove("DISPLAY")
            .stdin(Stdio::null())
            .stdout(Stdio::null());

        let (child_read, writer) = io::pipe()?;
        let (reader, child_write) = io::pipe()?;
        let transport = Arc::new(Transport::new(reader, writer)?);
        wire_pipe(
            &mut command,
            child_read.as_raw_fd(),
            child_write.as_raw_fd(),
        );
        let child = command
            .spawn()
            .map_err(|e| CdpError::Message(format!("launch {}: {e}", bin.display())))?;
        drop((child_read, child_write));
        let browser = Self {
            transport,
            child,
            _profile: profile,
        };
        browser
            .transport
            .send(None, "Browser.getVersion", json!({}), COMMAND_TIMEOUT)
            .map_err(|e| CdpError::Message(format!("starting {}: {e}", bin.display())))?;
        Ok(browser)
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self
            .transport
            .send(None, "Browser.close", json!({}), CLOSE_TIMEOUT);
        let deadline = Instant::now() + CLOSE_TIMEOUT;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                _ => {
                    let _ = self.child.kill();
                    break;
                }
            }
        }
        let _ = self.child.wait();
        // The profile is removed after the process releases its files.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    fn fixture(path: PathBuf, content: &[u8], mode: u32) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn explicit_then_newest_valid_preferred_cache_then_path() {
        let tmp = TempDir::new("os-discovery").unwrap();
        let home = tmp.path();
        let cache = home.join(".cache/ms-playwright");
        let bin = home.join("bin");
        let from_path = fixture(bin.join("chromium"), b"binary", 0o700);
        let select = |explicit: Option<&Path>, shell| {
            discover(explicit, Some(home), Some(bin.as_os_str()), shell).unwrap()
        };
        assert_eq!(select(None, true), from_path);
        let full = |rev| cache.join(format!("chromium-{rev}/chrome-linux64/chrome"));
        fixture(full("9"), b"older", 0o700);
        let newest = fixture(full("100"), b"newer", 0o700);
        fixture(full("999"), b"not executable", 0o600);
        fixture(full("tip"), b"no revision", 0o700);
        assert_eq!(select(None, true), newest);
        let shell = |rev| {
            cache.join(format!(
                "chromium_headless_shell-{rev}/chrome-headless-shell-linux64/chrome-headless-shell"
            ))
        };
        fixture(shell(99), b"old", 0o700);
        let preferred = fixture(shell(100), b"shell", 0o700);
        assert_eq!(select(None, false), newest);
        assert_eq!(select(None, true), preferred);
        assert_eq!(select(Some(&full("999")), false), newest);
        assert_eq!(select(Some(&from_path), true), from_path);
    }

    #[test]
    fn path_skips_broken_links_and_launchers() {
        let tmp = TempDir::new("os-path").unwrap();
        let bin = tmp.path();
        symlink("missing", bin.join("chromium")).unwrap();
        fixture(
            bin.join("chromium-browser"),
            b"#!/bin/sh\nexec /nonexistent/os-chromium-test \"$@\"\n",
            0o700,
        );
        let working = fixture(
            bin.join("google-chrome-stable"),
            b"#!/bin/sh\necho 'Google Chrome 145.0'\n",
            0o700,
        );
        fixture(bin.join("google-chrome"), b"last", 0o700);
        assert_eq!(
            discover(None, None, Some(bin.as_os_str()), false).unwrap(),
            working
        );
        assert!(discover(None, None, None, false).is_err());
    }

    #[test]
    fn swapped_pipe_ends_survive_exec_on_fds_three_and_four() {
        let (input, mut tx) = io::pipe().unwrap();
        let (mut rx, output) = io::pipe().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "IFS= read -r line <&3 && echo \"$line\" >&4"]);
        // Force the collision regardless of which descriptors the test runner has open.
        wire_pipe(&mut cmd, output.as_raw_fd(), input.as_raw_fd());
        wire_pipe(&mut cmd, 4, 3);
        let mut child = cmd.spawn().unwrap();
        drop((input, output));
        tx.write_all(b"from parent\n").unwrap();
        drop(tx);
        let mut answer = String::new();
        rx.read_to_string(&mut answer).unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(answer, "from parent\n");
    }

    #[test]
    fn profile_contains_both_directory_permissions_and_is_removed() {
        let tmp = TempDir::new("os-profile").unwrap();
        let path = tmp.path().to_owned();
        write_directory_permissions_prefs(&path).unwrap();
        let prefs: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("Default/Preferences")).unwrap()).unwrap();
        assert_eq!(
            prefs["profile"]["default_content_setting_values"],
            json!({"file_system_read_guard":1,"file_system_write_guard":1})
        );
        drop(tmp);
        assert!(!path.exists());
    }
}
