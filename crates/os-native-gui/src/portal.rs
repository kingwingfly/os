//! Native Linux desktop portal backend for `os-native-gui` (#148 Phase 5).
//!
//! Bridges OS's typed `Boundary::Gui` v1 portals onto native Linux desktop primitives with a
//! pluggable [`PortalBackend`] trait (deterministic mockable in headless CI, real Wayland/X11 +
//! XDG/zenity/kdialog/notify-send implementation in [`LinuxPortalBackend`]):
//! - Host file picker (`DisplayCmd::PickFile`) -> stages picked files for compositor `SCM_RIGHTS`
//! - Host file export (`DisplayCmd::ExportFile`, inline or pinned `<= 128 MiB`) -> atomic `0600` save
//! - Host directory chooser (`MountConsentAction::PickHostFolder`) -> `hostfs` mount source
//! - Wayland (`wl-copy`/`wl-paste`) and X11 (`xclip`/`xsel`) clipboard with in-process fallback
//! - Native desktop notifications (`notify-send`) paired with Desktop Shell toasts

use os_abi::Errno;
use os_gui_proto::{MAX_CLIPBOARD, MAX_EXPORT_FD, TransferItem};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Maximum filename length accepted for host export sanitization.
pub const MAX_EXPORT_FILENAME_LEN: usize = 180;

/// A host Linux file chosen by the user via the native file picker portal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickedHostFile {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Sanitize a guest-supplied export filename into a safe single host basename with zero path
/// separators, NULs, control characters, or dot-traversal segments (`"."`, `".."`).
pub fn sanitize_export_filename(raw: &str) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = leaf
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != '\0')
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.');
    let bounded: String = trimmed.chars().take(MAX_EXPORT_FILENAME_LEN).collect();
    let bounded = bounded.trim();
    if bounded.is_empty() || bounded == "." || bounded == ".." {
        "export.bin".to_string()
    } else {
        bounded.to_string()
    }
}

/// Atomically write exported bytes to `dest` (`0600` on Unix) via a sibling temporary file so
/// interrupted exports never leave partial output behind.
pub fn write_exported_file_atomic(dest: &Path, data: &[u8]) -> Result<(), Errno> {
    if data.len() as u64 > MAX_EXPORT_FD {
        return Err(Errno::EFBIG);
    }
    let parent = dest.parent().ok_or(Errno::EINVAL)?;
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|_| Errno::EIO)?;
    }
    let tmp_name = format!(
        ".os-export-{}-{}.tmp",
        std::process::id(),
        os_native::dev_backend::new_uuid_v4()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(Errno::EIO);
    }
    if fs::rename(&tmp_path, dest).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Read a single host file chosen by the user for `PickFile`, enforcing regular-file checks and
/// the `MAX_EXPORT_FD` (`128 MiB`) ceiling without blocking on FIFOs or device nodes.
pub fn read_host_picked_file(path: &Path) -> Result<PickedHostFile, Errno> {
    let meta = fs::metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Errno::ENOENT,
        std::io::ErrorKind::PermissionDenied => Errno::EACCES,
        _ => Errno::EIO,
    })?;
    if !meta.file_type().is_file() {
        return Err(Errno::EINVAL);
    }
    if meta.len() > MAX_EXPORT_FD {
        return Err(Errno::EFBIG);
    }
    let mut file = File::open(path).map_err(|_| Errno::EACCES)?;
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    let mut limited = (&mut file).take(MAX_EXPORT_FD + 1);
    limited.read_to_end(&mut bytes).map_err(|_| Errno::EIO)?;
    if bytes.len() as u64 > MAX_EXPORT_FD {
        return Err(Errno::EFBIG);
    }
    let raw_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("picked.bin");
    Ok(PickedHostFile {
        name: sanitize_export_filename(raw_name),
        bytes,
    })
}

/// Pluggable host portal backend invoked by [`crate::host::NativeWindowManager`].
pub trait PortalBackend {
    /// Prompt the user to select one or more host files (`Ok(vec![])` on user cancel).
    fn pick_files(&mut self, multiple: bool) -> Result<Vec<PickedHostFile>, Errno>;

    /// Save exported bytes (`<= MAX_EXPORT_FD`) to a user-chosen or default host destination.
    fn export_file(
        &mut self,
        suggested_name: &str,
        mime: &str,
        data: &[u8],
    ) -> Result<PathBuf, Errno>;

    /// Prompt the user to choose a host Linux directory for a `hostfs` mount (`Ok(None)` on cancel).
    fn pick_host_folder(&mut self, writable: bool) -> Result<Option<PathBuf>, Errno>;

    /// Write an item to the system clipboard (and update seat fallback clipboard).
    fn clipboard_write(&mut self, item: &TransferItem) -> Result<(), Errno>;

    /// Read plain UTF-8 text from the system clipboard (falling back to in-process seat clipboard).
    fn clipboard_read_text(&mut self) -> Option<String>;

    /// Surface a native desktop notification (`DisplayCmd::Notify`).
    fn notify(&mut self, _id: u64, _owner_pid: u32, _title: &str, _body: &str) {}

    /// Dismiss a native desktop notification (`DisplayCmd::DismissNotification`).
    fn dismiss_notification(&mut self, _id: u64) {}
}

/// Real Linux desktop portal implementation using Wayland/X11 clipboard tools, `zenity`/`kdialog`
/// file & folder pickers, atomic Downloads fallback, and `notify-send`.
#[derive(Default)]
pub struct LinuxPortalBackend {
    fallback_clipboard: Option<String>,
}

impl LinuxPortalBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn default_export_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("XDG_DOWNLOAD_DIR")
            && !dir.trim().is_empty()
        {
            return PathBuf::from(dir);
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join("Downloads");
        }
        std::env::temp_dir()
    }

    fn unique_dest_in(dir: &Path, filename: &str) -> PathBuf {
        let candidate = dir.join(filename);
        if !candidate.exists() {
            return candidate;
        }
        let stem = Path::new(filename)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("export");
        let ext = Path::new(filename).extension().and_then(|s| s.to_str());
        for idx in 1..=9999u32 {
            let next_name = match ext {
                Some(e) if !e.is_empty() => format!("{stem}-{idx}.{e}"),
                _ => format!("{stem}-{idx}"),
            };
            let p = dir.join(next_name);
            if !p.exists() {
                return p;
            }
        }
        dir.join(format!("{stem}-{}", os_native::dev_backend::new_uuid_v4()))
    }

    fn try_command_capture(program: &str, args: &[&str]) -> Option<(bool, String)> {
        let out = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Some((out.status.success(), stdout))
    }

    fn try_clipboard_pipe(program: &str, args: &[&str], bytes: &[u8]) -> bool {
        let Ok(mut child) = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(bytes);
        }
        // `wl-copy` / `xclip` may stay resident serving clipboard selections; do not block waiting
        // forever, only reap fast-exiting helpers.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        true
    }
}

impl PortalBackend for LinuxPortalBackend {
    fn pick_files(&mut self, multiple: bool) -> Result<Vec<PickedHostFile>, Errno> {
        let zenity_args: Vec<&str> = if multiple {
            vec![
                "--file-selection",
                "--multiple",
                "--separator=\n",
                "--title=Choose files for OS",
            ]
        } else {
            vec!["--file-selection", "--title=Choose file for OS"]
        };
        let raw_out = if let Some((ok, out)) = Self::try_command_capture("zenity", &zenity_args) {
            if !ok || out.is_empty() {
                return Ok(Vec::new());
            }
            out
        } else {
            let kdialog_args: Vec<&str> = if multiple {
                vec![
                    "--getopenfilename",
                    ".",
                    "--multiple",
                    "--separate-output",
                ]
            } else {
                vec!["--getopenfilename", "."]
            };
            let Some((ok, out)) = Self::try_command_capture("kdialog", &kdialog_args) else {
                return Err(Errno::ENOSYS);
            };
            if !ok || out.is_empty() {
                return Ok(Vec::new());
            }
            out
        };

        let mut picked = Vec::new();
        for line in raw_out.lines().map(str::trim).filter(|l| !l.is_empty()) {
            picked.push(read_host_picked_file(Path::new(line))?);
            if !multiple {
                break;
            }
        }
        Ok(picked)
    }

    fn export_file(
        &mut self,
        suggested_name: &str,
        _mime: &str,
        data: &[u8],
    ) -> Result<PathBuf, Errno> {
        let safe_name = sanitize_export_filename(suggested_name);
        let default_dir = Self::default_export_dir();
        let default_path = Self::unique_dest_in(&default_dir, &safe_name);
        let default_str = default_path.to_string_lossy().to_string();

        let chosen = if let Some((ok, out)) = Self::try_command_capture(
            "zenity",
            &[
                "--file-selection",
                "--save",
                "--confirm-overwrite",
                "--title=Save file from OS",
                &format!("--filename={default_str}"),
            ],
        ) {
            if !ok || out.is_empty() {
                return Err(Errno::ECANCELED);
            }
            PathBuf::from(out)
        } else if let Some((ok, out)) =
            Self::try_command_capture("kdialog", &["--getsavefilename", &default_str])
        {
            if !ok || out.is_empty() {
                return Err(Errno::ECANCELED);
            }
            PathBuf::from(out)
        } else {
            default_path
        };

        write_exported_file_atomic(&chosen, data)?;
        Ok(chosen)
    }

    fn pick_host_folder(&mut self, writable: bool) -> Result<Option<PathBuf>, Errno> {
        let title = if writable {
            "--title=Choose writable host folder to mount in OS"
        } else {
            "--title=Choose read-only host folder to mount in OS"
        };
        if let Some((ok, out)) =
            Self::try_command_capture("zenity", &["--file-selection", "--directory", title])
        {
            if !ok || out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(PathBuf::from(out)));
        }
        if let Some((ok, out)) = Self::try_command_capture("kdialog", &["--getexistingdirectory", "."])
        {
            if !ok || out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(PathBuf::from(out)));
        }
        Err(Errno::ENOSYS)
    }

    fn clipboard_write(&mut self, item: &TransferItem) -> Result<(), Errno> {
        if item.data.0.len() > MAX_CLIPBOARD {
            return Err(Errno::E2BIG);
        }
        if let Ok(text) = std::str::from_utf8(&item.data.0) {
            self.fallback_clipboard = Some(text.to_string());
        }
        let mime = if item.mime.is_empty() {
            "text/plain"
        } else {
            item.mime.as_str()
        };
        let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        if is_wayland && Self::try_clipboard_pipe("wl-copy", &["--type", mime], &item.data.0) {
            return Ok(());
        }
        if Self::try_clipboard_pipe(
            "xclip",
            &["-selection", "clipboard", "-t", mime],
            &item.data.0,
        ) {
            return Ok(());
        }
        let _ = Self::try_clipboard_pipe("xsel", &["--clipboard", "--input"], &item.data.0);
        Ok(())
    }

    fn clipboard_read_text(&mut self) -> Option<String> {
        let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        let system_text = if is_wayland {
            Self::try_command_capture("wl-paste", &["--no-newline"])
                .and_then(|(ok, s)| ok.then_some(s))
        } else {
            None
        }
        .or_else(|| {
            Self::try_command_capture("xclip", &["-selection", "clipboard", "-o"])
                .and_then(|(ok, s)| ok.then_some(s))
        })
        .or_else(|| {
            Self::try_command_capture("xsel", &["--clipboard", "--output"])
                .and_then(|(ok, s)| ok.then_some(s))
        });

        let text = system_text.or_else(|| self.fallback_clipboard.clone())?;
        if text.len() > MAX_CLIPBOARD {
            let mut end = MAX_CLIPBOARD;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            Some(text[..end].to_string())
        } else {
            Some(text)
        }
    }

    fn notify(&mut self, _id: u64, _owner_pid: u32, title: &str, body: &str) {
        let clean_title: String = title
            .chars()
            .filter(|c| !c.is_control())
            .take(160)
            .collect();
        let clean_body: String = body
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(512)
            .collect();
        if let Ok(mut child) = Command::new("notify-send")
            .args([
                "--app-name=OS",
                "--hint=int:transient:1",
                "--",
                &clean_title,
                &clean_body,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_export_filename_strips_traversal_and_controls() {
        assert_eq!(sanitize_export_filename("report.pdf"), "report.pdf");
        assert_eq!(sanitize_export_filename("../../etc/shadow"), "shadow");
        assert_eq!(sanitize_export_filename("..\\..\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_export_filename(".."), "export.bin");
        assert_eq!(sanitize_export_filename("...hidden"), "hidden");
        assert_eq!(sanitize_export_filename("bad\0name\n.txt"), "badname.txt");
        assert_eq!(sanitize_export_filename("   "), "export.bin");
    }

    #[test]
    fn atomic_export_and_read_picked_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-gui-portal-test-{}-{}",
            std::process::id(),
            os_native::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join(sanitize_export_filename("../notes.md"));
        write_exported_file_atomic(&dest, b"# Hello Native Export").unwrap();
        let picked = read_host_picked_file(&dest).unwrap();
        assert_eq!(picked.name, "notes.md");
        assert_eq!(picked.bytes, b"# Hello Native Export");

        // Directory fails closed with EINVAL on pick read.
        assert_eq!(read_host_picked_file(&dir).unwrap_err(), Errno::EINVAL);

        let _ = fs::remove_dir_all(&dir);
    }
}
