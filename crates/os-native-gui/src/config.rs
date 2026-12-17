//! CLI and runtime configuration for `os-native-gui` (`--mode desktop|rootless`,
//! `--pixel-backend auto|wgpu|software`, bundle/state/trust options, and initial app launches).

use os_gui_proto::{PixelBackend, Rect};
use os_native::{NativeBootConfig, NativeRootSpec};
use std::path::PathBuf;
use std::time::Duration;

/// Native windowing layout mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowingMode {
    /// Single native Wayland/X11 window hosting OS's own desktop shell, topbar, dock,
    /// greeter, and compositor-managed floating/snapped windows.
    Desktop,
    /// Seamless rootless mode: each OS `SurfaceRole::Window` opens as a dedicated native
    /// top-level Wayland/X11 window managed by the host Linux window manager.
    Rootless,
}

impl WindowingMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "desktop" => Ok(Self::Desktop),
            "rootless" | "seamless" => Ok(Self::Rootless),
            other => Err(format!(
                "invalid --mode '{other}' (expected desktop or rootless)"
            )),
        }
    }
}

/// Requested pixel rendering backend for `SurfaceKind::Pixel` surfaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreferredPixelBackend {
    /// Try native `wgpu` (Vulkan/GLES) first and automatically fall back to `Software2d`.
    Auto,
    /// Require `wgpu` on initial map (still falls back to `Software2d` on device loss).
    WebGpu,
    /// Always use CPU `Software2d` (`softbuffer`), useful on headless/Xvfb or minimal hosts.
    Software2d,
}

impl PreferredPixelBackend {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "wgpu" | "webgpu" | "gpu" => Ok(Self::WebGpu),
            "software" | "software2d" | "cpu" => Ok(Self::Software2d),
            other => Err(format!(
                "invalid --pixel-backend '{other}' (expected auto, wgpu, or software)"
            )),
        }
    }

    pub fn initial_request(self) -> PixelBackend {
        match self {
            Self::Auto | Self::WebGpu => PixelBackend::WebGpu,
            Self::Software2d => PixelBackend::Software2d,
        }
    }
}

/// Parsed configuration for `os-native-gui run`.
#[derive(Clone, Debug)]
pub struct NativeGuiCliConfig {
    pub bundle_dir: PathBuf,
    pub state_dir: PathBuf,
    pub trust_path: Option<PathBuf>,
    pub allow_unsigned_dev: bool,
    pub ephemeral_root: bool,
    pub default_user: String,
    pub volatile: bool,
    pub boot_timeout: Duration,
    pub mode: WindowingMode,
    pub pixel_backend: PreferredPixelBackend,
    pub viewport: Rect,
    /// Commands (parsed by whitespace or single binary path) to launch after compositor starts.
    pub launch_commands: Vec<Vec<String>>,
    /// Exit the host cleanly when the last mapped Rootless window closes (default `true`).
    pub exit_on_last_window: bool,
}

impl NativeGuiCliConfig {
    pub fn parse_args(args: &[String]) -> Result<Self, String> {
        let mut bundle_dir: Option<PathBuf> = None;
        let mut state_dir: Option<PathBuf> = None;
        let mut trust_path: Option<PathBuf> = None;
        let mut allow_unsigned_dev = false;
        let mut ephemeral_root = false;
        let mut default_user = "root".to_string();
        let mut volatile = false;
        let mut boot_timeout_secs = 30u64;
        let mut mode = WindowingMode::Rootless;
        let mut pixel_backend = PreferredPixelBackend::Auto;
        let mut viewport = Rect {
            x: 0,
            y: 0,
            width: 1280,
            height: 800,
        };
        let mut launch_commands: Vec<Vec<String>> = Vec::new();
        let mut exit_on_last_window = true;

        let next = |args: &[String], idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };

        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "--bundle" => bundle_dir = Some(PathBuf::from(next(args, &mut i, "--bundle")?)),
                "--state" => state_dir = Some(PathBuf::from(next(args, &mut i, "--state")?)),
                "--trust" => trust_path = Some(PathBuf::from(next(args, &mut i, "--trust")?)),
                "--allow-unsigned-dev" => allow_unsigned_dev = true,
                "--root" => {
                    let v = next(args, &mut i, "--root")?;
                    match v.as_str() {
                        "cowfs" => ephemeral_root = false,
                        "ephemeral" => ephemeral_root = true,
                        _ => {
                            return Err(format!("invalid --root '{v}' (expected cowfs|ephemeral)"));
                        }
                    }
                }
                "--user" => default_user = next(args, &mut i, "--user")?,
                "--volatile" => volatile = true,
                "--boot-timeout" => {
                    let v = next(args, &mut i, "--boot-timeout")?;
                    boot_timeout_secs = v
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --boot-timeout '{v}'"))?;
                }
                "--mode" => mode = WindowingMode::parse(&next(args, &mut i, "--mode")?)?,
                "--pixel-backend" => {
                    pixel_backend =
                        PreferredPixelBackend::parse(&next(args, &mut i, "--pixel-backend")?)?;
                }
                "--viewport" => {
                    let raw = next(args, &mut i, "--viewport")?;
                    viewport = parse_viewport(&raw)?;
                }
                "--launch" => {
                    let raw = next(args, &mut i, "--launch")?;
                    let argv: Vec<String> = raw
                        .split_whitespace()
                        .map(str::to_string)
                        .collect();
                    if argv.is_empty() {
                        return Err("--launch requires a non-empty command".into());
                    }
                    launch_commands.push(argv);
                }
                "--keep-alive" => exit_on_last_window = false,
                other => return Err(format!("unknown option '{other}'")),
            }
            i += 1;
        }

        let bundle_dir = bundle_dir.ok_or("missing required --bundle <DIR>")?;
        let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
        if trust_path.is_none() && !allow_unsigned_dev {
            return Err(
                "must pass either --trust <EXTERNAL_TRUST_JSON> or --allow-unsigned-dev".into(),
            );
        }

        Ok(Self {
            bundle_dir,
            state_dir,
            trust_path,
            allow_unsigned_dev,
            ephemeral_root,
            default_user,
            volatile,
            boot_timeout: Duration::from_secs(boot_timeout_secs.max(1)),
            mode,
            pixel_backend,
            viewport,
            launch_commands,
            exit_on_last_window,
        })
    }

    pub fn to_boot_config(
        &self,
        gui_tx: tokio::sync::mpsc::UnboundedSender<os_native::NativeGuiEvent>,
    ) -> NativeBootConfig {
        let mut cfg =
            NativeBootConfig::new(self.bundle_dir.clone(), self.state_dir.clone())
                .with_gui_events(gui_tx);
        cfg.trust_path = self.trust_path.clone();
        cfg.allow_unsigned_dev = self.allow_unsigned_dev;
        cfg.default_user = self.default_user.clone();
        cfg.volatile = self.volatile;
        cfg.boot_timeout = self.boot_timeout;
        cfg.spawn_console_shell = false;
        if self.ephemeral_root {
            cfg.root = NativeRootSpec::Ephemeral;
        }
        cfg
    }
}

pub fn parse_viewport(raw: &str) -> Result<Rect, String> {
    let (w_str, h_str) = raw
        .split_once('x')
        .or_else(|| raw.split_once('X'))
        .ok_or_else(|| format!("invalid --viewport '{raw}' (expected <WIDTH>x<HEIGHT>)"))?;
    let width = w_str
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("invalid viewport width '{w_str}'"))?;
    let height = h_str
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("invalid viewport height '{h_str}'"))?;
    if width < 64 || height < 64 || width > 16_384 || height > 16_384 {
        return Err(format!(
            "viewport {width}x{height} out of bounds (expected 64..=16384)"
        ));
    }
    Ok(Rect {
        x: 0,
        y: 0,
        width,
        height,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_config_desktop_and_rootless() {
        let args: Vec<String> = [
            "--bundle",
            "/tmp/bundle",
            "--state",
            "/tmp/state",
            "--trust",
            "/tmp/trust.json",
            "--mode",
            "desktop",
            "--pixel-backend",
            "software",
            "--viewport",
            "1440x900",
            "--launch",
            "/usr/bin/gui-sample-pixel --simulate-loss",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let cfg = NativeGuiCliConfig::parse_args(&args).unwrap();
        assert_eq!(cfg.mode, WindowingMode::Desktop);
        assert_eq!(cfg.pixel_backend, PreferredPixelBackend::Software2d);
        assert_eq!(cfg.viewport.width, 1440);
        assert_eq!(cfg.viewport.height, 900);
        assert_eq!(
            cfg.launch_commands,
            vec![vec![
                "/usr/bin/gui-sample-pixel".to_string(),
                "--simulate-loss".to_string()
            ]]
        );
    }

    #[test]
    fn parse_cli_config_requires_trust_or_unsigned_dev() {
        let args: Vec<String> = ["--bundle", "/b", "--state", "/s"]
            .into_iter()
            .map(String::from)
            .collect();
        let err = NativeGuiCliConfig::parse_args(&args).unwrap_err();
        assert!(err.contains("--trust"));
    }
}
