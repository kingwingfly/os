//! Desktop shell controller (`#61` `L5b`, Contract v2 §2.9, §2.12).
//!
//! Pure portable state machine and per-display layout persistence for `/usr/bin/desktop-shell`.
//! Manages `Background`/`Panel`/`Launcher` chrome state, pinned and dynamic dock entries,
//! launcher items, and atomic
//! `~/.config/os/desktop-layout.json` storage keyed by `seat_id`.
use os_gui_proto::*;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::Path};

pub const LAYOUT_VERSION: u32 = 1;
pub const LAYOUT_REL_PATH: &str = ".config/os/desktop-layout.json";

const PINNED_APPS: [(&str, &str); 2] = [("terminal", "Terminal"), ("files", "Files")];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutFile {
    pub version: u32,
    #[serde(default)]
    pub displays: BTreeMap<String, BTreeMap<String, SavedWindowFrame>>,
}

impl Default for LayoutFile {
    fn default() -> Self {
        Self {
            version: LAYOUT_VERSION,
            displays: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutLoadOutcome {
    Loaded(LayoutFile),
    Missing,
    ResetOlder(u64),
    RefusedNewer(u64),
}

/// Inspect schema version before strict deserialization (Contract v2 §2.12):
/// - `version > LAYOUT_VERSION`: refuse to silently misread AND refuse to overwrite.
/// - `version < LAYOUT_VERSION` or unreadable/corrupt: reset cleanly to v1.
pub fn parse_layout_file(bytes: &[u8]) -> LayoutLoadOutcome {
    let Some(version) = crate::state_io::parse_json_schema_version(bytes) else {
        return LayoutLoadOutcome::ResetOlder(0);
    };
    if version > u64::from(LAYOUT_VERSION) {
        return LayoutLoadOutcome::RefusedNewer(version);
    }
    if version < u64::from(LAYOUT_VERSION) {
        return LayoutLoadOutcome::ResetOlder(version);
    }
    match serde_json::from_slice::<LayoutFile>(bytes) {
        Ok(file) => LayoutLoadOutcome::Loaded(file),
        Err(_) => LayoutLoadOutcome::ResetOlder(version),
    }
}

pub fn load_layout_file(path: &Path) -> LayoutLoadOutcome {
    match fs::read(path) {
        Ok(bytes) => parse_layout_file(&bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => LayoutLoadOutcome::Missing,
        Err(_) => LayoutLoadOutcome::ResetOlder(0),
    }
}

/// Atomically persist `layout` to `path` with `0700` config dir, `0600` temp file + rename,
/// and lock-protected on-disk schema version recheck (Contract v2 §2.12).
pub fn save_layout_file_atomic(path: &Path, layout: &LayoutFile) -> io::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(layout)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    crate::state_io::atomic_write_versioned_json(
        path,
        &bytes,
        u64::from(LAYOUT_VERSION),
        "desktop-layout.json",
    )
}

pub fn app_label<'a>(app_id: &str, fallback: &'a str) -> &'a str {
    match app_id {
        "files" => "Files",
        "terminal" => "Terminal",
        "preview" => "Preview",
        "present" => "Present",
        "editor" => "Editor",
        "mounts" => "Mounts",
        "settings" => "Settings",
        "sysmon" => "System Monitor",
        _ => fallback,
    }
}

pub fn default_launcher_items() -> Vec<LauncherEntry> {
    vec![
        LauncherEntry {
            app_id: "terminal".into(),
            label: "Terminal".into(),
            description: "Interactive shell".into(),
        },
        LauncherEntry {
            app_id: "files".into(),
            label: "Files".into(),
            description: "Browse local and mounted files".into(),
        },
        LauncherEntry {
            app_id: "mounts".into(),
            label: "Mounts".into(),
            description: "Manage local and remote mounts".into(),
        },
        LauncherEntry {
            app_id: "settings".into(),
            label: "Settings".into(),
            description: "Accounts, cloud credentials, and appearance".into(),
        },
        LauncherEntry {
            app_id: "sysmon".into(),
            label: "System Monitor".into(),
            description: "Services, boot health, storage, and Varlink API".into(),
        },
        LauncherEntry {
            app_id: "present".into(),
            label: "Present".into(),
            description: "Host and follow live slide presentations".into(),
        },
        LauncherEntry {
            app_id: "manual".into(),
            label: "Manual".into(),
            description: "Read the system manual".into(),
        },
        LauncherEntry {
            app_id: "upload".into(),
            label: "Upload files".into(),
            description: "Upload files from this device".into(),
        },
    ]
}

pub struct DesktopShellCore {
    seat_id: String,
    layout: LayoutFile,
    save_blocked: bool,
    layout_dirty: bool,
    loaded_layout_for_seat: bool,
    launcher_open: bool,
    windows: Vec<WindowSummary>,
    compact: bool,
    fullscreen: bool,
}

impl DesktopShellCore {
    pub fn new(outcome: LayoutLoadOutcome) -> Self {
        let (layout, save_blocked) = match outcome {
            LayoutLoadOutcome::Loaded(file) => (file, false),
            LayoutLoadOutcome::Missing | LayoutLoadOutcome::ResetOlder(_) => {
                (LayoutFile::default(), false)
            }
            LayoutLoadOutcome::RefusedNewer(_) => (LayoutFile::default(), true),
        };
        Self {
            seat_id: "seat0".into(),
            layout,
            save_blocked,
            layout_dirty: false,
            loaded_layout_for_seat: false,
            launcher_open: false,
            windows: Vec::new(),
            compact: false,
            fullscreen: false,
        }
    }

    pub fn save_blocked(&self) -> bool {
        self.save_blocked
    }

    pub fn layout(&self) -> &LayoutFile {
        &self.layout
    }

    pub fn startup_requests(&self) -> Vec<ClientReq> {
        vec![
            ClientReq::CreateSurface {
                spec: SurfaceSpec {
                    role: SurfaceRole::Background,
                    kind: SurfaceKind::Host {
                        component: "background".into(),
                    },
                    title: "Desktop".into(),
                    rect: Rect {
                        x: 0,
                        y: 0,
                        width: 1024,
                        height: 720,
                    },
                    min_size: Size {
                        width: 1,
                        height: 1,
                    },
                    max_size: None,
                    resizable: false,
                    app_id: Some("desktop-background".into()),
                },
            },
            ClientReq::CreateSurface {
                spec: SurfaceSpec {
                    role: SurfaceRole::Panel,
                    kind: SurfaceKind::Host {
                        component: "panel".into(),
                    },
                    title: "Dock".into(),
                    rect: Rect {
                        x: 0,
                        y: 0,
                        width: 1024,
                        height: 44,
                    },
                    min_size: Size {
                        width: 1,
                        height: 1,
                    },
                    max_size: None,
                    resizable: false,
                    app_id: Some("desktop-panel".into()),
                },
            },
            ClientReq::SubscribeShell,
        ]
    }

    pub fn build_shell_state(&self) -> ShellStateView {
        let mut dock = Vec::new();
        for &(app_id, label) in &PINNED_APPS {
            if let Some(win) = self
                .windows
                .iter()
                .find(|w| w.role == SurfaceRole::Window && w.app_id.as_deref() == Some(app_id))
            {
                dock.push(DockEntry {
                    app_id: app_id.into(),
                    label: label.into(),
                    surface_id: Some(win.surface_id),
                    open: true,
                    minimized: win.state == WindowState::Minimized,
                    focused: win.focused && win.visible,
                    pinned: true,
                });
            } else {
                dock.push(DockEntry {
                    app_id: app_id.into(),
                    label: label.into(),
                    surface_id: None,
                    open: false,
                    minimized: false,
                    focused: false,
                    pinned: true,
                });
            }
        }
        for win in &self.windows {
            if win.role != SurfaceRole::Window {
                continue;
            }
            if win
                .app_id
                .as_deref()
                .is_some_and(|id| PINNED_APPS.iter().any(|(pinned, _)| *pinned == id))
            {
                continue;
            }
            let app_id = win
                .app_id
                .clone()
                .unwrap_or_else(|| format!("surface-{}", win.surface_id));
            let label = app_label(&app_id, &win.title).to_owned();
            dock.push(DockEntry {
                app_id,
                label,
                surface_id: Some(win.surface_id),
                open: true,
                minimized: win.state == WindowState::Minimized,
                focused: win.focused && win.visible,
                pinned: false,
            });
        }
        let focused_title = self
            .windows
            .iter()
            .find(|w| w.focused && w.visible)
            .map(|w| w.title.clone());
        ShellStateView {
            dock,
            launcher_open: self.launcher_open,
            launcher_items: default_launcher_items(),
            compact: self.compact,
            fullscreen: self.fullscreen,
            focused_title,
            seat_id: self.seat_id.clone(),
        }
    }

    pub fn handle_event(&mut self, event: ClientEvent) -> Vec<ClientReq> {
        let mut reqs = Vec::new();
        match event {
            ClientEvent::SeatLayoutInit { seat_id } => {
                if !seat_id.is_empty() && seat_id.len() <= 64 {
                    self.seat_id = seat_id;
                }
                let frames = self
                    .layout
                    .displays
                    .get(&self.seat_id)
                    .cloned()
                    .unwrap_or_default();
                self.loaded_layout_for_seat = true;
                reqs.push(ClientReq::SetSavedLayout {
                    seat_id: self.seat_id.clone(),
                    frames,
                });
                reqs.push(ClientReq::PublishShellState {
                    state: self.build_shell_state(),
                });
            }
            ClientEvent::WindowList {
                windows,
                compact,
                fullscreen,
                seat_id,
                ..
            } => {
                self.windows = windows;
                self.compact = compact;
                self.fullscreen = fullscreen;
                if !seat_id.is_empty() && seat_id.len() <= 64 {
                    self.seat_id = seat_id;
                }
                if !self.save_blocked && self.loaded_layout_for_seat {
                    let entry = self
                        .layout
                        .displays
                        .entry(self.seat_id.clone())
                        .or_default();
                    let mut changed = false;
                    for win in &self.windows {
                        if win.role != SurfaceRole::Window {
                            continue;
                        }
                        let Some(app_id) = win.app_id.as_ref() else {
                            continue;
                        };
                        let next = SavedWindowFrame {
                            rect: win.normal,
                            state: win.state,
                            open: true,
                        };
                        if entry.get(app_id) != Some(&next) {
                            entry.insert(app_id.clone(), next);
                            changed = true;
                        }
                    }
                    if changed {
                        self.layout_dirty = true;
                    }
                }
                reqs.push(ClientReq::PublishShellState {
                    state: self.build_shell_state(),
                });
            }
            ClientEvent::ShellInput { action } => match action {
                ShellAction::ToggleLauncher {} => {
                    self.launcher_open = !self.launcher_open;
                    reqs.push(ClientReq::PublishShellState {
                        state: self.build_shell_state(),
                    });
                }
                ShellAction::CloseLauncher {} => {
                    if self.launcher_open {
                        self.launcher_open = false;
                        reqs.push(ClientReq::PublishShellState {
                            state: self.build_shell_state(),
                        });
                    }
                }
                ShellAction::Launch { app_id } => {
                    self.launcher_open = false;
                    if !matches!(app_id.as_str(), "manual" | "upload")
                        && let Some(win) = self
                            .windows
                            .iter()
                            .find(|w| {
                                w.role == SurfaceRole::Window
                                    && w.app_id.as_deref() == Some(app_id.as_str())
                            })
                    {
                        reqs.push(ClientReq::ShellCommand {
                            action: ShellAction::Focus {
                                surface_id: win.surface_id,
                            },
                        });
                    } else {
                        reqs.push(ClientReq::ShellCommand {
                            action: ShellAction::Launch { app_id },
                        });
                    }
                    reqs.push(ClientReq::PublishShellState {
                        state: self.build_shell_state(),
                    });
                }
                ShellAction::ToggleApp { app_id } => {
                    self.launcher_open = false;
                    if let Some(win) = self
                        .windows
                        .iter()
                        .find(|w| {
                            w.role == SurfaceRole::Window
                                && w.app_id.as_deref() == Some(app_id.as_str())
                        })
                    {
                        if win.state == WindowState::Minimized {
                            reqs.push(ClientReq::ShellCommand {
                                action: ShellAction::Restore {
                                    surface_id: win.surface_id,
                                },
                            });
                        } else if win.focused {
                            reqs.push(ClientReq::ShellCommand {
                                action: ShellAction::Minimize {
                                    surface_id: win.surface_id,
                                },
                            });
                        } else {
                            reqs.push(ClientReq::ShellCommand {
                                action: ShellAction::Focus {
                                    surface_id: win.surface_id,
                                },
                            });
                        }
                    } else {
                        reqs.push(ClientReq::ShellCommand {
                            action: ShellAction::Launch { app_id },
                        });
                    }
                    reqs.push(ClientReq::PublishShellState {
                        state: self.build_shell_state(),
                    });
                }
                other @ (ShellAction::Focus { .. }
                | ShellAction::Minimize { .. }
                | ShellAction::Maximize { .. }
                | ShellAction::Restore { .. }
                | ShellAction::Close { .. }) => {
                    self.launcher_open = false;
                    reqs.push(ClientReq::ShellCommand { action: other });
                    reqs.push(ClientReq::PublishShellState {
                        state: self.build_shell_state(),
                    });
                }
            },
            _ => {}
        }
        reqs
    }

    /// Return a snapshot ready to persist if layout state is dirty and saving is allowed.
    pub fn take_dirty_layout(&mut self) -> Option<LayoutFile> {
        if self.save_blocked || !self.layout_dirty {
            return None;
        }
        self.layout_dirty = false;
        Some(self.layout.clone())
    }

    /// Retry the latest layout after a disk save fails.
    pub fn restore_pending_save(&mut self) {
        if !self.save_blocked {
            self.layout_dirty = true;
        }
    }

    /// Permanently block further layout saves after observing a newer on-disk schema version.
    pub fn block_saves(&mut self) {
        self.save_blocked = true;
        self.layout_dirty = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terminal_window_list(seat_id: &str, width: u32) -> ClientEvent {
        let rect = Rect {
            x: 0,
            y: 0,
            width,
            height: 400,
        };
        ClientEvent::WindowList {
            windows: vec![WindowSummary {
                surface_id: 1,
                app_id: Some("terminal".into()),
                title: "Terminal".into(),
                role: SurfaceRole::Window,
                rect,
                normal: rect,
                state: WindowState::Normal,
                focused: true,
                visible: true,
                z_index: 1,
            }],
            bounds: rect,
            compact: false,
            fullscreen: false,
            seat_id: seat_id.into(),
        }
    }

    #[test]
    fn schema_version_reset_older_and_refuse_newer_without_overwrite() {
        let v1 = serde_json::to_vec(&LayoutFile::default()).unwrap();
        assert!(matches!(
            parse_layout_file(&v1),
            LayoutLoadOutcome::Loaded(_)
        ));

        let v0 = br#"{"version":0,"displays":{}}"#;
        assert_eq!(parse_layout_file(v0), LayoutLoadOutcome::ResetOlder(0));

        // Corrupt JSON resets cleanly.
        assert_eq!(
            parse_layout_file(b"not-json"),
            LayoutLoadOutcome::ResetOlder(0)
        );

        let v2 = br#"{"version":2,"future_field":true,"displays":{}}"#;
        let outcome = parse_layout_file(v2);
        assert_eq!(outcome, LayoutLoadOutcome::RefusedNewer(2));
        // Versions above u32::MAX must NEVER wrap or be downgraded to ResetOlder(0).
        let huge_v: u64 = u64::from(u32::MAX) + 1;
        let v_huge = format!(r#"{{"version":{huge_v},"displays":{{}}}}"#);
        assert_eq!(
            parse_layout_file(v_huge.as_bytes()),
            LayoutLoadOutcome::RefusedNewer(huge_v)
        );
        let mut core = DesktopShellCore::new(outcome);
        assert!(core.save_blocked());
        core.handle_event(ClientEvent::SeatLayoutInit {
            seat_id: "seat0".into(),
        });
        core.handle_event(terminal_window_list("seat0", 800));
        core.restore_pending_save();
        assert!(core.layout().displays.is_empty());
        assert!(core.take_dirty_layout().is_none());

        // Mid-session upgrade on disk: save_layout_file_atomic MUST recheck and refuse overwrite!
        let dir = std::env::temp_dir().join(format!("os-layout-recheck-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join(LAYOUT_REL_PATH);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, v_huge.as_bytes()).unwrap();
        let err = save_layout_file_atomic(&path, &LayoutFile::default()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(&path).unwrap(), v_huge);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_multi_display_persistence() {
        let dir = std::env::temp_dir().join(format!("os-l5b-layout-{}", std::process::id()));
        let path = dir.join(LAYOUT_REL_PATH);
        let _ = fs::remove_dir_all(&dir);
        let displays = [("display-1280x720", 800), ("display-412x915", 412)];

        for (seat_id, width) in displays {
            let mut core = DesktopShellCore::new(load_layout_file(&path));
            core.handle_event(ClientEvent::SeatLayoutInit {
                seat_id: seat_id.into(),
            });
            core.handle_event(terminal_window_list(seat_id, width));
            let snapshot = core.take_dirty_layout().unwrap();
            core.restore_pending_save();
            assert_eq!(core.take_dirty_layout().unwrap(), snapshot);
            save_layout_file_atomic(&path, &snapshot).unwrap();
        }

        let mut reloaded = DesktopShellCore::new(load_layout_file(&path));
        for (seat_id, width) in displays {
            let reqs = reloaded.handle_event(ClientEvent::SeatLayoutInit {
                seat_id: seat_id.into(),
            });
            assert!(reqs.iter().any(|req| matches!(
                req, ClientReq::SetSavedLayout { seat_id: id, frames }
                    if id == seat_id && frames["terminal"].rect.width == width
            )));
        }
        assert!(reloaded.take_dirty_layout().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dock_state_and_shell_actions_handle_toggle_launch_and_launcher() {
        let mut core = DesktopShellCore::new(LayoutLoadOutcome::Missing);
        let start = core.startup_requests();
        assert_eq!(start.len(), 3);
        assert!(matches!(start[2], ClientReq::SubscribeShell));

        let _ = core.handle_event(ClientEvent::SeatLayoutInit {
            seat_id: "seat0".into(),
        });
        let reqs = core.handle_event(ClientEvent::WindowList {
            windows: vec![
                WindowSummary {
                    surface_id: 1,
                    app_id: Some("files".into()),
                    title: "Files".into(),
                    role: SurfaceRole::Window,
                    rect: Rect {
                        x: 10,
                        y: 10,
                        width: 400,
                        height: 500,
                    },
                    normal: Rect {
                        x: 10,
                        y: 10,
                        width: 400,
                        height: 500,
                    },
                    state: WindowState::Normal,
                    focused: false,
                    visible: true,
                    z_index: 1,
                },
                WindowSummary {
                    surface_id: 2,
                    app_id: Some("terminal".into()),
                    title: "Terminal".into(),
                    role: SurfaceRole::Window,
                    rect: Rect {
                        x: 420,
                        y: 10,
                        width: 600,
                        height: 500,
                    },
                    normal: Rect {
                        x: 420,
                        y: 10,
                        width: 600,
                        height: 500,
                    },
                    state: WindowState::Normal,
                    focused: true,
                    visible: true,
                    z_index: 2,
                },
            ],
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1024,
                height: 720,
            },
            compact: false,
            fullscreen: false,
            seat_id: "seat0".into(),
        });
        assert!(matches!(
            reqs.last(),
            Some(ClientReq::PublishShellState { state }) if state.dock.len() == 2 && state.dock[0].focused
        ));

        // Toggling focused terminal minimizes it; toggling unfocused files focuses it;
        // toggling closed preview launches it.
        let r1 = core.handle_event(ClientEvent::ShellInput {
            action: ShellAction::ToggleApp {
                app_id: "terminal".into(),
            },
        });
        assert!(r1.contains(&ClientReq::ShellCommand {
            action: ShellAction::Minimize { surface_id: 2 }
        }));
        let r2 = core.handle_event(ClientEvent::ShellInput {
            action: ShellAction::ToggleApp {
                app_id: "files".into(),
            },
        });
        assert!(r2.contains(&ClientReq::ShellCommand {
            action: ShellAction::Focus { surface_id: 1 }
        }));
        let r3 = core.handle_event(ClientEvent::ShellInput {
            action: ShellAction::ToggleApp {
                app_id: "preview".into(),
            },
        });
        assert!(r3.contains(&ClientReq::ShellCommand {
            action: ShellAction::Launch {
                app_id: "preview".into()
            }
        }));
        let r4 = core.handle_event(ClientEvent::ShellInput {
            action: ShellAction::ToggleLauncher {},
        });
        assert!(matches!(
            r4.last(),
            Some(ClientReq::PublishShellState { state }) if state.launcher_open
        ));
        let r5 = core.handle_event(ClientEvent::ShellInput {
            action: ShellAction::CloseLauncher {},
        });
        assert!(matches!(
            r5.last(),
            Some(ClientReq::PublishShellState { state }) if !state.launcher_open
        ));
        let r6 = core.handle_event(ClientEvent::ShellInput {
            action: ShellAction::CloseLauncher {},
        });
        assert!(r6.is_empty());
    }
}
