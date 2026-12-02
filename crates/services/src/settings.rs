//! Portable state machine, wire protocol types, and `~/.config/os/settings.json` persistence
//! for `/usr/bin/settings` (GNOME/COSMIC-aligned Settings app over the unified GUI Portal IPC).
use abi::auth_v2::RemoteScope;
use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BOOT_ENTRIES_DIR, BOOT_LOADER_CONF, BOOT_ONESHOT_PATH,
    BlsEntry, CRYPTTAB_PATH, CRYPTTAB_STATUS_PATH, CryptMappingStatus, CrypttabEntry, FSTAB_PATH,
    FstabEntry, LoaderTimeout, PROC_CMDLINE_PATH, parse_bls_entry, parse_crypttab, parse_fstab,
    parse_loader_conf, sort_bls_entries, valid_bls_entry_id,
};
use os_gui_proto::{
    AccountPortalOutcome, CloudAccountSummary, DesktopPortalOutcome, LocalIdentitySummary,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Live Linux boot configuration read from `/boot`, `/proc/cmdline`, `/etc/fstab`, and `/etc/crypttab`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSummary {
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub loader_default: Option<String>,
    #[serde(default)]
    pub loader_timeout: String,
    #[serde(default)]
    pub oneshot: Option<String>,
    #[serde(default)]
    pub active_entry: Option<ActiveBootEntry>,
    #[serde(default)]
    pub entries: Vec<BlsEntry>,
    #[serde(default)]
    pub fstab: Vec<FstabEntry>,
    #[serde(default)]
    pub crypttab: Vec<CrypttabEntry>,
    #[serde(default)]
    pub crypt_active: Vec<CryptMappingStatus>,
}

fn query_live_dm_devices() -> Option<Vec<CryptMappingStatus>> {
    let mut open_reply = os_posix::batch(&[abi::Call::Open {
        path: abi::boot::DEV_MAPPER_CONTROL.to_string(),
        flags: abi::O_RDONLY,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    }])
    .ok()?;
    let fd_val = open_reply.results.remove(0).into_result().ok()?;
    let ctl_fd = fd_val["fd"].as_u64().and_then(|n| u32::try_from(n).ok())?;
    let ioctl_res = os_posix::batch(&[abi::Call::Ioctl {
        fd: ctl_fd.into(),
        request: abi::contract::dm_ioctl::DM_LIST_DEVICES,
        arg: serde_json::Value::Null,
    }]);
    let _ = os_posix::batch(&[abi::Call::Close { fd: ctl_fd.into() }]);
    let mut ioctl_reply = ioctl_res.ok()?;
    let val = ioctl_reply.results.remove(0).into_result().ok()?;
    let list: abi::contract::dm_ioctl::DmListResponse = serde_json::from_value(val).ok()?;
    Some(list.devices)
}

pub fn read_system_boot_summary() -> BootSummary {
    let mut summary = read_boot_summary_at(Path::new("/"));
    if let Some(live) = query_live_dm_devices() {
        summary.crypt_active = live;
    }
    summary
}

pub fn read_boot_summary_at(root: &Path) -> BootSummary {
    let under = |abs: &str| root.join(abs.trim_start_matches('/'));
    let loader = fs::read_to_string(under(BOOT_LOADER_CONF))
        .map(|s| parse_loader_conf(&s))
        .unwrap_or_default();
    let loader_timeout = match loader.timeout {
        LoaderTimeout::Seconds(s) => s.to_string(),
        LoaderTimeout::MenuForce => "menu-force".into(),
        LoaderTimeout::MenuHidden => "menu-hidden".into(),
    };
    let oneshot = fs::read_to_string(under(BOOT_ONESHOT_PATH))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(under(BOOT_ENTRIES_DIR)) {
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if !valid_bls_entry_id(&name) {
                continue;
            }
            if let Ok(text) = fs::read_to_string(item.path())
                && let Ok(entry) = parse_bls_entry(&name, &text)
            {
                entries.push(entry);
            }
        }
    }
    sort_bls_entries(&mut entries);
    let active_entry = fs::read_to_string(under(ACTIVE_BOOT_ENTRY_PATH))
        .ok()
        .and_then(|s| serde_json::from_str::<ActiveBootEntry>(&s).ok());
    let cmdline = fs::read_to_string(under(PROC_CMDLINE_PATH))
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let fstab = fs::read_to_string(under(FSTAB_PATH))
        .map(|s| parse_fstab(&s))
        .unwrap_or_default();
    let crypttab = fs::read_to_string(under(CRYPTTAB_PATH))
        .map(|s| parse_crypttab(&s))
        .unwrap_or_default();
    let crypt_active = fs::read_to_string(under(CRYPTTAB_STATUS_PATH))
        .ok()
        .and_then(|s| serde_json::from_str::<BTreeMap<String, CryptMappingStatus>>(&s).ok())
        .map(|m| m.into_values().collect())
        .unwrap_or_default();
    BootSummary {
        cmdline,
        loader_default: loader.default,
        loader_timeout,
        oneshot,
        active_entry,
        entries,
        fstab,
        crypttab,
        crypt_active,
    }
}

pub const SETTINGS_VERSION: u32 = 1;
pub const SETTINGS_REL_PATH: &str = ".config/os/settings.json";

/// Persisted per-user desktop appearance & dock preferences (`~/.config/os/settings.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopSettingsFile {
    pub version: u32,
    pub theme: String,
    pub dock_autohide: bool,
}

impl Default for DesktopSettingsFile {
    fn default() -> Self {
        Self {
            version: SETTINGS_VERSION,
            theme: "light".into(),
            dock_autohide: false,
        }
    }
}

pub fn normalize_theme(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("dark") {
        "dark".into()
    } else {
        "light".into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsLoadOutcome {
    Missing,
    Loaded(DesktopSettingsFile),
    Corrupt,
    RefusedNewer(u32),
}

fn read_settings_file(path: &Path) -> io::Result<SettingsLoadOutcome> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SettingsLoadOutcome::Missing),
        Err(e) => return Err(e),
    };
    #[derive(Deserialize)]
    struct Header {
        version: u32,
    }
    let Ok(Header { version }) = serde_json::from_slice(&bytes) else {
        return Ok(SettingsLoadOutcome::Corrupt);
    };
    if version > SETTINGS_VERSION {
        return Ok(SettingsLoadOutcome::RefusedNewer(version));
    }
    Ok(
        match serde_json::from_slice::<DesktopSettingsFile>(&bytes) {
            Ok(mut prefs) if version == SETTINGS_VERSION => {
                prefs.theme = normalize_theme(&prefs.theme);
                SettingsLoadOutcome::Loaded(prefs)
            }
            _ => SettingsLoadOutcome::Corrupt,
        },
    )
}

pub fn load_settings_file(path: &Path) -> SettingsLoadOutcome {
    read_settings_file(path).unwrap_or(SettingsLoadOutcome::Corrupt)
}

fn newer_settings_error(version: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("settings.json uses newer version {version} (supported {SETTINGS_VERSION})"),
    )
}

fn set_mode(path: &Path, mode: u16) {
    #[cfg(target_os = "wasi")]
    {
        let _ = os_posix::chmod(path, u32::from(mode));
    }
    #[cfg(all(unix, not(target_os = "wasi")))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(u32::from(mode)));
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = (path, mode);
    }
}

/// Atomically persist `settings` to `path` with `0700` config dirs and `0600` file permissions.
pub fn save_settings_file_atomic(path: &Path, settings: &DesktopSettingsFile) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing settings parent dir"))?;
    fs::create_dir_all(parent)?;
    set_mode(parent, 0o700);
    if let Some(grandparent) = parent.parent()
        && grandparent.file_name().and_then(|n| n.to_str()) == Some(".config")
    {
        set_mode(grandparent, 0o700);
    }
    let normalized = DesktopSettingsFile {
        version: SETTINGS_VERSION,
        theme: normalize_theme(&settings.theme),
        dock_autohide: settings.dock_autohide,
    };
    let mut bytes = serde_json::to_vec_pretty(&normalized)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');

    let tmp_seq = {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(1);
        SEQ.fetch_add(1, Ordering::Relaxed)
    };
    let tmp_stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let tmp_name = format!(".settings.json.tmp.{tmp_stamp:x}.{tmp_seq}");
    let tmp_path: PathBuf = parent.join(tmp_name);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    set_mode(&tmp_path, 0o600);
    let write_res = (|| -> io::Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        if let SettingsLoadOutcome::RefusedNewer(version) = read_settings_file(path)? {
            return Err(newer_settings_error(version));
        }
        fs::rename(&tmp_path, path)?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        if let Ok(committed) = fs::File::open(path) {
            committed.sync_all()?;
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Active sidebar section inside the Settings GUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsSection {
    Accounts,
    Iam,
    System,
    Appearance,
}

impl SettingsSection {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "iam" | "governance" | "cloud-iam" => Self::Iam,
            "system" | "users" | "local" => Self::System,
            "appearance" | "dock" | "display" => Self::Appearance,
            _ => Self::Accounts,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accounts => "accounts",
            Self::Iam => "iam",
            Self::System => "system",
            Self::Appearance => "appearance",
        }
    }
}

/// Wire message sent by the sealed Settings Document iframe to `/usr/bin/settings`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum SettingsUiMsg {
    Ready {},
    Refresh {},
    SelectSection {
        section: String,
    },
    CloudSignIn {
        username: String,
        password: String,
        scope: RemoteScope,
    },
    CloudSignOut {},
    SwitchLocalUser {},
    OpenMounts {
        #[serde(default)]
        tab: Option<String>,
    },
    CreateSysroot {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        backing: abi::sysroot::SysrootBacking,
        #[serde(default)]
        image_ref: Option<String>,
        #[serde(default)]
        bootable: bool,
    },
    BootstrapSysroot {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        sysroot_id: String,
        backing: abi::sysroot::SysrootBacking,
        #[serde(default)]
        tenant: Option<String>,
        #[serde(default)]
        volume_id: Option<String>,
    },
    AttachSysroot {
        org_slug: String,
        namespace_slug: String,
        slug: String,
        sysroot_id: String,
        backing: abi::sysroot::SysrootBacking,
        #[serde(default)]
        tenant: Option<String>,
        #[serde(default)]
        volume_id: Option<String>,
        #[serde(default)]
        read_only: bool,
    },
    SetCloudBootPref {
        #[serde(default)]
        pref: Option<abi::sysroot::CloudBootPref>,
    },
    SetBreakGlass {
        disabled: bool,
    },
    SetPreferences {
        theme: String,
        dock_autohide: bool,
    },
    SetFullscreen {
        active: bool,
    },
    CopyText {
        text: String,
    },
    CloudApi {
        req_id: u32,
        method: String,
        path: String,
        #[serde(default)]
        body: Option<serde_json::Value>,
    },
    SetBootDefault {
        entry_id: String,
    },
    SetBootOneshot {
        entry_id: String,
    },
    SetBootTimeout {
        timeout: String,
    },
}

/// Control request accepted on `/run/user/<uid>/settings.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SettingsControlReq {
    Focus {
        #[serde(default)]
        section: Option<String>,
    },
    Refresh {},
    SyncPreferences {
        theme: String,
        dock_autohide: bool,
        #[serde(default)]
        fullscreen: bool,
    },
    Status {},
}

/// Control reply emitted on `/run/user/<uid>/settings.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsControlReply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Wire snapshot pushed from `/usr/bin/settings` to its sealed Document iframe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum SettingsHostMsg {
    Snapshot {
        section: String,
        local: LocalIdentitySummary,
        cloud: CloudAccountSummary,
        #[serde(default)]
        boot: BootSummary,
        theme: String,
        dock_autohide: bool,
        fullscreen: bool,
        settings_path: String,
        busy: bool,
        error: Option<String>,
        notice: Option<String>,
        ready: bool,
    },
    Paste {
        text: String,
    },
    CloudApiReply {
        req_id: u32,
        status: u16,
        body: serde_json::Value,
    },
}

/// Pure portable state machine for `/usr/bin/settings`.
#[derive(Clone, Debug)]
pub struct SettingsCore {
    pub section: SettingsSection,
    pub local: LocalIdentitySummary,
    pub cloud: CloudAccountSummary,
    pub boot: BootSummary,
    pub theme: String,
    pub dock_autohide: bool,
    pub fullscreen: bool,
    pub settings_path: String,
    pub busy: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub account_loaded: bool,
    pub prefs_loaded: bool,
    pub has_disk_prefs: bool,
    refused_version: Option<u32>,
}

impl SettingsCore {
    pub fn new(
        section: SettingsSection,
        settings_path: String,
        disk_prefs: SettingsLoadOutcome,
    ) -> Self {
        let has_disk_prefs = matches!(disk_prefs, SettingsLoadOutcome::Loaded(_));
        let (prefs, refused_version) = match disk_prefs {
            SettingsLoadOutcome::Loaded(prefs) => (prefs, None),
            SettingsLoadOutcome::RefusedNewer(version) => {
                (DesktopSettingsFile::default(), Some(version))
            }
            _ => (DesktopSettingsFile::default(), None),
        };
        Self {
            section,
            local: LocalIdentitySummary {
                username: "user".into(),
                uid: 1000,
                gid: 1000,
                home: "/home/user".into(),
                root_volume_uuid: None,
                forked_from: None,
                ephemeral_if_unmodified: false,
                can_sudo: false,
                root_fstype: "cowfs".into(),
            },
            cloud: CloudAccountSummary::default(),
            boot: BootSummary::default(),
            theme: prefs.theme,
            dock_autohide: prefs.dock_autohide,
            fullscreen: false,
            settings_path,
            busy: false,
            error: refused_version.map(|v| newer_settings_error(v).to_string()),
            notice: None,
            account_loaded: false,
            prefs_loaded: has_disk_prefs,
            has_disk_prefs,
            refused_version,
        }
    }

    pub fn save_preferences(&mut self, theme: &str, dock_autohide: bool) -> io::Result<()> {
        if let Some(version) = self.refused_version {
            return Err(newer_settings_error(version));
        }
        let prefs = DesktopSettingsFile {
            version: SETTINGS_VERSION,
            theme: normalize_theme(theme),
            dock_autohide,
        };
        save_settings_file_atomic(Path::new(&self.settings_path), &prefs)?;
        self.theme = prefs.theme;
        self.dock_autohide = dock_autohide;
        self.has_disk_prefs = true;
        Ok(())
    }

    pub fn apply_account_outcome(&mut self, outcome: AccountPortalOutcome) {
        self.busy = false;
        match outcome {
            AccountPortalOutcome::State {
                local,
                cloud,
                notice,
            } => {
                self.account_loaded = true;
                self.local = local;
                self.cloud = cloud;
                self.error = None;
                if notice.is_some() {
                    self.notice = notice;
                }
            }
            AccountPortalOutcome::ActionDone { notice } => {
                self.error = None;
                if notice.is_some() {
                    self.notice = notice;
                }
            }
            AccountPortalOutcome::Canceled { .. } => {
                self.error = None;
                self.notice = Some("Cancelled.".into());
            }
            AccountPortalOutcome::Error { detail, .. } => {
                self.notice = None;
                self.error = Some(if detail.is_empty() {
                    "Account operation failed.".into()
                } else {
                    detail
                });
            }
        }
    }

    pub fn apply_desktop_outcome(&mut self, outcome: DesktopPortalOutcome) {
        self.busy = false;
        match outcome {
            DesktopPortalOutcome::Preferences {
                theme,
                dock_autohide,
                fullscreen,
            } => {
                self.prefs_loaded = true;
                self.theme = normalize_theme(&theme);
                self.dock_autohide = dock_autohide;
                self.fullscreen = fullscreen;
                self.error = None;
            }
            DesktopPortalOutcome::Canceled { .. } => {
                self.error = None;
            }
            DesktopPortalOutcome::Error { detail, .. } => {
                self.error = Some(if detail.is_empty() {
                    "Desktop preference update failed.".into()
                } else {
                    detail
                });
            }
        }
    }

    pub fn snapshot_msg(&self) -> SettingsHostMsg {
        SettingsHostMsg::Snapshot {
            section: self.section.as_str().into(),
            local: self.local.clone(),
            cloud: self.cloud.clone(),
            boot: self.boot.clone(),
            theme: self.theme.clone(),
            dock_autohide: self.dock_autohide,
            fullscreen: self.fullscreen,
            settings_path: self.settings_path.clone(),
            busy: self.busy,
            error: self.error.clone(),
            notice: self.notice.clone(),
            ready: self.account_loaded || self.prefs_loaded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_file_atomic_roundtrip_and_normalization() {
        let dir = std::env::temp_dir().join(format!("os-settings-test-{}", std::process::id()));
        let path = dir.join(".config/os/settings.json");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(load_settings_file(&path), SettingsLoadOutcome::Missing);

        let file = DesktopSettingsFile {
            version: SETTINGS_VERSION,
            theme: "DARK".into(),
            dock_autohide: true,
        };
        save_settings_file_atomic(&path, &file).unwrap();
        let SettingsLoadOutcome::Loaded(loaded) = load_settings_file(&path) else {
            panic!("missing settings")
        };
        assert_eq!(loaded.version, SETTINGS_VERSION);
        assert_eq!(loaded.theme, "dark");
        assert!(loaded.dock_autohide);

        fs::write(&path, "{").unwrap();
        assert_eq!(load_settings_file(&path), SettingsLoadOutcome::Corrupt);
        let newer = br#"{"version":22,"new_preferences":[]}"#;
        fs::write(&path, newer).unwrap();
        let outcome = load_settings_file(&path);
        assert_eq!(outcome, SettingsLoadOutcome::RefusedNewer(22));
        let mut core = SettingsCore::new(
            SettingsSection::Appearance,
            path.display().to_string(),
            outcome,
        );
        assert!(
            core.save_preferences("dark", true)
                .unwrap_err()
                .to_string()
                .contains("newer version 22")
        );
        assert!(!core.has_disk_prefs);
        assert!(save_settings_file_atomic(&path, &file).is_err());
        assert_eq!(fs::read(&path).unwrap(), newer);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_core_applies_account_and_desktop_portal_outcomes() {
        let mut core = SettingsCore::new(
            SettingsSection::parse("appearance"),
            "/home/user/.config/os/settings.json".into(),
            SettingsLoadOutcome::Missing,
        );
        assert_eq!(core.section, SettingsSection::Appearance);
        assert_eq!(core.theme, "light");

        core.busy = true;
        core.apply_account_outcome(AccountPortalOutcome::State {
            local: LocalIdentitySummary {
                username: "alice".into(),
                uid: 1001,
                gid: 1001,
                home: "/home/alice".into(),
                root_volume_uuid: Some("abcdef12-0000".into()),
                forked_from: Some("base-0001".into()),
                ephemeral_if_unmodified: true,
                can_sudo: true,
                root_fstype: "cowfs".into(),
            },
            cloud: CloudAccountSummary {
                signed_in: true,
                cloud_user: Some("alice@cloud".into()),
                scope: RemoteScope {
                    cloud_fs: true,
                    ..Default::default()
                },
                cloud_mount_active: true,
                attached_devices: vec!["archive".into()],
                context: None,
                boot_pref: None,
            },
            notice: Some("Cloud credentials active.".into()),
        });
        assert!(!core.busy);
        assert!(core.account_loaded);
        assert!(core.cloud.signed_in);
        assert_eq!(core.local.username, "alice");
        assert_eq!(core.notice.as_deref(), Some("Cloud credentials active."));

        core.apply_desktop_outcome(DesktopPortalOutcome::Preferences {
            theme: "dark".into(),
            dock_autohide: true,
            fullscreen: true,
        });
        assert_eq!(core.theme, "dark");
        assert!(core.dock_autohide);
        assert!(core.fullscreen);

        core.apply_account_outcome(AccountPortalOutcome::Error {
            errno: abi::Errno::EACCES,
            detail: "Invalid credentials".into(),
        });
        assert_eq!(core.error.as_deref(), Some("Invalid credentials"));
    }

    #[test]
    fn settings_boot_ui_messages_serde_and_deny_unknown_fields() {
        let def: SettingsUiMsg =
            serde_json::from_str(r#"{"t":"set_boot_default","entry_id":"os-local.conf"}"#).unwrap();
        assert_eq!(
            def,
            SettingsUiMsg::SetBootDefault {
                entry_id: "os-local.conf".into()
            }
        );
        let one: SettingsUiMsg =
            serde_json::from_str(r#"{"t":"set_boot_oneshot","entry_id":"os-alt.conf"}"#).unwrap();
        assert_eq!(
            one,
            SettingsUiMsg::SetBootOneshot {
                entry_id: "os-alt.conf".into()
            }
        );
        let to: SettingsUiMsg =
            serde_json::from_str(r#"{"t":"set_boot_timeout","timeout":"menu-force"}"#).unwrap();
        assert_eq!(
            to,
            SettingsUiMsg::SetBootTimeout {
                timeout: "menu-force".into()
            }
        );

        // Round-trip serialization preserves tagged wire representation.
        let encoded = serde_json::to_string(&to).unwrap();
        assert_eq!(serde_json::from_str::<SettingsUiMsg>(&encoded).unwrap(), to);

        // `deny_unknown_fields` rejects extra properties.
        assert!(
            serde_json::from_str::<SettingsUiMsg>(
                r#"{"t":"set_boot_default","entry_id":"os-local.conf","extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn read_boot_summary_at_parses_populated_tree_and_defaults_on_missing() {
        let root = std::env::temp_dir().join(format!("os-settings-boot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        // Missing tree returns clean defaults without failing.
        let empty = read_boot_summary_at(&root);
        assert!(empty.cmdline.is_empty());
        assert!(empty.entries.is_empty());
        assert!(empty.fstab.is_empty());
        assert!(empty.crypttab.is_empty());
        assert!(empty.crypt_active.is_empty());
        assert!(empty.oneshot.is_none());
        assert!(empty.active_entry.is_none());

        let write_rel = |abs: &str, data: &str| {
            let full = root.join(abs.trim_start_matches('/'));
            if let Some(p) = full.parent() {
                fs::create_dir_all(p).unwrap();
            }
            fs::write(full, data).unwrap();
        };

        write_rel(BOOT_LOADER_CONF, "default os-local.conf\ntimeout menu-force\n");
        write_rel(BOOT_ONESHOT_PATH, "os-alt.conf\n");
        write_rel(
            &format!("{BOOT_ENTRIES_DIR}/os-local.conf"),
            "title Local OS\nversion 2.0.0\nlinux /boot/vmlinuz-os-wasm\noptions root=cowfs:UUID=u1 rw\n",
        );
        write_rel(
            &format!("{BOOT_ENTRIES_DIR}/os-alt.conf"),
            "title Alt OS\nversion 2.1.0\nlinux /boot/vmlinuz-os-wasm\noptions root=cowfs:UUID=u1 rw\n",
        );
        // Invalid entry name must be skipped cleanly.
        write_rel(
            &format!("{BOOT_ENTRIES_DIR}/.hidden.conf"),
            "title Hidden\nlinux /boot/vmlinuz-os-wasm\n",
        );
        write_rel(PROC_CMDLINE_PATH, "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=u1 rw\n");
        write_rel(
            FSTAB_PATH,
            "UUID=u1 / cowfs rw,relatime 0 1\ntmpfs /tmp tmpfs rw 0 0\n",
        );
        write_rel(
            CRYPTTAB_PATH,
            "vault /var/crypt/vault.img /etc/cryptsetup-keys.d/vault.key luks\n",
        );
        let active = ActiveBootEntry {
            entry_id: "os-local.conf".into(),
            title: "Local OS".into(),
            version: "2.0.0".into(),
            linux: "/boot/vmlinuz-os-wasm".into(),
            initrd: vec!["/boot/initramfs-os.img".into()],
            cmdline: "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=u1 rw".into(),
            oneshot_used: false,
            fallback_used: false,
            kernel: None,
        };
        write_rel(ACTIVE_BOOT_ENTRY_PATH, &serde_json::to_string(&active).unwrap());
        let status_map = BTreeMap::from([(
            "vault".to_string(),
            CryptMappingStatus {
                name: "vault".into(),
                type_name: "LUKS2".into(),
                device_path: "/dev/mapper/vault".into(),
                backing_path: "/var/crypt/vault.img".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "argon2id".into(),
                sector_size: 512,
                data_offset: 1024 * 1024,
                data_size: 1024 * 1024,
                read_only: false,
                uuid: "1111-2222".into(),
                label: "vault".into(),
                dm_minor: 0,
            },
        )]);
        write_rel(
            CRYPTTAB_STATUS_PATH,
            &serde_json::to_string(&status_map).unwrap(),
        );

        let summary = read_boot_summary_at(&root);
        assert_eq!(summary.loader_default.as_deref(), Some("os-local.conf"));
        assert_eq!(summary.loader_timeout, "menu-force");
        assert_eq!(summary.oneshot.as_deref(), Some("os-alt.conf"));
        assert_eq!(summary.entries.len(), 2);
        assert_eq!(summary.active_entry.as_ref().unwrap().entry_id, "os-local.conf");
        assert!(summary.cmdline.contains("root=cowfs:UUID=u1"));
        assert_eq!(summary.fstab.len(), 2);
        assert_eq!(summary.crypttab.len(), 1);
        assert_eq!(summary.crypt_active.len(), 1);
        assert_eq!(summary.crypt_active[0].name, "vault");

        // Also check `menu-hidden` and numeric timeout formatting.
        write_rel(BOOT_LOADER_CONF, "default os-local.conf\ntimeout menu-hidden\n");
        assert_eq!(read_boot_summary_at(&root).loader_timeout, "menu-hidden");
        write_rel(BOOT_LOADER_CONF, "default os-local.conf\ntimeout 9\n");
        assert_eq!(read_boot_summary_at(&root).loader_timeout, "9");

        let _ = fs::remove_dir_all(&root);
    }
}
