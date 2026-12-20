//! Portable state machine, wire protocol types, and `~/.config/os/settings.json` persistence
//! for `/usr/bin/settings` (GNOME/COSMIC-aligned Settings app over the unified GUI Portal IPC).
use abi::auth_v2::RemoteScope;
use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BOOT_ENTRIES_DIR, BOOT_LOADER_CONF, BOOT_ONESHOT_PATH,
    BlsEntry, BlsEntrySource, CRYPTTAB_PATH, CRYPTTAB_STATUS_PATH, CryptMappingStatus,
    CrypttabEntry, FSTAB_PATH, FstabEntry, LoaderTimeout, PROC_CMDLINE_PATH,
    format_qualified_bls_id, parse_bls_entry, parse_crypttab, parse_fstab, parse_loader_conf,
    sort_bls_entries, valid_bls_entry_id,
};
use os_gui_proto::{
    AccountPortalOutcome, CloudAccountSummary, DesktopPortalOutcome, LocalIdentitySummary,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, path::Path};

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

/// Parse `/proc/mounts` lines and return active mountpoints under `/mnt/sysroots/` mapped to
/// `"ro"` or `"rw"`.
pub fn parse_mounted_sysroots(proc_mounts: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in proc_mounts.lines() {
        let mut cols = line.split_ascii_whitespace();
        let (_source, Some(target), Some(_fstype), Some(opts)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if !target.starts_with("/mnt/sysroots/") {
            continue;
        }
        let is_ro = opts.split(',').any(|opt| opt == "ro");
        out.insert(
            target.to_owned(),
            if is_ro { "ro".to_owned() } else { "rw".to_owned() },
        );
    }
    out
}

pub fn read_mounted_sysroots() -> BTreeMap<String, String> {
    fs::read_to_string("/proc/mounts")
        .map(|text| parse_mounted_sysroots(&text))
        .unwrap_or_default()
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
                && let Ok(qualified) = entry.with_source(BlsEntrySource::Local)
            {
                entries.push(qualified);
            }
        }
    }
    sort_bls_entries(&mut entries);
    let active_entry = fs::read_to_string(under(ACTIVE_BOOT_ENTRY_PATH))
        .ok()
        .and_then(|s| serde_json::from_str::<ActiveBootEntry>(&s).ok())
        .map(|mut a| {
            if a.qualified_id.is_empty()
                && let Ok(qid) = format_qualified_bls_id(&a.source, &a.entry_id)
            {
                a.qualified_id = qid;
            }
            a
        });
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
    RefusedNewer(u64),
}

fn read_settings_file(path: &Path) -> io::Result<SettingsLoadOutcome> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SettingsLoadOutcome::Missing),
        Err(e) => return Err(e),
    };
    let Some(version) = crate::state_io::parse_json_schema_version(&bytes) else {
        return Ok(SettingsLoadOutcome::Corrupt);
    };
    if version > u64::from(SETTINGS_VERSION) {
        return Ok(SettingsLoadOutcome::RefusedNewer(version));
    }
    Ok(
        match serde_json::from_slice::<DesktopSettingsFile>(&bytes) {
            Ok(mut prefs) if version == u64::from(SETTINGS_VERSION) => {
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

fn newer_settings_error(version: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("settings.json uses newer version {version} (supported {SETTINGS_VERSION})"),
    )
}

/// Atomically persist `settings` to `path` with `0700` config dirs, `0600` file permissions,
/// and lock-protected on-disk schema version recheck (Contract v2 §2.12).
pub fn save_settings_file_atomic(path: &Path, settings: &DesktopSettingsFile) -> io::Result<()> {
    let normalized = DesktopSettingsFile {
        version: SETTINGS_VERSION,
        theme: normalize_theme(&settings.theme),
        dock_autohide: settings.dock_autohide,
    };
    let mut bytes = serde_json::to_vec_pretty(&normalized)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    crate::state_io::atomic_write_versioned_json(
        path,
        &bytes,
        u64::from(SETTINGS_VERSION),
        "settings.json",
    )
}

/// Active sidebar section inside the Settings GUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsSection {
    Accounts,
    Iam,
    Catalog,
    System,
    Appearance,
}

impl SettingsSection {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "iam" | "governance" | "cloud-iam" => Self::Iam,
            "catalog" | "images" | "ddi" => Self::Catalog,
            "system" | "users" | "local" => Self::System,
            "appearance" | "dock" | "display" => Self::Appearance,
            _ => Self::Accounts,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accounts => "accounts",
            Self::Iam => "iam",
            Self::Catalog => "catalog",
            Self::System => "system",
            Self::Appearance => "appearance",
        }
    }
}

/// Wire message sent by the sealed Settings Document iframe to `/usr/bin/settings`.
#[allow(clippy::large_enum_variant)]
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
    CloudRegister {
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
        catalog_id: Option<String>,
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
        #[serde(default)]
        claim_generation: u64,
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
        #[serde(default)]
        claim_generation: u64,
    },
    UnmountSysroot {
        org_slug: String,
        namespace_slug: String,
        slug: String,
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
    AddBootEntry {
        entry_id: String,
        title: String,
        #[serde(default)]
        version: Option<String>,
        options: String,
        #[serde(default)]
        linux: Option<String>,
        #[serde(default)]
        initrd: Option<String>,
        #[serde(default)]
        sort_key: Option<String>,
        #[serde(default)]
        set_default: bool,
    },
    VerifyCatalog {
        req_id: u32,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        org: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_scope_org: Option<String>,
        #[serde(default)]
        include_revoked: bool,
    },
    PublishCatalogDdi {
        org_slug: String,
        publisher_key_id: String,
        scope: String,
        kind: String,
        slug: String,
        version: String,
        root_digest_sha384: String,
        #[serde(default)]
        tenant: Option<String>,
        #[serde(default)]
        volume_id: Option<String>,
        #[serde(default)]
        oci_ref: Option<String>,
        #[serde(default)]
        delegation_id: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        architecture: Option<String>,
        #[serde(default)]
        size_bytes: Option<u64>,
    },
    CreateSaKey {
        org_slug: String,
        sa_id: String,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        expires_at: Option<u64>,
    },
    CloudSudo {
        password: String,
    },
    GeneratePublisherKey {
        org_slug: String,
        #[serde(default)]
        label: Option<String>,
        custody_mode: String,
    },
    RewrapPublisherKey {
        org_slug: String,
        publisher_key_id: String,
    },
    ApproveDekRequest {
        volume_id: String,
        request_id: String,
        #[serde(default)]
        tenant: Option<String>,
        requester_kem_kid_hex: String,
        requester_kem_pk_b64: String,
    },
    RotateVolumeDek {
        volume_id: String,
        #[serde(default)]
        tenant: Option<String>,
    },
    VaultAction {
        op: String,
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        new_password: Option<String>,
        #[serde(default)]
        recovery_key: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        user_id: Option<String>,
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
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum SettingsHostMsg {
    Snapshot {
        section: String,
        local: LocalIdentitySummary,
        cloud: CloudAccountSummary,
        #[serde(default)]
        boot: BootSummary,
        #[serde(default)]
        mounted_sysroots: BTreeMap<String, String>,
        theme: String,
        dock_autohide: bool,
        fullscreen: bool,
        settings_path: String,
        busy: bool,
        error: Option<String>,
        notice: Option<String>,
        #[serde(default)]
        feedback_seq: u64,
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

/// Live Cloud identity probed through this process's scoped `/dev/cloud-ctl` (`GET /api/cloud/context`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudCtlIdentity {
    pub uid: u32,
    pub username: String,
}

/// Captured initiating Cloud account + session generation for a pending Service Account key
/// creation (Codex H1). Re-verified immediately before submitting the registration POST to
/// `/dev/cloud-ctl` so a mid-flight Cloud account switch can NEVER commit under another account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSaKeyBinding {
    pub cloud_identity_gen: u64,
    pub cloud_user: String,
    pub user_id: Option<String>,
    pub ctl_identity: CloudCtlIdentity,
}

/// Parse a `GET /api/cloud/context` reply from `/dev/cloud-ctl` into an authenticated `CloudCtlIdentity`.
pub fn parse_cloud_ctl_identity(
    status: u16,
    body: &serde_json::Value,
) -> Result<CloudCtlIdentity, String> {
    if !(200..300).contains(&status) {
        let msg = body
            .get("error")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(format!("Cloud session probe failed: {msg}"));
    }
    if body.get("signed_in").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err("Sign in to Cloud before creating a Service Account key.".into());
    }
    let uid = body
        .get("uid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "Cloud context response omitted numeric uid.".to_owned())?;
    let username = body
        .get("username")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Cloud context response omitted username.".to_owned())?
        .to_owned();
    Ok(CloudCtlIdentity { uid, username })
}

/// Capture the initiating Cloud account identity binding at SA key generation request time (Codex H1).
pub fn capture_sa_key_binding(
    cloud_identity_gen: u64,
    cloud: &CloudAccountSummary,
    ctl_probe: Result<CloudCtlIdentity, String>,
) -> Result<PendingSaKeyBinding, String> {
    if !cloud.signed_in {
        return Err("Sign in to Cloud before creating a Service Account key.".into());
    }
    let ctl_identity = ctl_probe?;
    let cloud_user = cloud
        .cloud_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ctl_identity.username.as_str())
        .to_owned();
    if cloud_user != ctl_identity.username {
        return Err(
            "Settings Cloud account no longer matches active /dev/cloud-ctl session; refresh and try again."
                .into(),
        );
    }
    if let Some(ctx) = cloud.context.as_ref()
        && (!ctx.signed_in || ctx.uid != ctl_identity.uid || ctx.username != ctl_identity.username)
    {
        return Err(
            "Settings Cloud context does not match active /dev/cloud-ctl session; refresh and try again."
                .into(),
        );
    }
    Ok(PendingSaKeyBinding {
        cloud_identity_gen,
        cloud_user,
        user_id: cloud.user_id.clone(),
        ctl_identity,
    })
}

/// Re-verify that BOTH Settings' Cloud state/generation AND live `/dev/cloud-ctl` identity still
/// match the initiating account immediately BEFORE committing SA key registration (Codex H1).
pub fn verify_sa_key_commit_binding(
    expected: &PendingSaKeyBinding,
    current_cloud_gen: u64,
    current_cloud: &CloudAccountSummary,
    current_ctl_probe: Result<CloudCtlIdentity, String>,
) -> Result<(), String> {
    if current_cloud_gen != expected.cloud_identity_gen || !current_cloud.signed_in {
        return Err(
            "Cloud account changed during Service Account key generation; registration aborted and pending private key discarded."
                .into(),
        );
    }
    let cur_user = current_cloud
        .cloud_user
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    if cur_user != expected.cloud_user || current_cloud.user_id != expected.user_id {
        return Err(
            "Cloud account identity changed during Service Account key generation; registration aborted and pending private key discarded."
                .into(),
        );
    }
    let current_ctl = current_ctl_probe.map_err(|_| {
        "Cloud /dev/cloud-ctl session became unavailable during Service Account key generation; registration aborted and pending private key discarded."
            .to_owned()
    })?;
    if current_ctl != expected.ctl_identity {
        return Err(
            "Active /dev/cloud-ctl session switched to a different account during Service Account key generation; registration aborted and pending private key discarded."
                .into(),
        );
    }
    Ok(())
}

/// Pure portable state machine for `/usr/bin/settings`.
#[derive(Clone, Debug)]
pub struct SettingsCore {
    pub section: SettingsSection,
    pub local: LocalIdentitySummary,
    pub cloud: CloudAccountSummary,
    pub cloud_identity_gen: u64,
    pub boot: BootSummary,
    pub mounted_sysroots: BTreeMap<String, String>,
    pub theme: String,
    pub dock_autohide: bool,
    pub fullscreen: bool,
    pub settings_path: String,
    pub busy: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub feedback_seq: u64,
    pub account_loaded: bool,
    pub prefs_loaded: bool,
    pub has_disk_prefs: bool,
    refused_version: Option<u64>,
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
            cloud_identity_gen: 0,
            boot: BootSummary::default(),
            mounted_sysroots: BTreeMap::new(),
            theme: prefs.theme,
            dock_autohide: prefs.dock_autohide,
            fullscreen: false,
            settings_path,
            busy: false,
            error: refused_version.map(|v| newer_settings_error(v).to_string()),
            notice: None,
            feedback_seq: 0,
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
                let prev_ctx_id = self
                    .cloud
                    .context
                    .as_ref()
                    .map(|c| (c.signed_in, c.uid, c.username.as_str()));
                let next_ctx_id = cloud
                    .context
                    .as_ref()
                    .map(|c| (c.signed_in, c.uid, c.username.as_str()));
                if self.account_loaded
                    && (self.cloud.signed_in != cloud.signed_in
                        || self.cloud.cloud_user != cloud.cloud_user
                        || self.cloud.user_id != cloud.user_id
                        || prev_ctx_id != next_ctx_id)
                {
                    self.cloud_identity_gen = self.cloud_identity_gen.wrapping_add(1);
                }
                self.account_loaded = true;
                self.local = local;
                self.cloud = cloud;
                self.error = None;
                if notice.is_some() {
                    self.notice = notice;
                    self.bump_feedback();
                }
            }
            AccountPortalOutcome::ActionDone { notice } => {
                self.error = None;
                if notice.is_some() {
                    self.notice = notice;
                    self.bump_feedback();
                }
            }
            AccountPortalOutcome::CloudApiResult { .. } => {
                // Handled directly in `bin/settings.rs` and dispatched by `request_id`.
            }
            AccountPortalOutcome::SaKeyGenerated { .. } => {
                // Handled directly in `bin/settings.rs` via scoped `/dev/cloud-ctl` + `FinalizeSaKey`.
                self.busy = true;
            }
            AccountPortalOutcome::Canceled { .. } => {
                self.error = None;
                self.notice = Some("Cancelled.".into());
                self.bump_feedback();
            }
            AccountPortalOutcome::Error { detail, .. } => {
                self.notice = None;
                self.error = Some(if detail.is_empty() {
                    "Account operation failed.".into()
                } else {
                    detail
                });
                self.bump_feedback();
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

    pub fn bump_feedback(&mut self) {
        self.feedback_seq = self.feedback_seq.wrapping_add(1);
    }

    pub fn snapshot_msg(&self) -> SettingsHostMsg {
        SettingsHostMsg::Snapshot {
            section: self.section.as_str().into(),
            local: self.local.clone(),
            cloud: self.cloud.clone(),
            boot: self.boot.clone(),
            mounted_sysroots: self.mounted_sysroots.clone(),
            theme: self.theme.clone(),
            dock_autohide: self.dock_autohide,
            fullscreen: self.fullscreen,
            settings_path: self.settings_path.clone(),
            busy: self.busy,
            error: self.error.clone(),
            notice: self.notice.clone(),
            feedback_seq: self.feedback_seq,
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
                user_id: None,
                key_version: None,
                keyless: false,
                vault_unlocked: false,
                strict_volatile: false,
                vault_status_error: None,
                vault_status_code: None,
                recovery_key_verified_at: None,
                registration_mode: Some("closed".into()),
                registration_enabled: false,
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
        let sa_key: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"create_sa_key","org_slug":"acme","sa_id":"bot","label":"ci"}"#,
        )
        .unwrap();
        assert_eq!(
            sa_key,
            SettingsUiMsg::CreateSaKey {
                org_slug: "acme".into(),
                sa_id: "bot".into(),
                label: Some("ci".into()),
                expires_at: None,
            }
        );
        let vault: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"vault_action","op":"set_strict_volatile","enabled":true}"#,
        )
        .unwrap();
        assert_eq!(
            vault,
            SettingsUiMsg::VaultAction {
                op: "set_strict_volatile".into(),
                enabled: Some(true),
                password: None,
                new_password: None,
                recovery_key: None,
                username: None,
                user_id: None,
            }
        );

        let sudo: SettingsUiMsg =
            serde_json::from_str(r#"{"t":"cloud_sudo","password":"secret"}"#).unwrap();
        assert_eq!(
            sudo,
            SettingsUiMsg::CloudSudo {
                password: "secret".into()
            }
        );
        let gen_pk: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"generate_publisher_key","org_slug":"acme","label":"ci","custody_mode":"offline_ci"}"#,
        )
        .unwrap();
        assert_eq!(
            gen_pk,
            SettingsUiMsg::GeneratePublisherKey {
                org_slug: "acme".into(),
                label: Some("ci".into()),
                custody_mode: "offline_ci".into(),
            }
        );
        let rewrap_pk: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"rewrap_publisher_key","org_slug":"acme","publisher_key_id":"pk-1"}"#,
        )
        .unwrap();
        assert_eq!(
            rewrap_pk,
            SettingsUiMsg::RewrapPublisherKey {
                org_slug: "acme".into(),
                publisher_key_id: "pk-1".into(),
            }
        );
        let approve: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"approve_dek_request","volume_id":"vol-1","request_id":"dr-1","tenant":"org-acme","requester_kem_kid_hex":"abcd","requester_kem_pk_b64":"AAAA"}"#,
        )
        .unwrap();
        assert_eq!(
            approve,
            SettingsUiMsg::ApproveDekRequest {
                volume_id: "vol-1".into(),
                request_id: "dr-1".into(),
                tenant: Some("org-acme".into()),
                requester_kem_kid_hex: "abcd".into(),
                requester_kem_pk_b64: "AAAA".into(),
            }
        );
        let rotate: SettingsUiMsg =
            serde_json::from_str(r#"{"t":"rotate_volume_dek","volume_id":"vol-1"}"#).unwrap();
        assert_eq!(
            rotate,
            SettingsUiMsg::RotateVolumeDek {
                volume_id: "vol-1".into(),
                tenant: None,
            }
        );
        let attach: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"attach_sysroot","org_slug":"acme","namespace_slug":"default","slug":"files","sysroot_id":"sr:acme:default:files","backing":"cloudfs","claim_generation":3}"#,
        )
        .unwrap();
        assert!(matches!(
            attach,
            SettingsUiMsg::AttachSysroot {
                claim_generation: 3,
                ..
            }
        ));
        assert!(
            serde_json::from_str::<SettingsUiMsg>(
                r#"{"t":"cloud_sudo","password":"x","rogue":true}"#
            )
            .is_err()
        );

        let reg: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"cloud_register","username":"alice","password":"secret","scope":{"cloud_fs":false,"devices":["archive"],"containers":false,"relay":false,"volumes":false,"volume_ids":[],"volumes_ro":false}}"#,
        )
        .unwrap();
        assert_eq!(
            reg,
            SettingsUiMsg::CloudRegister {
                username: "alice".into(),
                password: "secret".into(),
                scope: RemoteScope {
                    cloud_fs: false,
                    devices: vec!["archive".into()],
                    ..Default::default()
                },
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
    fn h1_sa_key_binding_rejects_mid_flight_account_or_generation_change() {
        let mut core = SettingsCore::new(
            SettingsSection::Iam,
            "/home/alice/.config/os/settings.json".into(),
            SettingsLoadOutcome::Missing,
        );
        let mk_cloud = |user: &str, uid_str: &str| CloudAccountSummary {
            signed_in: true,
            cloud_user: Some(user.into()),
            user_id: Some(uid_str.into()),
            ..Default::default()
        };
        core.apply_account_outcome(AccountPortalOutcome::State {
            local: core.local.clone(),
            cloud: mk_cloud("alice", "u-aaaa"),
            notice: None,
        });
        let init_ctl = parse_cloud_ctl_identity(
            200,
            &serde_json::json!({ "signed_in": true, "uid": 1001, "username": "alice" }),
        );
        let binding = capture_sa_key_binding(core.cloud_identity_gen, &core.cloud, init_ctl)
            .expect("matching alice identity should capture binding");

        // Matching identity and generation succeeds pre-commit check.
        assert!(
            verify_sa_key_commit_binding(
                &binding,
                core.cloud_identity_gen,
                &core.cloud,
                Ok(CloudCtlIdentity {
                    uid: 1001,
                    username: "alice".into(),
                }),
            )
            .is_ok()
        );

        // Live `/dev/cloud-ctl` switching to bob (even before Settings receives a state probe!) MUST abort!
        let err_ctl_switch = verify_sa_key_commit_binding(
            &binding,
            core.cloud_identity_gen,
            &core.cloud,
            Ok(CloudCtlIdentity {
                uid: 1002,
                username: "bob".into(),
            }),
        )
        .unwrap_err();
        assert!(err_ctl_switch.contains("switched to a different account"));

        // Live `/dev/cloud-ctl` signing out MUST abort!
        let signed_out_ctl =
            parse_cloud_ctl_identity(200, &serde_json::json!({ "signed_in": false }));
        assert!(
            verify_sa_key_commit_binding(
                &binding,
                core.cloud_identity_gen,
                &core.cloud,
                signed_out_ctl,
            )
            .is_err()
        );

        // Settings state switching to bob and back to alice bumps `cloud_identity_gen`, so stale binding MUST abort!
        core.apply_account_outcome(AccountPortalOutcome::State {
            local: core.local.clone(),
            cloud: mk_cloud("bob", "u-bbbb"),
            notice: None,
        });
        core.apply_account_outcome(AccountPortalOutcome::State {
            local: core.local.clone(),
            cloud: mk_cloud("alice", "u-aaaa"),
            notice: None,
        });
        assert!(core.cloud_identity_gen > binding.cloud_identity_gen);
        assert!(
            verify_sa_key_commit_binding(
                &binding,
                core.cloud_identity_gen,
                &core.cloud,
                Ok(CloudCtlIdentity {
                    uid: 1001,
                    username: "alice".into(),
                }),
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
            source: BlsEntrySource::Local,
            qualified_id: "local:os-local.conf".into(),
            title: "Local OS".into(),
            version: "2.0.0".into(),
            linux: "/boot/vmlinuz-os-wasm".into(),
            initrd: vec!["/boot/initramfs-os.img".into()],
            cmdline: "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=u1 rw".into(),
            oneshot_used: false,
            fallback_used: false,
            release_seq: None,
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
        assert_eq!(summary.entries[0].source, BlsEntrySource::Local);
        assert!(summary.entries[0].qualified_id.starts_with("local:"));
        assert_eq!(summary.active_entry.as_ref().unwrap().entry_id, "os-local.conf");
        assert_eq!(
            summary.active_entry.as_ref().unwrap().qualified_id,
            "local:os-local.conf"
        );
        assert_eq!(SettingsSection::parse("catalog"), SettingsSection::Catalog);
        assert_eq!(SettingsSection::Catalog.as_str(), "catalog");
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

    #[test]
    fn parse_mounted_sysroots_extracts_only_sysroot_mountpoints_with_mode() {
        let proc_mounts = "\
cowfs / cowfs ro,nosuid,nodev 0 0
tmpfs /mnt tmpfs rw,nosuid,nodev 0 0
remote:volume:sr_personal-0_default_1 /mnt/sysroots/personal-0/default/1 cowfs rw,nosuid,nodev 0 0
cloud:sr:acme:default:shared /mnt/sysroots/acme/default/shared cloud ro,nosuid,nodev 0 0
tmpfs /mnt/local/scratch tmpfs rw 0 0
";
        let parsed = parse_mounted_sysroots(proc_mounts);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed.get("/mnt/sysroots/personal-0/default/1").map(String::as_str),
            Some("rw")
        );
        assert_eq!(
            parsed.get("/mnt/sysroots/acme/default/shared").map(String::as_str),
            Some("ro")
        );

        let umount_msg: SettingsUiMsg = serde_json::from_str(
            r#"{"t":"unmount_sysroot","org_slug":"personal-0","namespace_slug":"default","slug":"1"}"#,
        )
        .expect("parse unmount_sysroot msg");
        assert_eq!(
            umount_msg,
            SettingsUiMsg::UnmountSysroot {
                org_slug: "personal-0".into(),
                namespace_slug: "default".into(),
                slug: "1".into(),
            }
        );
    }
}
