#![forbid(unsafe_code)]
//! `updatectl` / `systemd-sysupdate` — Quarry-style atomic A/B pull updater with dual PQC
//! (`ML-DSA-87 + SLH-DSA-SHA2-256s`) verification, out-of-`/var` `min_release_seq` anti-rollback,
//! explicit offline metadata cache freshness TTL (freeze-attack guard), A/B `vpick` staging,
//! `+3` boot-attempt registration, `vacuum` with blessed fallback retention, and optional
//! `--soft-reboot` / `--reboot` handoff (Phase 5 #136).

use crate::bless_boot::{BootCtlBackend, JsonMode, OsBootCtlBackend, format_boot_ctl_err};
use crate::service::{self, ServiceCommand};
use crate::sysext::{ExtCtlBackend, OsExtCtlBackend};
use crate::systemd_creds::write_file_atomic_mode;
use abi::boot::{
    BlsEntry, BlsEntrySource, compare_vpick_version, default_uki_descriptor, format_bls_entry,
    format_loader_conf, parse_bls_entry_with_source, parse_loader_conf, sort_bls_entries,
    valid_bls_entry_id, valid_ext_selector_slug, valid_vpick_version,
};
use abi::boot_ctl::{
    BootAttemptStatus, BootRegisterTriesReq, BootSoftRebootCheckReq, BootSoftRebootPrepareReq,
    BootStatusResp, BootSyncSecurityStateReq, DEFAULT_BOOT_TRIES, SecurityStateRecord,
};
use abi::ext_ctl::{ExtRefreshReq, ExtensionClass, parse_vpick_filename};
use abi::sysroot::{CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp};
use abi::{Call, Errno};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use cowfs::archive_pack::SliceArchiveReader;
use cowfs::fsck::verify_archive_file;
use cowfs::oci_client::{
    CatalogDdiManifestV4, CatalogScope, DdiKind, DualSignatureV4, SignedColdRootDelegationV4,
    Trust, verify_catalog_ddi_v4, verify_official_catalog_ddi_v4,
};
use pqc_auth::publisher_key::{publisher_dsa_kid_hex, publisher_slh_kid_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_CACHE_DIR: &str = "/var/cache/sysupdate";
pub const DEFAULT_EXTENSIONS_DIR: &str = "/var/lib/extensions";
pub const DEFAULT_CONFEXTS_DIR: &str = "/var/lib/confexts";
pub const DEFAULT_MACHINES_DIR: &str = "/var/lib/machines";
pub const DEFAULT_ESP_DIR: &str = "/boot";
pub const DEFAULT_PUBLISHER_PINS_PATH: &str = "/etc/os-trust/publisher-pins.json";
pub const DEFAULT_OFFLINE_METADATA_TTL_SECS: u64 = 86_400;
pub const MAX_ALLOWED_CLOCK_SKEW_SECS: u64 = 300;
const DEFAULT_VACUUM_KEEP: usize = 2;

/// Flags that weaken signature, anti-rollback, or offline metadata TTL verification.
/// Unconditionally refused with exit code 2.
const FORBIDDEN_BYPASS_FLAGS: &[&str] = &[
    "--no-verify",
    "--skip-verify",
    "--allow-unsigned",
    "--unsigned",
    "--ignore-ttl",
    "--skip-ttl",
    "--allow-expired",
    "--allow-downgrade",
    "--force-downgrade",
    "--ignore-release-seq",
    "--insecure",
    "--unsafe",
    "--no-check",
    "--bypass-verify",
    "--bypass-signature",
    "--force",
];

pub fn usage(prog: &str) -> String {
    format!(
        "\
Usage: {prog} [COMMAND] [OPTIONS]

Quarry-style atomic A/B pull updater with dual PQC signatures (ML-DSA-87 + SLH-DSA-SHA2-256s),
out-of-/var min_release_seq anti-rollback, and offline metadata cache freshness TTL enforcement.

Commands:
  list | components      list available and installed A/B updates + metadata freshness (default)
  check | check-new      check for updates; fails closed on expired/stale offline metadata
  update                 verify, stage into A/B vpick slots (+3 tries on UKI/BLS), and optionally reboot
  vacuum                 prune old/bad A/B slots while ALWAYS retaining active + >=1 blessed fallback >= min_release_seq
  status                 show host boot attempt, security floor, and cached feed freshness

Options:
  --source SPEC          official | org:<slug> | dir:<PATH>
  --transfer-dir DIR     local/airgapped transfer directory containing feed.json + signed v4 DDIs
  --cache-file PATH      override cached feed file (default /var/cache/sysupdate/<feed>.feed.json)
  --offline              read cached metadata without contacting /dev/cloud-ctl
  --metadata-ttl-secs N  maximum offline metadata age in seconds (also OFFLINE_METADATA_TTL_SECS)
  --trust FILE           pinned os.trust JSON for official_public verification
  --pin FILE             pinned publisher-pins JSON for org/private verification
  --class CLASS          filter by sysext|confext|rootfs|boot
  --version VER          select explicit version to install
  --keep N               minimum non-active versions to retain during vacuum (default 2)
  --refresh              trigger /dev/ext-ctl EXT_IOC_REFRESH after staging sysext/confext
  --soft-reboot          verify kernel/initrd equality, prepare /run/nextroot, and soft-reboot
  --reboot               trigger ordered PID 1 reboot into newly stamped +3 BLS entry
  --now UNIX_SECS        override current wall clock timestamp for deterministic verification
  --esp-path DIR         override /boot ESP directory
  --extensions-dir DIR   override /var/lib/extensions
  --confexts-dir DIR     override /var/lib/confexts
  --machines-dir DIR     override /var/lib/machines
  --cache-dir DIR        override /var/cache/sysupdate
  --dry-run              verify and report plan without writing slots or /boot
  --json[=pretty|short]  emit structured JSON output
  -h, --help             display this help and exit"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateCommand {
    List,
    Check,
    Update,
    Vacuum,
    Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedSource {
    Official,
    Org(String),
    Dir(PathBuf),
}

impl FeedSource {
    fn feed_id(&self) -> String {
        match self {
            Self::Official => "official".to_owned(),
            Self::Org(slug) => format!("org-{slug}"),
            Self::Dir(p) => {
                let tag = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("local")
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
                    .collect::<String>();
                format!("dir-{tag}")
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct UpdateOptions {
    pub prog: String,
    pub command: UpdateCommand,
    pub source: FeedSource,
    pub cache_file: Option<PathBuf>,
    pub cache_dir: PathBuf,
    pub offline: bool,
    pub metadata_ttl_secs: Option<u64>,
    pub trust_path: Option<PathBuf>,
    pub pin_path: Option<PathBuf>,
    pub class_filter: Option<DdiKind>,
    pub version_filter: Option<String>,
    pub keep: usize,
    pub refresh: bool,
    pub soft_reboot: bool,
    pub reboot: bool,
    pub now_override: Option<u64>,
    pub esp_dir: PathBuf,
    pub extensions_dir: PathBuf,
    pub confexts_dir: PathBuf,
    pub machines_dir: PathBuf,
    pub dry_run: bool,
    pub json: JsonMode,
}

pub enum UpdateAction {
    Help(String),
    Run(Box<UpdateOptions>),
}

/// Additive `"feed"` envelope returned by `GET /api/cloud/catalog` / `GET /api/cloud/orgs/:org/catalog`
/// and airgapped `feed.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FeedMetadataEnvelope {
    #[serde(default = "default_feed_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub generated_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub metadata_ttl_secs: Option<u64>,
    #[serde(default)]
    pub min_release_seq: Option<u64>,
    #[serde(default)]
    pub trust_epoch: Option<u64>,
    #[serde(default)]
    pub trust_sha384: Option<String>,
}

fn default_feed_schema_version() -> u32 {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FeedDocument {
    #[serde(default)]
    pub items: Vec<FeedItem>,
    #[serde(default)]
    pub feed: Option<FeedMetadataEnvelope>,
    #[serde(default)]
    pub cached_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FeedItem {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub release_seq: Option<u64>,
    #[serde(default)]
    pub root_digest_sha384: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<Value>,
    #[serde(default)]
    pub manifest_json: Option<Value>,
    #[serde(default)]
    pub signature_json: Option<Value>,
    #[serde(default)]
    pub delegation_json: Option<Value>,
    #[serde(default)]
    pub archive_b64: Option<String>,
    #[serde(default)]
    pub raw_file: Option<String>,
    #[serde(default)]
    pub manifest_file: Option<String>,
    #[serde(default)]
    pub sig_file: Option<String>,
    #[serde(default)]
    pub delegation_file: Option<String>,
    #[serde(default)]
    pub kernel_json: Option<Value>,
    #[serde(default)]
    pub kernel_file: Option<String>,
    #[serde(default)]
    pub initramfs_sha384: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct PublisherPinEntry {
    publisher_key_id: String,
    #[serde(default)]
    scope_org_id: Option<String>,
    #[serde(default)]
    subject_org_id: Option<String>,
    ml_dsa_87_pk_b64: String,
    #[serde(default)]
    dsa_kid_hex: Option<String>,
    slh_dsa_sha2_256s_pk_b64: String,
    #[serde(default)]
    slh_kid_hex: Option<String>,
    #[serde(default)]
    revoked_at: Option<Value>,
}

#[derive(Deserialize)]
struct PublisherPinsEnvelope {
    pins: Vec<PublisherPinEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MetadataFreshness {
    pub metadata_stale: bool,
    pub now_unix_s: u64,
    pub generated_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub effective_ttl_secs: u64,
    pub age_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub trait SysupdateBackend: BootCtlBackend {
    fn cloud_get(&mut self, path: &str) -> Result<CloudApiIoctlResp, String>;
    fn refresh_extensions(&mut self, class: ExtensionClass) -> Result<(), String>;
    fn trigger_reboot(&mut self) -> Result<(), String>;
    fn trigger_soft_reboot(&mut self) -> Result<(), String>;
}

struct OsSysupdateBackend {
    boot: OsBootCtlBackend<'static>,
    ext: OsExtCtlBackend<'static>,
}

impl OsSysupdateBackend {
    fn new() -> Self {
        Self {
            boot: OsBootCtlBackend::new(),
            ext: OsExtCtlBackend::new(),
        }
    }

    fn batch_one(call: Call) -> Result<Value, abi::Error> {
        let reply = os_posix::batch(&[call])
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        reply
            .results
            .into_iter()
            .next()
            .ok_or_else(|| abi::Error::from(Errno::EIO))?
            .into_result()
    }
}

impl BootCtlBackend for OsSysupdateBackend {
    fn status(&mut self) -> io::Result<BootStatusResp> {
        self.boot.status()
    }
    fn bless(&mut self, req: &abi::boot_ctl::BootBlessReq) -> io::Result<abi::boot_ctl::BootBlessResp> {
        self.boot.bless(req)
    }
    fn register_tries(
        &mut self,
        req: &BootRegisterTriesReq,
    ) -> io::Result<abi::boot_ctl::BootEntryAttemptRecord> {
        self.boot.register_tries(req)
    }
    fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
        self.boot.get_security_state()
    }
    fn sync_security_state(
        &mut self,
        req: &BootSyncSecurityStateReq,
    ) -> io::Result<SecurityStateRecord> {
        self.boot.sync_security_state(req)
    }
    fn factory_reset(
        &mut self,
        req: &abi::boot_ctl::BootFactoryResetReq,
    ) -> io::Result<abi::boot_ctl::BootFactoryResetResp> {
        self.boot.factory_reset(req)
    }
    fn soft_reboot_check(
        &mut self,
        req: &BootSoftRebootCheckReq,
    ) -> io::Result<abi::boot_ctl::BootSoftRebootCheckResp> {
        self.boot.soft_reboot_check(req)
    }
    fn soft_reboot_prepare(
        &mut self,
        req: &BootSoftRebootPrepareReq,
    ) -> io::Result<abi::boot_ctl::BootSoftRebootPrepareResp> {
        self.boot.soft_reboot_prepare(req)
    }
}

impl SysupdateBackend for OsSysupdateBackend {
    fn cloud_get(&mut self, path: &str) -> Result<CloudApiIoctlResp, String> {
        let opened = Self::batch_one(Call::Open {
            path: CLOUD_CTL_DEVICE.into(),
            flags: abi::O_RDWR,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        })
        .map_err(|e| format!("cannot open {CLOUD_CTL_DEVICE}: {e}"))?;
        let fd = opened["fd"]
            .as_u64()
            .ok_or_else(|| "cloud-ctl returned invalid fd".to_owned())? as u32;
        let req = CloudApiIoctlReq {
            method: "GET".to_owned(),
            path: path.to_owned(),
            body: None,
        };
        let res = Self::batch_one(Call::Ioctl {
            fd: fd.into(),
            request: CLOUD_CTL_IOCTL,
            arg: serde_json::to_value(req).map_err(|e| e.to_string())?,
        });
        let _ = Self::batch_one(Call::Close { fd: fd.into() });
        let raw = res.map_err(|e| format!("cloud-ctl GET {path}: {e}"))?;
        serde_json::from_value(raw).map_err(|e| format!("invalid cloud-ctl reply: {e}"))
    }

    fn refresh_extensions(&mut self, class: ExtensionClass) -> Result<(), String> {
        let req = ExtRefreshReq {
            class,
            selector: None,
        };
        self.ext
            .refresh(&req)
            .map(|_| ())
            .map_err(|e| format!("EXT_IOC_REFRESH ({class}): {e}"))
    }

    fn trigger_reboot(&mut self) -> Result<(), String> {
        let code = service::run(&["reboot".to_owned()]);
        if code == 0 {
            Ok(())
        } else {
            Err(format!("PID 1 reboot exited with status {code}"))
        }
    }

    fn trigger_soft_reboot(&mut self) -> Result<(), String> {
        let mut frame = serde_json::to_vec(&ServiceCommand::SoftReboot { target: None }.to_request_json())
            .map_err(|e| e.to_string())?;
        frame.push(b'\n');
        use os_posix::socket::{MSG_NOSIGNAL, SHUT_WR, UnixStream};
        let stream = UnixStream::connect(service::SYSTEM_CONTROL_SOCKET).map_err(|errno| {
            format!(
                "cannot connect to {}: {}",
                service::SYSTEM_CONTROL_SOCKET,
                errno.text()
            )
        })?;
        let mut written = 0usize;
        while written < frame.len() {
            match stream.send(&frame[written..], MSG_NOSIGNAL) {
                Ok(0) => return Err("control socket closed during send".into()),
                Ok(n) => written += n,
                Err(Errno::EINTR) => continue,
                Err(e) => return Err(format!("control socket send failed: {}", e.text())),
            }
        }
        let _ = stream.shutdown(SHUT_WR);
        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.recv(&mut buf, 0) {
                Ok(0) => break,
                Ok(n) => {
                    resp.extend_from_slice(&buf[..n]);
                    if resp.ends_with(b"\n") || resp.len() > 65_536 {
                        break;
                    }
                }
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(e) => return Err(format!("control socket recv failed: {}", e.text())),
            }
        }
        let trimmed = resp.strip_suffix(b"\n").unwrap_or(&resp);
        let parsed: service::Reply =
            serde_json::from_slice(trimmed).map_err(|e| format!("invalid PID 1 reply: {e}"))?;
        match parsed {
            service::Reply::Error { errno, message } => {
                Err(format!("PID 1 rejected soft-reboot: {message} ({})", errno.text()))
            }
            _ => Ok(()),
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_forbidden_bypass_flag(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    FORBIDDEN_BYPASS_FLAGS.contains(&key)
}

fn parse_ddi_kind(raw: &str) -> Result<DdiKind, String> {
    match raw.to_ascii_lowercase().as_str() {
        "sysext" => Ok(DdiKind::Sysext),
        "confext" => Ok(DdiKind::Confext),
        "rootfs" => Ok(DdiKind::Rootfs),
        "boot" | "uki" => Ok(DdiKind::Boot),
        other => Err(format!(
            "unsupported --class '{other}' (expected sysext|confext|rootfs|boot)"
        )),
    }
}

fn take_val(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_owned());
    }
    let Some(next) = args.get(*idx + 1) else {
        return Err(format!("option '{flag}' requires a value"));
    };
    *idx += 1;
    Ok(next.clone())
}

pub fn parse_args(prog: &str, args: &[String]) -> Result<UpdateAction, (String, i32)> {
    let mut command: Option<UpdateCommand> = None;
    let mut source = FeedSource::Official;
    let mut cache_file: Option<PathBuf> = None;
    let mut cache_dir = PathBuf::from(DEFAULT_CACHE_DIR);
    let mut offline = false;
    let mut metadata_ttl_secs: Option<u64> = None;
    let mut trust_path: Option<PathBuf> = None;
    let mut pin_path: Option<PathBuf> = None;
    let mut class_filter: Option<DdiKind> = None;
    let mut version_filter: Option<String> = None;
    let mut keep = DEFAULT_VACUUM_KEEP;
    let mut refresh = false;
    let mut soft_reboot = false;
    let mut reboot = false;
    let mut now_override: Option<u64> = None;
    let mut esp_dir = PathBuf::from(DEFAULT_ESP_DIR);
    let mut extensions_dir = PathBuf::from(DEFAULT_EXTENSIONS_DIR);
    let mut confexts_dir = PathBuf::from(DEFAULT_CONFEXTS_DIR);
    let mut machines_dir = PathBuf::from(DEFAULT_MACHINES_DIR);
    let mut dry_run = false;
    let mut json = JsonMode::Off;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help" | "help") {
            return Ok(UpdateAction::Help(usage(prog)));
        }
        if is_forbidden_bypass_flag(arg) {
            return Err((
                format!(
                    "{prog}: option '{arg}' is forbidden (dual PQC verification, anti-rollback min_release_seq, and offline metadata freshness TTL cannot be bypassed)"
                ),
                2,
            ));
        }
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        match flag {
            "--source" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                if v == "official" {
                    source = FeedSource::Official;
                } else if let Some(org) = v.strip_prefix("org:") {
                    if org.is_empty() || org.contains(['/', '\\', '\0']) {
                        return Err((format!("{prog}: invalid org slug '{org}'"), 2));
                    }
                    source = FeedSource::Org(org.to_owned());
                } else if let Some(dir) = v.strip_prefix("dir:") {
                    if dir.is_empty() {
                        return Err((format!("{prog}: empty dir: source"), 2));
                    }
                    source = FeedSource::Dir(PathBuf::from(dir));
                } else {
                    return Err((
                        format!(
                            "{prog}: invalid --source '{v}' (expected official|org:<slug>|dir:<PATH>)"
                        ),
                        2,
                    ));
                }
            }
            "--transfer-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                source = FeedSource::Dir(PathBuf::from(v));
            }
            "--cache-file" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                cache_file = Some(PathBuf::from(v));
            }
            "--cache-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                cache_dir = PathBuf::from(v);
            }
            "--offline" => offline = true,
            "--metadata-ttl-secs" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                let secs: u64 = v.parse().map_err(|_| {
                    (
                        format!("{prog}: invalid --metadata-ttl-secs '{v}' (expected integer >= 1)"),
                        2,
                    )
                })?;
                if secs == 0 {
                    return Err((format!("{prog}: --metadata-ttl-secs must be >= 1"), 2));
                }
                metadata_ttl_secs = Some(secs);
            }
            "--trust" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                trust_path = Some(PathBuf::from(v));
            }
            "--pin" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                pin_path = Some(PathBuf::from(v));
            }
            "--class" | "--kind" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                class_filter = Some(parse_ddi_kind(&v).map_err(|e| (format!("{prog}: {e}"), 2))?);
            }
            "--version" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                if !valid_vpick_version(&v) {
                    return Err((format!("{prog}: invalid --version '{v}'"), 2));
                }
                version_filter = Some(v);
            }
            "--keep" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                keep = v
                    .parse::<usize>()
                    .map_err(|_| (format!("{prog}: invalid --keep '{v}'"), 2))?;
            }
            "--refresh" => refresh = true,
            "--soft-reboot" => soft_reboot = true,
            "--reboot" => reboot = true,
            "--now" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                now_override = Some(
                    v.parse::<u64>()
                        .map_err(|_| (format!("{prog}: invalid --now '{v}'"), 2))?,
                );
            }
            "--esp-path" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                esp_dir = PathBuf::from(v);
            }
            "--extensions-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                extensions_dir = PathBuf::from(v);
            }
            "--confexts-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                confexts_dir = PathBuf::from(v);
            }
            "--machines-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                machines_dir = PathBuf::from(v);
            }
            "--dry-run" => dry_run = true,
            "--json" => {
                json = match inline.unwrap_or("pretty") {
                    "pretty" => JsonMode::Pretty,
                    "short" => JsonMode::Short,
                    "off" => JsonMode::Off,
                    other => {
                        return Err((
                            format!("{prog}: invalid --json mode '{other}' (expected pretty|short|off)"),
                            2,
                        ));
                    }
                };
            }
            other if other.starts_with('-') => {
                return Err((format!("{prog}: unsupported option '{other}'"), 2));
            }
            word => {
                if command.is_some() {
                    return Err((format!("{prog}: unexpected extra argument '{word}'"), 2));
                }
                command = Some(match word {
                    "list" | "components" | "features" => UpdateCommand::List,
                    "check" | "check-new" | "pending" => UpdateCommand::Check,
                    "update" => UpdateCommand::Update,
                    "vacuum" => UpdateCommand::Vacuum,
                    "status" => UpdateCommand::Status,
                    _ => {
                        return Err((
                            format!(
                                "{prog}: unknown subcommand '{word}' (expected list|check|update|vacuum|status)"
                            ),
                            2,
                        ));
                    }
                });
            }
        }
        i += 1;
    }

    if soft_reboot && reboot {
        return Err((
            format!("{prog}: choose either --soft-reboot or --reboot, not both"),
            2,
        ));
    }

    Ok(UpdateAction::Run(Box::new(UpdateOptions {
        prog: prog.to_owned(),
        command: command.unwrap_or(UpdateCommand::List),
        source,
        cache_file,
        cache_dir,
        offline,
        metadata_ttl_secs,
        trust_path,
        pin_path,
        class_filter,
        version_filter,
        keep,
        refresh,
        soft_reboot,
        reboot,
        now_override,
        esp_dir,
        extensions_dir,
        confexts_dir,
        machines_dir,
        dry_run,
        json,
    })))
}

/// Evaluate offline metadata cache freshness TTL (fail-closed freeze-attack guard).
pub fn evaluate_metadata_freshness(
    doc: &FeedDocument,
    cli_ttl_secs: Option<u64>,
    env_ttl_raw: Option<&str>,
    now_unix_s: u64,
) -> Result<MetadataFreshness, (String, i32)> {
    let env_ttl = match env_ttl_raw {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed = raw.trim().parse::<u64>().map_err(|_| {
                (
                    format!(
                        "invalid OFFLINE_METADATA_TTL_SECS='{raw}' (expected positive integer)"
                    ),
                    2,
                )
            })?;
            if parsed == 0 {
                return Err((
                    "OFFLINE_METADATA_TTL_SECS must be >= 1".to_owned(),
                    2,
                ));
            }
            Some(parsed)
        }
        _ => None,
    };

    let Some(ref env) = doc.feed else {
        return Err((
            "feed document missing required 'feed' metadata envelope (generated_at/metadata_ttl_secs)"
                .to_owned(),
            1,
        ));
    };
    if env.generated_at == 0 {
        return Err((
            "feed metadata missing valid non-zero generated_at timestamp".to_owned(),
            1,
        ));
    }
    if env.metadata_ttl_secs == Some(0) {
        return Err((
            "feed metadata specifies invalid metadata_ttl_secs=0".to_owned(),
            1,
        ));
    }

    let mut effective_ttl = env
        .metadata_ttl_secs
        .unwrap_or(DEFAULT_OFFLINE_METADATA_TTL_SECS);
    if let Some(et) = env_ttl {
        effective_ttl = effective_ttl.min(et);
    }
    if let Some(ct) = cli_ttl_secs {
        effective_ttl = effective_ttl.min(ct);
    }

    let effective_ts = match doc.cached_at {
        Some(c) if c > 0 => env.generated_at.min(c),
        _ => env.generated_at,
    };

    if effective_ts > now_unix_s.saturating_add(MAX_ALLOWED_CLOCK_SKEW_SECS) {
        return Err((
            format!(
                "feed metadata timestamp {effective_ts} is in the future beyond {MAX_ALLOWED_CLOCK_SKEW_SECS}s skew (now={now_unix_s})"
            ),
            1,
        ));
    }

    let age_secs = now_unix_s.saturating_sub(effective_ts);
    let expired_by_expires_at = env.expires_at.is_some_and(|exp| now_unix_s > exp);
    let expired_by_ttl = age_secs > effective_ttl;
    let stale = expired_by_expires_at || expired_by_ttl;
    let reason = if expired_by_expires_at {
        Some(format!(
            "offline update metadata expired (expires_at={}, now={now_unix_s}; potential freeze attack)",
            env.expires_at.unwrap_or(0)
        ))
    } else if expired_by_ttl {
        Some(format!(
            "offline update metadata is stale (age={age_secs}s exceeds effective TTL={effective_ttl}s; potential freeze attack)"
        ))
    } else {
        None
    };

    Ok(MetadataFreshness {
        metadata_stale: stale,
        now_unix_s,
        generated_at: env.generated_at,
        cached_at: doc.cached_at,
        expires_at: env.expires_at,
        effective_ttl_secs: effective_ttl,
        age_secs,
        reason,
    })
}

fn load_feed_document(
    opts: &UpdateOptions,
    now_unix_s: u64,
    backend: &mut impl SysupdateBackend,
) -> Result<(FeedDocument, Option<PathBuf>), String> {
    let cache_path = opts
        .cache_file
        .clone()
        .unwrap_or_else(|| opts.cache_dir.join(format!("{}.feed.json", opts.source.feed_id())));

    match &opts.source {
        FeedSource::Dir(dir) => {
            let feed_path = if let Some(ref cf) = opts.cache_file {
                cf.clone()
            } else {
                dir.join("feed.json")
            };
            let bytes = fs::read(&feed_path)
                .map_err(|e| format!("read {}: {e}", feed_path.display()))?;
            let doc: FeedDocument = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse {}: {e}", feed_path.display()))?;
            Ok((doc, Some(dir.clone())))
        }
        FeedSource::Official | FeedSource::Org(_) => {
            if opts.offline {
                let bytes = fs::read(&cache_path).map_err(|e| {
                    format!("offline cache '{}' unavailable: {e}", cache_path.display())
                })?;
                let doc: FeedDocument = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("parse cache {}: {e}", cache_path.display()))?;
                return Ok((doc, None));
            }
            let api_path = match &opts.source {
                FeedSource::Official => "/api/cloud/catalog?scope=official_public".to_owned(),
                FeedSource::Org(org) => format!("/api/cloud/orgs/{org}/catalog"),
                FeedSource::Dir(_) => unreachable!(),
            };
            let reply = backend.cloud_get(&api_path)?;
            if reply.status < 200 || reply.status >= 300 {
                return Err(format!(
                    "catalog poll GET {api_path} failed with HTTP {}",
                    reply.status
                ));
            }
            let mut doc: FeedDocument = serde_json::from_value(reply.body)
                .map_err(|e| format!("invalid catalog response from {api_path}: {e}"))?;
            doc.cached_at = Some(now_unix_s);
            if !opts.dry_run
                && let Ok(serialized) = serde_json::to_vec_pretty(&doc)
            {
                let _ = write_file_atomic_mode(&cache_path, &serialized, 0o644);
            }
            Ok((doc, None))
        }
    }
}

fn load_publisher_pins(
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> Result<Vec<PublisherPinEntry>, String> {
    if let Some(ref pp) = opts.pin_path {
        let bytes = fs::read(pp).map_err(|e| format!("read --pin {}: {e}", pp.display()))?;
        return parse_pins_json(&bytes);
    }
    let default_path = Path::new(DEFAULT_PUBLISHER_PINS_PATH);
    if default_path.is_file() {
        let bytes = fs::read(default_path)
            .map_err(|e| format!("read {}: {e}", default_path.display()))?;
        return parse_pins_json(&bytes);
    }
    if !opts.offline && !matches!(opts.source, FeedSource::Dir(_)) {
        let reply = backend.cloud_get("/api/cloud/trust/publisher-pins")?;
        if (200..300).contains(&reply.status) {
            let bytes = serde_json::to_vec(&reply.body).map_err(|e| e.to_string())?;
            return parse_pins_json(&bytes);
        }
    }
    Err("no independent publisher pins found (pass --pin FILE or populate /etc/os-trust/publisher-pins.json)".to_owned())
}

fn parse_pins_json(bytes: &[u8]) -> Result<Vec<PublisherPinEntry>, String> {
    if let Ok(env) = serde_json::from_slice::<PublisherPinsEnvelope>(bytes) {
        return Ok(env.pins);
    }
    if let Ok(arr) = serde_json::from_slice::<Vec<PublisherPinEntry>>(bytes) {
        return Ok(arr);
    }
    if let Ok(single) = serde_json::from_slice::<PublisherPinEntry>(bytes) {
        return Ok(vec![single]);
    }
    Err("failed to parse publisher pins JSON".to_owned())
}

fn pin_is_revoked(pin: &PublisherPinEntry) -> bool {
    matches!(pin.revoked_at, Some(ref v) if !v.is_null())
}

fn load_pinned_trust(opts: &UpdateOptions, transfer_dir: Option<&Path>) -> Result<Trust, String> {
    if let Some(ref tp) = opts.trust_path {
        let bytes = fs::read(tp).map_err(|e| format!("read --trust {}: {e}", tp.display()))?;
        return Trust::parse(&bytes).map_err(|e| format!("parse trust {}: {e}", tp.display()));
    }
    for cand in [
        PathBuf::from("/etc/os-trust/os.trust.json"),
        PathBuf::from("/etc/os-trust/trust.json"),
    ] {
        if cand.is_file() {
            let bytes = fs::read(&cand).map_err(|e| format!("read {}: {e}", cand.display()))?;
            return Trust::parse(&bytes).map_err(|e| format!("parse {}: {e}", cand.display()));
        }
    }
    if let Some(dir) = transfer_dir {
        let cand = dir.join("trust.json");
        if cand.is_file() {
            let bytes = fs::read(&cand).map_err(|e| format!("read {}: {e}", cand.display()))?;
            return Trust::parse(&bytes).map_err(|e| format!("parse {}: {e}", cand.display()));
        }
    }
    Err("official_public verification requires --trust <os.trust.json> (or /etc/os-trust/os.trust.json)".to_owned())
}

fn resolve_item_companion_bytes(
    inline_val: Option<&Value>,
    file_override: Option<&str>,
    default_filename: &str,
    transfer_dir: Option<&Path>,
) -> Result<Vec<u8>, String> {
    if let Some(val) = inline_val {
        return serde_json::to_vec(val).map_err(|e| format!("serialize {default_filename}: {e}"));
    }
    if let Some(dir) = transfer_dir {
        let rel = file_override.unwrap_or(default_filename);
        if rel.contains("..") || Path::new(rel).is_absolute() {
            return Err(format!("unsafe companion path '{rel}'"));
        }
        let path = dir.join(rel);
        return fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()));
    }
    Err(format!(
        "missing companion metadata '{default_filename}' for catalog item"
    ))
}

fn resolve_item_raw_bytes(
    item: &FeedItem,
    default_filename: &str,
    transfer_dir: Option<&Path>,
) -> Result<Vec<u8>, String> {
    if let Some(ref b64) = item.archive_b64 {
        return BASE64_STD
            .decode(b64.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64.as_bytes()))
            .map_err(|e| format!("decode archive_b64 for {default_filename}: {e}"));
    }
    if let Some(dir) = transfer_dir {
        let rel = item.raw_file.as_deref().unwrap_or(default_filename);
        if rel.contains("..") || Path::new(rel).is_absolute() {
            return Err(format!("unsafe raw archive path '{rel}'"));
        }
        let path = dir.join(rel);
        return fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()));
    }
    Err(format!(
        "no archive payload available for '{default_filename}' (supply --transfer-dir or inline archive_b64)"
    ))
}

struct VerifiedCandidate {
    manifest: CatalogDdiManifestV4,
    manifest_bytes: Vec<u8>,
    sig_bytes: Vec<u8>,
    delegation_bytes: Option<Vec<u8>>,
    raw_bytes: Vec<u8>,
    kernel_json: Option<Vec<u8>>,
    initramfs_sha384: Option<String>,
}

fn verify_candidate_item(
    item: &FeedItem,
    opts: &UpdateOptions,
    transfer_dir: Option<&Path>,
    host_sec: &SecurityStateRecord,
    feed_min_release_seq: u64,
    now_unix_s: u64,
    backend: &mut impl SysupdateBackend,
) -> Result<VerifiedCandidate, String> {
    if matches!(item.revoked_at, Some(ref v) if !v.is_null()) {
        return Err(format!(
            "candidate '{}_{}' is revoked",
            item.slug, item.version
        ));
    }
    if !valid_ext_selector_slug(&item.slug) {
        return Err(format!("invalid candidate slug '{}'", item.slug));
    }
    if !valid_vpick_version(&item.version) {
        return Err(format!("invalid candidate version '{}'", item.version));
    }
    if !matches!(
        item.scope.as_str(),
        "official_public" | "org" | "private"
    ) {
        return Err(format!(
            "disallowed catalog scope '{}' (only official_public|org|private permitted)",
            item.scope
        ));
    }

    let stem = format!("{}_{}", item.slug, item.version);
    let manifest_bytes = resolve_item_companion_bytes(
        item.manifest_json.as_ref(),
        item.manifest_file.as_deref(),
        &format!("{stem}.manifest.json"),
        transfer_dir,
    )?;
    let sig_bytes = resolve_item_companion_bytes(
        item.signature_json.as_ref(),
        item.sig_file.as_deref(),
        &format!("{stem}.sig.json"),
        transfer_dir,
    )?;

    let manifest = CatalogDdiManifestV4::parse(&manifest_bytes)
        .map_err(|e| format!("{stem}: invalid CatalogDdiManifestV4: {e}"))?;
    if manifest.slug != item.slug || manifest.version != item.version {
        return Err(format!(
            "{stem}: outer item slug/version disagrees with signed manifest ({}_{})",
            manifest.slug, manifest.version
        ));
    }
    if !item.kind.is_empty() && manifest.kind.as_str() != item.kind {
        return Err(format!(
            "{stem}: outer item kind '{}' disagrees with signed manifest '{}'",
            item.kind,
            manifest.kind.as_str()
        ));
    }
    if manifest.scope.as_str() != item.scope {
        return Err(format!(
            "{stem}: outer item scope '{}' disagrees with signed manifest '{}'",
            item.scope,
            manifest.scope.as_str()
        ));
    }
    if item.release_seq.is_some() && manifest.release_seq != item.release_seq {
        return Err(format!(
            "{stem}: outer release_seq {:?} disagrees with signed manifest {:?}",
            item.release_seq, manifest.release_seq
        ));
    }

    let sig: DualSignatureV4 = serde_json::from_slice(&sig_bytes)
        .map_err(|e| format!("{stem}: invalid DualSignatureV4: {e}"))?;

    // Check host out-of-/var key revocations before crypto.
    if host_sec.is_key_revoked(&sig.mldsa.key) || host_sec.is_key_revoked(&sig.slh.key) {
        return Err(format!(
            "{stem}: signing key is revoked in host out-of-/var SecurityStateRecord"
        ));
    }

    let effective_floor = host_sec.min_release_seq.max(feed_min_release_seq);
    let delegation_bytes: Option<Vec<u8>> = match manifest.scope {
        CatalogScope::OfficialPublic => {
            let trust = load_pinned_trust(opts, transfer_dir)?;
            let del_bytes = resolve_item_companion_bytes(
                item.delegation_json.as_ref(),
                item.delegation_file.as_deref(),
                &format!("{stem}.delegation.json"),
                transfer_dir,
            )?;
            let del: SignedColdRootDelegationV4 = serde_json::from_slice(&del_bytes)
                .map_err(|e| format!("{stem}: invalid SignedColdRootDelegationV4: {e}"))?;
            if host_sec.is_delegation_revoked(&del.delegation.delegation_id) {
                return Err(format!(
                    "{stem}: delegation '{}' is revoked in host out-of-/var SecurityStateRecord",
                    del.delegation.delegation_id
                ));
            }
            verify_official_catalog_ddi_v4(&manifest_bytes, &sig, &del, &trust, now_unix_s)
                .map_err(|e| format!("{stem}: dual PQC official verification failed: {e}"))?;
            trust
                .check_catalog_release_seq(&manifest, effective_floor)
                .map_err(|e| format!("{stem}: anti-rollback rejected: {e}"))?;
            Some(del_bytes)
        }
        CatalogScope::Org | CatalogScope::Private => {
            if effective_floor > 0 {
                match manifest.release_seq {
                    Some(seq) if seq >= effective_floor => {}
                    other => {
                        return Err(format!(
                            "{stem}: anti-rollback rejected release_seq {other:?} < effective min_release_seq {effective_floor}"
                        ));
                    }
                }
            }
            let pins = load_publisher_pins(opts, backend)?;
            let pin = pins
                .iter()
                .find(|p| p.publisher_key_id == manifest.publisher_key_id)
                .ok_or_else(|| {
                    format!(
                        "{stem}: publisher_key_id '{}' not found in independent publisher pins",
                        manifest.publisher_key_id
                    )
                })?;
            if pin_is_revoked(pin) {
                return Err(format!(
                    "{stem}: publisher pin '{}' is revoked",
                    manifest.publisher_key_id
                ));
            }
            if let Some(ref want_org) = item.org_id
                && let Some(ref scope_org) = pin.scope_org_id
                && scope_org != want_org
                && pin.subject_org_id.as_deref() != Some(want_org.as_str())
            {
                return Err(format!(
                    "{stem}: publisher pin org scope mismatch ({scope_org} != {want_org})"
                ));
            }
            let dsa_pk = URL_SAFE_NO_PAD
                .decode(pin.ml_dsa_87_pk_b64.as_bytes())
                .or_else(|_| BASE64_STD.decode(pin.ml_dsa_87_pk_b64.as_bytes()))
                .map_err(|e| format!("{stem}: invalid pin ml_dsa_87_pk_b64: {e}"))?;
            let slh_pk = URL_SAFE_NO_PAD
                .decode(pin.slh_dsa_sha2_256s_pk_b64.as_bytes())
                .or_else(|_| BASE64_STD.decode(pin.slh_dsa_sha2_256s_pk_b64.as_bytes()))
                .map_err(|e| format!("{stem}: invalid pin slh_dsa_sha2_256s_pk_b64: {e}"))?;
            let dsa_kid = publisher_dsa_kid_hex(&dsa_pk);
            let slh_kid = publisher_slh_kid_hex(&slh_pk);
            if let Some(ref pinned_dsa_kid) = pin.dsa_kid_hex
                && pinned_dsa_kid != &dsa_kid
            {
                return Err(format!("{stem}: pinned dsa_kid_hex mismatch"));
            }
            if let Some(ref pinned_slh_kid) = pin.slh_kid_hex
                && pinned_slh_kid != &slh_kid
            {
                return Err(format!("{stem}: pinned slh_kid_hex mismatch"));
            }
            if host_sec.is_key_revoked(&dsa_kid) || host_sec.is_key_revoked(&slh_kid) {
                return Err(format!("{stem}: pinned publisher key is revoked"));
            }
            verify_catalog_ddi_v4(&manifest_bytes, &sig, &dsa_pk, &slh_pk)
                .map_err(|e| format!("{stem}: dual PQC signature verification failed: {e}"))?;
            None
        }
    };

    // Verify OSCOWA2 raw archive Merkle root SHA-384 == manifest.root_digest_sha384!
    let raw_bytes = resolve_item_raw_bytes(item, &format!("{stem}.raw"), transfer_dir)?;
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.clone())));
    let fsck = futures::executor::block_on(verify_archive_file(reader, &stem))
        .map_err(|e| format!("{stem}: OSCOWA2 archive verification error ({e:?})"))?;
    if !fsck.ok {
        return Err(format!(
            "{stem}: OSCOWA2 archive integrity check failed: {}",
            fsck.errors.join("; ")
        ));
    }
    if fsck.root != manifest.root_digest_sha384 {
        return Err(format!(
            "{stem}: archive root SHA-384 '{}' disagrees with signed manifest '{}'",
            fsck.root, manifest.root_digest_sha384
        ));
    }

    let kernel_json = if let Some(ref kj) = item.kernel_json {
        Some(serde_json::to_vec_pretty(kj).map_err(|e| e.to_string())?)
    } else if let Some(dir) = transfer_dir {
        let rel = item
            .kernel_file
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{stem}.kernel.json"));
        let p = dir.join(&rel);
        if p.is_file() {
            Some(fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?)
        } else {
            None
        }
    } else {
        None
    };

    Ok(VerifiedCandidate {
        manifest,
        manifest_bytes,
        sig_bytes,
        delegation_bytes,
        raw_bytes,
        kernel_json,
        initramfs_sha384: item.initramfs_sha384.clone(),
    })
}

fn slot_base_dir(kind: DdiKind, opts: &UpdateOptions) -> Result<&Path, String> {
    match kind {
        DdiKind::Sysext => Ok(&opts.extensions_dir),
        DdiKind::Confext => Ok(&opts.confexts_dir),
        DdiKind::Rootfs | DdiKind::Boot => Ok(&opts.machines_dir),
        DdiKind::Home => Err("home DDIs are managed by homectl, not updatectl".to_owned()),
    }
}

fn stage_vpick_slot(cand: &VerifiedCandidate, opts: &UpdateOptions) -> Result<PathBuf, String> {
    let base = slot_base_dir(cand.manifest.kind, opts)?;
    let vdir = base.join(format!("{}.v", cand.manifest.slug));
    let stem = format!("{}_{}", cand.manifest.slug, cand.manifest.version);
    let raw_path = vdir.join(format!("{stem}.raw"));
    let manifest_path = vdir.join(format!("{stem}.manifest.json"));
    let sig_path = vdir.join(format!("{stem}.sig.json"));
    let del_path = vdir.join(format!("{stem}.delegation.json"));

    if !opts.dry_run {
        fs::create_dir_all(&vdir)
            .map_err(|e| format!("mkdir {}: {e}", vdir.display()))?;
        write_file_atomic_mode(&raw_path, &cand.raw_bytes, 0o644)
            .map_err(|e| format!("stage {}: {e}", raw_path.display()))?;
        write_file_atomic_mode(&manifest_path, &cand.manifest_bytes, 0o644)
            .map_err(|e| format!("stage {}: {e}", manifest_path.display()))?;
        write_file_atomic_mode(&sig_path, &cand.sig_bytes, 0o644)
            .map_err(|e| format!("stage {}: {e}", sig_path.display()))?;
        if let Some(ref del) = cand.delegation_bytes {
            write_file_atomic_mode(&del_path, del, 0o644)
                .map_err(|e| format!("stage {}: {e}", del_path.display()))?;
        }
    }
    Ok(raw_path)
}

fn stage_bls_entry_and_register_tries(
    cand: &VerifiedCandidate,
    staged_raw_path: &Path,
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> Result<String, String> {
    let entry_id = format!("{}-{}.conf", cand.manifest.slug, cand.manifest.version);
    if !valid_bls_entry_id(&entry_id) {
        return Err(format!("derived BLS entry ID '{entry_id}' is invalid"));
    }
    let qualified_id = format!("local:{entry_id}");
    let uki_rel = format!("/vmlinuz-uki-{}-{}", cand.manifest.slug, cand.manifest.version);
    let uki_abs = opts.esp_dir.join(uki_rel.trim_start_matches('/'));
    let entry_path = opts.esp_dir.join("loader/entries").join(&entry_id);
    let loader_conf_path = opts.esp_dir.join("loader/loader.conf");

    let mut cmdline = format!(
        "root=cowfs:file:{} ro init=/usr/bin/init os.release_version={}",
        staged_raw_path.display(),
        cand.manifest.version
    );
    if let Some(seq) = cand.manifest.release_seq {
        cmdline.push_str(&format!(" os.release_seq={seq}"));
    }

    let uki_bytes = match &cand.kernel_json {
        Some(bytes) => bytes.clone(),
        None => {
            let desc = default_uki_descriptor(
                &cand.manifest.version,
                &cand.manifest.root_digest_sha384,
                cand.initramfs_sha384
                    .as_deref()
                    .unwrap_or(abi::boot::EMPTY_SHA384),
                Some(&cand.manifest.root_digest_sha384),
                Some(&cmdline),
            );
            serde_json::to_vec_pretty(&desc).map_err(|e| e.to_string())?
        }
    };

    let entry = BlsEntry {
        id: entry_id.clone(),
        qualified_id: qualified_id.clone(),
        source: BlsEntrySource::Local,
        title: format!("OS {} ({})", cand.manifest.slug, cand.manifest.version),
        version: Some(cand.manifest.version.clone()),
        sort_key: Some(cand.manifest.slug.clone()),
        linux: uki_rel,
        initrd: Vec::new(),
        options: vec![cmdline],
        machine_id: None,
        architecture: cand.manifest.architecture.clone(),
    };
    let entry_text = format_bls_entry(&entry);

    if !opts.dry_run {
        write_file_atomic_mode(&uki_abs, &uki_bytes, 0o644)
            .map_err(|e| format!("write {}: {e}", uki_abs.display()))?;
        write_file_atomic_mode(&entry_path, entry_text.as_bytes(), 0o644)
            .map_err(|e| format!("write {}: {e}", entry_path.display()))?;

        let mut loader = fs::read_to_string(&loader_conf_path)
            .ok()
            .map(|s| parse_loader_conf(&s))
            .unwrap_or_default();
        loader.default = Some(entry_id);
        let loader_text = format_loader_conf(&loader);
        write_file_atomic_mode(&loader_conf_path, loader_text.as_bytes(), 0o644)
            .map_err(|e| format!("write {}: {e}", loader_conf_path.display()))?;

        let reg_req = BootRegisterTriesReq {
            qualified_id: qualified_id.clone(),
            tries_left: DEFAULT_BOOT_TRIES,
            release_seq: cand.manifest.release_seq,
        };
        backend
            .register_tries(&reg_req)
            .map_err(|e| format_boot_ctl_err(&opts.prog, &e))?;
    }

    Ok(qualified_id)
}

fn scan_installed_vpick(dir: &Path) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(slug) = name.strip_suffix(".v")
            && entry.path().is_dir()
        {
            let mut versions = Vec::new();
            if let Ok(sub) = fs::read_dir(entry.path()) {
                for item in sub.flatten() {
                    let fname = item.file_name().to_string_lossy().into_owned();
                    if let Some(stem) = fname.strip_suffix(".raw")
                        && let Some(ver) = parse_vpick_filename(stem, slug)
                    {
                        versions.push(ver);
                    }
                }
            }
            versions.sort_by(|a, b| compare_vpick_version(b, a));
            versions.dedup();
            if !versions.is_empty() {
                out.insert(slug.to_owned(), versions);
            }
        }
    }
    out
}

fn remove_vpick_triad(vdir: &Path, slug: &str, ver: &str, dry_run: bool) -> Vec<String> {
    let stem = format!("{slug}_{ver}");
    let mut removed = Vec::new();
    for suffix in ["raw", "manifest.json", "sig.json", "delegation.json"] {
        let p = vdir.join(format!("{stem}.{suffix}"));
        if p.exists() {
            if !dry_run {
                let _ = fs::remove_file(&p);
            }
            removed.push(p.display().to_string());
        }
    }
    removed
}

fn run_vacuum(
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> (Option<String>, Option<String>, i32) {
    let status = match backend.status() {
        Ok(s) => s,
        Err(e) => return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1),
    };
    let sec = match backend.get_security_state() {
        Ok(s) => s,
        Err(e) => return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1),
    };

    let active_qid = status
        .active_attempt
        .as_ref()
        .map(|a| a.qualified_id.clone());

    // Read local BLS entries under esp_dir/loader/entries.
    let entries_dir = opts.esp_dir.join("loader/entries");
    let mut bls_entries: Vec<BlsEntry> = Vec::new();
    if let Ok(rd) = fs::read_dir(&entries_dir) {
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if valid_bls_entry_id(&name)
                && let Ok(text) = fs::read_to_string(item.path())
                && let Ok(parsed) = parse_bls_entry_with_source(BlsEntrySource::Local, &name, &text)
            {
                bls_entries.push(parsed);
            }
        }
    }
    sort_bls_entries(&mut bls_entries);

    // Hard retention invariants (never violated even if --keep 0):
    // 1. Keep currently active booted BLS entry.
    // 2. Always retain >= 1 blessed (Good) fallback entry satisfying release_seq >= sec.min_release_seq!
    let mut protected_qids: BTreeSet<String> = BTreeSet::new();
    if let Some(ref aq) = active_qid {
        protected_qids.insert(aq.clone());
    }

    let mut fallback_blessed_qid: Option<String> = None;
    for entry in &bls_entries {
        let qid = format!("local:{}", entry.id);
        if Some(&qid) == active_qid.as_ref() {
            continue;
        }
        if let Some(rec) = status.entries.get(&qid)
            && rec.status == BootAttemptStatus::Good
            && sec.allows_release_seq(rec.release_seq)
        {
            fallback_blessed_qid = Some(qid.clone());
            protected_qids.insert(qid);
            break;
        }
    }
    // If active entry itself is the only blessed entry >= min_release_seq, it is already protected;
    // also protect up to `opts.keep` newest non-bad entries.
    let mut non_bad_kept = 0usize;
    for entry in &bls_entries {
        let qid = format!("local:{}", entry.id);
        let is_bad = status
            .entries
            .get(&qid)
            .is_some_and(|r| r.status == BootAttemptStatus::Bad && r.tries_left == 0);
        if is_bad {
            continue;
        }
        if protected_qids.contains(&qid) {
            continue;
        }
        if non_bad_kept < opts.keep {
            protected_qids.insert(qid);
            non_bad_kept += 1;
        }
    }

    let mut pruned_entries: Vec<String> = Vec::new();
    let mut pruned_files: Vec<String> = Vec::new();

    for entry in &bls_entries {
        let qid = format!("local:{}", entry.id);
        if protected_qids.contains(&qid) {
            continue;
        }
        let bls_path = entries_dir.join(&entry.id);
        if bls_path.exists() {
            if !opts.dry_run {
                let _ = fs::remove_file(&bls_path);
            }
            pruned_entries.push(qid);
            pruned_files.push(bls_path.display().to_string());
        }
    }

    // Prune older vpick slots in extensions / confexts / machines while protecting >= keep.max(1)
    // and any version referenced by protected BLS entries.
    let protected_versions: BTreeSet<String> = bls_entries
        .iter()
        .filter(|e| protected_qids.contains(&format!("local:{}", e.id)))
        .filter_map(|e| e.version.clone())
        .collect();

    for base_dir in [&opts.extensions_dir, &opts.confexts_dir, &opts.machines_dir] {
        let installed = scan_installed_vpick(base_dir);
        let retain_min = opts.keep.max(1);
        for (slug, versions) in installed {
            let vdir = base_dir.join(format!("{slug}.v"));
            for (idx, ver) in versions.iter().enumerate() {
                if idx < retain_min || protected_versions.contains(ver) {
                    continue;
                }
                pruned_files.extend(remove_vpick_triad(&vdir, &slug, ver, opts.dry_run));
            }
        }
    }

    let report = json!({
        "dry_run": opts.dry_run,
        "keep": opts.keep,
        "min_release_seq": sec.min_release_seq,
        "active_qualified_id": active_qid,
        "retained_blessed_fallback": fallback_blessed_qid,
        "protected_entries": protected_qids.into_iter().collect::<Vec<_>>(),
        "pruned_entries": pruned_entries,
        "pruned_files": pruned_files,
    });
    let out = match opts.json {
        JsonMode::Pretty => serde_json::to_string_pretty(&report).unwrap_or_default(),
        JsonMode::Short => serde_json::to_string(&report).unwrap_or_default(),
        JsonMode::Off => format!(
            "Vacuum {} (pruned {} boot entries, {} files; retained blessed fallback: {})",
            if opts.dry_run { "plan" } else { "complete" },
            report["pruned_entries"].as_array().map_or(0, Vec::len),
            report["pruned_files"].as_array().map_or(0, Vec::len),
            report["retained_blessed_fallback"]
                .as_str()
                .unwrap_or("<active-only>")
        ),
    };
    (Some(out), None, 0)
}

fn run_status(
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> (Option<String>, Option<String>, i32) {
    let status = match backend.status() {
        Ok(s) => s,
        Err(e) => return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1),
    };
    let sec = match backend.get_security_state() {
        Ok(s) => s,
        Err(e) => return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1),
    };
    let report = json!({
        "active_attempt": status.active_attempt,
        "soft_reboot_count": status.soft_reboot_count,
        "security_state": sec,
        "installed": {
            "sysext": scan_installed_vpick(&opts.extensions_dir),
            "confext": scan_installed_vpick(&opts.confexts_dir),
            "machines": scan_installed_vpick(&opts.machines_dir),
        }
    });
    let out = match opts.json {
        JsonMode::Pretty => serde_json::to_string_pretty(&report).unwrap_or_default(),
        JsonMode::Short => serde_json::to_string(&report).unwrap_or_default(),
        JsonMode::Off => format!(
            "Active attempt: {:?}\nMin release seq: {}\nTrust epoch: {}",
            status
                .active_attempt
                .as_ref()
                .map(|a| format!("{} ({}, {})", a.qualified_id, a.attempt_id, a.status)),
            sec.min_release_seq,
            sec.trust_epoch
        ),
    };
    (Some(out), None, 0)
}

pub fn run_with(
    prog: &str,
    args: &[String],
    backend: &mut impl SysupdateBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(prog, args) {
        Ok(UpdateAction::Help(h)) => return (Some(h), None, 0),
        Ok(UpdateAction::Run(o)) => *o,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    match opts.command {
        UpdateCommand::Vacuum => return run_vacuum(&opts, backend),
        UpdateCommand::Status => return run_status(&opts, backend),
        UpdateCommand::List | UpdateCommand::Check | UpdateCommand::Update => {}
    }

    let now_unix_s = opts.now_override.unwrap_or_else(current_unix_secs);
    let (doc, transfer_dir) = match load_feed_document(&opts, now_unix_s, backend) {
        Ok(v) => v,
        Err(e) => return (None, Some(format!("{}: {e}", opts.prog)), 1),
    };

    let env_ttl = std::env::var("OFFLINE_METADATA_TTL_SECS").ok();
    let freshness = match evaluate_metadata_freshness(
        &doc,
        opts.metadata_ttl_secs,
        env_ttl.as_deref(),
        now_unix_s,
    ) {
        Ok(f) => f,
        Err((msg, code)) => return (None, Some(format!("{}: {msg}", opts.prog)), code),
    };

    let host_sec = match backend.get_security_state() {
        Ok(s) => s,
        Err(e) => return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1),
    };
    let feed_min_seq = doc
        .feed
        .as_ref()
        .and_then(|f| f.min_release_seq)
        .unwrap_or(0);
    let effective_min_seq = host_sec.min_release_seq.max(feed_min_seq);

    // Filter feed items by optional --class and --version.
    let mut matching_items: Vec<&FeedItem> = doc
        .items
        .iter()
        .filter(|it| {
            if let Some(cf) = opts.class_filter
                && it.kind != cf.as_str()
            {
                return false;
            }
            if let Some(ref vf) = opts.version_filter
                && it.version != *vf
            {
                return false;
            }
            true
        })
        .collect();
    matching_items.sort_by(|a, b| {
        a.slug
            .cmp(&b.slug)
            .then_with(|| compare_vpick_version(&b.version, &a.version))
    });

    match opts.command {
        UpdateCommand::List => {
            let items_json: Vec<Value> = matching_items
                .iter()
                .map(|it| {
                    let allowed_seq = if effective_min_seq == 0 {
                        true
                    } else {
                        it.release_seq.is_some_and(|s| s >= effective_min_seq)
                    };
                    json!({
                        "slug": it.slug,
                        "version": it.version,
                        "kind": it.kind,
                        "scope": it.scope,
                        "release_seq": it.release_seq,
                        "allowed_by_min_release_seq": allowed_seq,
                        "revoked": matches!(it.revoked_at, Some(ref v) if !v.is_null()),
                    })
                })
                .collect();
            let report = json!({
                "metadata_stale": freshness.metadata_stale,
                "freshness": freshness,
                "min_release_seq": effective_min_seq,
                "items": items_json,
            });
            let warn = freshness.reason.as_ref().map(|r| format!("{}: WARNING: {r}", opts.prog));
            let text = match opts.json {
                JsonMode::Pretty => serde_json::to_string_pretty(&report).unwrap_or_default(),
                JsonMode::Short => serde_json::to_string(&report).unwrap_or_default(),
                JsonMode::Off => {
                    let mut lines = Vec::new();
                    if freshness.metadata_stale {
                        lines.push(format!(
                            "WARNING: metadata_stale=true ({})",
                            freshness.reason.as_deref().unwrap_or("expired")
                        ));
                    }
                    lines.push(format!(
                        "{:<24} {:<12} {:<10} {:<16} {}",
                        "SLUG", "VERSION", "KIND", "SCOPE", "RELEASE_SEQ"
                    ));
                    for it in &matching_items {
                        lines.push(format!(
                            "{:<24} {:<12} {:<10} {:<16} {}",
                            it.slug,
                            it.version,
                            it.kind,
                            it.scope,
                            it.release_seq
                                .map_or_else(|| "-".to_owned(), |n| n.to_string())
                        ));
                    }
                    lines.join("\n")
                }
            };
            (Some(text), warn, 0)
        }
        UpdateCommand::Check => {
            if freshness.metadata_stale {
                let reason = freshness
                    .reason
                    .clone()
                    .unwrap_or_else(|| "offline metadata expired".to_owned());
                let out = if opts.json != JsonMode::Off {
                    Some(
                        serde_json::to_string_pretty(&json!({
                            "metadata_stale": true,
                            "freshness": freshness,
                            "error": reason,
                        }))
                        .unwrap_or_default(),
                    )
                } else {
                    None
                };
                return (
                    out,
                    Some(format!("{}: WARNING: {reason}", opts.prog)),
                    1,
                );
            }
            let eligible: Vec<Value> = matching_items
                .iter()
                .filter(|it| {
                    !matches!(it.revoked_at, Some(ref v) if !v.is_null())
                        && (effective_min_seq == 0
                            || it.release_seq.is_some_and(|s| s >= effective_min_seq))
                })
                .map(|it| {
                    json!({
                        "slug": it.slug,
                        "version": it.version,
                        "kind": it.kind,
                        "release_seq": it.release_seq,
                    })
                })
                .collect();
            let report = json!({
                "metadata_stale": false,
                "freshness": freshness,
                "min_release_seq": effective_min_seq,
                "updates_available": !eligible.is_empty(),
                "candidates": eligible,
            });
            let out = match opts.json {
                JsonMode::Pretty => serde_json::to_string_pretty(&report).unwrap_or_default(),
                JsonMode::Short => serde_json::to_string(&report).unwrap_or_default(),
                JsonMode::Off => format!(
                    "Metadata fresh (age={}s <= TTL={}s); {} candidate update(s) >= min_release_seq {}",
                    freshness.age_secs,
                    freshness.effective_ttl_secs,
                    report["candidates"].as_array().map_or(0, Vec::len),
                    effective_min_seq
                ),
            };
            (Some(out), None, 0)
        }
        UpdateCommand::Update => {
            // HARD-REFUSE expired/stale offline metadata before touching any slot or /boot!
            if freshness.metadata_stale {
                let reason = freshness
                    .reason
                    .unwrap_or_else(|| "offline metadata expired".to_owned());
                return (
                    None,
                    Some(format!(
                        "{}: refusing update: {reason}",
                        opts.prog
                    )),
                    1,
                );
            }
            if matching_items.is_empty() {
                return (
                    None,
                    Some(format!("{}: no matching candidates in update feed", opts.prog)),
                    1,
                );
            }

            // If transfer_dir provides newer trust.json (+ optional rotations.json), advance
            // host out-of-/var SecurityStateRecord via BOOT_IOC_SYNC_SECURITY_STATE.
            if !opts.dry_run
                && let Some(dir) = transfer_dir.as_deref()
            {
                let trust_file = dir.join("trust.json");
                let rot_file = dir.join("rotations.json");
                if trust_file.is_file()
                    && let Ok(trust_json) = fs::read_to_string(&trust_file)
                {
                    let rotation_json = if rot_file.is_file() {
                        fs::read_to_string(&rot_file).ok()
                    } else {
                        None
                    };
                    let sync_req = BootSyncSecurityStateReq {
                        trust_json,
                        rotation_json,
                    };
                    if let Err(err) = backend.sync_security_state(&sync_req) {
                        return (None, Some(format_boot_ctl_err(&opts.prog, &err)), 1);
                    }
                }
            }

            // Re-read security floor in case sync_security_state advanced min_release_seq!
            let live_sec = match backend.get_security_state() {
                Ok(s) => s,
                Err(e) => return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1),
            };

            // Verify EVERY candidate cryptographically BEFORE staging anything (fail-closed!).
            let mut verified: Vec<VerifiedCandidate> = Vec::with_capacity(matching_items.len());
            for item in &matching_items {
                match verify_candidate_item(
                    item,
                    &opts,
                    transfer_dir.as_deref(),
                    &live_sec,
                    feed_min_seq,
                    now_unix_s,
                    backend,
                ) {
                    Ok(c) => verified.push(c),
                    Err(e) => return (None, Some(format!("{}: {e}", opts.prog)), 1),
                }
            }

            let mut staged_reports: Vec<Value> = Vec::new();
            let mut need_refresh_sysext = false;
            let mut need_refresh_confext = false;
            let mut last_bls_qid: Option<String> = None;

            for cand in &verified {
                let raw_path = match stage_vpick_slot(cand, &opts) {
                    Ok(p) => p,
                    Err(e) => return (None, Some(format!("{}: {e}", opts.prog)), 1),
                };
                let mut registered_qid: Option<String> = None;
                match cand.manifest.kind {
                    DdiKind::Sysext => need_refresh_sysext = true,
                    DdiKind::Confext => need_refresh_confext = true,
                    DdiKind::Rootfs | DdiKind::Boot => {
                        match stage_bls_entry_and_register_tries(cand, &raw_path, &opts, backend) {
                            Ok(qid) => {
                                last_bls_qid = Some(qid.clone());
                                registered_qid = Some(qid);
                            }
                            Err(e) => return (None, Some(format!("{}: {e}", opts.prog)), 1),
                        }
                    }
                    DdiKind::Home => {}
                }
                staged_reports.push(json!({
                    "slug": cand.manifest.slug,
                    "version": cand.manifest.version,
                    "kind": cand.manifest.kind.as_str(),
                    "release_seq": cand.manifest.release_seq,
                    "staged_path": raw_path.display().to_string(),
                    "bls_qualified_id": registered_qid,
                    "tries_registered": registered_qid.as_ref().map(|_| DEFAULT_BOOT_TRIES),
                }));
            }

            if opts.refresh && !opts.dry_run {
                if need_refresh_sysext
                    && let Err(e) = backend.refresh_extensions(ExtensionClass::Sysext)
                {
                    return (None, Some(format!("{}: {e}", opts.prog)), 1);
                }
                if need_refresh_confext
                    && let Err(e) = backend.refresh_extensions(ExtensionClass::Confext)
                {
                    return (None, Some(format!("{}: {e}", opts.prog)), 1);
                }
            }

            let mut handoff = "none";
            if opts.soft_reboot && !opts.dry_run {
                let check_req = BootSoftRebootCheckReq {
                    target_qualified_id: last_bls_qid.clone(),
                    check_existing_nextroot: last_bls_qid.is_none(),
                };
                let check = match backend.soft_reboot_check(&check_req) {
                    Ok(c) => c,
                    Err(e) => return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1),
                };
                if !check.eligible {
                    let detail = check.reason.unwrap_or_else(|| {
                        "kernel or initrd digest mismatch (EXDEV); full --reboot required".to_owned()
                    });
                    return (
                        None,
                        Some(format!(
                            "{}: staged A/B update cleanly, but --soft-reboot refused (kernel_match={}, initrd_match={}): {detail}",
                            opts.prog, check.kernel_match, check.initrd_match
                        )),
                        1,
                    );
                }
                let prep_req = BootSoftRebootPrepareReq {
                    target_qualified_id: last_bls_qid.clone(),
                    use_existing_nextroot: last_bls_qid.is_none(),
                };
                if let Err(e) = backend.soft_reboot_prepare(&prep_req) {
                    return (None, Some(format_boot_ctl_err(&opts.prog, &e)), 1);
                }
                if let Err(e) = backend.trigger_soft_reboot() {
                    return (None, Some(format!("{}: {e}", opts.prog)), 1);
                }
                handoff = "soft-reboot";
            } else if opts.reboot && !opts.dry_run {
                if let Err(e) = backend.trigger_reboot() {
                    return (None, Some(format!("{}: {e}", opts.prog)), 1);
                }
                handoff = "reboot";
            }

            let report = json!({
                "dry_run": opts.dry_run,
                "metadata_stale": false,
                "freshness": freshness,
                "staged": staged_reports,
                "handoff": handoff,
            });
            let out = match opts.json {
                JsonMode::Pretty => serde_json::to_string_pretty(&report).unwrap_or_default(),
                JsonMode::Short => serde_json::to_string(&report).unwrap_or_default(),
                JsonMode::Off => format!(
                    "Staged {} verified A/B update(s) (handoff={handoff})",
                    verified.len()
                ),
            };
            (Some(out), None, 0)
        }
        UpdateCommand::Vacuum | UpdateCommand::Status => unreachable!(),
    }
}

pub fn run(prog: &str, args: &[String]) -> i32 {
    let mut backend = OsSysupdateBackend::new();
    let (out, err, code) = run_with(prog, args, &mut backend);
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
    use abi::boot_ctl::{ActiveBootAttempt, BootEntryAttemptRecord};
    use abi::fs::Timespec;
    use cowfs::archive_pack::{
        CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
    };
    use cowfs::oci_client::{
        ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CATALOG_DDI_VERSION, Detached,
        ENCRYPTION_MODE_ENCRYPTED, SIGNING_DOMAIN_CATALOG_DDI_V4, SIGNATURE_VERSION,
        catalog_ddi_v4_transcript,
    };
    use pqc_auth::publisher_key::{PublisherKeyBundle, sign_dual_with_publisher_bundle_ctx};

    fn temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("os-sysupdate-{label}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    struct MockSysupdateBackend {
        status_resp: BootStatusResp,
        security_state: SecurityStateRecord,
        registered_tries: Vec<BootRegisterTriesReq>,
        soft_reboot_eligible: bool,
        soft_reboot_triggered: bool,
        reboot_triggered: bool,
        refreshed: Vec<ExtensionClass>,
    }

    impl Default for MockSysupdateBackend {
        fn default() -> Self {
            Self {
                status_resp: BootStatusResp::default(),
                security_state: SecurityStateRecord::new(),
                registered_tries: Vec::new(),
                soft_reboot_eligible: true,
                soft_reboot_triggered: false,
                reboot_triggered: false,
                refreshed: Vec::new(),
            }
        }
    }

    impl BootCtlBackend for MockSysupdateBackend {
        fn status(&mut self) -> io::Result<BootStatusResp> {
            Ok(self.status_resp.clone())
        }
        fn bless(
            &mut self,
            _req: &abi::boot_ctl::BootBlessReq,
        ) -> io::Result<abi::boot_ctl::BootBlessResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "unused"))
        }
        fn register_tries(
            &mut self,
            req: &BootRegisterTriesReq,
        ) -> io::Result<BootEntryAttemptRecord> {
            self.registered_tries.push(req.clone());
            Ok(BootEntryAttemptRecord {
                qualified_id: req.qualified_id.clone(),
                tries_left: req.tries_left,
                tries_done: 0,
                status: BootAttemptStatus::Unblessed,
                release_seq: req.release_seq,
                last_attempt_id: 0,
                last_blessed_attempt_id: None,
                updated_at_sec: 1_700_000_000,
            })
        }
        fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(self.security_state.clone())
        }
        fn sync_security_state(
            &mut self,
            _req: &BootSyncSecurityStateReq,
        ) -> io::Result<SecurityStateRecord> {
            Ok(self.security_state.clone())
        }
        fn factory_reset(
            &mut self,
            _req: &abi::boot_ctl::BootFactoryResetReq,
        ) -> io::Result<abi::boot_ctl::BootFactoryResetResp> {
            Err(crate::bless_boot::errno_io(Errno::ENOSYS, "unused"))
        }
        fn soft_reboot_check(
            &mut self,
            req: &BootSoftRebootCheckReq,
        ) -> io::Result<abi::boot_ctl::BootSoftRebootCheckResp> {
            Ok(abi::boot_ctl::BootSoftRebootCheckResp {
                eligible: self.soft_reboot_eligible,
                kernel_match: self.soft_reboot_eligible,
                initrd_match: true,
                target_qualified_id: req.target_qualified_id.clone(),
                reason: (!self.soft_reboot_eligible)
                    .then(|| "kernel digest mismatch (EXDEV)".to_owned()),
            })
        }
        fn soft_reboot_prepare(
            &mut self,
            req: &BootSoftRebootPrepareReq,
        ) -> io::Result<abi::boot_ctl::BootSoftRebootPrepareResp> {
            Ok(abi::boot_ctl::BootSoftRebootPrepareResp {
                prepared: true,
                nextroot_path: abi::boot_ctl::SOFT_REBOOT_NEXTROOT_PATH.to_owned(),
                target_qualified_id: req
                    .target_qualified_id
                    .clone()
                    .unwrap_or_else(|| "local:os-local.conf".to_owned()),
                attempt_id: 9,
                init_path: "/usr/bin/init".to_owned(),
            })
        }
    }

    impl SysupdateBackend for MockSysupdateBackend {
        fn cloud_get(&mut self, _path: &str) -> Result<CloudApiIoctlResp, String> {
            Err("offline in unit test".into())
        }
        fn refresh_extensions(&mut self, class: ExtensionClass) -> Result<(), String> {
            self.refreshed.push(class);
            Ok(())
        }
        fn trigger_reboot(&mut self) -> Result<(), String> {
            self.reboot_triggered = true;
            Ok(())
        }
        fn trigger_soft_reboot(&mut self) -> Result<(), String> {
            self.soft_reboot_triggered = true;
            Ok(())
        }
    }

    fn craft_signed_transfer_item(
        dir: &Path,
        bundle: &PublisherKeyBundle,
        slug: &str,
        version: &str,
        kind: DdiKind,
        release_seq: u64,
    ) -> FeedItem {
        let zero = Timespec { sec: 0, nsec: 0 };
        let entries = vec![
            CowPackEntry {
                path: "usr".into(),
                kind: CowPackEntryKind::Directory,
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: zero,
                xattrs: BTreeMap::new(),
            },
            CowPackEntry {
                path: "usr/marker.txt".into(),
                kind: CowPackEntryKind::File(format!("{slug}:{version}:{release_seq}").into_bytes()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: zero,
                xattrs: BTreeMap::new(),
            },
        ];
        let (raw_bytes, pack_res) = pack_entries_to_cowpack_vec(
            &entries,
            &CowPackOptions {
                volume_uuid: format!("upd-{slug}-{version}"),
                ..CowPackOptions::default()
            },
        )
        .unwrap();
        let root_sha = cowfs::digest_to_hex(&pack_res.root_digest);
        let pubkeys = bundle.public_keys();
        let manifest = CatalogDdiManifestV4 {
            schema_version: CATALOG_DDI_VERSION,
            publisher: "org-test".into(),
            scope: CatalogScope::Private,
            kind,
            slug: slug.into(),
            version: version.into(),
            publisher_key_id: "pub-key-1".into(),
            key_epoch: 1,
            root_digest_sha384: root_sha.clone(),
            encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: Some("phase5 test update".into()),
            architecture: Some("wasm32".into()),
            size_bytes: Some(raw_bytes.len() as u64),
            created_at: Some(1_700_000_000),
            release_seq: Some(release_seq),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let transcript = catalog_ddi_v4_transcript(&manifest, &manifest_bytes).unwrap();
        let (dsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
            bundle,
            &transcript,
            SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .unwrap();
        let sig = DualSignatureV4 {
            version: SIGNATURE_VERSION,
            domain: SIGNING_DOMAIN_CATALOG_DDI_V4.into(),
            mldsa: Detached {
                format: "os.signature".into(),
                version: SIGNATURE_VERSION,
                alg: ALG_ML_DSA_87.into(),
                key: pubkeys.dsa_kid_hex,
                signature: URL_SAFE_NO_PAD.encode(&dsa_sig),
            },
            slh: Detached {
                format: "os.signature".into(),
                version: SIGNATURE_VERSION,
                alg: ALG_SLH_DSA_SHA2_256S.into(),
                key: pubkeys.slh_kid_hex,
                signature: URL_SAFE_NO_PAD.encode(&slh_sig),
            },
        };
        let stem = format!("{slug}_{version}");
        fs::write(dir.join(format!("{stem}.raw")), &raw_bytes).unwrap();
        fs::write(dir.join(format!("{stem}.manifest.json")), &manifest_bytes).unwrap();
        fs::write(
            dir.join(format!("{stem}.sig.json")),
            serde_json::to_vec(&sig).unwrap(),
        )
        .unwrap();

        FeedItem {
            id: Some(stem),
            slug: slug.into(),
            version: version.into(),
            kind: kind.as_str().into(),
            scope: "private".into(),
            publisher: Some("org-test".into()),
            org_id: None,
            release_seq: Some(release_seq),
            root_digest_sha384: Some(root_sha),
            revoked_at: None,
            manifest_json: None,
            signature_json: None,
            delegation_json: None,
            archive_b64: None,
            raw_file: None,
            manifest_file: None,
            sig_file: None,
            delegation_file: None,
            kernel_json: None,
            kernel_file: None,
            initramfs_sha384: None,
        }
    }

    #[test]
    fn sysupdate_rejects_bypass_flags_expired_metadata_and_downgrades_then_stages_and_vacuums() {
        let root = temp_dir("e2e");
        let transfer = root.join("transfer");
        let esp = root.join("boot");
        let exts = root.join("extensions");
        let confs = root.join("confexts");
        let machs = root.join("machines");
        let pin_file = root.join("pins.json");
        fs::create_dir_all(&transfer).unwrap();

        let bundle = PublisherKeyBundle::generate().unwrap();
        let pk = bundle.public_keys();
        fs::write(
            &pin_file,
            serde_json::to_vec(&json!({
                "pins": [{
                    "publisher_key_id": "pub-key-1",
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&pk.ml_dsa_87_pk),
                    "dsa_kid_hex": pk.dsa_kid_hex,
                    "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&pk.slh_dsa_sha2_256s_pk),
                    "slh_kid_hex": pk.slh_kid_hex,
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let item_rootfs =
            craft_signed_transfer_item(&transfer, &bundle, "os-core", "4.0", DdiKind::Rootfs, 5);
        let item_ext =
            craft_signed_transfer_item(&transfer, &bundle, "tools", "2.0", DdiKind::Sysext, 5);
        let feed_doc = FeedDocument {
            items: vec![item_rootfs, item_ext],
            feed: Some(FeedMetadataEnvelope {
                schema_version: 1,
                generated_at: 1_700_000_000,
                expires_at: Some(1_700_003_600),
                metadata_ttl_secs: Some(3_600),
                min_release_seq: Some(4),
                trust_epoch: Some(1),
                trust_sha384: None,
            }),
            cached_at: None,
        };
        fs::write(
            transfer.join("feed.json"),
            serde_json::to_vec_pretty(&feed_doc).unwrap(),
        )
        .unwrap();

        let mut backend = MockSysupdateBackend::default();
        backend.security_state.min_release_seq = 4;

        // 1. Forbidden bypass flags exit 2 immediately.
        for bad in [
            "--no-verify",
            "--allow-unsigned",
            "--ignore-ttl",
            "--allow-downgrade",
        ] {
            assert_eq!(run_with("updatectl", &s(&["update", bad]), &mut backend).2, 2);
        }

        // 2. Expired offline metadata: `list` sets metadata_stale=true, `check` exits 1, `update` hard-refuses!
        let (list_out, list_err, list_code) = run_with(
            "updatectl",
            &s(&[
                "list",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--metadata-ttl-secs=600",
                "--now=1700001000",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!(list_code, 0);
        assert!(list_err.unwrap().contains("stale"));
        let list_doc: Value = serde_json::from_str(&list_out.unwrap()).unwrap();
        assert_eq!(list_doc["metadata_stale"], true);

        let (_, chk_err, chk_code) = run_with(
            "updatectl",
            &s(&[
                "check",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--metadata-ttl-secs=600",
                "--now=1700001000",
            ]),
            &mut backend,
        );
        assert_eq!(chk_code, 1);
        assert!(chk_err.unwrap().contains("stale"));

        let (_, upd_err, upd_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--metadata-ttl-secs=600",
                "--now=1700001000",
            ]),
            &mut backend,
        );
        assert_eq!(upd_code, 1);
        assert!(upd_err.unwrap().contains("refusing update"));

        // 3. Anti-rollback: raise host min_release_seq=6 -> release_seq=5 candidate rejected!
        backend.security_state.min_release_seq = 6;
        let (_, dg_err, dg_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--now=1700000100",
            ]),
            &mut backend,
        );
        assert_eq!(dg_code, 1);
        assert!(dg_err.unwrap().contains("anti-rollback"));

        // 4. Valid fresh update stages A/B vpick slots, writes UKI + BLS, registers +3 tries, refreshes sysext, and hands off to --soft-reboot!
        backend.security_state.min_release_seq = 4;
        let (ok_out, ok_err, ok_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--esp-path",
                esp.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--confexts-dir",
                confs.to_str().unwrap(),
                "--machines-dir",
                machs.to_str().unwrap(),
                "--now=1700000100",
                "--refresh",
                "--soft-reboot",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((ok_err, ok_code), (None, 0));
        let ok_doc: Value = serde_json::from_str(&ok_out.unwrap()).unwrap();
        assert_eq!(ok_doc["handoff"], "soft-reboot");
        assert!(backend.soft_reboot_triggered);
        assert_eq!(backend.refreshed, vec![ExtensionClass::Sysext]);
        assert_eq!(backend.registered_tries.len(), 1);
        assert_eq!(backend.registered_tries[0].qualified_id, "local:os-core-4.0.conf");
        assert_eq!(backend.registered_tries[0].tries_left, 3);
        assert!(exts.join("tools.v/tools_2.0.raw").is_file());
        assert!(machs.join("os-core.v/os-core_4.0.raw").is_file());
        assert!(esp.join("loader/entries/os-core-4.0.conf").is_file());

        // 5. Vacuum with --keep 0 STILL retains active entry AND >= 1 blessed fallback >= min_release_seq,
        //    while pruning Bad (0-tries) entries!
        let entries_dir = esp.join("loader/entries");
        fs::write(
            entries_dir.join("os-core-3.0.conf"),
            "title OS 3.0\nversion 3.0\nlinux /vmlinuz-3\noptions root=cowfs:UUID=auto ro\n",
        )
        .unwrap();
        fs::write(
            entries_dir.join("os-core-3.5-bad.conf"),
            "title OS 3.5 bad\nversion 3.5\nlinux /vmlinuz-3.5\noptions root=cowfs:UUID=auto ro\n",
        )
        .unwrap();
        backend.status_resp.active_attempt = Some(ActiveBootAttempt {
            attempt_id: 10,
            qualified_id: "local:os-core-4.0.conf".into(),
            source: BlsEntrySource::Local,
            release_seq: Some(5),
            uki_sha384: os_sha256::sha384_hex(b"uki"),
            initrd_sha384: None,
            started_at_sec: 1_700_000_200,
            status: BootAttemptStatus::Good,
            fallback_used: false,
        });
        backend.status_resp.entries.insert(
            "local:os-core-3.0.conf".into(),
            BootEntryAttemptRecord {
                qualified_id: "local:os-core-3.0.conf".into(),
                tries_left: 3,
                tries_done: 1,
                status: BootAttemptStatus::Good,
                release_seq: Some(4),
                last_attempt_id: 4,
                last_blessed_attempt_id: Some(4),
                updated_at_sec: 1_700_000_000,
            },
        );
        backend.status_resp.entries.insert(
            "local:os-core-3.5-bad.conf".into(),
            BootEntryAttemptRecord {
                qualified_id: "local:os-core-3.5-bad.conf".into(),
                tries_left: 0,
                tries_done: 3,
                status: BootAttemptStatus::Bad,
                release_seq: Some(5),
                last_attempt_id: 7,
                last_blessed_attempt_id: None,
                updated_at_sec: 1_700_000_050,
            },
        );
        let (vac_out, vac_err, vac_code) = run_with(
            "systemd-sysupdate",
            &s(&[
                "vacuum",
                "--keep=0",
                "--esp-path",
                esp.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--confexts-dir",
                confs.to_str().unwrap(),
                "--machines-dir",
                machs.to_str().unwrap(),
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((vac_err, vac_code), (None, 0));
        let vac_doc: Value = serde_json::from_str(&vac_out.unwrap()).unwrap();
        assert_eq!(vac_doc["retained_blessed_fallback"], "local:os-core-3.0.conf");
        assert!(entries_dir.join("os-core-4.0.conf").exists());
        assert!(entries_dir.join("os-core-3.0.conf").exists());
        assert!(!entries_dir.join("os-core-3.5-bad.conf").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
