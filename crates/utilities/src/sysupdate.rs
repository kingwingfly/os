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
use crate::tpm_ctl_client::{
    OsTpmCtlBackend, SoftwareVaultTpmCtlBackend, TpmCtlBackend, encode_hex_lower,
    extend_pcr_digest, format_tpm_ctl_err, hash_for_bank, query_status_or_software_vault,
};
use abi::tpm_ctl::{
    PRE_UNLOCK_PCRS, PcrBank, PreUnlockExtraSidecar, PreUnlockMeasurementInput,
    PreUnlockStage1Confext, TpmEventLogResp, TpmPcrlockUpdateReq, TpmPcrlockUpdateResp,
    TpmReadPcrsReq, TpmReadPcrsResp, TpmStatusResp, build_pre_unlock_measurement_events,
};
use abi::boot::{
    BOOT_DEFAULT_KERNEL_PATH, BOOT_POLICY_PATH, BlsEntry, BlsEntrySource, ExtSelector,
    LockedBootPolicy, WasmKernelDescriptor, compare_vpick_version, format_bls_entry,
    format_loader_conf, parse_bls_entry_with_source, parse_ext_selectors, parse_loader_conf,
    parse_root_target_from_cmdline, resolve_effective_cmdline_with_kernel, sort_bls_entries,
    valid_bls_entry_id, valid_ext_selector_slug, valid_vpick_version,
};
use abi::boot_ctl::{
    BootAttemptStatus, BootRegisterTriesReq, BootSoftRebootCheckReq, BootSoftRebootPrepareReq,
    BootStatusResp, BootSyncSecurityStateReq, DEFAULT_BOOT_TRIES, SecurityStateRecord,
};
use abi::contract::{WriterModel, cowfs_ioctl};
use abi::ext_ctl::{
    ExtRefreshReq, ExtensionClass, ExtensionRelease, ExtensionScope, MAX_OS_RELEASE_BYTES,
    parse_vpick_filename,
};
use abi::sysroot::{CLOUD_CTL_DEVICE, CLOUD_CTL_IOCTL, CloudApiIoctlReq, CloudApiIoctlResp};
use abi::volume::{BlkInfoResp, CowfsReceiveReq, CowfsReceiveResp, CowfsSendReq, CowfsSendResp};
use abi::{Call, Errno};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use cowfs::archive_pack::{ArchiveHeadStore, SliceArchiveReader, open_archive_cowfs};
use cowfs::fs::CowFsConfig;
use cowfs::fsck::verify_archive_file;
use cowfs::oci_client::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CatalogDdiManifestV4, CatalogScope, DdiKind, Detached,
    DualSignatureV4, SIGNATURE_VERSION, SIGNING_DOMAIN_CATALOG_DDI_V4,
    SignedColdRootDelegationV4, Trust, verify_catalog_ddi_v4, verify_official_catalog_ddi_v4,
};
use cowfs::send_recv::{VecSink, send_snapshot};
use vfs::{Cred, FileType, Filesystem, OpenOptions};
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
pub const DEFAULT_APPS_DIR: &str = "/var/lib/apps";
pub const DEFAULT_MACHINES_DIR: &str = "/var/lib/machines";
pub const DEFAULT_ESP_DIR: &str = "/boot";
pub const DEFAULT_PUBLISHER_PINS_PATH: &str = "/etc/os-trust/publisher-pins.json";
pub const DEFAULT_OFFLINE_METADATA_TTL_SECS: u64 = 86_400;
pub const MAX_ALLOWED_CLOCK_SKEW_SECS: u64 = 300;
const DEFAULT_VACUUM_KEEP: usize = 2;
const SIGNING_DOMAIN_KERNEL_V4: &str = "os.kernel.v4";
const OFFICIAL_PUBLISHER_ORG_ID: &str = "official:root";
const MAX_ARCHIVE_B64_DECODED_BYTES: usize = 512 * 1024 * 1024;
const MAX_VBLK_SCAN: u32 = 16;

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
  --transfer-dir DIR     local/airgapped transfer directory containing feed.json + dual-signed DDIs
  --cache-file PATH      override cached feed file (default /var/cache/sysupdate/<feed>.feed.json)
  --offline              read cached metadata without contacting /dev/cloud-ctl
  --metadata-ttl-secs N  maximum offline metadata age in seconds (also OFFLINE_METADATA_TTL_SECS)
  --trust FILE           pinned os.trust JSON for official_public verification
  --pin FILE             pinned publisher-pins JSON for org/private verification
  --class CLASS          filter by sysext|confext|app|rootfs|boot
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
    pub apps_dir: PathBuf,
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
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
    pub publisher_org_id: Option<String>,
    #[serde(default)]
    pub publisher_key_id: Option<String>,
    #[serde(default)]
    pub key_epoch: Option<u32>,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub volume_id: Option<String>,
    #[serde(default)]
    pub oci_ref: Option<String>,
    #[serde(default)]
    pub encryption_mode: Option<String>,
    #[serde(default)]
    pub release_seq: Option<u64>,
    #[serde(default)]
    pub root_digest_sha384: Option<String>,
    #[serde(default)]
    pub manifest_sha384: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<Value>,
    #[serde(default)]
    pub manifest_json: Option<Value>,
    #[serde(default)]
    pub signature_json: Option<Value>,
    #[serde(default)]
    pub mldsa_sig_b64: Option<String>,
    #[serde(default)]
    pub slh_sig_b64: Option<String>,
    #[serde(default)]
    pub delegation_id: Option<String>,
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
    pub kernel_sig_json: Option<Value>,
    #[serde(default)]
    pub kernel_sig_file: Option<String>,
    #[serde(default)]
    pub initramfs_file: Option<String>,
    #[serde(default)]
    pub initramfs_sig_file: Option<String>,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PulledDdi {
    pub bytes: Vec<u8>,
    pub authenticated_source_root_hex: Option<String>,
}

pub trait SysupdateBackend: BootCtlBackend {
    fn cloud_get(&mut self, path: &str) -> Result<CloudApiIoctlResp, String>;
    fn download_live_ddi(
        &mut self,
        manifest: &CatalogDdiManifestV4,
        item: &FeedItem,
    ) -> Result<PulledDdi, String>;
    fn materialize_rootfs_volume(
        &mut self,
        volume_id: &str,
        manifest: &CatalogDdiManifestV4,
        expected_archive_root_hex: &str,
        raw_bytes: &[u8],
    ) -> Result<(), String>;
    fn refresh_extensions(&mut self, class: ExtensionClass) -> Result<(), String>;
    fn trigger_reboot(&mut self) -> Result<(), String>;
    fn trigger_soft_reboot(&mut self) -> Result<(), String>;
    fn tpm_status(&mut self) -> io::Result<TpmStatusResp> {
        let mut sv = SoftwareVaultTpmCtlBackend;
        sv.status()
    }
    fn tpm_read_pcrs(&mut self, req: &TpmReadPcrsReq) -> io::Result<TpmReadPcrsResp> {
        let mut sv = SoftwareVaultTpmCtlBackend;
        sv.read_pcrs(req)
    }
    fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp> {
        let mut sv = SoftwareVaultTpmCtlBackend;
        sv.event_log()
    }
    fn tpm_pcrlock_update(&mut self, req: &TpmPcrlockUpdateReq) -> io::Result<TpmPcrlockUpdateResp> {
        let mut sv = SoftwareVaultTpmCtlBackend;
        sv.pcrlock_update(req)
    }
}

pub(crate) struct OsSysupdateBackend {
    boot: OsBootCtlBackend<'static>,
    ext: OsExtCtlBackend<'static>,
    tpm: OsTpmCtlBackend<'static>,
}

impl OsSysupdateBackend {
    pub(crate) fn new() -> Self {
        Self {
            boot: OsBootCtlBackend::new(),
            ext: OsExtCtlBackend::new(),
            tpm: OsTpmCtlBackend::new(),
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

    fn open_fd(path: &str, flags: u32, mode: u16) -> Result<u32, String> {
        let opened = Self::batch_one(Call::Open {
            path: path.to_owned(),
            flags,
            mode,
            size: None,
            sha256: None,
            version: None,
        })
        .map_err(|e| format!("open '{path}': {e}"))?;
        opened["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("open '{path}' returned invalid fd"))
    }

    fn close_fd(fd: u32) {
        let _ = Self::batch_one(Call::Close { fd: fd.into() });
    }

    fn open_local_vblk_for_receive() -> Result<u32, String> {
        let mut fallback_fd: Option<u32> = None;
        for idx in 0..MAX_VBLK_SCAN {
            let path = format!("/dev/vd{idx}");
            let fd = match Self::open_fd(&path, abi::O_RDWR | abi::O_NOFOLLOW, 0)
                .or_else(|_| Self::open_fd(&path, abi::O_RDONLY | abi::O_NOFOLLOW, 0))
            {
                Ok(fd) => fd,
                Err(_) => continue,
            };
            let info = Self::batch_one(Call::Ioctl {
                fd: fd.into(),
                request: cowfs_ioctl::BLK_INFO,
                arg: Value::Null,
            })
            .ok()
            .and_then(|v| serde_json::from_value::<BlkInfoResp>(v).ok());
            if let Some(info) = info
                && info.writer_model == WriterModel::Local
            {
                if !info.read_only {
                    if let Some(prev) = fallback_fd {
                        Self::close_fd(prev);
                    }
                    return Ok(fd);
                }
                if fallback_fd.is_none() {
                    fallback_fd = Some(fd);
                    continue;
                }
            }
            Self::close_fd(fd);
        }
        fallback_fd.ok_or_else(|| "no local /dev/vdN cowfs device available for rootfs receive".to_owned())
    }

    fn pull_cowpack_from_mounted_cowfs(
        source: &str,
        mount_opts: &str,
    ) -> Result<(Vec<u8>, String), String> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| format!("getrandom pull nonce: {e}"))?;
        let tag: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let base = if Path::new("/run").is_dir() {
            PathBuf::from("/run")
        } else {
            std::env::temp_dir()
        };
        let mnt_dir = base.join(format!("sysupdate-pull-{tag}"));
        let out_file = base.join(format!("sysupdate-pull-{tag}.raw"));
        fs::create_dir_all(&mnt_dir)
            .map_err(|e| format!("mkdir {}: {e}", mnt_dir.display()))?;
        os_posix::mount(
            Some(Path::new(source)),
            &mnt_dir,
            Some("cowfs"),
            abi::mount_flags::MS_RDONLY,
            Some(mount_opts),
        )
        .map_err(|e| {
            let _ = fs::remove_dir(&mnt_dir);
            format!("mount -t cowfs '{source}' ({mount_opts}): {e}")
        })?;

        let export_res = (|| -> Result<(Vec<u8>, String), String> {
            let mnt_fd = Self::open_fd(
                &mnt_dir.to_string_lossy(),
                abi::O_RDONLY | abi::O_DIRECTORY,
                0,
            )?;
            let out_fd = match Self::open_fd(
                &out_file.to_string_lossy(),
                abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                0o600,
            ) {
                Ok(fd) => fd,
                Err(e) => {
                    Self::close_fd(mnt_fd);
                    return Err(e);
                }
            };
            let send_req = CowfsSendReq {
                snapshot: "@".to_owned(),
                parent: None,
                stream_fd: out_fd,
                archive: true,
            };
            let arg = serde_json::to_value(send_req).map_err(|e| e.to_string())?;
            let ioctl_res = Self::batch_one(Call::Ioctl {
                fd: mnt_fd.into(),
                request: cowfs_ioctl::COWFS_IOC_SEND,
                arg,
            });
            Self::close_fd(out_fd);
            Self::close_fd(mnt_fd);
            let val = ioctl_res.map_err(|e| format!("COWFS_IOC_SEND --archive '{source}': {e}"))?;
            let resp: CowfsSendResp = serde_json::from_value(val)
                .map_err(|e| format!("invalid COWFS_IOC_SEND reply: {e}"))?;
            if resp.root.is_empty() {
                return Err(format!(
                    "COWFS_IOC_SEND --archive '{source}' returned empty root digest"
                ));
            }
            let bytes = fs::read(&out_file)
                .map_err(|e| format!("read pulled archive {}: {e}", out_file.display()))?;
            Ok((bytes, resp.root))
        })();

        let _ = os_posix::umount(&mnt_dir);
        let _ = fs::remove_dir(&mnt_dir);
        let _ = fs::remove_file(&out_file);
        export_res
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

    fn download_live_ddi(
        &mut self,
        manifest: &CatalogDdiManifestV4,
        item: &FeedItem,
    ) -> Result<PulledDdi, String> {
        let is_public = manifest.scope == CatalogScope::OfficialPublic;
        let tenant = manifest.tenant.as_deref().or(item.tenant.as_deref());
        let volume_id = manifest.volume_id.as_deref().or(item.volume_id.as_deref());
        let oci_ref = manifest
            .oci_ref
            .as_deref()
            .or(item.oci_ref.as_deref())
            .filter(|r| !r.is_empty() && !r.starts_with("ddi:"));

        if let (Some(t), Some(v)) = (tenant, volume_id) {
            if !abi::cluster_state::valid_tenant_name(t) {
                return Err(format!("invalid remote catalog tenant '{t}'"));
            }
            if !abi::auth_v2::valid_id(v) {
                return Err(format!("invalid remote catalog volume_id '{v}'"));
            }
            let source = format!("remote:volume:{v}");
            let mut opts = format!("ro,tenant={t}");
            if is_public {
                opts.push_str(",public_unencrypted");
            }
            match Self::pull_cowpack_from_mounted_cowfs(&source, &opts) {
                Ok((bytes, resp_root)) => {
                    return Ok(PulledDdi {
                        bytes,
                        authenticated_source_root_hex: Some(resp_root),
                    });
                }
                Err(vol_err) => {
                    if let Some(oref) = oci_ref {
                        let oci_source = if oref.starts_with("oci:") {
                            oref.to_owned()
                        } else {
                            format!("oci:{oref}")
                        };
                        let mut oci_opts = String::from("ro");
                        if is_public {
                            oci_opts.push_str(",public_unencrypted");
                        }
                        if abi::cluster_state::valid_tenant_name(t) {
                            oci_opts.push_str(&format!(",tenant={t}"));
                        }
                        return Self::pull_cowpack_from_mounted_cowfs(&oci_source, &oci_opts)
                            .map(|(bytes, resp_root)| PulledDdi {
                                bytes,
                                authenticated_source_root_hex: Some(resp_root),
                            })
                            .map_err(|oci_err| {
                                format!(
                                    "live DDI download failed via volume ({vol_err}) and oci_ref ({oci_err})"
                                )
                            });
                    }
                    return Err(format!("live DDI volume download failed: {vol_err}"));
                }
            }
        }

        if let Some(oref) = oci_ref {
            let oci_source = if oref.starts_with("oci:") {
                oref.to_owned()
            } else {
                format!("oci:{oref}")
            };
            let mut oci_opts = String::from("ro");
            if is_public {
                oci_opts.push_str(",public_unencrypted");
            }
            if let Some(t) = tenant
                && abi::cluster_state::valid_tenant_name(t)
            {
                oci_opts.push_str(&format!(",tenant={t}"));
            }
            return Self::pull_cowpack_from_mounted_cowfs(&oci_source, &oci_opts)
                .map(|(bytes, resp_root)| PulledDdi {
                    bytes,
                    authenticated_source_root_hex: Some(resp_root),
                })
                .map_err(|e| format!("live DDI OCI download failed: {e}"));
        }

        Err(format!(
            "live catalog item '{}_{}' has neither (tenant, volume_id) nor oci_ref backing to download",
            manifest.slug, manifest.version
        ))
    }

    fn materialize_rootfs_volume(
        &mut self,
        volume_id: &str,
        manifest: &CatalogDdiManifestV4,
        expected_archive_root_hex: &str,
        raw_bytes: &[u8],
    ) -> Result<(), String> {
        if manifest.scope == CatalogScope::OfficialPublic
            && !expected_archive_root_hex.eq_ignore_ascii_case(&manifest.root_digest_sha384)
        {
            return Err(format!(
                "official_public rootfs volume '{volume_id}' archive root '{expected_archive_root_hex}' disagrees with signed manifest '{}'",
                manifest.root_digest_sha384
            ));
        }
        let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.to_vec())));
        let (stream_bytes, archive_root_hex) = futures::executor::block_on(async {
            let (head_store, pack_store) =
                ArchiveHeadStore::open(reader, volume_id.to_owned())
                    .await
                    .map_err(|e| format!("open verified archive for materialization: {e:?}"))?;
            let head = head_store.synthetic_head();
            let archive_root_hex = cowfs::digest_to_hex(&head.root);
            if !archive_root_hex.eq_ignore_ascii_case(expected_archive_root_hex) {
                return Err(format!(
                    "archive root '{archive_root_hex}' disagrees with verified archive root '{expected_archive_root_hex}'"
                ));
            }
            let vol = head_store.volume().clone();
            let mut sink = VecSink::default();
            send_snapshot(
                &head_store,
                &pack_store,
                &vol,
                Some(&head),
                "@",
                None,
                false,
                &mut sink,
            )
            .await
            .map_err(|e| format!("encode cowfs receive stream: {e:?}"))?;
            Ok::<(Vec<u8>, String), String>((sink.0, archive_root_hex))
        })?;

        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| format!("getrandom receive nonce: {e}"))?;
        let tag: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let base = if Path::new("/run").is_dir() {
            PathBuf::from("/run")
        } else {
            std::env::temp_dir()
        };
        let stream_path = base.join(format!("sysupdate-recv-{tag}.stream"));
        write_file_atomic_mode(&stream_path, &stream_bytes, 0o600)
            .map_err(|e| format!("write temp receive stream {}: {e}", stream_path.display()))?;

        let recv_res = (|| -> Result<CowfsReceiveResp, String> {
            let dev_fd = Self::open_local_vblk_for_receive()?;
            let in_fd = match Self::open_fd(&stream_path.to_string_lossy(), abi::O_RDONLY, 0) {
                Ok(fd) => fd,
                Err(e) => {
                    Self::close_fd(dev_fd);
                    return Err(e);
                }
            };
            let req = CowfsReceiveReq {
                stream_fd: in_fd,
                snapshot_name: None,
                target_volume: Some(volume_id.to_owned()),
            };
            let arg = serde_json::to_value(req).map_err(|e| e.to_string())?;
            let ioctl_res = Self::batch_one(Call::Ioctl {
                fd: dev_fd.into(),
                request: cowfs_ioctl::COWFS_IOC_RECEIVE,
                arg,
            });
            Self::close_fd(in_fd);
            Self::close_fd(dev_fd);
            let val = ioctl_res
                .map_err(|e| format!("COWFS_IOC_RECEIVE volume:{volume_id}: {e}"))?;
            serde_json::from_value(val)
                .map_err(|e| format!("invalid COWFS_IOC_RECEIVE reply: {e}"))
        })();
        let _ = fs::remove_file(&stream_path);

        let resp = recv_res?;
        if !resp.root.eq_ignore_ascii_case(&archive_root_hex) {
            return Err(format!(
                "materialized rootfs volume '{volume_id}' Merkle root '{}' disagrees with verified archive root '{archive_root_hex}'",
                resp.root
            ));
        }
        Ok(())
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

    fn tpm_status(&mut self) -> io::Result<TpmStatusResp> {
        query_status_or_software_vault(&mut self.tpm)
    }

    fn tpm_read_pcrs(&mut self, req: &TpmReadPcrsReq) -> io::Result<TpmReadPcrsResp> {
        self.tpm.read_pcrs(req)
    }

    fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp> {
        self.tpm.event_log()
    }

    fn tpm_pcrlock_update(&mut self, req: &TpmPcrlockUpdateReq) -> io::Result<TpmPcrlockUpdateResp> {
        self.tpm.pcrlock_update(req)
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
        "app" => Ok(DdiKind::App),
        "rootfs" => Ok(DdiKind::Rootfs),
        "boot" | "uki" => Ok(DdiKind::Boot),
        other => Err(format!(
            "unsupported --class '{other}' (expected sysext|confext|app|rootfs|boot)"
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
    let mut apps_dir = PathBuf::from(DEFAULT_APPS_DIR);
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
                    if org.is_empty()
                        || org == "."
                        || org == ".."
                        || !org
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    {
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
            "--apps-dir" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{prog}: {e}"), 2))?;
                apps_dir = PathBuf::from(v);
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
        apps_dir,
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

fn normalize_org_id(raw: &str) -> String {
    if raw.starts_with("org:") {
        raw.to_owned()
    } else {
        format!("org:{raw}")
    }
}

fn validate_safe_rel_path(rel: &str, label: &str) -> Result<(), String> {
    if rel.is_empty()
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.contains("..")
        || Path::new(rel).is_absolute()
        || Path::new(rel)
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(format!("unsafe {label} path '{rel}'"));
    }
    Ok(())
}

fn unwrap_json_companion_value(val: &Value, label: &str) -> Result<Option<Vec<u8>>, String> {
    match val {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.as_bytes().to_vec())),
        other => serde_json::to_vec(other)
            .map(Some)
            .map_err(|e| format!("serialize {label}: {e}")),
    }
}

fn build_dual_sig_from_b64_fields(
    mldsa_sig_b64: &str,
    slh_sig_b64: &str,
    dsa_kid_hex: &str,
    slh_kid_hex: &str,
) -> DualSignatureV4 {
    DualSignatureV4 {
        version: SIGNATURE_VERSION,
        domain: SIGNING_DOMAIN_CATALOG_DDI_V4.to_owned(),
        mldsa: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_ML_DSA_87.into(),
            key: dsa_kid_hex.to_owned(),
            signature: mldsa_sig_b64.to_owned(),
        },
        slh: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_SLH_DSA_SHA2_256S.into(),
            key: slh_kid_hex.to_owned(),
            signature: slh_sig_b64.to_owned(),
        },
    }
}

#[derive(Deserialize)]
struct TrustRotationRecordWire {
    payload_b64: String,
    signature: Value,
}

fn apply_trust_rotations(
    anchor_raw: &[u8],
    rot_bytes: &[u8],
) -> Result<(Vec<u8>, Trust), String> {
    let records: Vec<TrustRotationRecordWire> =
        if let Ok(arr) = serde_json::from_slice::<Vec<TrustRotationRecordWire>>(rot_bytes) {
            arr
        } else if let Ok(single) = serde_json::from_slice::<TrustRotationRecordWire>(rot_bytes) {
            vec![single]
        } else {
            return Err("invalid rotations.json format".to_owned());
        };
    if records.is_empty() {
        return Err("rotations.json contains no trust rotation records".to_owned());
    }
    let mut cur_raw = anchor_raw.to_vec();
    let mut cur_trust =
        Trust::parse(&cur_raw).map_err(|e| format!("parse base trust anchor: {e}"))?;
    for (idx, rec) in records.iter().enumerate() {
        let raw_rot = URL_SAFE_NO_PAD
            .decode(rec.payload_b64.as_bytes())
            .map_err(|e| format!("rotation[{idx}] invalid base64url payload_b64: {e}"))?;
        let raw_sig = serde_json::to_vec(&rec.signature)
            .map_err(|e| format!("rotation[{idx}] serialize signature: {e}"))?;
        let (next_raw, next_trust) = Trust::verify_rotation(&cur_raw, &raw_rot, &raw_sig)
            .map_err(|e| format!("trust rotation[{idx}] verification failed: {e}"))?;
        cur_raw = next_raw;
        cur_trust = next_trust;
    }
    Ok((cur_raw, cur_trust))
}

fn fold_host_security_into_trust(
    trust: &mut Trust,
    host_sec: &SecurityStateRecord,
) -> Result<(), String> {
    if trust.epoch < host_sec.trust_epoch {
        return Err(format!(
            "loaded trust epoch {} is behind host out-of-/var SecurityStateRecord trust_epoch {}",
            trust.epoch, host_sec.trust_epoch
        ));
    }
    trust.revoked.extend(host_sec.revoked_keys.iter().cloned());
    trust
        .revoked_delegations
        .extend(host_sec.revoked_delegations.iter().cloned());
    trust.min_delegation_revocation_seq = trust
        .min_delegation_revocation_seq
        .max(host_sec.min_delegation_revocation_seq);
    trust.min_release_seq = trust.min_release_seq.max(host_sec.min_release_seq);
    Ok(())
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
        let mut path = "/api/cloud/trust/publisher-pins".to_owned();
        if let FeedSource::Org(ref slug) = opts.source {
            path.push_str(&format!("?scope_org={slug}"));
        }
        let reply = backend.cloud_get(&path)?;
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

fn load_pinned_trust(
    opts: &UpdateOptions,
    transfer_dir: Option<&Path>,
    host_sec: &SecurityStateRecord,
) -> Result<Trust, String> {
    let default_anchors = [
        PathBuf::from("/etc/os-trust/os.trust.json"),
        PathBuf::from("/etc/os-trust/trust.json"),
    ];
    load_pinned_trust_with_anchors(opts, transfer_dir, host_sec, &default_anchors)
}

fn load_pinned_trust_with_anchors(
    opts: &UpdateOptions,
    transfer_dir: Option<&Path>,
    host_sec: &SecurityStateRecord,
    default_anchors: &[PathBuf],
) -> Result<Trust, String> {
    let anchor_raw: Option<Vec<u8>> = if let Some(ref tp) = opts.trust_path {
        Some(fs::read(tp).map_err(|e| format!("read --trust {}: {e}", tp.display()))?)
    } else {
        let mut found = None;
        for cand in default_anchors {
            if cand.is_file() {
                found = Some(
                    fs::read(cand).map_err(|e| format!("read {}: {e}", cand.display()))?,
                );
                break;
            }
        }
        found
    };

    let (mut cur_raw, mut cur_trust) = if let Some(raw) = anchor_raw {
        let t = Trust::parse(&raw).map_err(|e| format!("parse pinned trust anchor: {e}"))?;
        let mut raw_cur = raw;
        let mut trust_cur = t;
        // If transfer_dir carries a trust.json, accept it ONLY if identical to the anchor,
        // cryptographically chained via dual-signed `rotations.json` from the anchor, OR
        // exact SHA-384 match to host out-of-/var `committed_trust_sha384`!
        if let Some(dir) = transfer_dir {
            let xfer_trust_path = dir.join("trust.json");
            if xfer_trust_path.is_file() {
                let xfer_raw = fs::read(&xfer_trust_path)
                    .map_err(|e| format!("read {}: {e}", xfer_trust_path.display()))?;
                let xfer_sha = os_sha256::sha384_hex(&xfer_raw);
                let cur_sha = os_sha256::sha384_hex(&raw_cur);
                if xfer_sha != cur_sha {
                    let rot_path = dir.join("rotations.json");
                    if rot_path.is_file() {
                        let rot_bytes = fs::read(&rot_path)
                            .map_err(|e| format!("read {}: {e}", rot_path.display()))?;
                        let (rotated_raw, rotated_trust) =
                            apply_trust_rotations(&raw_cur, &rot_bytes)?;
                        let rotated_sha = os_sha256::sha384_hex(&rotated_raw);
                        if rotated_sha != xfer_sha {
                            return Err(format!(
                                "transfer_dir/trust.json SHA-384 '{xfer_sha}' does not match verified trust rotation chain output '{rotated_sha}'"
                            ));
                        }
                        raw_cur = rotated_raw;
                        trust_cur = rotated_trust;
                    } else if host_sec.committed_trust_sha384.as_deref() == Some(xfer_sha.as_str())
                    {
                        let xfer_trust = Trust::parse(&xfer_raw)
                            .map_err(|e| format!("parse {}: {e}", xfer_trust_path.display()))?;
                        if xfer_trust.epoch < trust_cur.epoch {
                            return Err(format!(
                                "transfer_dir/trust.json epoch {} regresses behind pinned anchor epoch {}",
                                xfer_trust.epoch, trust_cur.epoch
                            ));
                        }
                        raw_cur = xfer_raw;
                        trust_cur = xfer_trust;
                    } else {
                        return Err(
                            "refusing unanchored transfer_dir/trust.json (no valid dual-signed rotations.json from pinned anchor and SHA-384 does not match host committed_trust_sha384)"
                                .to_owned(),
                        );
                    }
                }
            }
        }
        (raw_cur, trust_cur)
    } else if let Some(dir) = transfer_dir {
        let cand = dir.join("trust.json");
        if !cand.is_file() {
            return Err(
                "official_public verification requires --trust <os.trust.json> (or /etc/os-trust/os.trust.json)"
                    .to_owned(),
            );
        }
        let xfer_raw =
            fs::read(&cand).map_err(|e| format!("read {}: {e}", cand.display()))?;
        let xfer_sha = os_sha256::sha384_hex(&xfer_raw);
        match host_sec.committed_trust_sha384.as_deref() {
            Some(committed) if committed == xfer_sha => {
                let t = Trust::parse(&xfer_raw)
                    .map_err(|e| format!("parse {}: {e}", cand.display()))?;
                (xfer_raw, t)
            }
            Some(committed) => {
                return Err(format!(
                    "refusing unanchored transfer_dir/trust.json: SHA-384 '{xfer_sha}' disagrees with host committed_trust_sha384 '{committed}'"
                ));
            }
            None => {
                return Err(
                    "refusing unanchored transfer_dir/trust.json without host committed_trust_sha384 or pinned /etc/os-trust/os.trust.json / --trust anchor"
                        .to_owned(),
                );
            }
        }
    } else {
        return Err(
            "official_public verification requires --trust <os.trust.json> (or /etc/os-trust/os.trust.json)"
                .to_owned(),
        );
    };

    // If host_sec pins an exact committed_trust_sha384 at the same epoch, enforce exact digest parity!
    if let Some(ref committed) = host_sec.committed_trust_sha384
        && cur_trust.epoch == host_sec.trust_epoch
    {
        let actual_sha = os_sha256::sha384_hex(&cur_raw);
        if &actual_sha != committed {
            return Err(format!(
                "loaded trust SHA-384 '{actual_sha}' at epoch {} disagrees with host committed_trust_sha384 '{committed}'",
                cur_trust.epoch
            ));
        }
    }

    fold_host_security_into_trust(&mut cur_trust, host_sec)?;
    let _ = &mut cur_raw;
    Ok(cur_trust)
}

fn resolve_item_companion_bytes(
    inline_val: Option<&Value>,
    file_override: Option<&str>,
    default_filename: &str,
    transfer_dir: Option<&Path>,
) -> Result<Vec<u8>, String> {
    if let Some(rel) = file_override {
        validate_safe_rel_path(rel, "companion")?;
    }
    if let Some(val) = inline_val
        && let Some(bytes) = unwrap_json_companion_value(val, default_filename)?
    {
        return Ok(bytes);
    }
    if let Some(dir) = transfer_dir {
        let rel = file_override.unwrap_or(default_filename);
        validate_safe_rel_path(rel, "companion")?;
        let path = dir.join(rel);
        return fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()));
    }
    Err(format!(
        "missing companion metadata '{default_filename}' for catalog item"
    ))
}

fn resolve_optional_companion_bytes(
    inline_val: Option<&Value>,
    file_override: Option<&str>,
    default_filename: &str,
    transfer_dir: Option<&Path>,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(rel) = file_override {
        validate_safe_rel_path(rel, label)?;
    }
    if let Some(val) = inline_val
        && let Some(bytes) = unwrap_json_companion_value(val, label)?
    {
        return Ok(Some(bytes));
    }
    if let Some(dir) = transfer_dir {
        if let Some(rel) = file_override {
            let path = dir.join(rel);
            return fs::read(&path)
                .map(Some)
                .map_err(|e| format!("read {}: {e}", path.display()));
        }
        validate_safe_rel_path(default_filename, label)?;
        let path = dir.join(default_filename);
        if path.is_file() {
            return fs::read(&path)
                .map(Some)
                .map_err(|e| format!("read {}: {e}", path.display()));
        }
    } else if file_override.is_some() {
        return Err(format!(
            "{label} requires --transfer-dir when referencing a local file"
        ));
    }
    Ok(None)
}

fn resolve_item_raw_bytes(
    item: &FeedItem,
    manifest: &CatalogDdiManifestV4,
    default_filename: &str,
    transfer_dir: Option<&Path>,
    backend: &mut impl SysupdateBackend,
) -> Result<PulledDdi, String> {
    if let Some(rel) = item.raw_file.as_deref() {
        validate_safe_rel_path(rel, "raw archive")?;
    }
    if let Some(ref b64) = item.archive_b64 {
        let max_b64_len = MAX_ARCHIVE_B64_DECODED_BYTES
            .div_ceil(3)
            .saturating_mul(4);
        if b64.len() > max_b64_len {
            return Err(format!(
                "archive_b64 for {default_filename} exceeds maximum size ({MAX_ARCHIVE_B64_DECODED_BYTES} bytes)"
            ));
        }
        let bytes = BASE64_STD
            .decode(b64.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64.as_bytes()))
            .map_err(|e| format!("decode archive_b64 for {default_filename}: {e}"))?;
        return Ok(PulledDdi {
            bytes,
            authenticated_source_root_hex: None,
        });
    }
    if let Some(dir) = transfer_dir {
        let rel = item.raw_file.as_deref().unwrap_or(default_filename);
        validate_safe_rel_path(rel, "raw archive")?;
        let path = dir.join(rel);
        let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        return Ok(PulledDdi {
            bytes,
            authenticated_source_root_hex: None,
        });
    }
    backend.download_live_ddi(manifest, item)
}

struct VerifiedKernelPayload {
    kernel_bytes: Vec<u8>,
    sig_bytes: Vec<u8>,
    descriptor: WasmKernelDescriptor,
}

struct VerifiedInitramfsPayload {
    bytes: Vec<u8>,
    sig_bytes: Option<Vec<u8>>,
}

struct VerifiedCandidate {
    manifest: CatalogDdiManifestV4,
    manifest_bytes: Vec<u8>,
    sig_bytes: Vec<u8>,
    delegation_bytes: Option<Vec<u8>>,
    raw_bytes: Vec<u8>,
    verified_archive_root_hex: String,
    verified_kernel: Option<VerifiedKernelPayload>,
    verified_initramfs: Option<VerifiedInitramfsPayload>,
}

enum VerifiedSignerMaterial {
    Official(Trust),
    Pinned { dsa_pk: Vec<u8>, slh_pk: Vec<u8> },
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

    // Fail-closed relative path safety checks on ALL optional file references up front.
    for (opt_rel, label) in [
        (item.raw_file.as_deref(), "raw_file"),
        (item.manifest_file.as_deref(), "manifest_file"),
        (item.sig_file.as_deref(), "sig_file"),
        (item.delegation_file.as_deref(), "delegation_file"),
        (item.kernel_file.as_deref(), "kernel_file"),
        (item.kernel_sig_file.as_deref(), "kernel_sig_file"),
        (item.initramfs_file.as_deref(), "initramfs_file"),
        (item.initramfs_sig_file.as_deref(), "initramfs_sig_file"),
    ] {
        if let Some(rel) = opt_rel {
            validate_safe_rel_path(rel, label)?;
        }
    }

    let stem = format!("{}_{}", item.slug, item.version);
    let manifest_bytes = resolve_item_companion_bytes(
        item.manifest_json.as_ref(),
        item.manifest_file.as_deref(),
        &format!("{stem}.manifest.json"),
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
    if let Some(ref outer_pub) = item.publisher
        && outer_pub != &manifest.publisher
    {
        return Err(format!(
            "{stem}: outer publisher '{outer_pub}' disagrees with signed manifest '{}'",
            manifest.publisher
        ));
    }
    if let Some(ref outer_pub_org) = item.publisher_org_id {
        let expected_pub_org = if manifest.scope == CatalogScope::OfficialPublic {
            OFFICIAL_PUBLISHER_ORG_ID
        } else {
            manifest.publisher.as_str()
        };
        if outer_pub_org != expected_pub_org {
            return Err(format!(
                "{stem}: outer publisher_org_id '{outer_pub_org}' disagrees with expected '{expected_pub_org}'"
            ));
        }
    }
    if let Some(ref outer_key_id) = item.publisher_key_id
        && outer_key_id != &manifest.publisher_key_id
    {
        return Err(format!(
            "{stem}: outer publisher_key_id '{outer_key_id}' disagrees with signed manifest '{}'",
            manifest.publisher_key_id
        ));
    }
    if let Some(outer_epoch) = item.key_epoch
        && outer_epoch != manifest.key_epoch
    {
        return Err(format!(
            "{stem}: outer key_epoch {outer_epoch} disagrees with signed manifest {}",
            manifest.key_epoch
        ));
    }
    if let Some(ref outer_root) = item.root_digest_sha384
        && outer_root != &manifest.root_digest_sha384
    {
        return Err(format!(
            "{stem}: outer root_digest_sha384 '{outer_root}' disagrees with signed manifest '{}'",
            manifest.root_digest_sha384
        ));
    }
    if let Some(ref outer_msha) = item.manifest_sha384 {
        let actual_msha = os_sha256::sha384_hex(&manifest_bytes);
        if outer_msha != &actual_msha {
            return Err(format!(
                "{stem}: outer manifest_sha384 '{outer_msha}' disagrees with manifest digest '{actual_msha}'"
            ));
        }
    }
    if let Some(ref outer_tenant) = item.tenant
        && manifest.tenant.as_deref() != Some(outer_tenant.as_str())
    {
        return Err(format!(
            "{stem}: outer tenant '{outer_tenant}' disagrees with signed manifest {:?}",
            manifest.tenant
        ));
    }
    if let Some(ref outer_vol) = item.volume_id
        && manifest.volume_id.as_deref() != Some(outer_vol.as_str())
    {
        return Err(format!(
            "{stem}: outer volume_id '{outer_vol}' disagrees with signed manifest {:?}",
            manifest.volume_id
        ));
    }
    if let Some(ref outer_oci) = item.oci_ref
        && manifest.oci_ref.as_deref() != Some(outer_oci.as_str())
    {
        return Err(format!(
            "{stem}: outer oci_ref '{outer_oci}' disagrees with signed manifest {:?}",
            manifest.oci_ref
        ));
    }

    // Enforce FeedSource <-> scope/org binding (H4):
    // - `--source official` MUST only accept `official_public` manifests.
    // - `--source org:<slug>` MUST reject `official_public` and match `manifest.publisher`!
    match &opts.source {
        FeedSource::Official => {
            if manifest.scope != CatalogScope::OfficialPublic {
                return Err(format!(
                    "{stem}: --source official refuses non-official scope '{}'",
                    manifest.scope.as_str()
                ));
            }
        }
        FeedSource::Org(slug) => {
            if manifest.scope == CatalogScope::OfficialPublic {
                return Err(format!(
                    "{stem}: --source org:{slug} refuses official_public item"
                ));
            }
            let want_org = normalize_org_id(slug);
            if normalize_org_id(&manifest.publisher) != want_org {
                return Err(format!(
                    "{stem}: --source org:{slug} disagrees with signed manifest.publisher '{}'",
                    manifest.publisher
                ));
            }
        }
        FeedSource::Dir(_) => {}
    }

    // Resolve explicit `signature_json` / `sig_file` if provided; otherwise fall back to
    // live Worker catalog `mldsa_sig_b64` + `slh_sig_b64` fields (B1).
    let explicit_sig_opt: Option<(DualSignatureV4, Vec<u8>)> = if let Some(sig_bytes) =
        resolve_optional_companion_bytes(
            item.signature_json.as_ref(),
            item.sig_file.as_deref(),
            &format!("{stem}.sig.json"),
            transfer_dir,
            "sig_file",
        )? {
        let parsed: DualSignatureV4 = serde_json::from_slice(&sig_bytes)
            .map_err(|e| format!("{stem}: invalid DualSignatureV4: {e}"))?;
        if host_sec.is_key_revoked(&parsed.mldsa.key) || host_sec.is_key_revoked(&parsed.slh.key) {
            return Err(format!(
                "{stem}: signing key is revoked in host out-of-/var SecurityStateRecord"
            ));
        }
        Some((parsed, sig_bytes))
    } else {
        None
    };

    let effective_floor = host_sec.min_release_seq.max(feed_min_release_seq);
    let (sig_bytes, delegation_bytes, signer_material): (
        Vec<u8>,
        Option<Vec<u8>>,
        VerifiedSignerMaterial,
    ) = match manifest.scope {
        CatalogScope::OfficialPublic => {
            let trust = load_pinned_trust(opts, transfer_dir, host_sec)?;
            let del_bytes = resolve_item_companion_bytes(
                item.delegation_json.as_ref(),
                item.delegation_file.as_deref(),
                &format!("{stem}.delegation.json"),
                transfer_dir,
            )?;
            let del: SignedColdRootDelegationV4 = serde_json::from_slice(&del_bytes)
                .map_err(|e| format!("{stem}: invalid SignedColdRootDelegationV4: {e}"))?;
            if let Some(ref outer_del_id) = item.delegation_id
                && outer_del_id != &del.delegation.delegation_id
            {
                return Err(format!(
                    "{stem}: outer delegation_id '{outer_del_id}' disagrees with signed delegation '{}'",
                    del.delegation.delegation_id
                ));
            }
            if host_sec.is_delegation_revoked(&del.delegation.delegation_id) {
                return Err(format!(
                    "{stem}: delegation '{}' is revoked in host out-of-/var SecurityStateRecord",
                    del.delegation.delegation_id
                ));
            }
            // H5: Check out-of-/var revocations on BOTH cold-root keys (`del.signature.*`)
            // and delegated publisher keys (`del.delegation.{dsa,slh}_kid_hex`).
            if host_sec.is_key_revoked(&del.signature.mldsa.key)
                || host_sec.is_key_revoked(&del.signature.slh.key)
            {
                return Err(format!(
                    "{stem}: cold-root key signing delegation '{}' is revoked in host out-of-/var SecurityStateRecord",
                    del.delegation.delegation_id
                ));
            }
            if host_sec.is_key_revoked(&del.delegation.dsa_kid_hex)
                || host_sec.is_key_revoked(&del.delegation.slh_kid_hex)
            {
                return Err(format!(
                    "{stem}: delegated publisher key in '{}' is revoked in host out-of-/var SecurityStateRecord",
                    del.delegation.delegation_id
                ));
            }
            let (sig, sig_raw) = match explicit_sig_opt {
                Some(pair) => pair,
                None => {
                    let mldsa_b64 = item.mldsa_sig_b64.as_deref().ok_or_else(|| {
                        format!(
                            "{stem}: missing DualSignatureV4 (neither signature_json/sig_file nor mldsa_sig_b64 present)"
                        )
                    })?;
                    let slh_b64 = item.slh_sig_b64.as_deref().ok_or_else(|| {
                        format!(
                            "{stem}: missing DualSignatureV4 (neither signature_json/sig_file nor slh_sig_b64 present)"
                        )
                    })?;
                    let built = build_dual_sig_from_b64_fields(
                        mldsa_b64,
                        slh_b64,
                        &del.delegation.dsa_kid_hex,
                        &del.delegation.slh_kid_hex,
                    );
                    if host_sec.is_key_revoked(&built.mldsa.key)
                        || host_sec.is_key_revoked(&built.slh.key)
                    {
                        return Err(format!(
                            "{stem}: signing key is revoked in host out-of-/var SecurityStateRecord"
                        ));
                    }
                    let raw = serde_json::to_vec(&built).map_err(|e| e.to_string())?;
                    (built, raw)
                }
            };
            verify_official_catalog_ddi_v4(&manifest_bytes, &sig, &del, &trust, now_unix_s)
                .map_err(|e| format!("{stem}: dual PQC official verification failed: {e}"))?;
            trust
                .check_catalog_release_seq(&manifest, effective_floor)
                .map_err(|e| format!("{stem}: anti-rollback rejected: {e}"))?;
            (sig_raw, Some(del_bytes), VerifiedSignerMaterial::Official(trust))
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
            if let Some(ref outer_org) = item.org_id
                && outer_org != &manifest.publisher
                && normalize_org_id(outer_org) != normalize_org_id(&manifest.publisher)
            {
                return Err(format!(
                    "{stem}: outer org_id '{outer_org}' disagrees with signed manifest.publisher '{}'",
                    manifest.publisher
                ));
            }
            let expected_scope_org: Option<String> = match &opts.source {
                FeedSource::Org(slug) => Some(normalize_org_id(slug)),
                _ => item.org_id.as_deref().map(normalize_org_id),
            };
            let pins = load_publisher_pins(opts, backend)?;
            let mut last_err: Option<String> = None;
            let mut verified: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = None;

            for pin in &pins {
                if pin.publisher_key_id != manifest.publisher_key_id {
                    continue;
                }
                if let (Some(es), Some(ps)) =
                    (expected_scope_org.as_deref(), pin.scope_org_id.as_deref())
                    && normalize_org_id(ps) != es
                {
                    last_err = Some(format!(
                        "{stem}: independent publisher pin '{}' scope_org_id '{ps}' disagrees with expected '{es}'",
                        pin.publisher_key_id
                    ));
                    continue;
                }
                // H4 (matching importctl.rs:3636-3652): Strictly bind `pin.subject_org_id` to
                // signed `manifest.publisher` so a pinned key from Org A can NEVER sign for Org B!
                match pin.subject_org_id.as_deref() {
                    Some(pin_org) if pin_org == manifest.publisher => {}
                    Some(pin_org) => {
                        last_err = Some(format!(
                            "{stem}: independent publisher pin '{}' is bound to subject_org_id '{pin_org}', not signed manifest.publisher '{}'",
                            pin.publisher_key_id, manifest.publisher
                        ));
                        continue;
                    }
                    None => {
                        last_err = Some(format!(
                            "{stem}: independent publisher pin '{}' is missing required subject_org_id binding",
                            pin.publisher_key_id
                        ));
                        continue;
                    }
                }
                if pin_is_revoked(pin) {
                    last_err = Some(format!(
                        "{stem}: publisher pin '{}' is revoked",
                        manifest.publisher_key_id
                    ));
                    continue;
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
                    last_err = Some(format!("{stem}: pinned publisher key is revoked"));
                    continue;
                }
                let (sig, sig_raw) = match &explicit_sig_opt {
                    Some((s, raw)) => (s.clone(), raw.clone()),
                    None => {
                        let mldsa_b64 = item.mldsa_sig_b64.as_deref().ok_or_else(|| {
                            format!(
                                "{stem}: missing DualSignatureV4 (neither signature_json/sig_file nor mldsa_sig_b64 present)"
                            )
                        })?;
                        let slh_b64 = item.slh_sig_b64.as_deref().ok_or_else(|| {
                            format!(
                                "{stem}: missing DualSignatureV4 (neither signature_json/sig_file nor slh_sig_b64 present)"
                            )
                        })?;
                        let built =
                            build_dual_sig_from_b64_fields(mldsa_b64, slh_b64, &dsa_kid, &slh_kid);
                        let raw = serde_json::to_vec(&built).map_err(|e| e.to_string())?;
                        (built, raw)
                    }
                };
                match verify_catalog_ddi_v4(&manifest_bytes, &sig, &dsa_pk, &slh_pk) {
                    Ok(_) => {
                        verified = Some((sig_raw, dsa_pk, slh_pk));
                        break;
                    }
                    Err(e) => {
                        last_err = Some(format!(
                            "{stem}: dual PQC signature verification failed: {e}"
                        ));
                    }
                }
            }

            let (sig_raw, dsa_pk, slh_pk) = verified.ok_or_else(|| {
                last_err.unwrap_or_else(|| {
                    format!(
                        "{stem}: publisher_key_id '{}' for publisher '{}' not found in independent publisher pins",
                        manifest.publisher_key_id, manifest.publisher
                    )
                })
            })?;
            (
                sig_raw,
                None,
                VerifiedSignerMaterial::Pinned { dsa_pk, slh_pk },
            )
        }
    };

    // ALWAYS verify the OSCOWA2 raw archive Merkle tree integrity first, then bind its root
    // (or for Wave E encrypted org/private live pulls, the COWFS_IOC_SEND-authenticated encrypted
    // COWE source root) strictly to signed `manifest.root_digest_sha384`.
    let pulled =
        resolve_item_raw_bytes(item, &manifest, &format!("{stem}.raw"), transfer_dir, backend)?;
    let raw_bytes = pulled.bytes;
    let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes.clone())));
    let fsck = futures::executor::block_on(verify_archive_file(reader, &stem))
        .map_err(|e| format!("{stem}: OSCOWA2 archive verification error ({e:?})"))?;
    if !fsck.ok || fsck.root.is_empty() {
        return Err(format!(
            "{stem}: OSCOWA2 archive integrity check failed: {}",
            fsck.errors.join("; ")
        ));
    }
    match (
        &manifest.scope,
        pulled.authenticated_source_root_hex.as_deref(),
    ) {
        (CatalogScope::Org | CatalogScope::Private, Some(src_root)) => {
            if !src_root.eq_ignore_ascii_case(&manifest.root_digest_sha384) {
                return Err(format!(
                    "{stem}: authenticated encrypted source root SHA-384 '{src_root}' disagrees with signed manifest '{}'",
                    manifest.root_digest_sha384
                ));
            }
        }
        (_, src_root_opt) => {
            if !fsck.root.eq_ignore_ascii_case(&manifest.root_digest_sha384) {
                return Err(format!(
                    "{stem}: archive root SHA-384 '{}' disagrees with signed manifest '{}'",
                    fsck.root, manifest.root_digest_sha384
                ));
            }
            if let Some(src_root) = src_root_opt
                && !src_root.eq_ignore_ascii_case(&manifest.root_digest_sha384)
            {
                return Err(format!(
                    "{stem}: authenticated source root SHA-384 '{src_root}' disagrees with signed manifest '{}'",
                    manifest.root_digest_sha384
                ));
            }
        }
    }
    let verified_archive_root_hex = fsck.root;

    // B2: When optional kernel_json / kernel_file is present, enforce path safety AND verify
    // its mandatory dual PQC signature (`os.kernel.v4`) BEFORE staging to `/boot/`!
    let kernel_bytes_opt = resolve_optional_companion_bytes(
        item.kernel_json.as_ref(),
        item.kernel_file.as_deref(),
        &format!("{stem}.kernel.json"),
        transfer_dir,
        "kernel_file",
    )?;
    let verified_kernel = if let Some(kernel_bytes) = kernel_bytes_opt {
        let descriptor: WasmKernelDescriptor = serde_json::from_slice(&kernel_bytes)
            .map_err(|e| format!("{stem}: invalid WasmKernelDescriptor JSON: {e}"))?;
        descriptor
            .validate()
            .map_err(|e| format!("{stem}: invalid WasmKernelDescriptor: {e}"))?;
        let default_ksig = item
            .kernel_file
            .as_deref()
            .map(|rel| format!("{rel}.sig"))
            .unwrap_or_else(|| format!("{stem}.kernel.sig.json"));
        let ksig_bytes = resolve_optional_companion_bytes(
            item.kernel_sig_json.as_ref(),
            item.kernel_sig_file.as_deref(),
            &default_ksig,
            transfer_dir,
            "kernel_sig_file",
        )?
        .or_else(|| {
            if item.kernel_sig_file.is_none() {
                resolve_optional_companion_bytes(
                    None,
                    None,
                    &format!("{stem}.kernel.sig.json"),
                    transfer_dir,
                    "kernel_sig_file",
                )
                .ok()
                .flatten()
            } else {
                None
            }
        })
        .ok_or_else(|| {
            format!(
                "{stem}: kernel update missing mandatory dual PQC signature (kernel_sig_json / kernel_sig_file / {default_ksig})"
            )
        })?;
        let ksig: DualSignatureV4 = serde_json::from_slice(&ksig_bytes)
            .map_err(|e| format!("{stem}: invalid kernel DualSignatureV4: {e}"))?;
        if host_sec.is_key_revoked(&ksig.mldsa.key) || host_sec.is_key_revoked(&ksig.slh.key) {
            return Err(format!(
                "{stem}: kernel signing key is revoked in host out-of-/var SecurityStateRecord"
            ));
        }
        match &signer_material {
            VerifiedSignerMaterial::Official(trust) => {
                trust
                    .verify_dual(SIGNING_DOMAIN_KERNEL_V4, &kernel_bytes, &ksig_bytes)
                    .map_err(|e| format!("{stem}: kernel dual PQC verification failed: {e}"))?;
            }
            VerifiedSignerMaterial::Pinned { dsa_pk, slh_pk } => {
                ksig.verify_with_raw_keys(SIGNING_DOMAIN_KERNEL_V4, &kernel_bytes, dsa_pk, slh_pk)
                    .map_err(|e| format!("{stem}: kernel dual PQC verification failed: {e}"))?;
            }
        }
        Some(VerifiedKernelPayload {
            kernel_bytes,
            sig_bytes: ksig_bytes,
            descriptor,
        })
    } else {
        None
    };

    let verified_initramfs = if let Some(ref rel) = item.initramfs_file {
        let dir = transfer_dir.ok_or_else(|| {
            format!("{stem}: initramfs_file '{rel}' requires --transfer-dir")
        })?;
        let p = dir.join(rel);
        let initrd_bytes = fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let initrd_sha = os_sha256::sha384_hex(&initrd_bytes);
        let isig_bytes = resolve_optional_companion_bytes(
            None,
            item.initramfs_sig_file.as_deref(),
            &format!("{rel}.sig"),
            transfer_dir,
            "initramfs_sig_file",
        )?;
        let bound_by_signed_kernel = verified_kernel
            .as_ref()
            .is_some_and(|vk| vk.descriptor.initramfs_sha384.as_deref() == Some(initrd_sha.as_str()));
        if let Some(ref sig_b) = isig_bytes {
            let isig: DualSignatureV4 = serde_json::from_slice(sig_b)
                .map_err(|e| format!("{stem}: invalid initramfs DualSignatureV4: {e}"))?;
            if host_sec.is_key_revoked(&isig.mldsa.key) || host_sec.is_key_revoked(&isig.slh.key) {
                return Err(format!(
                    "{stem}: initramfs signing key is revoked in host out-of-/var SecurityStateRecord"
                ));
            }
            match &signer_material {
                VerifiedSignerMaterial::Official(trust) => {
                    trust
                        .verify_dual(SIGNING_DOMAIN_KERNEL_V4, &initrd_bytes, sig_b)
                        .map_err(|e| {
                            format!("{stem}: initramfs dual PQC verification failed: {e}")
                        })?;
                }
                VerifiedSignerMaterial::Pinned { dsa_pk, slh_pk } => {
                    isig.verify_with_raw_keys(SIGNING_DOMAIN_KERNEL_V4, &initrd_bytes, dsa_pk, slh_pk)
                        .map_err(|e| {
                            format!("{stem}: initramfs dual PQC verification failed: {e}")
                        })?;
                }
            }
        } else if !bound_by_signed_kernel {
            return Err(format!(
                "{stem}: initramfs_file '{rel}' must either match signed kernel descriptor initramfs_sha384 or carry a valid dual PQC .sig"
            ));
        }
        if let Some(ref vk) = verified_kernel
            && let Some(ref exp_sha) = vk.descriptor.initramfs_sha384
            && exp_sha != &initrd_sha
        {
            return Err(format!(
                "{stem}: initramfs_file SHA-384 '{initrd_sha}' disagrees with signed kernel descriptor '{exp_sha}'"
            ));
        }
        Some(VerifiedInitramfsPayload {
            bytes: initrd_bytes,
            sig_bytes: isig_bytes,
        })
    } else {
        None
    };

    Ok(VerifiedCandidate {
        manifest,
        manifest_bytes,
        sig_bytes,
        delegation_bytes,
        raw_bytes,
        verified_archive_root_hex,
        verified_kernel,
        verified_initramfs,
    })
}

fn slot_base_dir(kind: DdiKind, opts: &UpdateOptions) -> Result<&Path, String> {
    match kind {
        DdiKind::Sysext => Ok(&opts.extensions_dir),
        DdiKind::Confext => Ok(&opts.confexts_dir),
        DdiKind::App => Ok(&opts.apps_dir),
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

fn derive_rootfs_slot_volume_id(slug: &str, version: &str) -> Result<String, String> {
    let candidate = format!("sysupdate-{slug}-{version}");
    if abi::auth_v2::valid_id(&candidate) {
        return Ok(candidate);
    }
    let sanitized: String = candidate
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(120)
        .collect();
    if abi::auth_v2::valid_id(&sanitized) {
        Ok(sanitized)
    } else {
        Err(format!(
            "cannot derive valid os-cowfs volume UUID from '{slug}'/'{version}'"
        ))
    }
}

/// Resolve the active verified `(linux, initrd)` paths for rootfs-only updates so staged BLS
/// entries preserve the active signed UKI/kernel (keeping `uki_sha384` / `initrd_sha384` intact
/// for both signed full reboot and `--soft-reboot`, NEVER fabricating an unsigned UKI!).
fn resolve_active_verified_kernel_ref(
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> (String, Vec<String>) {
    let entries_dir = opts.esp_dir.join("loader/entries");
    let read_entry = |id: &str| -> Option<BlsEntry> {
        if !valid_bls_entry_id(id) {
            return None;
        }
        let text = fs::read_to_string(entries_dir.join(id)).ok()?;
        parse_bls_entry_with_source(BlsEntrySource::Local, id, &text).ok()
    };

    if let Ok(status) = backend.status()
        && let Some(active) = status.active_attempt
        && let Some(bare) = active.qualified_id.strip_prefix("local:")
        && let Some(entry) = read_entry(bare)
        && !entry.linux.is_empty()
    {
        return (entry.linux, entry.initrd);
    }

    if let Ok(loader_txt) = fs::read_to_string(opts.esp_dir.join("loader/loader.conf")) {
        let loader = parse_loader_conf(&loader_txt);
        if let Some(ref def_id) = loader.default
            && let Some(entry) = read_entry(def_id)
            && !entry.linux.is_empty()
        {
            return (entry.linux, entry.initrd);
        }
    }

    if let Ok(rd) = fs::read_dir(&entries_dir) {
        let mut parsed_entries = Vec::new();
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if let Some(entry) = read_entry(&name) {
                parsed_entries.push(entry);
            }
        }
        sort_bls_entries(&mut parsed_entries);
        if let Some(first) = parsed_entries.into_iter().find(|e| !e.linux.is_empty()) {
            return (first.linux, first.initrd);
        }
    }

    if opts.esp_dir == Path::new(DEFAULT_ESP_DIR)
        && let Ok(raw) = fs::read(abi::boot::ACTIVE_BOOT_ENTRY_PATH)
        && let Ok(entry) = serde_json::from_slice::<BlsEntry>(&raw)
        && !entry.linux.is_empty()
    {
        return (entry.linux, entry.initrd);
    }

    let default_linux = BOOT_DEFAULT_KERNEL_PATH
        .strip_prefix("/boot")
        .unwrap_or("/vmlinuz-os-wasm")
        .to_owned();
    (default_linux, Vec::new())
}

fn classify_sidecar_kind(name: &str) -> &'static str {
    if name.ends_with(".confext.raw") {
        "confext"
    } else if name.ends_with(".sysext.raw") {
        "sysext"
    } else if name.ends_with(".manifest.json") {
        "manifest"
    } else if name.ends_with(".sig.json") {
        "signature"
    } else if name.ends_with(".delegation.json") {
        "delegation"
    } else if name.ends_with(".cred") || name.ends_with(".creds") {
        "credential"
    } else if name.ends_with(".addon.wasm") || name.ends_with(".addon") {
        "addon"
    } else if name.ends_with(".raw") {
        "sysext"
    } else if name.ends_with(".conf") || name.ends_with(".cmdline") {
        "cmdline"
    } else if name.ends_with(".sig") {
        "signature"
    } else {
        "extra"
    }
}

fn discover_entry_extra_sidecars(
    esp_dir: &Path,
    entry_id: &str,
) -> Result<Vec<PreUnlockExtraSidecar>, String> {
    let extra_dir = esp_dir
        .join("loader/entries")
        .join(format!("{entry_id}.extra.d"));
    let meta = match fs::symlink_metadata(&extra_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("stat extra sidecar dir {}: {e}", extra_dir.display())),
    };
    if !meta.file_type().is_dir() {
        return Err(format!(
            "extra sidecar path {} is not a regular directory",
            extra_dir.display()
        ));
    }

    let mut sidecars = Vec::new();
    let rd = fs::read_dir(&extra_dir)
        .map_err(|e| format!("read extra sidecar dir {}: {e}", extra_dir.display()))?;
    for item in rd {
        let item = item.map_err(|e| format!("read extra sidecar entry: {e}"))?;
        let name = item.file_name().to_string_lossy().into_owned();
        if name.is_empty()
            || name.len() > 128
            || name.contains("..")
            || name.contains(['/', '\\', '\0'])
            || name.chars().any(char::is_control)
        {
            return Err(format!("invalid extra sidecar filename '{name}'"));
        }
        let path = item.path();
        let child_meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("stat extra sidecar {}: {e}", path.display()))?;
        if !child_meta.file_type().is_file() {
            return Err(format!(
                "extra sidecar {} must be a regular file",
                path.display()
            ));
        }
        let bytes = fs::read(&path)
            .map_err(|e| format!("read extra sidecar {}: {e}", path.display()))?;
        sidecars.push(PreUnlockExtraSidecar {
            kind: classify_sidecar_kind(&name).to_owned(),
            name,
            sha384: os_sha256::sha384_hex(&bytes),
        });
    }
    sidecars.sort_by(|a, b| {
        (a.kind.as_str(), a.name.as_str(), a.sha384.as_str())
            .cmp(&(b.kind.as_str(), b.name.as_str(), b.sha384.as_str()))
    });
    Ok(sidecars)
}

async fn read_archive_file_bounded(
    fs: &dyn Filesystem,
    rel_parts: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, Errno> {
    let cred = Cred::root();
    let mut cur = fs.root();
    for (idx, part) in rel_parts.iter().enumerate() {
        let entry = fs.lookup(&cred, &cur, part).await?;
        let is_last = idx + 1 == rel_parts.len();
        if entry.metadata.file_type == FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        if is_last {
            if entry.metadata.file_type != FileType::File {
                return Err(Errno::EINVAL);
            }
            if entry.metadata.size > max_bytes as u64 {
                return Err(Errno::EFBIG);
            }
            let mut ro = OpenOptions::new();
            ro.read(true);
            let open = fs.open(&cred, &entry.handle, &ro).await?;
            let mut out = Vec::new();
            let mut off = 0u64;
            let mut buf = vec![0u8; 65_536];
            loop {
                let n = match fs.read_at(&open, &mut buf, off).await {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = fs.release(&open).await;
                        return Err(e);
                    }
                };
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > max_bytes {
                    let _ = fs.release(&open).await;
                    return Err(Errno::EFBIG);
                }
                out.extend_from_slice(&buf[..n]);
                off = off.saturating_add(n as u64);
            }
            let _ = fs.release(&open).await;
            return Ok(out);
        }
        if entry.metadata.file_type != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        cur = entry.handle;
    }
    Err(Errno::ENOENT)
}

/// Discover staged `<entry_id>.extra.d/` early Stage 1 `confext` layers that `os-native` will
/// verify, mount into `/run/os/early-confexts/`, and measure into PCR 13 strictly before `/var`
/// unlock, matching `ext_ctl::build_verified_stage1_extra_memfs` and
/// `ext_ctl::verify_early_extra_confexts`.
fn discover_stage1_early_confexts(
    esp_dir: &Path,
    entry_id: &str,
    effective_cmdline: &str,
) -> Result<Vec<PreUnlockStage1Confext>, String> {
    let parsed_selectors = parse_ext_selectors(effective_cmdline, "os.confext")
        .map_err(|e| format!("invalid os.confext= selector in effective cmdline: {e}"))?;
    if parsed_selectors
        .iter()
        .any(|s| matches!(s, ExtSelector::None))
    {
        return Ok(Vec::new());
    }
    let mut explicit_includes: BTreeSet<String> = BTreeSet::new();
    let mut pinned_versions: BTreeMap<String, String> = BTreeMap::new();
    let mut excluded: BTreeSet<String> = BTreeSet::new();
    for sel in &parsed_selectors {
        match sel {
            ExtSelector::None => {}
            ExtSelector::Include(n) => {
                explicit_includes.insert(n.clone());
            }
            ExtSelector::PinVersion { name, version } => {
                explicit_includes.insert(name.clone());
                pinned_versions.insert(name.clone(), version.clone());
            }
            ExtSelector::Exclude(n) => {
                excluded.insert(n.clone());
            }
        }
    }
    let restrict_to_includes = !explicit_includes.is_empty();

    let extra_dir = esp_dir
        .join("loader/entries")
        .join(format!("{entry_id}.extra.d"));
    let meta = match fs::symlink_metadata(&extra_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("stat extra sidecar dir {}: {e}", extra_dir.display())),
    };
    if !meta.file_type().is_dir() {
        return Ok(Vec::new());
    }

    let mut file_names: BTreeSet<String> = BTreeSet::new();
    let rd = fs::read_dir(&extra_dir)
        .map_err(|e| format!("read extra sidecar dir {}: {e}", extra_dir.display()))?;
    for item in rd {
        let item = item.map_err(|e| format!("read extra sidecar entry: {e}"))?;
        let name = item.file_name().to_string_lossy().into_owned();
        if item
            .path()
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_file())
        {
            file_names.insert(name);
        }
    }

    let mut sysext_stems: BTreeSet<String> = BTreeSet::new();
    let mut groups: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
    for name in &file_names {
        if let Some(stem) = name.strip_suffix(".sysext.raw")
            && !stem.is_empty()
        {
            sysext_stems.insert(stem.to_owned());
        }
    }
    for name in &file_names {
        let Some(stem) = name.strip_suffix(".confext.raw") else {
            continue;
        };
        if stem.is_empty() || stem.starts_with('.') {
            continue;
        }
        let ext_name = stem.split('_').next().unwrap_or(stem);
        if !valid_ext_selector_slug(ext_name) {
            continue;
        }
        let raw_name = format!("{stem}.raw");
        let Some(ver) = parse_vpick_filename(&raw_name, ext_name) else {
            continue;
        };
        let file_ver = (!ver.is_empty()).then_some(ver);
        groups
            .entry(ext_name.to_owned())
            .or_default()
            .push((stem.to_owned(), file_ver));
    }

    if groups.is_empty() {
        return Ok(Vec::new());
    }

    struct VerifiedEarlyCandidate {
        version: String,
        raw_path: String,
        root_digest_sha384: String,
    }

    let mut out: Vec<PreUnlockStage1Confext> = Vec::new();
    for (ext_name, raw_candidates) in groups {
        let name_allowed = !excluded.contains(&ext_name)
            && (!restrict_to_includes || explicit_includes.contains(&ext_name));
        if !name_allowed {
            continue;
        }
        let pinned_ver = pinned_versions.get(&ext_name);
        let mut verified_for_name: Vec<VerifiedEarlyCandidate> = Vec::new();

        for (stem, file_ver) in raw_candidates {
            let manifest_file = {
                let explicit = format!("{stem}.confext.manifest.json");
                let shared = format!("{stem}.manifest.json");
                if file_names.contains(&explicit) {
                    Some(explicit)
                } else if !sysext_stems.contains(&stem) && file_names.contains(&shared) {
                    Some(shared)
                } else {
                    None
                }
            };
            let Some(manifest_file) = manifest_file else {
                continue;
            };
            let Ok(manifest_bytes) = fs::read(extra_dir.join(&manifest_file)) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_slice::<CatalogDdiManifestV4>(&manifest_bytes)
            else {
                continue;
            };
            if manifest.kind != DdiKind::Confext || manifest.slug != ext_name {
                continue;
            }
            if let Some(ref fv) = file_ver
                && fv != &manifest.version
            {
                continue;
            }

            let Ok(raw_bytes) = fs::read(extra_dir.join(format!("{stem}.confext.raw"))) else {
                continue;
            };
            let reader = Rc::new(SliceArchiveReader(Rc::new(raw_bytes)));
            let clock = Rc::new(|| abi::fs::Timespec { sec: 0, nsec: 0 });
            let cfg = CowFsConfig::local_native(clock);
            let inspected = futures::executor::block_on(async {
                let archive_cowfs =
                    open_archive_cowfs(reader, format!("early-confext:{ext_name}"), cfg)
                        .await
                        .ok()?;
                let root_digest_sha384 = cowfs::digest_to_hex(&archive_cowfs.current_head().root);
                if !manifest
                    .root_digest_sha384
                    .eq_ignore_ascii_case(&root_digest_sha384)
                {
                    return None;
                }
                let rel_path = ExtensionClass::Confext.release_file_path(&ext_name);
                let rel_parts: Vec<&str> = rel_path.trim_start_matches('/').split('/').collect();
                let rel_bytes =
                    read_archive_file_bounded(&archive_cowfs, &rel_parts, MAX_OS_RELEASE_BYTES)
                        .await
                        .ok()?;
                let ext_rel = ExtensionRelease::parse_bytes(&rel_bytes).ok()?;
                ext_rel.validate().ok()?;
                if !ext_rel.sysext_scope.contains(&ExtensionScope::Initrd) {
                    return None;
                }
                Some(root_digest_sha384)
            });

            if let Some(root_digest_sha384) = inspected {
                verified_for_name.push(VerifiedEarlyCandidate {
                    version: manifest.version,
                    raw_path: format!("/.extra/confext/{stem}.raw"),
                    root_digest_sha384,
                });
            }
        }

        verified_for_name.sort_by(|a, b| {
            compare_vpick_version(&b.version, &a.version)
                .then_with(|| b.raw_path.cmp(&a.raw_path))
        });
        if let Some(winner) = verified_for_name
            .into_iter()
            .find(|c| pinned_ver.is_none_or(|p| p == &c.version))
        {
            out.push(PreUnlockStage1Confext {
                name: ext_name,
                version: winner.version,
                root_digest_sha384: winner.root_digest_sha384,
            });
        }
    }

    out.sort();
    Ok(out)
}

fn find_event_log_value(
    log: Option<&TpmEventLogResp>,
    event_type: &str,
    prefix: &str,
) -> Option<String> {
    let log = log?;
    log.events.iter().rev().find_map(|ev| {
        if ev.event_type == event_type {
            ev.description
                .strip_prefix(prefix)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            None
        }
    })
}

fn build_next_boot_pre_unlock_input(
    cand: &VerifiedCandidate,
    entry: &BlsEntry,
    cmdline: &str,
    live_sec: &SecurityStateRecord,
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> Result<PreUnlockMeasurementInput, String> {
    let event_log = backend.tpm_event_log().ok();
    let boot_status = backend.status().ok();
    let locked_policy: Option<LockedBootPolicy> = if opts.esp_dir == Path::new(DEFAULT_ESP_DIR) {
        fs::read(BOOT_POLICY_PATH)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
    } else {
        None
    };

    let (esp_kernel_desc, esp_kernel_raw) = if cand.verified_kernel.is_none() {
        let linux_abs = opts.esp_dir.join(entry.linux.trim_start_matches('/'));
        match fs::read(&linux_abs) {
            Ok(bytes) => {
                let desc = serde_json::from_slice::<WasmKernelDescriptor>(&bytes).ok();
                (desc, Some(bytes))
            }
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let uki_sha384 = cand
        .verified_kernel
        .as_ref()
        .map(|vk| vk.descriptor.sha384.clone())
        .or_else(|| esp_kernel_desc.as_ref().map(|d| d.sha384.clone()))
        .or_else(|| esp_kernel_raw.as_deref().map(os_sha256::sha384_hex))
        .or_else(|| {
            boot_status
                .as_ref()
                .and_then(|s| s.active_attempt.as_ref())
                .map(|a| a.uki_sha384.clone())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            locked_policy
                .as_ref()
                .map(|p| p.uki_sha384.clone())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| find_event_log_value(event_log.as_ref(), "uki", "stage0 uki sha384="))
        .unwrap_or_else(|| cand.verified_archive_root_hex.clone());

    let release_id =
        find_event_log_value(event_log.as_ref(), "release-manifest", "release manifest id=")
            .unwrap_or_else(|| format!("{}-{}", cand.manifest.slug, cand.manifest.version));

    let initramfs_sha384 = cand
        .verified_initramfs
        .as_ref()
        .map(|vi| os_sha256::sha384_hex(&vi.bytes))
        .or_else(|| {
            cand.verified_kernel
                .as_ref()
                .and_then(|vk| vk.descriptor.initramfs_sha384.clone())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            esp_kernel_desc
                .as_ref()
                .and_then(|d| d.initramfs_sha384.clone())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            let rel = entry.initrd.first()?;
            let abs = opts.esp_dir.join(rel.trim_start_matches('/'));
            let bytes = fs::read(&abs).ok()?;
            if let Ok(desc) = serde_json::from_slice::<WasmKernelDescriptor>(&bytes) {
                Some(desc.sha384)
            } else {
                Some(os_sha256::sha384_hex(&bytes))
            }
        })
        .or_else(|| {
            boot_status
                .as_ref()
                .and_then(|s| s.active_attempt.as_ref())
                .and_then(|a| a.initrd_sha384.clone())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            locked_policy
                .as_ref()
                .and_then(|p| p.initrd_sha384.clone())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| find_event_log_value(event_log.as_ref(), "initramfs", "initramfs sha384="))
        .unwrap_or_default();

    let kernel_desc = cand
        .verified_kernel
        .as_ref()
        .map(|vk| &vk.descriptor)
        .or(esp_kernel_desc.as_ref());
    let cmdline_override =
        (entry.options.is_empty() && !cmdline.trim().is_empty()).then_some(cmdline);
    let effective_cmdline =
        resolve_effective_cmdline_with_kernel(entry, kernel_desc, cmdline_override)
            .map_err(|e| format!("resolve next-boot effective cmdline: {e}"))?;

    let extra_sidecars = discover_entry_extra_sidecars(&opts.esp_dir, &entry.id)?;
    let stage1_early_confexts =
        discover_stage1_early_confexts(&opts.esp_dir, &entry.id, &effective_cmdline)?;

    Ok(PreUnlockMeasurementInput {
        uki_sha384,
        release_id,
        initramfs_sha384,
        effective_cmdline,
        committed_trust_sha384: live_sec
            .committed_trust_sha384
            .clone()
            .filter(|s| !s.is_empty()),
        extra_sidecars,
        stage1_early_confexts,
    })
}

/// Predict pre-unlock PCRs 11, 12, and 13 sequentially from canonical
/// `os_abi::tpm_ctl::build_pre_unlock_measurement_events` (`PCR_new = H(PCR_old || H(payload))`),
/// matching `os_tpm2::predict_pre_unlock_pcrs` and `os-native` live boot measurements byte-for-byte.
fn predict_pre_unlock_pcrs_from_input(
    bank: PcrBank,
    input: &PreUnlockMeasurementInput,
) -> BTreeMap<u8, String> {
    let events = build_pre_unlock_measurement_events(input);
    let mut regs: BTreeMap<u8, Vec<u8>> = PRE_UNLOCK_PCRS
        .iter()
        .map(|&pcr| (pcr, vec![0u8; bank.digest_len()]))
        .collect();
    for ev in &events {
        let ev_digest = hash_for_bank(bank, &ev.payload);
        if let Some(reg) = regs.get_mut(&ev.pcr) {
            *reg = extend_pcr_digest(bank, reg, &ev_digest);
        }
    }
    regs.into_iter()
        .map(|(pcr, val)| (pcr, encode_hex_lower(&val)))
        .collect()
}

fn predict_next_boot_pre_unlock_pcrs(
    bank: PcrBank,
    cand: &VerifiedCandidate,
    entry: &BlsEntry,
    cmdline: &str,
    live_sec: &SecurityStateRecord,
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> Result<BTreeMap<u8, String>, String> {
    let input = build_next_boot_pre_unlock_input(cand, entry, cmdline, live_sec, opts, backend)?;
    Ok(predict_pre_unlock_pcrs_from_input(bank, &input))
}

fn stage_bls_entry_and_register_tries(
    cand: &VerifiedCandidate,
    live_sec: &SecurityStateRecord,
    opts: &UpdateOptions,
    backend: &mut impl SysupdateBackend,
) -> Result<(String, String, bool), String> {
    let entry_id = format!("{}-{}.conf", cand.manifest.slug, cand.manifest.version);
    if !valid_bls_entry_id(&entry_id) {
        return Err(format!("derived BLS entry ID '{entry_id}' is invalid"));
    }
    let qualified_id = format!("local:{entry_id}");
    let slot_vol_id = derive_rootfs_slot_volume_id(&cand.manifest.slug, &cand.manifest.version)?;
    let entry_path = opts.esp_dir.join("loader/entries").join(&entry_id);
    let loader_conf_path = opts.esp_dir.join("loader/loader.conf");

    let mut cmdline = format!(
        "root=cowfs:UUID={slot_vol_id} ro init=/usr/bin/init os.release_version={}",
        cand.manifest.version
    );
    if let Some(seq) = cand.manifest.release_seq {
        cmdline.push_str(&format!(" os.release_seq={seq}"));
    }
    // B2 defense-in-depth: guarantee staged BLS `options` ALWAYS parses cleanly via abi::boot!
    parse_root_target_from_cmdline(&cmdline)
        .map_err(|e| format!("generated BLS cmdline '{cmdline}' rejected by boot parser: {e}"))?;

    struct KernelWritePlan {
        uki_abs: PathBuf,
        uki_bytes: Vec<u8>,
        uki_sig_abs: PathBuf,
        uki_sig_bytes: Vec<u8>,
    }
    let (linux_rel, mut initrd_rels, kernel_write_plan) = match &cand.verified_kernel {
        Some(vk) => {
            let uki_rel = format!("/vmlinuz-uki-{}-{}", cand.manifest.slug, cand.manifest.version);
            let uki_abs = opts.esp_dir.join(uki_rel.trim_start_matches('/'));
            let uki_sig_abs = opts
                .esp_dir
                .join(format!("{}.sig", uki_rel.trim_start_matches('/')));
            (
                uki_rel,
                Vec::new(),
                Some(KernelWritePlan {
                    uki_abs,
                    uki_bytes: vk.kernel_bytes.clone(),
                    uki_sig_abs,
                    uki_sig_bytes: vk.sig_bytes.clone(),
                }),
            )
        }
        None => {
            let (active_linux, active_initrd) = resolve_active_verified_kernel_ref(opts, backend);
            (active_linux, active_initrd, None)
        }
    };

    let initrd_write_plan = if let Some(ref vi) = cand.verified_initramfs {
        let initrd_rel = format!("/initramfs-{}-{}", cand.manifest.slug, cand.manifest.version);
        let initrd_abs = opts.esp_dir.join(initrd_rel.trim_start_matches('/'));
        let initrd_sig_abs = vi
            .sig_bytes
            .as_ref()
            .map(|_| opts.esp_dir.join(format!("{}.sig", initrd_rel.trim_start_matches('/'))));
        initrd_rels = vec![initrd_rel];
        Some((initrd_abs, vi.bytes.clone(), initrd_sig_abs, vi.sig_bytes.clone()))
    } else {
        None
    };

    let entry = BlsEntry {
        id: entry_id.clone(),
        qualified_id: qualified_id.clone(),
        source: BlsEntrySource::Local,
        title: format!("OS {} ({})", cand.manifest.slug, cand.manifest.version),
        version: Some(cand.manifest.version.clone()),
        sort_key: Some(cand.manifest.slug.clone()),
        linux: linux_rel,
        initrd: initrd_rels,
        options: vec![cmdline.clone()],
        machine_id: None,
        architecture: cand.manifest.architecture.clone(),
    };
    let entry_text = format_bls_entry(&entry);

    let mut pcrlock_updated = false;
    if !opts.dry_run {
        // Materialize verified rootfs DDI into real local `os-cowfs` slot volume BEFORE flipping
        // `/boot/loader/loader.conf` default so boot never points at an absent volume!
        backend.materialize_rootfs_volume(
            &slot_vol_id,
            &cand.manifest,
            &cand.verified_archive_root_hex,
            &cand.raw_bytes,
        )?;

        if let Some(KernelWritePlan {
            uki_abs,
            uki_bytes,
            uki_sig_abs,
            uki_sig_bytes,
        }) = kernel_write_plan
        {
            write_file_atomic_mode(&uki_abs, &uki_bytes, 0o644)
                .map_err(|e| format!("write {}: {e}", uki_abs.display()))?;
            write_file_atomic_mode(&uki_sig_abs, &uki_sig_bytes, 0o644)
                .map_err(|e| format!("write {}: {e}", uki_sig_abs.display()))?;
        }
        if let Some((initrd_abs, initrd_bytes, initrd_sig_abs, initrd_sig_bytes)) = initrd_write_plan
        {
            write_file_atomic_mode(&initrd_abs, &initrd_bytes, 0o644)
                .map_err(|e| format!("write {}: {e}", initrd_abs.display()))?;
            if let (Some(sig_path), Some(sig_bytes)) = (initrd_sig_abs, initrd_sig_bytes) {
                write_file_atomic_mode(&sig_path, &sig_bytes, 0o644)
                    .map_err(|e| format!("write {}: {e}", sig_path.display()))?;
            }
        }

        // Phase 6 (#137): When `/dev/tpm-ctl` reports an active TPM2, pre-authorize and persist
        // the staged next-boot pre-unlock PCR 11/12/13 digests in `pcrlock` (`PolicyAuthorize`,
        // `prune_others: false`) BEFORE committing the BLS entry, boot tries, or `loader.conf`
        // default switch so a failed policy write NEVER selects an un-unlockable entry!
        let tpm_status = backend
            .tpm_status()
            .map_err(|e| format_tpm_ctl_err(&opts.prog, &e))?;
        if tpm_status.has_tpm2 {
            let bank = tpm_status.active_bank.unwrap_or(PcrBank::Sha384);
            let expected_pcrs = predict_next_boot_pre_unlock_pcrs(
                bank,
                cand,
                &entry,
                &cmdline,
                live_sec,
                opts,
                backend,
            )?;
            let pcrlock_req = TpmPcrlockUpdateReq {
                policy_id: qualified_id.clone(),
                expected_pcrs,
                prune_others: false,
            };
            backend
                .tpm_pcrlock_update(&pcrlock_req)
                .map_err(|e| format_tpm_ctl_err(&opts.prog, &e))?;
            pcrlock_updated = true;
        }

        write_file_atomic_mode(&entry_path, entry_text.as_bytes(), 0o644)
            .map_err(|e| format!("write {}: {e}", entry_path.display()))?;

        let reg_req = BootRegisterTriesReq {
            qualified_id: qualified_id.clone(),
            tries_left: DEFAULT_BOOT_TRIES,
            release_seq: cand.manifest.release_seq,
        };
        backend
            .register_tries(&reg_req)
            .map_err(|e| format_boot_ctl_err(&opts.prog, &e))?;

        let mut loader = fs::read_to_string(&loader_conf_path)
            .ok()
            .map(|s| parse_loader_conf(&s))
            .unwrap_or_default();
        loader.default = Some(entry_id);
        let loader_text = format_loader_conf(&loader);
        write_file_atomic_mode(&loader_conf_path, loader_text.as_bytes(), 0o644)
            .map_err(|e| format!("write {}: {e}", loader_conf_path.display()))?;
    }

    Ok((qualified_id, slot_vol_id, pcrlock_updated))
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
    // 2. Keep any non-Bad staged default entry referenced by `loader.conf`.
    // 3. Always retain >= 1 blessed (Good) fallback entry satisfying release_seq >= sec.min_release_seq!
    let mut protected_qids: BTreeSet<String> = BTreeSet::new();
    if let Some(ref aq) = active_qid {
        protected_qids.insert(aq.clone());
    }
    let loader_default_qid = fs::read_to_string(opts.esp_dir.join("loader/loader.conf"))
        .ok()
        .and_then(|s| parse_loader_conf(&s).default)
        .filter(|id| valid_bls_entry_id(id))
        .map(|id| format!("local:{id}"));
    if let Some(ref dq) = loader_default_qid
        && bls_entries.iter().any(|e| format!("local:{}", e.id) == *dq)
        && !status
            .entries
            .get(dq)
            .is_some_and(|r| r.status == BootAttemptStatus::Bad && r.tries_left == 0)
    {
        protected_qids.insert(dq.clone());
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

    // Phase 6 (#137): Once the active slot is blessed (`Good`), refresh its live `pcrlock` policy.
    // NEVER pass `prune_others: true` while any staged unblessed entry or retained blessed
    // fallback entry still remains in `/boot/loader/entries/` (so selectable entries never lose
    // their TPM2 `/var` unlock policies); only prune superseded policies once a single active
    // blessed entry remains!
    let has_other_retained_entry = bls_entries.iter().any(|entry| {
        let qid = format!("local:{}", entry.id);
        protected_qids.contains(&qid) && Some(&qid) != active_qid.as_ref()
    });
    let allow_prune_others = !has_other_retained_entry
        && fallback_blessed_qid.is_none()
        && loader_default_qid
            .as_deref()
            .is_none_or(|dq| Some(dq) == active_qid.as_deref());
    let mut pcrlock_pruned: Vec<String> = Vec::new();
    let mut pcrlock_updated = false;
    if !opts.dry_run
        && let Some(ref active) = status.active_attempt
        && active.status == BootAttemptStatus::Good
    {
        let tpm_status = match backend.tpm_status() {
            Ok(s) => s,
            Err(e) => return (None, Some(format_tpm_ctl_err(&opts.prog, &e)), 1),
        };
        if tpm_status.has_tpm2 {
            let live_pcrs = match backend.tpm_read_pcrs(&TpmReadPcrsReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: tpm_status.active_bank,
            }) {
                Ok(p) => p,
                Err(e) => return (None, Some(format_tpm_ctl_err(&opts.prog, &e)), 1),
            };
            let req = TpmPcrlockUpdateReq {
                policy_id: active.qualified_id.clone(),
                expected_pcrs: live_pcrs.pcrs,
                prune_others: allow_prune_others,
            };
            match backend.tpm_pcrlock_update(&req) {
                Ok(resp) => {
                    pcrlock_pruned = resp.pruned_policies;
                    pcrlock_updated = true;
                }
                Err(e) => return (None, Some(format_tpm_ctl_err(&opts.prog, &e)), 1),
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
        "pcrlock_updated": pcrlock_updated,
        "pcrlock_pruned": pcrlock_pruned,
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
                let mut materialized_vol: Option<String> = None;
                let mut pcrlock_updated = false;
                match cand.manifest.kind {
                    DdiKind::Sysext => need_refresh_sysext = true,
                    DdiKind::Confext => need_refresh_confext = true,
                    DdiKind::App => {}
                    DdiKind::Rootfs | DdiKind::Boot => {
                        match stage_bls_entry_and_register_tries(cand, &live_sec, &opts, backend) {
                            Ok((qid, vol_id, updated_pcrlock)) => {
                                last_bls_qid = Some(qid.clone());
                                registered_qid = Some(qid);
                                materialized_vol = Some(vol_id);
                                pcrlock_updated = updated_pcrlock;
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
                    "slot_volume_id": materialized_vol,
                    "bls_qualified_id": registered_qid,
                    "tries_registered": registered_qid.as_ref().map(|_| DEFAULT_BOOT_TRIES),
                    "pcrlock_updated": pcrlock_updated,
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
    use abi::boot::{RootTarget, default_uki_descriptor};
    use abi::boot_ctl::{ActiveBootAttempt, BootEntryAttemptRecord};
    use abi::fs::Timespec;
    use cowfs::archive_pack::{
        CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
    };
    use cowfs::oci_client::{
        ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CATALOG_DDI_VERSION, ColdRootDelegationV4, Detached,
        ENCRYPTION_MODE_ENCRYPTED, ENCRYPTION_MODE_PUBLIC_UNENCRYPTED, OFFICIAL_PUBLISHER,
        SIGNING_DOMAIN_CATALOG_DDI_V4, SIGNING_DOMAIN_DELEGATION_V4, SIGNATURE_VERSION,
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
        cloud_responses: BTreeMap<String, CloudApiIoctlResp>,
        live_downloads: BTreeMap<String, PulledDdi>,
        materialized_volumes: Vec<(String, String)>,
        tpm: Option<crate::tpm_ctl_client::test_support::MockTpmCtlBackend>,
        fail_pcrlock_update: bool,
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
                cloud_responses: BTreeMap::new(),
                live_downloads: BTreeMap::new(),
                materialized_volumes: Vec::new(),
                tpm: None,
                fail_pcrlock_update: false,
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
        fn cloud_get(&mut self, path: &str) -> Result<CloudApiIoctlResp, String> {
            if let Some(resp) = self.cloud_responses.get(path) {
                return Ok(resp.clone());
            }
            Err(format!("offline in unit test (no mock for '{path}')"))
        }
        fn download_live_ddi(
            &mut self,
            manifest: &CatalogDdiManifestV4,
            _item: &FeedItem,
        ) -> Result<PulledDdi, String> {
            let key = format!("{}_{}", manifest.slug, manifest.version);
            self.live_downloads
                .get(&key)
                .cloned()
                .ok_or_else(|| format!("no mocked live download for '{key}'"))
        }
        fn materialize_rootfs_volume(
            &mut self,
            volume_id: &str,
            _manifest: &CatalogDdiManifestV4,
            expected_archive_root_hex: &str,
            _raw_bytes: &[u8],
        ) -> Result<(), String> {
            self.materialized_volumes
                .push((volume_id.to_owned(), expected_archive_root_hex.to_owned()));
            Ok(())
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
        fn tpm_status(&mut self) -> io::Result<TpmStatusResp> {
            match self.tpm.as_mut() {
                Some(tpm) => tpm.status(),
                None => SoftwareVaultTpmCtlBackend.status(),
            }
        }
        fn tpm_read_pcrs(&mut self, req: &TpmReadPcrsReq) -> io::Result<TpmReadPcrsResp> {
            match self.tpm.as_mut() {
                Some(tpm) => tpm.read_pcrs(req),
                None => SoftwareVaultTpmCtlBackend.read_pcrs(req),
            }
        }
        fn tpm_event_log(&mut self) -> io::Result<TpmEventLogResp> {
            match self.tpm.as_mut() {
                Some(tpm) => tpm.event_log(),
                None => SoftwareVaultTpmCtlBackend.event_log(),
            }
        }
        fn tpm_pcrlock_update(
            &mut self,
            req: &TpmPcrlockUpdateReq,
        ) -> io::Result<TpmPcrlockUpdateResp> {
            if self.fail_pcrlock_update {
                return Err(crate::bless_boot::errno_io(
                    Errno::EIO,
                    "simulated pcrlock persist failure",
                ));
            }
            match self.tpm.as_mut() {
                Some(tpm) => tpm.pcrlock_update(req),
                None => SoftwareVaultTpmCtlBackend.pcrlock_update(req),
            }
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
            release_seq: Some(release_seq),
            root_digest_sha384: Some(root_sha),
            ..Default::default()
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
                    "subject_org_id": "org-test",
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

    fn make_test_cowpack(slug: &str, version: &str, release_seq: u64) -> (Vec<u8>, String) {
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
                path: "usr/version.txt".into(),
                kind: CowPackEntryKind::File(format!("{slug}:{version}:{release_seq}\n").into_bytes()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: zero,
                xattrs: BTreeMap::new(),
            },
        ];
        let (raw, res) = pack_entries_to_cowpack_vec(
            &entries,
            &CowPackOptions {
                volume_uuid: format!("test-{slug}-{version}"),
                ..CowPackOptions::default()
            },
        )
        .unwrap();
        (raw, cowfs::digest_to_hex(&res.root_digest))
    }

    fn make_trust_json(
        root_bundle: &PublisherKeyBundle,
        release_bundle: &PublisherKeyBundle,
        epoch: u64,
        min_release_seq: u64,
        revoked: &[&str],
    ) -> Vec<u8> {
        let rpk = root_bundle.public_keys();
        let rel_pk = release_bundle.public_keys();
        serde_json::to_vec(&json!({
            "format": "os.trust",
            "version": 4,
            "epoch": epoch,
            "min_release_seq": min_release_seq,
            "root_mldsa_keys": {
                rpk.dsa_kid_hex: {
                    "alg": ALG_ML_DSA_87,
                    "public_key": URL_SAFE_NO_PAD.encode(&rpk.ml_dsa_87_pk),
                }
            },
            "root_slh_keys": {
                rpk.slh_kid_hex: {
                    "alg": ALG_SLH_DSA_SHA2_256S,
                    "public_key": URL_SAFE_NO_PAD.encode(&rpk.slh_dsa_sha2_256s_pk),
                }
            },
            "release_keys": {
                rel_pk.dsa_kid_hex: {
                    "alg": ALG_ML_DSA_87,
                    "public_key": URL_SAFE_NO_PAD.encode(&rel_pk.ml_dsa_87_pk),
                }
            },
            "release_slh_keys": {
                rel_pk.slh_kid_hex: {
                    "alg": ALG_SLH_DSA_SHA2_256S,
                    "public_key": URL_SAFE_NO_PAD.encode(&rel_pk.slh_dsa_sha2_256s_pk),
                }
            },
            "revoked": revoked,
            "min_delegation_revocation_seq": 0,
            "revoked_delegations": [],
            "delegations": []
        }))
        .unwrap()
    }

    fn make_signed_delegation(
        cold_root: &PublisherKeyBundle,
        delegate: &PublisherKeyBundle,
        delegation_id: &str,
        publisher_key_id: &str,
    ) -> SignedColdRootDelegationV4 {
        let rpk = cold_root.public_keys();
        let dpk = delegate.public_keys();
        let delegation = ColdRootDelegationV4 {
            version: SIGNATURE_VERSION,
            delegation_id: delegation_id.to_owned(),
            scope: CatalogScope::OfficialPublic.as_str().to_owned(),
            publisher: OFFICIAL_PUBLISHER.to_owned(),
            publisher_key_id: publisher_key_id.to_owned(),
            key_epoch: 1,
            dsa_kid_hex: dpk.dsa_kid_hex.clone(),
            slh_kid_hex: dpk.slh_kid_hex.clone(),
            ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&dpk.ml_dsa_87_pk),
            slh_dsa_sha2_256s_pk_b64: URL_SAFE_NO_PAD.encode(&dpk.slh_dsa_sha2_256s_pk),
            not_before: 1_699_000_000,
            expires_at: 1_710_000_000,
            revocation_seq: 1,
        };
        let transcript = delegation.transcript().unwrap();
        let (dsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
            cold_root,
            &transcript,
            SIGNING_DOMAIN_DELEGATION_V4.as_bytes(),
        )
        .unwrap();
        SignedColdRootDelegationV4 {
            delegation,
            signature: DualSignatureV4 {
                version: SIGNATURE_VERSION,
                domain: SIGNING_DOMAIN_DELEGATION_V4.to_owned(),
                mldsa: Detached {
                    format: "os.signature".into(),
                    version: SIGNATURE_VERSION,
                    alg: ALG_ML_DSA_87.into(),
                    key: rpk.dsa_kid_hex,
                    signature: URL_SAFE_NO_PAD.encode(&dsa_sig),
                },
                slh: Detached {
                    format: "os.signature".into(),
                    version: SIGNATURE_VERSION,
                    alg: ALG_SLH_DSA_SHA2_256S.into(),
                    key: rpk.slh_kid_hex,
                    signature: URL_SAFE_NO_PAD.encode(&slh_sig),
                },
            },
        }
    }

    fn make_rotation_record_json(
        prev_trust_raw: &[u8],
        next_trust_raw: &[u8],
        next_epoch: u64,
        cold_root: &PublisherKeyBundle,
    ) -> Value {
        let rpk = cold_root.public_keys();
        let rot_payload = serde_json::to_vec(&json!({
            "format": "os.trust.rotation",
            "version": 3,
            "epoch": next_epoch,
            "previous_trust_sha384": os_sha256::sha384_hex(prev_trust_raw),
            "trust_b64": URL_SAFE_NO_PAD.encode(next_trust_raw),
        }))
        .unwrap();
        let (dsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
            cold_root,
            &rot_payload,
            b"os.trust.rotation.v3",
        )
        .unwrap();
        json!([{
            "payload_b64": URL_SAFE_NO_PAD.encode(&rot_payload),
            "signature": {
                "format": "os.rotation-signatures",
                "version": 3,
                "mldsa": {
                    "format": "os.signature",
                    "version": SIGNATURE_VERSION,
                    "alg": ALG_ML_DSA_87,
                    "key": rpk.dsa_kid_hex,
                    "signature": URL_SAFE_NO_PAD.encode(&dsa_sig),
                },
                "slh": {
                    "format": "os.signature",
                    "version": SIGNATURE_VERSION,
                    "alg": ALG_SLH_DSA_SHA2_256S,
                    "key": rpk.slh_kid_hex,
                    "signature": URL_SAFE_NO_PAD.encode(&slh_sig),
                }
            }
        }])
    }

    #[test]
    fn b1_live_worker_hydrate_catalog_item_parses_strings_sigs_and_downloads_payload() {
        let root = temp_dir("b1-live");
        let esp = root.join("boot");
        let exts = root.join("extensions");
        let confs = root.join("confexts");
        let machs = root.join("machines");
        let cache_dir = root.join("cache");
        let trust_file = root.join("os.trust.json");

        let cold_root = PublisherKeyBundle::generate().unwrap();
        let official_delegate = PublisherKeyBundle::generate().unwrap();
        let org_bundle = PublisherKeyBundle::generate().unwrap();
        let trust_raw = make_trust_json(&cold_root, &cold_root, 1, 1, &[]);
        fs::write(&trust_file, &trust_raw).unwrap();

        let del = make_signed_delegation(&cold_root, &official_delegate, "del-off-1", "official-del-1");
        let del_str = serde_json::to_string(&del).unwrap();

        // 1. Official live Worker `hydrate_catalog_item`-shaped item: stringified manifest_json
        //    + stringified delegation_json + mldsa_sig_b64/slh_sig_b64 + (tenant, volume_id) + oci_ref.
        let (off_raw, off_root) = make_test_cowpack("base-ext", "3.0", 7);
        let off_manifest = CatalogDdiManifestV4 {
            schema_version: CATALOG_DDI_VERSION,
            publisher: OFFICIAL_PUBLISHER.into(),
            scope: CatalogScope::OfficialPublic,
            kind: DdiKind::Sysext,
            slug: "base-ext".into(),
            version: "3.0".into(),
            publisher_key_id: "official-del-1".into(),
            key_epoch: 1,
            root_digest_sha384: off_root.clone(),
            encryption_mode: Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
            oci_ref: Some("official/base-ext@sha256:1111111111111111111111111111111111111111111111111111111111111111".into()),
            volume_id: Some("vol-off-base-ext".into()),
            tenant: Some("org-official".into()),
            description: Some("Official live update".into()),
            architecture: Some("wasm32".into()),
            size_bytes: Some(off_raw.len() as u64),
            created_at: Some(1_700_000_000),
            release_seq: Some(7),
        };
        let off_manifest_str = serde_json::to_string(&off_manifest).unwrap();
        let off_transcript =
            catalog_ddi_v4_transcript(&off_manifest, off_manifest_str.as_bytes()).unwrap();
        let (off_dsa, off_slh) = sign_dual_with_publisher_bundle_ctx(
            &official_delegate,
            &off_transcript,
            SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .unwrap();

        let official_worker_body = json!({
            "items": [{
                "id": "ddi:official_public:base-ext:3.0",
                "slug": "base-ext",
                "version": "3.0",
                "kind": "sysext",
                "scope": "official_public",
                "publisher": "root",
                "publisher_org_id": OFFICIAL_PUBLISHER_ORG_ID,
                "publisher_key_id": "official-del-1",
                "key_epoch": 1,
                "tenant": "org-official",
                "volume_id": "vol-off-base-ext",
                "oci_ref": "official/base-ext@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "root_digest_sha384": off_root.clone(),
                "manifest_json": off_manifest_str,
                "manifest_sha384": os_sha256::sha384_hex(off_manifest_str.as_bytes()),
                "mldsa_sig_b64": URL_SAFE_NO_PAD.encode(&off_dsa),
                "slh_sig_b64": URL_SAFE_NO_PAD.encode(&off_slh),
                "delegation_id": "del-off-1",
                "delegation_json": del_str,
                "encryption_mode": ENCRYPTION_MODE_PUBLIC_UNENCRYPTED,
                "created_at": 1_700_000_000,
                "revoked_at": null,
                "revoked": false,
                "release_seq": 7
            }],
            "feed": {
                "schema_version": 1,
                "generated_at": 1_700_000_000u64,
                "expires_at": 1_700_003_600u64,
                "metadata_ttl_secs": 3600u64,
                "min_release_seq": 1u64,
                "trust_epoch": 1u64,
                "trust_sha384": os_sha256::sha384_hex(&trust_raw),
            }
        });

        // 2. Org live Worker `hydrate_catalog_item`-shaped item (`--source org:acme`).
        let (org_raw, org_root) = make_test_cowpack("acme-cfg", "1.2", 8);
        let org_pk = org_bundle.public_keys();
        let org_manifest = CatalogDdiManifestV4 {
            schema_version: CATALOG_DDI_VERSION,
            publisher: "org:acme".into(),
            scope: CatalogScope::Org,
            kind: DdiKind::Confext,
            slug: "acme-cfg".into(),
            version: "1.2".into(),
            publisher_key_id: "acme-key-1".into(),
            key_epoch: 1,
            root_digest_sha384: org_root.clone(),
            encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
            oci_ref: Some("acme/acme-cfg@sha256:2222222222222222222222222222222222222222222222222222222222222222".into()),
            volume_id: Some("vol-acme-cfg".into()),
            tenant: Some("org-acme".into()),
            description: Some("Acme live confext".into()),
            architecture: Some("wasm32".into()),
            size_bytes: Some(org_raw.len() as u64),
            created_at: Some(1_700_000_000),
            release_seq: Some(8),
        };
        let org_manifest_str = serde_json::to_string(&org_manifest).unwrap();
        let org_transcript =
            catalog_ddi_v4_transcript(&org_manifest, org_manifest_str.as_bytes()).unwrap();
        let (org_dsa, org_slh) = sign_dual_with_publisher_bundle_ctx(
            &org_bundle,
            &org_transcript,
            SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .unwrap();
        let org_worker_body = json!({
            "items": [{
                "id": "ddi:acme:acme-cfg:1.2",
                "slug": "acme-cfg",
                "version": "1.2",
                "kind": "confext",
                "scope": "org",
                "publisher": "org:acme",
                "publisher_org_id": "org:acme",
                "publisher_key_id": "acme-key-1",
                "key_epoch": 1,
                "tenant": "org-acme",
                "volume_id": "vol-acme-cfg",
                "oci_ref": "acme/acme-cfg@sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "root_digest_sha384": org_root.clone(),
                "manifest_json": org_manifest_str,
                "manifest_sha384": os_sha256::sha384_hex(org_manifest_str.as_bytes()),
                "mldsa_sig_b64": URL_SAFE_NO_PAD.encode(&org_dsa),
                "slh_sig_b64": URL_SAFE_NO_PAD.encode(&org_slh),
                "delegation_id": null,
                "delegation_json": null,
                "encryption_mode": ENCRYPTION_MODE_ENCRYPTED,
                "created_at": 1_700_000_000,
                "revoked_at": null,
                "revoked": false,
                "release_seq": 8
            }],
            "feed": {
                "schema_version": 1,
                "generated_at": 1_700_000_000u64,
                "expires_at": 1_700_003_600u64,
                "metadata_ttl_secs": 3600u64,
                "min_release_seq": 1u64,
                "trust_epoch": 1u64,
                "trust_sha384": null
            }
        });
        let org_pins_body = json!({
            "pins": [{
                "publisher_key_id": "acme-key-1",
                "scope_org_id": "org:acme",
                "subject_org_id": "org:acme",
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&org_pk.ml_dsa_87_pk),
                "dsa_kid_hex": org_pk.dsa_kid_hex,
                "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&org_pk.slh_dsa_sha2_256s_pk),
                "slh_kid_hex": org_pk.slh_kid_hex,
            }]
        });

        let mut backend = MockSysupdateBackend::default();
        backend.security_state.trust_epoch = 1;
        backend.security_state.committed_trust_sha384 = Some(os_sha256::sha384_hex(&trust_raw));
        backend.cloud_responses.insert(
            "/api/cloud/catalog?scope=official_public".into(),
            CloudApiIoctlResp { status: 200, body: official_worker_body },
        );
        backend.cloud_responses.insert(
            "/api/cloud/orgs/acme/catalog".into(),
            CloudApiIoctlResp { status: 200, body: org_worker_body },
        );
        backend.cloud_responses.insert(
            "/api/cloud/trust/publisher-pins?scope_org=acme".into(),
            CloudApiIoctlResp { status: 200, body: org_pins_body },
        );
        backend.live_downloads.insert(
            "base-ext_3.0".into(),
            PulledDdi {
                bytes: off_raw,
                authenticated_source_root_hex: Some(off_root),
            },
        );
        backend.live_downloads.insert(
            "acme-cfg_1.2".into(),
            PulledDdi {
                bytes: org_raw,
                authenticated_source_root_hex: Some(org_root),
            },
        );

        // Live `--source official` succeeds with zero `--transfer-dir`!
        let (out1, err1, code1) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "official",
                "--trust",
                trust_file.to_str().unwrap(),
                "--esp-path",
                esp.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--confexts-dir",
                confs.to_str().unwrap(),
                "--machines-dir",
                machs.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((err1, code1), (None, 0));
        assert!(out1.unwrap().contains("base-ext"));
        assert!(exts.join("base-ext.v/base-ext_3.0.raw").is_file());
        assert!(exts.join("base-ext.v/base-ext_3.0.sig.json").is_file());
        assert!(exts.join("base-ext.v/base-ext_3.0.delegation.json").is_file());

        // Live `--source org:acme` succeeds with zero `--transfer-dir`!
        let (out2, err2, code2) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "org:acme",
                "--esp-path",
                esp.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--confexts-dir",
                confs.to_str().unwrap(),
                "--machines-dir",
                machs.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((err2, code2), (None, 0));
        assert!(out2.unwrap().contains("acme-cfg"));
        assert!(confs.join("acme-cfg.v/acme-cfg_1.2.raw").is_file());
        assert!(confs.join("acme-cfg.v/acme-cfg_1.2.sig.json").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn b2_bls_uses_valid_cowfs_uuid_preserves_active_uki_and_rejects_kernel_traversal_and_unsigned_kernel() {
        let root = temp_dir("b2-bls");
        let transfer = root.join("transfer");
        let esp = root.join("boot");
        let exts = root.join("extensions");
        let confs = root.join("confexts");
        let machs = root.join("machines");
        let pin_file = root.join("pins.json");
        fs::create_dir_all(&transfer).unwrap();
        fs::create_dir_all(esp.join("loader/entries")).unwrap();

        // Seed an active verified BLS entry referencing `/vmlinuz-os-wasm` + `/initramfs-os.img`.
        fs::write(
            esp.join("loader/entries/os-local.conf"),
            "title Active OS\nversion 1.0\nlinux /vmlinuz-os-wasm\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro\n",
        )
        .unwrap();
        fs::write(esp.join("loader/loader.conf"), "default os-local.conf\n").unwrap();

        let bundle = PublisherKeyBundle::generate().unwrap();
        let pk = bundle.public_keys();
        fs::write(
            &pin_file,
            serde_json::to_vec(&json!({
                "pins": [{
                    "publisher_key_id": "pub-key-1",
                    "subject_org_id": "org-test",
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
            craft_signed_transfer_item(&transfer, &bundle, "os-core", "5.0", DdiKind::Rootfs, 5);
        let feed_doc = FeedDocument {
            items: vec![item_rootfs.clone()],
            feed: Some(FeedMetadataEnvelope {
                schema_version: 1,
                generated_at: 1_700_000_000,
                expires_at: Some(1_700_003_600),
                metadata_ttl_secs: Some(3_600),
                min_release_seq: Some(1),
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
        backend.status_resp.active_attempt = Some(ActiveBootAttempt {
            attempt_id: 2,
            qualified_id: "local:os-local.conf".into(),
            source: BlsEntrySource::Local,
            release_seq: Some(4),
            uki_sha384: os_sha256::sha384_hex(b"active-uki"),
            initrd_sha384: Some(os_sha256::sha384_hex(b"active-initrd")),
            started_at_sec: 1_700_000_000,
            status: BootAttemptStatus::Good,
            fallback_used: false,
        });

        let (_, err, code) = run_with(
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
            ]),
            &mut backend,
        );
        assert_eq!((err, code), (None, 0));

        // 1. Staged BLS entry uses valid `root=cowfs:UUID=... ro` accepted by `parse_root_target_from_cmdline`,
        //    preserves active verified `/vmlinuz-os-wasm` + `/initramfs-os.img`, and writes ZERO fake UKIs!
        let bls_text = fs::read_to_string(esp.join("loader/entries/os-core-5.0.conf")).unwrap();
        assert!(!bls_text.contains("cowfs:file:"), "must never write cowfs:file: into BLS: {bls_text}");
        let parsed = parse_bls_entry_with_source(BlsEntrySource::Local, "os-core-5.0.conf", &bls_text).unwrap();
        assert_eq!(parsed.linux, "/vmlinuz-os-wasm");
        assert_eq!(parsed.initrd, vec!["/initramfs-os.img"]);
        assert!(!esp.join("vmlinuz-uki-os-core-5.0").exists(), "must never forge unsigned UKI on rootfs-only update");
        let parsed_root = parse_root_target_from_cmdline(&parsed.options.join(" ")).unwrap();
        assert_eq!(
            parsed_root,
            RootTarget::CowfsLocal {
                volume_uuid: Some("sysupdate-os-core-5.0".into()),
                subvol: "@".into(),
                read_only: true,
            }
        );
        assert_eq!(backend.materialized_volumes.len(), 1);
        assert_eq!(backend.materialized_volumes[0].0, "sysupdate-os-core-5.0");

        // 2. Path traversal in `kernel_file` and `initramfs_file` MUST be rejected!
        for bad_path in ["../evil.json", "/etc/passwd", "sub/../../evil", "bad\0path"] {
            let mut bad_item = item_rootfs.clone();
            bad_item.kernel_file = Some(bad_path.to_owned());
            let bad_feed = FeedDocument {
                items: vec![bad_item],
                feed: feed_doc.feed.clone(),
                cached_at: None,
            };
            fs::write(
                transfer.join("feed.json"),
                serde_json::to_vec_pretty(&bad_feed).unwrap(),
            )
            .unwrap();
            let (_, kerr, kcode) = run_with(
                "updatectl",
                &s(&[
                    "update",
                    "--transfer-dir",
                    transfer.to_str().unwrap(),
                    "--pin",
                    pin_file.to_str().unwrap(),
                    "--esp-path",
                    esp.to_str().unwrap(),
                    "--now=1700000100",
                ]),
                &mut backend,
            );
            assert_eq!(kcode, 1, "kernel_file '{bad_path}' must be rejected");
            assert!(kerr.unwrap().contains("unsafe"), "expected unsafe path error for '{bad_path}'");

            let mut bad_initrd = item_rootfs.clone();
            bad_initrd.initramfs_file = Some(bad_path.to_owned());
            let bad_feed2 = FeedDocument {
                items: vec![bad_initrd],
                feed: feed_doc.feed.clone(),
                cached_at: None,
            };
            fs::write(
                transfer.join("feed.json"),
                serde_json::to_vec_pretty(&bad_feed2).unwrap(),
            )
            .unwrap();
            let (_, ierr, icode) = run_with(
                "updatectl",
                &s(&[
                    "update",
                    "--transfer-dir",
                    transfer.to_str().unwrap(),
                    "--pin",
                    pin_file.to_str().unwrap(),
                    "--esp-path",
                    esp.to_str().unwrap(),
                    "--now=1700000100",
                ]),
                &mut backend,
            );
            assert_eq!(icode, 1, "initramfs_file '{bad_path}' must be rejected");
            assert!(ierr.unwrap().contains("unsafe"), "expected unsafe path error for initramfs '{bad_path}'");
        }

        // 3. Unsigned `kernel_file` MUST be rejected; validly dual-signed `kernel_file` writes BOTH UKI + `.sig`!
        let valid_kernel_desc = default_uki_descriptor(
            "5.0",
            &os_sha256::sha384_hex(b"real-wasm-kernel-binary"),
            &os_sha256::sha384_hex(b"real-initramfs-binary"),
            None,
            None,
        );
        let kernel_bytes = serde_json::to_vec_pretty(&valid_kernel_desc).unwrap();
        fs::write(transfer.join("os-core_5.0.kernel.json"), &kernel_bytes).unwrap();
        let mut with_unsigned_kernel = item_rootfs.clone();
        with_unsigned_kernel.kernel_file = Some("os-core_5.0.kernel.json".into());
        fs::write(
            transfer.join("feed.json"),
            serde_json::to_vec_pretty(&FeedDocument {
                items: vec![with_unsigned_kernel.clone()],
                feed: feed_doc.feed.clone(),
                cached_at: None,
            })
            .unwrap(),
        )
        .unwrap();
        let (_, uerr, ucode) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--esp-path",
                esp.to_str().unwrap(),
                "--now=1700000100",
            ]),
            &mut backend,
        );
        assert_eq!(ucode, 1, "unsigned kernel_file must fail closed");
        assert!(uerr.unwrap().contains("mandatory dual PQC signature"));

        // Now attach valid `os.kernel.v4` dual signature -> accepted and writes `.sig` alongside UKI!
        let (kdsa, kslh) = sign_dual_with_publisher_bundle_ctx(
            &bundle,
            &kernel_bytes,
            SIGNING_DOMAIN_KERNEL_V4.as_bytes(),
        )
        .unwrap();
        let ksig = DualSignatureV4 {
            version: SIGNATURE_VERSION,
            domain: SIGNING_DOMAIN_KERNEL_V4.into(),
            mldsa: Detached {
                format: "os.signature".into(),
                version: SIGNATURE_VERSION,
                alg: ALG_ML_DSA_87.into(),
                key: pk.dsa_kid_hex.clone(),
                signature: URL_SAFE_NO_PAD.encode(&kdsa),
            },
            slh: Detached {
                format: "os.signature".into(),
                version: SIGNATURE_VERSION,
                alg: ALG_SLH_DSA_SHA2_256S.into(),
                key: pk.slh_kid_hex.clone(),
                signature: URL_SAFE_NO_PAD.encode(&kslh),
            },
        };
        fs::write(
            transfer.join("os-core_5.0.kernel.json.sig"),
            serde_json::to_vec(&ksig).unwrap(),
        )
        .unwrap();
        let (_, serr, scode) = run_with(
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
            ]),
            &mut backend,
        );
        assert_eq!((serr, scode), (None, 0));
        assert!(esp.join("vmlinuz-uki-os-core-5.0").is_file());
        assert!(esp.join("vmlinuz-uki-os-core-5.0.sig").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h4_rejects_cross_org_publisher_pin_confusion_and_source_org_mismatch() {
        let root = temp_dir("h4-org-pin");
        let transfer = root.join("transfer");
        let pin_file = root.join("pins.json");
        fs::create_dir_all(&transfer).unwrap();

        let alpha_bundle = PublisherKeyBundle::generate().unwrap();
        let alpha_pk = alpha_bundle.public_keys();
        let (raw_bytes, root_sha) = make_test_cowpack("pkg", "1.0", 2);

        // Alpha signs a manifest masquerading as publisher `"org:beta"` with `"shared-key-id"`.
        let forged_manifest = CatalogDdiManifestV4 {
            schema_version: CATALOG_DDI_VERSION,
            publisher: "org:beta".into(),
            scope: CatalogScope::Org,
            kind: DdiKind::Sysext,
            slug: "pkg".into(),
            version: "1.0".into(),
            publisher_key_id: "shared-key-id".into(),
            key_epoch: 1,
            root_digest_sha384: root_sha.clone(),
            encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".into()),
            size_bytes: Some(raw_bytes.len() as u64),
            created_at: Some(1_700_000_000),
            release_seq: Some(2),
        };
        let manifest_bytes = serde_json::to_vec(&forged_manifest).unwrap();
        let transcript = catalog_ddi_v4_transcript(&forged_manifest, &manifest_bytes).unwrap();
        let (dsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
            &alpha_bundle,
            &transcript,
            SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .unwrap();
        let sig = build_dual_sig_from_b64_fields(
            &URL_SAFE_NO_PAD.encode(&dsa_sig),
            &URL_SAFE_NO_PAD.encode(&slh_sig),
            &alpha_pk.dsa_kid_hex,
            &alpha_pk.slh_kid_hex,
        );
        fs::write(transfer.join("pkg_1.0.raw"), &raw_bytes).unwrap();
        fs::write(transfer.join("pkg_1.0.manifest.json"), &manifest_bytes).unwrap();
        fs::write(transfer.join("pkg_1.0.sig.json"), serde_json::to_vec(&sig).unwrap()).unwrap();
        fs::write(
            transfer.join("feed.json"),
            serde_json::to_vec_pretty(&FeedDocument {
                items: vec![FeedItem {
                    slug: "pkg".into(),
                    version: "1.0".into(),
                    kind: "sysext".into(),
                    scope: "org".into(),
                    publisher: Some("org:beta".into()),
                    publisher_org_id: Some("org:beta".into()),
                    release_seq: Some(2),
                    root_digest_sha384: Some(root_sha.clone()),
                    ..Default::default()
                }],
                feed: Some(FeedMetadataEnvelope {
                    schema_version: 1,
                    generated_at: 1_700_000_000,
                    expires_at: Some(1_700_003_600),
                    metadata_ttl_secs: Some(3600),
                    min_release_seq: Some(1),
                    trust_epoch: Some(1),
                    trust_sha384: None,
                }),
                cached_at: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 1. Pin belongs to `subject_org_id: "org:alpha"` -> MUST NOT authenticate `"org:beta"`!
        fs::write(
            &pin_file,
            serde_json::to_vec(&json!({
                "pins": [{
                    "publisher_key_id": "shared-key-id",
                    "subject_org_id": "org:alpha",
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&alpha_pk.ml_dsa_87_pk),
                    "dsa_kid_hex": alpha_pk.dsa_kid_hex,
                    "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&alpha_pk.slh_dsa_sha2_256s_pk),
                    "slh_kid_hex": alpha_pk.slh_kid_hex,
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let mut backend = MockSysupdateBackend::default();
        let (_, err1, code1) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code1, 1);
        assert!(err1.unwrap().contains("subject_org_id"));

        // 2. Pin missing `subject_org_id` entirely -> MUST be rejected!
        fs::write(
            &pin_file,
            serde_json::to_vec(&json!({
                "pins": [{
                    "publisher_key_id": "shared-key-id",
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&alpha_pk.ml_dsa_87_pk),
                    "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&alpha_pk.slh_dsa_sha2_256s_pk),
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let (_, err2, code2) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code2, 1);
        assert!(err2.unwrap().contains("missing required subject_org_id"));

        // 3. `--source org:beta` receiving a validly signed `"org:alpha"` item (even with alpha's pin)
        //    MUST be rejected because `FeedSource::Org("beta")` disagrees with `manifest.publisher`!
        let alpha_manifest = CatalogDdiManifestV4 {
            publisher: "org:alpha".into(),
            ..forged_manifest
        };
        let am_str = serde_json::to_string(&alpha_manifest).unwrap();
        let am_transcript = catalog_ddi_v4_transcript(&alpha_manifest, am_str.as_bytes()).unwrap();
        let (adsa, aslh) = sign_dual_with_publisher_bundle_ctx(
            &alpha_bundle,
            &am_transcript,
            SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .unwrap();
        backend.cloud_responses.insert(
            "/api/cloud/orgs/beta/catalog".into(),
            CloudApiIoctlResp {
                status: 200,
                body: json!({
                    "items": [{
                        "slug": "pkg",
                        "version": "1.0",
                        "kind": "sysext",
                        "scope": "org",
                        "publisher": "org:alpha",
                        "publisher_org_id": "org:alpha",
                        "publisher_key_id": "shared-key-id",
                        "key_epoch": 1,
                        "root_digest_sha384": root_sha,
                        "manifest_json": am_str,
                        "mldsa_sig_b64": URL_SAFE_NO_PAD.encode(&adsa),
                        "slh_sig_b64": URL_SAFE_NO_PAD.encode(&aslh),
                        "release_seq": 2,
                    }],
                    "feed": {
                        "schema_version": 1,
                        "generated_at": 1_700_000_000u64,
                        "expires_at": 1_700_003_600u64,
                        "metadata_ttl_secs": 3600u64,
                        "min_release_seq": 1u64
                    }
                }),
            },
        );
        fs::write(
            &pin_file,
            serde_json::to_vec(&json!({
                "pins": [{
                    "publisher_key_id": "shared-key-id",
                    "subject_org_id": "org:alpha",
                    "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&alpha_pk.ml_dsa_87_pk),
                    "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&alpha_pk.slh_dsa_sha2_256s_pk),
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let (_, err3, code3) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "org:beta",
                "--pin",
                pin_file.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code3, 1);
        assert!(err3.unwrap().contains("--source org:beta disagrees"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h5_rejects_unanchored_transfer_trust_stale_epoch_and_revoked_cold_root_keys_while_allowing_verified_rotation() {
        let root = temp_dir("h5-trust");
        let transfer = root.join("transfer");
        let anchor_file = root.join("pinned.os.trust.json");
        fs::create_dir_all(&transfer).unwrap();

        let cold_root = PublisherKeyBundle::generate().unwrap();
        let delegate = PublisherKeyBundle::generate().unwrap();
        let trust_v1 = make_trust_json(&cold_root, &cold_root, 1, 1, &[]);
        let trust_v2 = make_trust_json(&cold_root, &cold_root, 2, 2, &[]);
        let rot_v1_to_v2 = make_rotation_record_json(&trust_v1, &trust_v2, 2, &cold_root);

        let del = make_signed_delegation(&cold_root, &delegate, "del-h5-1", "off-key-h5");
        let del_bytes = serde_json::to_vec(&del).unwrap();
        let (raw_bytes, root_sha) = make_test_cowpack("core-ext", "2.0", 5);
        let manifest = CatalogDdiManifestV4 {
            schema_version: CATALOG_DDI_VERSION,
            publisher: OFFICIAL_PUBLISHER.into(),
            scope: CatalogScope::OfficialPublic,
            kind: DdiKind::Sysext,
            slug: "core-ext".into(),
            version: "2.0".into(),
            publisher_key_id: "off-key-h5".into(),
            key_epoch: 1,
            root_digest_sha384: root_sha.clone(),
            encryption_mode: Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".into()),
            size_bytes: Some(raw_bytes.len() as u64),
            created_at: Some(1_700_000_000),
            release_seq: Some(5),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let transcript = catalog_ddi_v4_transcript(&manifest, &manifest_bytes).unwrap();
        let (dsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
            &delegate,
            &transcript,
            SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .unwrap();
        let dpk = delegate.public_keys();
        let sig = build_dual_sig_from_b64_fields(
            &URL_SAFE_NO_PAD.encode(&dsa_sig),
            &URL_SAFE_NO_PAD.encode(&slh_sig),
            &dpk.dsa_kid_hex,
            &dpk.slh_kid_hex,
        );

        fs::write(transfer.join("trust.json"), &trust_v1).unwrap();
        fs::write(transfer.join("core-ext_2.0.raw"), &raw_bytes).unwrap();
        fs::write(transfer.join("core-ext_2.0.manifest.json"), &manifest_bytes).unwrap();
        fs::write(transfer.join("core-ext_2.0.sig.json"), serde_json::to_vec(&sig).unwrap()).unwrap();
        fs::write(transfer.join("core-ext_2.0.delegation.json"), &del_bytes).unwrap();
        fs::write(
            transfer.join("feed.json"),
            serde_json::to_vec_pretty(&FeedDocument {
                items: vec![FeedItem {
                    slug: "core-ext".into(),
                    version: "2.0".into(),
                    kind: "sysext".into(),
                    scope: "official_public".into(),
                    publisher: Some(OFFICIAL_PUBLISHER.into()),
                    publisher_org_id: Some(OFFICIAL_PUBLISHER_ORG_ID.into()),
                    release_seq: Some(5),
                    root_digest_sha384: Some(root_sha),
                    ..Default::default()
                }],
                feed: Some(FeedMetadataEnvelope {
                    schema_version: 1,
                    generated_at: 1_700_000_000,
                    expires_at: Some(1_700_003_600),
                    metadata_ttl_secs: Some(3600),
                    min_release_seq: Some(1),
                    trust_epoch: Some(1),
                    trust_sha384: None,
                }),
                cached_at: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 1. Unanchored `transfer_dir/trust.json` with NO `--trust` and NO `committed_trust_sha384` -> REJECTED!
        let mut backend = MockSysupdateBackend::default();
        let (_, err_unanchored, code_unanchored) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code_unanchored, 1);
        assert!(err_unanchored.unwrap().contains("unanchored transfer_dir/trust.json"));

        // 2. Mismatched `committed_trust_sha384` -> REJECTED!
        backend.security_state.committed_trust_sha384 = Some("0".repeat(96));
        let (_, err_mismatch, code_mismatch) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code_mismatch, 1);
        assert!(err_mismatch.unwrap().contains("disagrees with host committed_trust_sha384"));

        // 3. Matching `committed_trust_sha384` + `trust.epoch >= host_sec.trust_epoch` -> ACCEPTED!
        backend.security_state.committed_trust_sha384 = Some(os_sha256::sha384_hex(&trust_v1));
        backend.security_state.trust_epoch = 1;
        let (_, err_ok, code_ok) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!((err_ok, code_ok), (None, 0));

        // 4. Stale `trust.epoch < host_sec.trust_epoch` -> REJECTED!
        backend.security_state.trust_epoch = 2;
        let (_, err_stale, code_stale) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code_stale, 1);
        assert!(err_stale.unwrap().contains("behind host out-of-/var SecurityStateRecord trust_epoch"));

        // 5. Dual-signed `TrustRotation` chaining from pinned anchor (v1) -> transfer_dir/trust.json (v2)
        //    via `transfer_dir/rotations.json` succeeds even on `--dry-run`!
        fs::write(&anchor_file, &trust_v1).unwrap();
        fs::write(transfer.join("trust.json"), &trust_v2).unwrap();
        fs::write(
            transfer.join("rotations.json"),
            serde_json::to_vec(&rot_v1_to_v2).unwrap(),
        )
        .unwrap();
        backend.security_state.committed_trust_sha384 = None;
        backend.security_state.trust_epoch = 2;
        let (_, err_rot_ok, code_rot_ok) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--trust",
                anchor_file.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!((err_rot_ok, code_rot_ok), (None, 0));

        // 6. Cold-root key in `del.signature.mldsa.key` revoked in `host_sec.revoked_keys`
        //    (even when trust bundle on disk has NOT revoked it yet!) -> REJECTED!
        let rpk = cold_root.public_keys();
        backend.security_state.revoked_keys.insert(rpk.dsa_kid_hex.clone());
        let (_, err_rev_mldsa, code_rev_mldsa) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--trust",
                anchor_file.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code_rev_mldsa, 1);
        assert!(err_rev_mldsa.unwrap().contains("cold-root key"));

        // 7. Cold-root SLH key in `del.signature.slh.key` revoked in `host_sec.revoked_keys` -> REJECTED!
        backend.security_state.revoked_keys.clear();
        backend.security_state.revoked_keys.insert(rpk.slh_kid_hex.clone());
        let (_, err_rev_slh, code_rev_slh) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                transfer.to_str().unwrap(),
                "--trust",
                anchor_file.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(code_rev_slh, 1);
        assert!(err_rev_slh.unwrap().contains("cold-root key"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn r2_b1_wave_e_encrypted_org_live_pull_binds_authenticated_cowe_root_while_official_public_requires_archive_root() {
        let root = temp_dir("r2-b1-wave-e");
        let esp = root.join("boot");
        let exts = root.join("extensions");
        let confs = root.join("confexts");
        let machs = root.join("machines");
        let cache_dir = root.join("cache");
        let xfer = root.join("transfer");
        let trust_file = root.join("os.trust.json");
        let pin_file = root.join("pins.json");
        fs::create_dir_all(&xfer).unwrap();

        let cold_root = PublisherKeyBundle::generate().unwrap();
        let official_delegate = PublisherKeyBundle::generate().unwrap();
        let org_bundle = PublisherKeyBundle::generate().unwrap();
        let org_pk = org_bundle.public_keys();

        let trust_raw = make_trust_json(&cold_root, &cold_root, 1, 1, &[]);
        fs::write(&trust_file, &trust_raw).unwrap();
        let del = make_signed_delegation(&cold_root, &official_delegate, "del-r2b1", "off-del-r2b1");
        let del_str = serde_json::to_string(&del).unwrap();

        let org_pins_json = json!({
            "pins": [{
                "publisher_key_id": "acme-wave-e-key",
                "scope_org_id": "org:acme",
                "subject_org_id": "org:acme",
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&org_pk.ml_dsa_87_pk),
                "dsa_kid_hex": org_pk.dsa_kid_hex,
                "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&org_pk.slh_dsa_sha2_256s_pk),
                "slh_kid_hex": org_pk.slh_kid_hex,
            }]
        });
        fs::write(&pin_file, serde_json::to_vec(&org_pins_json).unwrap()).unwrap();

        // Build plaintext OSCOWA2 archives whose plaintext roots differ from the signed encrypted
        // COWE tree root digests pinned in the Wave E org manifests.
        let (org_ext_raw, org_ext_plain_root) = make_test_cowpack("acme-enc-ext", "2.1", 9);
        let org_ext_cowe_root = os_sha256::sha384_hex(b"wave-e-cowe-encrypted-root-ext-2.1");
        assert_ne!(org_ext_cowe_root, org_ext_plain_root);

        let (org_rootfs_raw, org_rootfs_plain_root) = make_test_cowpack("acme-os", "6.0", 10);
        let org_rootfs_cowe_root = os_sha256::sha384_hex(b"wave-e-cowe-encrypted-root-rootfs-6.0");
        assert_ne!(org_rootfs_cowe_root, org_rootfs_plain_root);

        let make_signed_org_item = |kind: DdiKind,
                                    slug: &str,
                                    version: &str,
                                    cowe_root: &str,
                                    raw_len: usize,
                                    release_seq: u64|
         -> (Value, Vec<u8>, DualSignatureV4) {
            let manifest = CatalogDdiManifestV4 {
                schema_version: CATALOG_DDI_VERSION,
                publisher: "org:acme".into(),
                scope: CatalogScope::Org,
                kind,
                slug: slug.into(),
                version: version.into(),
                publisher_key_id: "acme-wave-e-key".into(),
                key_epoch: 1,
                root_digest_sha384: cowe_root.to_owned(),
                encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
                oci_ref: None,
                volume_id: Some(format!("vol-{slug}")),
                tenant: Some("org-acme".into()),
                description: Some("Wave E encrypted org DDI".into()),
                architecture: Some("wasm32".into()),
                size_bytes: Some(raw_len as u64),
                created_at: Some(1_700_000_000),
                release_seq: Some(release_seq),
            };
            let manifest_str = serde_json::to_string(&manifest).unwrap();
            let transcript = catalog_ddi_v4_transcript(&manifest, manifest_str.as_bytes()).unwrap();
            let (dsa, slh) = sign_dual_with_publisher_bundle_ctx(
                &org_bundle,
                &transcript,
                SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
            )
            .unwrap();
            let sig = build_dual_sig_from_b64_fields(
                &URL_SAFE_NO_PAD.encode(&dsa),
                &URL_SAFE_NO_PAD.encode(&slh),
                &org_pk.dsa_kid_hex,
                &org_pk.slh_kid_hex,
            );
            let item_json = json!({
                "id": format!("ddi:acme:{slug}:{version}"),
                "slug": slug,
                "version": version,
                "kind": kind.as_str(),
                "scope": "org",
                "publisher": "org:acme",
                "publisher_org_id": "org:acme",
                "publisher_key_id": "acme-wave-e-key",
                "key_epoch": 1,
                "tenant": "org-acme",
                "volume_id": format!("vol-{slug}"),
                "root_digest_sha384": cowe_root,
                "manifest_json": manifest_str,
                "manifest_sha384": os_sha256::sha384_hex(manifest_str.as_bytes()),
                "mldsa_sig_b64": URL_SAFE_NO_PAD.encode(&dsa),
                "slh_sig_b64": URL_SAFE_NO_PAD.encode(&slh),
                "encryption_mode": ENCRYPTION_MODE_ENCRYPTED,
                "release_seq": release_seq
            });
            (item_json, manifest_str.into_bytes(), sig)
        };

        let (org_ext_item, org_ext_mbytes, org_ext_sig) = make_signed_org_item(
            DdiKind::Sysext,
            "acme-enc-ext",
            "2.1",
            &org_ext_cowe_root,
            org_ext_raw.len(),
            9,
        );
        let (org_rootfs_item, _, _) = make_signed_org_item(
            DdiKind::Rootfs,
            "acme-os",
            "6.0",
            &org_rootfs_cowe_root,
            org_rootfs_raw.len(),
            10,
        );

        let org_feed = json!({
            "items": [org_ext_item.clone(), org_rootfs_item],
            "feed": {
                "schema_version": 1,
                "generated_at": 1_700_000_000u64,
                "expires_at": 1_700_003_600u64,
                "metadata_ttl_secs": 3600u64,
                "min_release_seq": 1u64
            }
        });

        let mut backend = MockSysupdateBackend::default();
        backend.security_state.trust_epoch = 1;
        backend.security_state.committed_trust_sha384 = Some(os_sha256::sha384_hex(&trust_raw));
        backend.cloud_responses.insert(
            "/api/cloud/orgs/acme/catalog".into(),
            CloudApiIoctlResp {
                status: 200,
                body: org_feed,
            },
        );
        backend.cloud_responses.insert(
            "/api/cloud/trust/publisher-pins?scope_org=acme".into(),
            CloudApiIoctlResp {
                status: 200,
                body: org_pins_json,
            },
        );

        // (b) Wave E encrypted Org live pull with mismatched `authenticated_source_root_hex` -> FAILS CLOSED!
        backend.live_downloads.insert(
            "acme-enc-ext_2.1".into(),
            PulledDdi {
                bytes: org_ext_raw.clone(),
                authenticated_source_root_hex: Some(os_sha256::sha384_hex(b"wrong-cowe-root")),
            },
        );
        backend.live_downloads.insert(
            "acme-os_6.0".into(),
            PulledDdi {
                bytes: org_rootfs_raw.clone(),
                authenticated_source_root_hex: Some(org_rootfs_cowe_root.clone()),
            },
        );
        let (_, mismatch_err, mismatch_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "org:acme",
                "--esp-path",
                esp.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--confexts-dir",
                confs.to_str().unwrap(),
                "--machines-dir",
                machs.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
            ]),
            &mut backend,
        );
        assert_eq!(mismatch_code, 1, "mismatched authenticated_source_root_hex must fail closed");
        assert!(
            mismatch_err
                .unwrap()
                .contains("authenticated encrypted source root SHA-384")
        );
        assert!(!exts.join("acme-enc-ext.v/acme-enc-ext_2.1.raw").exists());

        // Also fail closed if the archive bytes themselves are corrupted even when
        // `authenticated_source_root_hex == manifest.root_digest_sha384`!
        let mut corrupt_raw = org_ext_raw.clone();
        let mid = corrupt_raw.len() / 2;
        corrupt_raw[mid] ^= 0xFF;
        backend.live_downloads.insert(
            "acme-enc-ext_2.1".into(),
            PulledDdi {
                bytes: corrupt_raw,
                authenticated_source_root_hex: Some(org_ext_cowe_root.clone()),
            },
        );
        let (_, corrupt_err, corrupt_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "org:acme",
                "--esp-path",
                esp.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--confexts-dir",
                confs.to_str().unwrap(),
                "--machines-dir",
                machs.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
            ]),
            &mut backend,
        );
        assert_eq!(corrupt_code, 1, "corrupt OSCOWA2 archive must always fail closed");
        assert!(corrupt_err.unwrap().contains("OSCOWA2 archive"));

        // Local `--transfer-dir` pull (`authenticated_source_root_hex: None`) MUST still reject
        // mismatched `archive_root != manifest.root_digest_sha384` for Org scope!
        fs::write(xfer.join("acme-enc-ext_2.1.raw"), &org_ext_raw).unwrap();
        fs::write(xfer.join("acme-enc-ext_2.1.manifest.json"), &org_ext_mbytes).unwrap();
        fs::write(
            xfer.join("acme-enc-ext_2.1.sig.json"),
            serde_json::to_vec(&org_ext_sig).unwrap(),
        )
        .unwrap();
        fs::write(
            xfer.join("feed.json"),
            serde_json::to_vec_pretty(&json!({
                "items": [{
                    "slug": "acme-enc-ext",
                    "version": "2.1",
                    "kind": "sysext",
                    "scope": "org",
                    "publisher": "org:acme",
                    "publisher_org_id": "org:acme",
                    "root_digest_sha384": org_ext_cowe_root,
                    "release_seq": 9
                }],
                "feed": {
                    "schema_version": 1,
                    "generated_at": 1_700_000_000u64,
                    "expires_at": 1_700_003_600u64,
                    "metadata_ttl_secs": 3600u64,
                    "min_release_seq": 1u64
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let (_, xfer_err, xfer_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                xfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--now=1700000100",
                "--dry-run",
            ]),
            &mut backend,
        );
        assert_eq!(xfer_code, 1, "transfer-dir Org pull without live source root must require archive_root == manifest.root_digest_sha384");
        assert!(xfer_err.unwrap().contains("archive root SHA-384"));

        // (a) Wave E encrypted Org live pull with matching `authenticated_source_root_hex`
        //     (case-insensitive hex check) and distinct valid plaintext OSCOWA2 root -> PASSES!
        backend.live_downloads.insert(
            "acme-enc-ext_2.1".into(),
            PulledDdi {
                bytes: org_ext_raw,
                authenticated_source_root_hex: Some(org_ext_cowe_root.to_ascii_uppercase()),
            },
        );
        let (ok_out, ok_err, ok_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "org:acme",
                "--esp-path",
                esp.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--confexts-dir",
                confs.to_str().unwrap(),
                "--machines-dir",
                machs.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((ok_err, ok_code), (None, 0));
        assert!(ok_out.unwrap().contains("acme-enc-ext"));
        assert!(exts.join("acme-enc-ext.v/acme-enc-ext_2.1.raw").is_file());
        assert!(machs.join("acme-os.v/acme-os_6.0.raw").is_file());
        assert!(esp.join("loader/entries/acme-os-6.0.conf").is_file());
        assert_eq!(
            backend.materialized_volumes,
            vec![("sysupdate-acme-os-6.0".to_owned(), org_rootfs_plain_root)]
        );

        // (c) `OfficialPublic` pull STILL strictly requires `archive_root == manifest.root_digest_sha384`
        //     (AND if `authenticated_source_root_hex` is `Some`, it must ALSO match!).
        let (off_raw_good, off_root_good) = make_test_cowpack("off-pkg", "1.0", 7);
        let (off_raw_other, off_root_other) = make_test_cowpack("off-pkg", "1.0-alt", 7);
        assert_ne!(off_root_good, off_root_other);
        let off_manifest = CatalogDdiManifestV4 {
            schema_version: CATALOG_DDI_VERSION,
            publisher: OFFICIAL_PUBLISHER.into(),
            scope: CatalogScope::OfficialPublic,
            kind: DdiKind::Sysext,
            slug: "off-pkg".into(),
            version: "1.0".into(),
            publisher_key_id: "off-del-r2b1".into(),
            key_epoch: 1,
            root_digest_sha384: off_root_good.clone(),
            encryption_mode: Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
            oci_ref: None,
            volume_id: Some("vol-off-pkg".into()),
            tenant: Some("org-official".into()),
            description: Some("Official public DDI".into()),
            architecture: Some("wasm32".into()),
            size_bytes: Some(off_raw_good.len() as u64),
            created_at: Some(1_700_000_000),
            release_seq: Some(7),
        };
        let off_manifest_str = serde_json::to_string(&off_manifest).unwrap();
        let off_transcript =
            catalog_ddi_v4_transcript(&off_manifest, off_manifest_str.as_bytes()).unwrap();
        let (off_dsa, off_slh) = sign_dual_with_publisher_bundle_ctx(
            &official_delegate,
            &off_transcript,
            SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .unwrap();
        backend.cloud_responses.insert(
            "/api/cloud/catalog?scope=official_public".into(),
            CloudApiIoctlResp {
                status: 200,
                body: json!({
                    "items": [{
                        "id": "ddi:official_public:off-pkg:1.0",
                        "slug": "off-pkg",
                        "version": "1.0",
                        "kind": "sysext",
                        "scope": "official_public",
                        "publisher": OFFICIAL_PUBLISHER,
                        "publisher_org_id": OFFICIAL_PUBLISHER_ORG_ID,
                        "publisher_key_id": "off-del-r2b1",
                        "key_epoch": 1,
                        "tenant": "org-official",
                        "volume_id": "vol-off-pkg",
                        "root_digest_sha384": off_root_good.clone(),
                        "manifest_json": off_manifest_str,
                        "manifest_sha384": os_sha256::sha384_hex(off_manifest_str.as_bytes()),
                        "mldsa_sig_b64": URL_SAFE_NO_PAD.encode(&off_dsa),
                        "slh_sig_b64": URL_SAFE_NO_PAD.encode(&off_slh),
                        "delegation_id": "del-r2b1",
                        "delegation_json": del_str,
                        "encryption_mode": ENCRYPTION_MODE_PUBLIC_UNENCRYPTED,
                        "release_seq": 7
                    }],
                    "feed": {
                        "schema_version": 1,
                        "generated_at": 1_700_000_000u64,
                        "expires_at": 1_700_003_600u64,
                        "metadata_ttl_secs": 3600u64,
                        "min_release_seq": 1u64
                    }
                }),
            },
        );

        // c1: Distinct archive root MUST fail even if `authenticated_source_root_hex` matches manifest!
        backend.live_downloads.insert(
            "off-pkg_1.0".into(),
            PulledDdi {
                bytes: off_raw_other,
                authenticated_source_root_hex: Some(off_root_good.clone()),
            },
        );
        let (_, off_err1, off_code1) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "official",
                "--trust",
                trust_file.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
            ]),
            &mut backend,
        );
        assert_eq!(off_code1, 1, "OfficialPublic must reject archive_root != manifest.root_digest_sha384");
        assert!(off_err1.unwrap().contains("archive root SHA-384"));

        // c2: Matching archive root with mismatched `authenticated_source_root_hex` MUST fail!
        backend.live_downloads.insert(
            "off-pkg_1.0".into(),
            PulledDdi {
                bytes: off_raw_good.clone(),
                authenticated_source_root_hex: Some(off_root_other),
            },
        );
        let (_, off_err2, off_code2) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "official",
                "--trust",
                trust_file.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
            ]),
            &mut backend,
        );
        assert_eq!(off_code2, 1, "OfficialPublic must also reject mismatched authenticated_source_root_hex");
        assert!(off_err2.unwrap().contains("authenticated source root SHA-384"));

        // c3: Matching archive root AND matching `authenticated_source_root_hex` -> PASSES!
        backend.live_downloads.insert(
            "off-pkg_1.0".into(),
            PulledDdi {
                bytes: off_raw_good,
                authenticated_source_root_hex: Some(off_root_good),
            },
        );
        let (_, off_err3, off_code3) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--source",
                "official",
                "--trust",
                trust_file.to_str().unwrap(),
                "--extensions-dir",
                exts.to_str().unwrap(),
                "--cache-dir",
                cache_dir.to_str().unwrap(),
                "--now=1700000100",
            ]),
            &mut backend,
        );
        assert_eq!((off_err3, off_code3), (None, 0));
        assert!(exts.join("off-pkg.v/off-pkg_1.0.raw").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sysupdate_updates_pcrlock_on_tpm2_and_prunes_others_on_blessed_vacuum() {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;

        let root = temp_dir("pcrlock");
        let xfer = root.join("transfer");
        let esp = root.join("boot");
        let machines = root.join("machines");
        let cache = root.join("cache");
        fs::create_dir_all(&xfer).unwrap();
        fs::create_dir_all(esp.join("loader/entries")).unwrap();
        fs::create_dir_all(&machines).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let bundle = PublisherKeyBundle::generate().unwrap();
        let pk = bundle.public_keys();
        let pins = json!({
            "pins": [{
                "publisher_key_id": "pub-key-1",
                "subject_org_id": "org-test",
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&pk.ml_dsa_87_pk),
                "dsa_kid_hex": pk.dsa_kid_hex,
                "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&pk.slh_dsa_sha2_256s_pk),
                "slh_kid_hex": pk.slh_kid_hex,
            }]
        });
        let pin_file = root.join("pins.json");
        fs::write(&pin_file, serde_json::to_vec(&pins).unwrap()).unwrap();

        let item = craft_signed_transfer_item(&xfer, &bundle, "os-core", "2.0.0", DdiKind::Rootfs, 20);
        let feed = json!({
            "feed": {
                "schema_version": 1,
                "generated_at": 1_700_000_000u64,
                "metadata_ttl_secs": 3600u64,
                "min_release_seq": 10u64
            },
            "items": [item]
        });
        fs::write(xfer.join("feed.json"), serde_json::to_vec(&feed).unwrap()).unwrap();

        let mut backend = MockSysupdateBackend {
            tpm: Some(MockTpmCtlBackend::hardware_sha384()),
            ..MockSysupdateBackend::default()
        };
        backend.security_state.min_release_seq = 10;

        // 1. `update` stages BLS entry + registers tries + calls `TPM_IOC_PCRLOCK_UPDATE`
        //    with predicted PCRs 11/12/13 (never PCR 14!) and `prune_others: false`.
        let (out, err, code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                xfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--esp-path",
                esp.to_str().unwrap(),
                "--machines-dir",
                machines.to_str().unwrap(),
                "--cache-dir",
                cache.to_str().unwrap(),
                "--now=1700000100",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((err, code), (None, 0));
        let rep: Value = serde_json::from_str(&out.unwrap()).unwrap();
        assert_eq!(rep["staged"][0]["pcrlock_updated"], true);
        let tpm_ref = backend.tpm.as_ref().unwrap();
        assert_eq!(tpm_ref.pcrlock_updates.len(), 1);
        let upd = &tpm_ref.pcrlock_updates[0];
        assert_eq!(upd.policy_id, "local:os-core-2.0.0.conf");
        assert!(!upd.prune_others);
        assert_eq!(
            upd.expected_pcrs.keys().copied().collect::<Vec<_>>(),
            PRE_UNLOCK_PCRS.to_vec()
        );

        // 2. Once booted and blessed (`Good`), `vacuum` prunes superseded `pcrlock` policies!
        backend.status_resp.active_attempt = Some(ActiveBootAttempt {
            attempt_id: 2,
            qualified_id: "local:os-core-2.0.0.conf".to_owned(),
            source: BlsEntrySource::Local,
            release_seq: Some(20),
            uki_sha384: "a".repeat(96),
            initrd_sha384: None,
            started_at_sec: 1_700_000_200,
            status: BootAttemptStatus::Good,
            fallback_used: false,
        });
        // Seed an older superseded policy so pruning removes it.
        backend
            .tpm
            .as_mut()
            .unwrap()
            .pcrlock_policies
            .insert("local:os-core-1.0.0.conf".to_owned(), BTreeMap::new());

        let (vout, verr, vcode) = run_with(
            "updatectl",
            &s(&[
                "vacuum",
                "--esp-path",
                esp.to_str().unwrap(),
                "--machines-dir",
                machines.to_str().unwrap(),
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((verr, vcode), (None, 0));
        let vrep: Value = serde_json::from_str(&vout.unwrap()).unwrap();
        assert_eq!(vrep["pcrlock_updated"], true);
        assert!(
            vrep["pcrlock_pruned"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "local:os-core-1.0.0.conf")
        );
        let last_upd = backend.tpm.as_ref().unwrap().pcrlock_updates.last().unwrap();
        assert!(last_upd.prune_others);
        assert_eq!(last_upd.policy_id, "local:os-core-2.0.0.conf");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn predict_next_boot_pre_unlock_pcrs_matches_canonical_events_for_sha384_and_sha256() {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;
        use abi::tpm_ctl::{PCR_CMDLINE_TRUST, PCR_EXTRA_SIDECARS, PCR_UKI, TpmEventLogEntry};

        let root = temp_dir("pcr-predict-parity");
        let esp = root.join("boot");
        let entry_id = "os-core-2.0.0.conf";
        let extra_dir = esp.join("loader/entries").join(format!("{entry_id}.extra.d"));
        fs::create_dir_all(&extra_dir).unwrap();

        let sidecar_sysext_bytes = b"fake-sysext-archive-bytes".to_vec();
        let sidecar_confext_bytes = b"fake-confext-archive-bytes".to_vec();
        let sidecar_cred_bytes = b"fake-cred-blob".to_vec();
        fs::write(extra_dir.join("20-dev.sysext.raw"), &sidecar_sysext_bytes).unwrap();
        fs::write(extra_dir.join("10-net.confext.raw"), &sidecar_confext_bytes).unwrap();
        fs::write(extra_dir.join("root.cred"), &sidecar_cred_bytes).unwrap();

        let uki_sha384 = "ab".repeat(48);
        let initramfs_bytes = b"verified-initramfs-payload-v2".to_vec();
        let initramfs_sha384 = os_sha256::sha384_hex(&initramfs_bytes);
        let release_id = "rel-2026-canonical-v2";
        let trust_sha384 = "cd".repeat(48);
        let cmdline = "root=cowfs:UUID=rootfs-os-core-2.0.0 ro init=/usr/bin/init os.release_version=2.0.0";

        let descriptor = WasmKernelDescriptor {
            abi_version: abi::boot::KERNEL_ABI_VERSION,
            kind: abi::boot::KERNEL_KIND_UKI.to_owned(),
            name: "os-kernel".to_owned(),
            version: "2.0.0".to_owned(),
            architecture: "wasm32".to_owned(),
            wasm_path: "/vmlinuz-uki-os-core-2.0.0".to_owned(),
            sha384: uki_sha384.clone(),
            initramfs: Some("/initramfs-os-core-2.0.0".to_owned()),
            initramfs_sha384: Some(initramfs_sha384.clone()),
            default_cmdline: Some(cmdline.to_owned()),
            expected_root_sha384: None,
            expected_root_kind: None,
            release_seq: None,
            js_glue_path: None,
            js_glue_sha384: None,
            capabilities: Vec::new(),
        };
        let manifest = CatalogDdiManifestV4 {
            schema_version: 4,
            publisher: "org:acme".to_owned(),
            scope: CatalogScope::Org,
            kind: DdiKind::Rootfs,
            slug: "os-core".to_owned(),
            version: "2.0.0".to_owned(),
            publisher_key_id: "pub-1".to_owned(),
            key_epoch: 1,
            root_digest_sha384: "ef".repeat(48),
            encryption_mode: None,
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".to_owned()),
            size_bytes: Some(128),
            created_at: Some(1_700_000_000),
            release_seq: Some(20),
        };
        let cand = VerifiedCandidate {
            manifest,
            manifest_bytes: Vec::new(),
            sig_bytes: Vec::new(),
            delegation_bytes: None,
            raw_bytes: Vec::new(),
            verified_archive_root_hex: "ef".repeat(48),
            verified_kernel: Some(VerifiedKernelPayload {
                kernel_bytes: serde_json::to_vec(&descriptor).unwrap(),
                sig_bytes: Vec::new(),
                descriptor,
            }),
            verified_initramfs: Some(VerifiedInitramfsPayload {
                bytes: initramfs_bytes,
                sig_bytes: None,
            }),
        };
        let entry = BlsEntry {
            id: entry_id.to_owned(),
            qualified_id: format!("local:{entry_id}"),
            source: BlsEntrySource::Local,
            title: "OS 2.0.0".to_owned(),
            version: Some("2.0.0".to_owned()),
            sort_key: Some("os-core".to_owned()),
            linux: "/vmlinuz-uki-os-core-2.0.0".to_owned(),
            initrd: vec!["/initramfs-os-core-2.0.0".to_owned()],
            options: vec![cmdline.to_owned()],
            machine_id: None,
            architecture: Some("wasm32".to_owned()),
        };

        let mut live_sec = SecurityStateRecord::new();
        live_sec.committed_trust_sha384 = Some(trust_sha384.clone());

        let opts = UpdateOptions {
            prog: "updatectl".to_owned(),
            command: UpdateCommand::Update,
            source: FeedSource::Official,
            cache_file: None,
            cache_dir: root.join("cache"),
            offline: true,
            metadata_ttl_secs: None,
            trust_path: None,
            pin_path: None,
            class_filter: None,
            version_filter: None,
            keep: DEFAULT_VACUUM_KEEP,
            refresh: false,
            soft_reboot: false,
            reboot: false,
            now_override: None,
            esp_dir: esp.clone(),
            extensions_dir: root.join("extensions"),
            confexts_dir: root.join("confexts"),
            apps_dir: root.join("apps"),
            machines_dir: root.join("machines"),
            dry_run: false,
            json: JsonMode::Short,
        };

        // Reference helper implementing TCG PCR sequential extend directly from canonical events.
        let reference_extend = |bank: PcrBank, input: &PreUnlockMeasurementInput| -> BTreeMap<u8, String> {
            let events = build_pre_unlock_measurement_events(input);
            let mut pcr11 = vec![0u8; bank.digest_len()];
            let mut pcr12 = vec![0u8; bank.digest_len()];
            let mut pcr13 = vec![0u8; bank.digest_len()];
            for ev in events {
                let d = match bank {
                    PcrBank::Sha384 => os_sha256::sha384_bytes(&ev.payload).to_vec(),
                    PcrBank::Sha256 => os_sha256::sha256_bytes(&ev.payload).to_vec(),
                };
                let target = match ev.pcr {
                    PCR_UKI => &mut pcr11,
                    PCR_CMDLINE_TRUST => &mut pcr12,
                    PCR_EXTRA_SIDECARS => &mut pcr13,
                    other => panic!("unexpected pre-unlock PCR {other}"),
                };
                let mut combined = Vec::with_capacity(target.len() + d.len());
                combined.extend_from_slice(target);
                combined.extend_from_slice(&d);
                *target = match bank {
                    PcrBank::Sha384 => os_sha256::sha384_bytes(&combined).to_vec(),
                    PcrBank::Sha256 => os_sha256::sha256_bytes(&combined).to_vec(),
                };
            }
            BTreeMap::from([
                (PCR_UKI, encode_hex_lower(&pcr11)),
                (PCR_CMDLINE_TRUST, encode_hex_lower(&pcr12)),
                (PCR_EXTRA_SIDECARS, encode_hex_lower(&pcr13)),
            ])
        };

        let resolved_effective_cmdline = resolve_effective_cmdline_with_kernel(
            &entry,
            cand.verified_kernel.as_ref().map(|vk| &vk.descriptor),
            None,
        )
        .unwrap();
        assert!(resolved_effective_cmdline.starts_with("BOOT_IMAGE=/boot/vmlinuz-uki-os-core-2.0.0 "));

        let expected_input = PreUnlockMeasurementInput {
            uki_sha384: uki_sha384.clone(),
            release_id: release_id.to_owned(),
            initramfs_sha384: initramfs_sha384.clone(),
            effective_cmdline: resolved_effective_cmdline.clone(),
            committed_trust_sha384: Some(trust_sha384),
            extra_sidecars: vec![
                // Intentionally unsorted to verify canonical (kind, name, sha384) sorting parity.
                PreUnlockExtraSidecar {
                    kind: "sysext".to_owned(),
                    name: "20-dev.sysext.raw".to_owned(),
                    sha384: os_sha256::sha384_hex(&sidecar_sysext_bytes),
                },
                PreUnlockExtraSidecar {
                    kind: "credential".to_owned(),
                    name: "root.cred".to_owned(),
                    sha384: os_sha256::sha384_hex(&sidecar_cred_bytes),
                },
                PreUnlockExtraSidecar {
                    kind: "confext".to_owned(),
                    name: "10-net.confext.raw".to_owned(),
                    sha384: os_sha256::sha384_hex(&sidecar_confext_bytes),
                },
            ],
            stage1_early_confexts: Vec::new(),
        };

        for bank in [PcrBank::Sha384, PcrBank::Sha256] {
            let mut tpm = MockTpmCtlBackend::hardware_sha384();
            tpm.bank = bank;
            tpm.events.push(TpmEventLogEntry {
                sequence: 1,
                timestamp_sec: 1_700_000_000,
                pcr: PCR_UKI,
                bank,
                event_type: "release-manifest".to_owned(),
                description: format!("release manifest id={release_id}"),
                event_digest_hex: "00".repeat(bank.digest_len()),
                pcr_after_hex: "00".repeat(bank.digest_len()),
            });
            let mut backend = MockSysupdateBackend {
                tpm: Some(tpm),
                ..MockSysupdateBackend::default()
            };

            let predicted = predict_next_boot_pre_unlock_pcrs(
                bank,
                &cand,
                &entry,
                cmdline,
                &live_sec,
                &opts,
                &mut backend,
            )
            .unwrap();
            let expected = reference_extend(bank, &expected_input);
            assert_eq!(
                predicted, expected,
                "sysupdate predicted PCRs 11-13 must match canonical build_pre_unlock_measurement_events byte-for-byte for bank {bank}"
            );
            for digest in predicted.values() {
                assert_eq!(digest.len(), bank.hex_len());
            }
        }

        // Also verify empty `.extra.d/` + `committed_trust_sha384 = None` emits canonical
        // `"none"` and `"os.measure.v1:pcr13:extra-sidecars:none"` digests on both banks!
        fs::remove_dir_all(&extra_dir).unwrap();
        let no_trust_sec = SecurityStateRecord::new();
        let empty_expected_input = PreUnlockMeasurementInput {
            uki_sha384,
            release_id: release_id.to_owned(),
            initramfs_sha384,
            effective_cmdline: resolved_effective_cmdline,
            committed_trust_sha384: None,
            extra_sidecars: Vec::new(),
            stage1_early_confexts: Vec::new(),
        };
        for bank in [PcrBank::Sha384, PcrBank::Sha256] {
            let mut tpm = MockTpmCtlBackend::hardware_sha384();
            tpm.bank = bank;
            tpm.events.push(TpmEventLogEntry {
                sequence: 1,
                timestamp_sec: 1_700_000_000,
                pcr: PCR_UKI,
                bank,
                event_type: "release-manifest".to_owned(),
                description: format!("release manifest id={release_id}"),
                event_digest_hex: "00".repeat(bank.digest_len()),
                pcr_after_hex: "00".repeat(bank.digest_len()),
            });
            let mut backend = MockSysupdateBackend {
                tpm: Some(tpm),
                ..MockSysupdateBackend::default()
            };
            let predicted = predict_next_boot_pre_unlock_pcrs(
                bank,
                &cand,
                &entry,
                cmdline,
                &no_trust_sec,
                &opts,
                &mut backend,
            )
            .unwrap();
            assert_eq!(predicted, reference_extend(bank, &empty_expected_input));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn predict_next_boot_pcrs_resolves_uki_cmdline_and_stage1_early_confexts() {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;
        use abi::tpm_ctl::{PCR_CMDLINE_TRUST, PCR_EXTRA_SIDECARS, PCR_UKI, TpmEventLogEntry};

        let root = temp_dir("pcr12-pcr13-uki-early-confext");
        let esp = root.join("boot");
        let entry_id = "os-core-3.0.0.conf";
        let extra_dir = esp.join("loader/entries").join(format!("{entry_id}.extra.d"));
        fs::create_dir_all(&extra_dir).unwrap();

        let make_confext_archive = |name: &str, scope_line: &str| -> (Vec<u8>, String) {
            let zero = Timespec { sec: 0, nsec: 0 };
            let entries = vec![
                CowPackEntry {
                    path: "etc".into(),
                    kind: CowPackEntryKind::Directory,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: zero,
                    xattrs: BTreeMap::new(),
                },
                CowPackEntry {
                    path: "etc/extension-release.d".into(),
                    kind: CowPackEntryKind::Directory,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: zero,
                    xattrs: BTreeMap::new(),
                },
                CowPackEntry {
                    path: format!("etc/extension-release.d/extension-release.{name}"),
                    kind: CowPackEntryKind::File(
                        format!("ID=_any\nARCHITECTURE=wasm32\nCONFEXT_SCOPE=\"{scope_line}\"\n")
                            .into_bytes(),
                    ),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime: zero,
                    xattrs: BTreeMap::new(),
                },
            ];
            let (raw, res) = pack_entries_to_cowpack_vec(
                &entries,
                &CowPackOptions {
                    volume_uuid: format!("confext-{name}"),
                    ..CowPackOptions::default()
                },
            )
            .unwrap();
            (raw, cowfs::digest_to_hex(&res.root_digest))
        };

        let (initrd_raw, initrd_root) = make_confext_archive("netcfg", "initrd system");
        let (sysonly_raw, sysonly_root) = make_confext_archive("latecfg", "system");

        let make_manifest = |slug: &str, version: &str, root_hex: &str| CatalogDdiManifestV4 {
            schema_version: 4,
            publisher: "org:acme".to_owned(),
            scope: CatalogScope::Org,
            kind: DdiKind::Confext,
            slug: slug.to_owned(),
            version: version.to_owned(),
            publisher_key_id: "pub-1".to_owned(),
            key_epoch: 1,
            root_digest_sha384: root_hex.to_owned(),
            encryption_mode: None,
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".to_owned()),
            size_bytes: Some(128),
            created_at: Some(1_700_000_000),
            release_seq: Some(30),
        };

        fs::write(extra_dir.join("netcfg_1.2.confext.raw"), &initrd_raw).unwrap();
        fs::write(
            extra_dir.join("netcfg_1.2.confext.manifest.json"),
            serde_json::to_vec(&make_manifest("netcfg", "1.2", &initrd_root)).unwrap(),
        )
        .unwrap();
        fs::write(extra_dir.join("latecfg_1.0.confext.raw"), &sysonly_raw).unwrap();
        fs::write(
            extra_dir.join("latecfg_1.0.confext.manifest.json"),
            serde_json::to_vec(&make_manifest("latecfg", "1.0", &sysonly_root)).unwrap(),
        )
        .unwrap();

        let uki_sha384 = "11".repeat(48);
        let initramfs_sha384 = "22".repeat(48);
        let uki_default_cmdline = "root=cowfs:UUID=uki-authoritative ro init=/usr/bin/init";
        let bls_options = "root=cowfs:UUID=ignored-bls-override init=/bin/sh os.release_version=3.0.0 quiet";

        let descriptor = WasmKernelDescriptor {
            abi_version: abi::boot::KERNEL_ABI_VERSION,
            kind: abi::boot::KERNEL_KIND_UKI.to_owned(),
            name: "os-kernel".to_owned(),
            version: "3.0.0".to_owned(),
            architecture: "wasm32".to_owned(),
            wasm_path: "/vmlinuz-uki-os-core-3.0.0".to_owned(),
            sha384: uki_sha384.clone(),
            initramfs: Some("/initramfs-os-core-3.0.0".to_owned()),
            initramfs_sha384: Some(initramfs_sha384.clone()),
            default_cmdline: Some(uki_default_cmdline.to_owned()),
            expected_root_sha384: None,
            expected_root_kind: None,
            release_seq: None,
            js_glue_path: None,
            js_glue_sha384: None,
            capabilities: Vec::new(),
        };
        let manifest = CatalogDdiManifestV4 {
            schema_version: 4,
            publisher: "org:acme".to_owned(),
            scope: CatalogScope::Org,
            kind: DdiKind::Rootfs,
            slug: "os-core".to_owned(),
            version: "3.0.0".to_owned(),
            publisher_key_id: "pub-1".to_owned(),
            key_epoch: 1,
            root_digest_sha384: "33".repeat(48),
            encryption_mode: None,
            oci_ref: None,
            volume_id: None,
            tenant: None,
            description: None,
            architecture: Some("wasm32".to_owned()),
            size_bytes: Some(128),
            created_at: Some(1_700_000_000),
            release_seq: Some(30),
        };
        let cand = VerifiedCandidate {
            manifest,
            manifest_bytes: Vec::new(),
            sig_bytes: Vec::new(),
            delegation_bytes: None,
            raw_bytes: Vec::new(),
            verified_archive_root_hex: "33".repeat(48),
            verified_kernel: Some(VerifiedKernelPayload {
                kernel_bytes: serde_json::to_vec(&descriptor).unwrap(),
                sig_bytes: Vec::new(),
                descriptor: descriptor.clone(),
            }),
            verified_initramfs: None,
        };
        let entry = BlsEntry {
            id: entry_id.to_owned(),
            qualified_id: format!("local:{entry_id}"),
            source: BlsEntrySource::Local,
            title: "OS 3.0.0".to_owned(),
            version: Some("3.0.0".to_owned()),
            sort_key: Some("os-core".to_owned()),
            linux: "/vmlinuz-uki-os-core-3.0.0".to_owned(),
            initrd: vec!["/initramfs-os-core-3.0.0".to_owned()],
            options: vec![bls_options.to_owned()],
            machine_id: None,
            architecture: Some("wasm32".to_owned()),
        };

        let opts = UpdateOptions {
            prog: "updatectl".to_owned(),
            command: UpdateCommand::Update,
            source: FeedSource::Official,
            cache_file: None,
            cache_dir: root.join("cache"),
            offline: true,
            metadata_ttl_secs: None,
            trust_path: None,
            pin_path: None,
            class_filter: None,
            version_filter: None,
            keep: DEFAULT_VACUUM_KEEP,
            refresh: false,
            soft_reboot: false,
            reboot: false,
            now_override: None,
            esp_dir: esp.clone(),
            extensions_dir: root.join("extensions"),
            confexts_dir: root.join("confexts"),
            apps_dir: root.join("apps"),
            machines_dir: root.join("machines"),
            dry_run: false,
            json: JsonMode::Short,
        };

        let mut tpm = MockTpmCtlBackend::hardware_sha384();
        tpm.events.push(TpmEventLogEntry {
            sequence: 1,
            timestamp_sec: 1_700_000_000,
            pcr: PCR_UKI,
            bank: PcrBank::Sha384,
            event_type: "release-manifest".to_owned(),
            description: "release manifest id=rel-v3".to_owned(),
            event_digest_hex: "00".repeat(48),
            pcr_after_hex: "00".repeat(48),
        });
        let mut backend = MockSysupdateBackend {
            tpm: Some(tpm),
            ..MockSysupdateBackend::default()
        };
        let live_sec = SecurityStateRecord::new();

        let input = build_next_boot_pre_unlock_input(
            &cand,
            &entry,
            bls_options,
            &live_sec,
            &opts,
            &mut backend,
        )
        .unwrap();

        // PCR 12: UKI authoritative default_cmdline + BOOT_IMAGE prefix; locked BLS overrides
        // (`root=`, `init=`) dropped, non-locked tokens (`os.release_version=3.0.0`, `quiet`) kept!
        assert_eq!(
            input.effective_cmdline,
            "BOOT_IMAGE=/boot/vmlinuz-uki-os-core-3.0.0 root=cowfs:UUID=uki-authoritative ro init=/usr/bin/init os.release_version=3.0.0 quiet"
        );
        assert_eq!(
            input.effective_cmdline,
            resolve_effective_cmdline_with_kernel(&entry, Some(&descriptor), None).unwrap()
        );

        // PCR 13: initrd-scoped `netcfg` is included in `stage1_early_confexts`; system-only
        // `latecfg` is NOT!
        assert_eq!(
            input.stage1_early_confexts,
            vec![PreUnlockStage1Confext {
                name: "netcfg".to_owned(),
                version: "1.2".to_owned(),
                root_digest_sha384: initrd_root,
            }]
        );

        // Confirm PCR 13 digest differs when early confext is present vs empty!
        let predicted_with = predict_pre_unlock_pcrs_from_input(PcrBank::Sha384, &input);
        let mut input_without = input.clone();
        input_without.stage1_early_confexts.clear();
        let predicted_without = predict_pre_unlock_pcrs_from_input(PcrBank::Sha384, &input_without);
        assert_eq!(predicted_with[&PCR_UKI], predicted_without[&PCR_UKI]);
        assert_eq!(
            predicted_with[&PCR_CMDLINE_TRUST],
            predicted_without[&PCR_CMDLINE_TRUST]
        );
        assert_ne!(
            predicted_with[&PCR_EXTRA_SIDECARS],
            predicted_without[&PCR_EXTRA_SIDECARS]
        );

        // Unsigned BLS `os.confext=none` on a signed UKI is locked/dropped by
        // `resolve_effective_cmdline_with_kernel`, so early confexts remain active;
        // when the signed UKI `default_cmdline` itself carries `os.confext=none`, Stage 1 early
        // confexts are suppressed identically to `os-native`!
        let mut entry_unsigned_disable = entry.clone();
        entry_unsigned_disable.options = vec!["os.confext=none".to_owned()];
        let input_unsigned_disable = build_next_boot_pre_unlock_input(
            &cand,
            &entry_unsigned_disable,
            "os.confext=none",
            &live_sec,
            &opts,
            &mut backend,
        )
        .unwrap();
        assert_eq!(input_unsigned_disable.stage1_early_confexts.len(), 1);

        let mut cand_uki_disabled = cand;
        cand_uki_disabled
            .verified_kernel
            .as_mut()
            .unwrap()
            .descriptor
            .default_cmdline = Some(format!("{uki_default_cmdline} os.confext=none"));
        let input_disabled = build_next_boot_pre_unlock_input(
            &cand_uki_disabled,
            &entry,
            bls_options,
            &live_sec,
            &opts,
            &mut backend,
        )
        .unwrap();
        assert!(input_disabled.stage1_early_confexts.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sysupdate_pcrlock_failure_does_not_switch_loader_default_and_vacuum_preserves_retained_policies()
    {
        use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;
        use abi::boot_ctl::{ActiveBootAttempt, BootEntryAttemptRecord};

        let root = temp_dir("pcrlock-ordering-and-vacuum");
        let xfer = root.join("xfer");
        let esp = root.join("boot");
        let entries_dir = esp.join("loader/entries");
        let loader_conf = esp.join("loader/loader.conf");
        let machines = root.join("machines");
        let cache = root.join("cache");
        fs::create_dir_all(&xfer).unwrap();
        fs::create_dir_all(&entries_dir).unwrap();
        fs::create_dir_all(&machines).unwrap();
        fs::create_dir_all(&cache).unwrap();

        // Seed currently booted blessed entry v1 + loader.conf pointing to v1.
        fs::write(
            entries_dir.join("os-core-1.0.0.conf"),
            "title OS 1.0.0\nversion 1.0.0\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID=v1 ro\n",
        )
        .unwrap();
        fs::write(&loader_conf, "default os-core-1.0.0.conf\n").unwrap();

        let bundle = PublisherKeyBundle::generate().unwrap();
        let pk = bundle.public_keys();
        let pins = json!({
            "pins": [{
                "publisher_key_id": "pub-key-1",
                "subject_org_id": "org-test",
                "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&pk.ml_dsa_87_pk),
                "dsa_kid_hex": pk.dsa_kid_hex,
                "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&pk.slh_dsa_sha2_256s_pk),
                "slh_kid_hex": pk.slh_kid_hex,
            }]
        });
        let pin_file = root.join("pins.json");
        fs::write(&pin_file, serde_json::to_vec(&pins).unwrap()).unwrap();

        let item = craft_signed_transfer_item(&xfer, &bundle, "os-core", "2.0.0", DdiKind::Rootfs, 20);
        let feed = json!({
            "feed": {
                "schema_version": 1,
                "generated_at": 1_700_000_000u64,
                "metadata_ttl_secs": 3600u64,
                "min_release_seq": 10u64
            },
            "items": [item]
        });
        fs::write(xfer.join("feed.json"), serde_json::to_vec(&feed).unwrap()).unwrap();

        let mut backend = MockSysupdateBackend {
            tpm: Some(MockTpmCtlBackend::hardware_sha384()),
            fail_pcrlock_update: true,
            ..MockSysupdateBackend::default()
        };
        backend.security_state.min_release_seq = 10;
        backend.status_resp.active_attempt = Some(ActiveBootAttempt {
            attempt_id: 1,
            qualified_id: "local:os-core-1.0.0.conf".to_owned(),
            source: BlsEntrySource::Local,
            release_seq: Some(10),
            uki_sha384: "a".repeat(96),
            initrd_sha384: None,
            started_at_sec: 1_700_000_000,
            status: BootAttemptStatus::Good,
            fallback_used: false,
        });
        backend.status_resp.entries.insert(
            "local:os-core-1.0.0.conf".to_owned(),
            BootEntryAttemptRecord {
                qualified_id: "local:os-core-1.0.0.conf".to_owned(),
                tries_left: 0,
                tries_done: 0,
                status: BootAttemptStatus::Good,
                release_seq: Some(10),
                last_attempt_id: 1,
                last_blessed_attempt_id: Some(1),
                updated_at_sec: 1_700_000_000,
            },
        );

        // 1. Failing TPM_IOC_PCRLOCK_UPDATE MUST abort BEFORE writing loader.conf, BLS entry,
        //    or registering boot tries!
        let (_, fail_err, fail_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                xfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--esp-path",
                esp.to_str().unwrap(),
                "--machines-dir",
                machines.to_str().unwrap(),
                "--cache-dir",
                cache.to_str().unwrap(),
                "--now=1700000100",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_ne!(fail_code, 0);
        assert!(fail_err.is_some());
        assert_eq!(
            parse_loader_conf(&fs::read_to_string(&loader_conf).unwrap())
                .default
                .as_deref(),
            Some("os-core-1.0.0.conf"),
            "loader.conf default MUST remain unchanged when pcrlock persist fails"
        );
        assert!(
            !entries_dir.join("os-core-2.0.0.conf").exists(),
            "new BLS entry MUST NOT be committed before pcrlock succeeds"
        );
        assert!(
            backend.registered_tries.is_empty(),
            "boot tries MUST NOT be registered before pcrlock succeeds"
        );

        // 2. Retry with working pcrlock -> stages v2 and commits loader.conf default = v2.
        backend.fail_pcrlock_update = false;
        let (_, ok_err, ok_code) = run_with(
            "updatectl",
            &s(&[
                "update",
                "--transfer-dir",
                xfer.to_str().unwrap(),
                "--pin",
                pin_file.to_str().unwrap(),
                "--esp-path",
                esp.to_str().unwrap(),
                "--machines-dir",
                machines.to_str().unwrap(),
                "--cache-dir",
                cache.to_str().unwrap(),
                "--now=1700000100",
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((ok_err, ok_code), (None, 0));
        assert_eq!(
            parse_loader_conf(&fs::read_to_string(&loader_conf).unwrap())
                .default
                .as_deref(),
            Some("os-core-2.0.0.conf")
        );
        assert!(
            backend
                .tpm
                .as_ref()
                .unwrap()
                .pcrlock_policies
                .contains_key("local:os-core-2.0.0.conf")
        );

        // 3. Running `vacuum` right after staging (while active v1 is blessed Good, and staged
        //    unblessed v2 remains in /boot/loader/entries/) MUST NOT pass `prune_others: true`!
        let (v1_out, v1_err, v1_code) = run_with(
            "updatectl",
            &s(&[
                "vacuum",
                "--keep=0",
                "--esp-path",
                esp.to_str().unwrap(),
                "--machines-dir",
                machines.to_str().unwrap(),
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((v1_err, v1_code), (None, 0));
        let v1_rep: Value = serde_json::from_str(&v1_out.unwrap()).unwrap();
        assert_eq!(v1_rep["pcrlock_pruned"], json!([]));
        let last_upd = backend.tpm.as_ref().unwrap().pcrlock_updates.last().unwrap();
        assert!(
            !last_upd.prune_others,
            "vacuum MUST NOT prune pcrlock policies while staged unblessed entry remains!"
        );
        assert!(
            backend
                .tpm
                .as_ref()
                .unwrap()
                .pcrlock_policies
                .contains_key("local:os-core-2.0.0.conf"),
            "staged v2 pcrlock policy MUST survive pre-reboot vacuum"
        );

        // 4. After rebooting and blessing v2 while retaining blessed fallback v1 in
        //    /boot/loader/entries/, `vacuum` MUST STILL NOT pass `prune_others: true`!
        backend.status_resp.active_attempt = Some(ActiveBootAttempt {
            attempt_id: 2,
            qualified_id: "local:os-core-2.0.0.conf".to_owned(),
            source: BlsEntrySource::Local,
            release_seq: Some(20),
            uki_sha384: "b".repeat(96),
            initrd_sha384: None,
            started_at_sec: 1_700_000_200,
            status: BootAttemptStatus::Good,
            fallback_used: false,
        });
        backend.status_resp.entries.insert(
            "local:os-core-2.0.0.conf".to_owned(),
            BootEntryAttemptRecord {
                qualified_id: "local:os-core-2.0.0.conf".to_owned(),
                tries_left: 0,
                tries_done: 1,
                status: BootAttemptStatus::Good,
                release_seq: Some(20),
                last_attempt_id: 2,
                last_blessed_attempt_id: Some(2),
                updated_at_sec: 1_700_000_200,
            },
        );
        let (v2_out, v2_err, v2_code) = run_with(
            "updatectl",
            &s(&[
                "vacuum",
                "--keep=0",
                "--esp-path",
                esp.to_str().unwrap(),
                "--machines-dir",
                machines.to_str().unwrap(),
                "--json=short",
            ]),
            &mut backend,
        );
        assert_eq!((v2_err, v2_code), (None, 0));
        let v2_rep: Value = serde_json::from_str(&v2_out.unwrap()).unwrap();
        assert_eq!(v2_rep["retained_blessed_fallback"], "local:os-core-1.0.0.conf");
        assert_eq!(v2_rep["pcrlock_pruned"], json!([]));
        let last_upd2 = backend.tpm.as_ref().unwrap().pcrlock_updates.last().unwrap();
        assert!(
            !last_upd2.prune_others,
            "vacuum MUST NOT prune pcrlock policies while a retained blessed fallback remains!"
        );
        assert!(
            backend
                .tpm
                .as_ref()
                .unwrap()
                .pcrlock_policies
                .contains_key("local:os-core-1.0.0.conf"),
            "retained blessed fallback v1 pcrlock policy MUST survive vacuum"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
