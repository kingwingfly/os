#![forbid(unsafe_code)]
//! Native `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`) TPM 2.0 controller, pre-unlock PCR 11–13
//! measured boot, Stage 2 extension PCR 14 measurement, `$STATE/tpm2-pcrlock.json` persistence,
//! `/run/log/systemd/tpm2-measure.log` (`0444`, NDJSON) projection, and honest
//! [`abi::tpm_ctl::SoftwareVault`] fallback (Phase 6 #137).

use abi::Errno;
use abi::ext_ctl::ActiveExtInfo;
use abi::fs::{Access, SetAttr};
use abi::tpm_ctl::{
    AttestationBackend, MAX_TPM_CTL_IOCTL_BYTES, PRE_UNLOCK_PCRS, STAGE2_EXT_PCR, SoftwareVault,
    TPM_IOC_EVENT_LOG, TPM_IOC_MEASURE, TPM_IOC_PCRLOCK_UPDATE, TPM_IOC_QUOTE, TPM_IOC_READ_PCRS,
    TPM_IOC_SEAL, TPM_IOC_STATUS, TPM_IOC_UNSEAL, TPM_MEASURE_LOG_PATH, TpmMeasureReq,
    TpmMeasureResp, TpmPcrlockUpdateReq, TpmPcrlockUpdateResp, TpmQuoteReq, TpmReadPcrsReq,
    TpmSealReq, TpmStatusResp, TpmUnsealReq, is_tpm_ctl_ioctl, tpm_ctl_ioctl_mutates,
};
pub use abi::tpm_ctl::{
    PreUnlockExtraSidecar, PreUnlockMeasurementEvent, PreUnlockMeasurementInput,
    PreUnlockStage1Confext, build_pre_unlock_measurement_events, build_stage1_early_confext_event,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use os_tpm2::NativeTpm2Backend;
pub use os_tpm2::predict_pre_unlock_pcrs;
use serde_json::Value;
use std::path::{Path, PathBuf};
use vfs::{StartAnchor, Vfs};
use zeroize::Zeroizing;

/// Character device `rdev` string registered by `DevTmpFs` for `/dev/tpm-ctl`.
pub const TPM_CTL_RDEV: &str = "tpm-ctl";
/// Default `--tpm2-device` specification (probes `/dev/tpmrm0`; falls back honestly to
/// [`SoftwareVault`] when no hardware TPM2 device is present).
pub const DEFAULT_TPM2_DEVICE_SPEC: &str = "auto";
/// Environment variable overriding the default `--tpm2-device` specification.
pub const TPM2_DEVICE_ENV_VAR: &str = "OS_TPM2_DEVICE";

const MAX_DESCRIPTION_BYTES: usize = 1024;
const DEFAULT_BOOT_PCRLOCK_POLICY_ID: &str = "boot-current";
const MAX_PCRLOCK_POLICY_ID_BYTES: usize = 128;

/// Resolve the effective `--tpm2-device` specification from CLI flag -> `OS_TPM2_DEVICE` env ->
/// `"auto"`.
pub fn resolve_tpm2_device_spec(cli_flag: Option<&str>) -> String {
    if let Some(raw) = cli_flag {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(env_val) = std::env::var(TPM2_DEVICE_ENV_VAR) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    DEFAULT_TPM2_DEVICE_SPEC.to_owned()
}

/// Probe at runtime whether a hardware TPM 2.0 resource manager (`/dev/tpmrm0`) is available on
/// this native host.
pub fn probe_runtime_tpm2_available() -> bool {
    os_tpm2::open_device(DEFAULT_TPM2_DEVICE_SPEC, None).is_ok()
}

/// Backwards-compatible alias for [`PreUnlockStage1Confext`].
pub type Stage1EarlyConfextDigest = PreUnlockStage1Confext;

fn sanitize_description(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_DESCRIPTION_BYTES));
    for ch in raw.chars() {
        let safe = if ch == '\0' || ch.is_control() {
            ' '
        } else {
            ch
        };
        if cleaned.len() + safe.len_utf8() > MAX_DESCRIPTION_BYTES {
            break;
        }
        cleaned.push(safe);
    }
    cleaned
}

fn sanitize_pcrlock_policy_id(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_PCRLOCK_POLICY_ID_BYTES));
    for ch in raw.trim().chars() {
        if ch == '\0' || ch.is_control() {
            continue;
        }
        if cleaned.len() + ch.len_utf8() > MAX_PCRLOCK_POLICY_ID_BYTES {
            break;
        }
        cleaned.push(ch);
    }
    if cleaned.is_empty() {
        DEFAULT_BOOT_PCRLOCK_POLICY_ID.to_owned()
    } else {
        cleaned
    }
}

fn make_measure_req(
    pcr: u8,
    event_type: impl Into<String>,
    description: &str,
    payload: &[u8],
) -> TpmMeasureReq {
    TpmMeasureReq {
        pcr,
        event_type: event_type.into(),
        description: sanitize_description(description),
        digest_hex: None,
        data_b64: Some(STANDARD.encode(payload)),
    }
}

/// Build the single deterministic [`TpmMeasureReq`] for one Stage 1 early `confext` into PCR 13,
/// delegating directly to the canonical [`build_stage1_early_confext_event`] in `os-abi`.
pub fn stage1_early_confext_measure_req(ext: &PreUnlockStage1Confext) -> TpmMeasureReq {
    build_stage1_early_confext_event(ext).to_measure_req()
}

/// Build the exact ordered list of pre-unlock [`TpmMeasureReq`] events for PCRs 11, 12, and 13,
/// delegating directly to the canonical [`build_pre_unlock_measurement_events`] in `os-abi`.
pub fn pre_unlock_measurement_events(input: &PreUnlockMeasurementInput) -> Vec<TpmMeasureReq> {
    build_pre_unlock_measurement_events(input)
        .into_iter()
        .map(|ev| ev.to_measure_req())
        .collect()
}

/// Build the deterministic [`TpmMeasureReq`] extending PCR 14 (`STAGE2_EXT_PCR`) after a Stage 2
/// extension state change (`EXT_IOC_{STAGE2_AUTO_MERGE,MERGE,UNMERGE,REFRESH}`).
pub fn stage2_ext_measure_req(
    op_name: &str,
    active_sysext: &[ActiveExtInfo],
    active_confext: &[ActiveExtInfo],
) -> TpmMeasureReq {
    let mut sysexts: Vec<(&str, &str, &str)> = active_sysext
        .iter()
        .map(|e| {
            (
                e.name.as_str(),
                e.version.as_str(),
                e.root_digest_sha384.as_str(),
            )
        })
        .collect();
    sysexts.sort_unstable();

    let mut confexts: Vec<(&str, &str, &str)> = active_confext
        .iter()
        .map(|e| {
            (
                e.name.as_str(),
                e.version.as_str(),
                e.root_digest_sha384.as_str(),
            )
        })
        .collect();
    confexts.sort_unstable();

    let mut payload = format!("os.measure.v1:pcr14:stage2-ext:{op_name}\n");
    if sysexts.is_empty() {
        payload.push_str("sysext:none\n");
    } else {
        for (name, ver, sha) in &sysexts {
            payload.push_str(&format!("sysext:{name}:{ver}:{sha}\n"));
        }
    }
    if confexts.is_empty() {
        payload.push_str("confext:none\n");
    } else {
        for (name, ver, sha) in &confexts {
            payload.push_str(&format!("confext:{name}:{ver}:{sha}\n"));
        }
    }

    let sysext_names: Vec<String> = sysexts
        .iter()
        .map(|(n, v, _)| format!("{n}@{v}"))
        .collect();
    let confext_names: Vec<String> = confexts
        .iter()
        .map(|(n, v, _)| format!("{n}@{v}"))
        .collect();
    let desc = format!(
        "stage2 ext {op_name} sysext=[{}] confext=[{}]",
        sysext_names.join(","),
        confext_names.join(",")
    );

    make_measure_req(
        STAGE2_EXT_PCR,
        format!("stage2-ext-{op_name}"),
        &desc,
        payload.as_bytes(),
    )
}

/// Complete native `/dev/tpm-ctl` state owned by `KernelActor`.
///
/// Wraps `Option<NativeTpm2Backend>` and falls back honestly to [`SoftwareVault`] whenever no
/// hardware or explicitly configured TPM2 device is present (never spoofing TPM2).
pub struct NativeTpmCtlController {
    backend: Option<NativeTpm2Backend>,
    vault: SoftwareVault,
    state_dir: PathBuf,
    device_spec: String,
    auto_seeded_policy_id: Option<String>,
}

impl NativeTpmCtlController {
    /// Open a [`NativeTpmCtlController`] using `spec`:
    /// - `"auto"`: probes `/dev/tpmrm0` and falls back honestly to [`SoftwareVault`] if absent.
    /// - `"none"` / `"software-vault"`: explicitly disables hardware TPM2 (`SoftwareVault`).
    /// - `"/dev/..."`, `"swtpm:..."`, `"sim"`, `"sim:<state-file>"`: opens the requested backend
    ///   and fails closed with an error if unavailable.
    pub fn open(spec: &str, state_dir: PathBuf) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("invalid empty --tpm2-device specification".to_owned());
        }
        if matches!(trimmed, "none" | "software-vault") {
            return Ok(Self {
                backend: None,
                vault: SoftwareVault::new(),
                state_dir,
                device_spec: trimmed.to_owned(),
                auto_seeded_policy_id: None,
            });
        }
        if trimmed == DEFAULT_TPM2_DEVICE_SPEC {
            let backend = os_tpm2::open_device(DEFAULT_TPM2_DEVICE_SPEC, Some(&state_dir)).ok();
            return Ok(Self {
                backend,
                vault: SoftwareVault::new(),
                state_dir,
                device_spec: DEFAULT_TPM2_DEVICE_SPEC.to_owned(),
                auto_seeded_policy_id: None,
            });
        }
        let backend = os_tpm2::open_device(trimmed, Some(&state_dir))
            .map_err(|e| format!("open TPM2 device '{trimmed}': {e:?}"))?;
        Ok(Self {
            backend: Some(backend),
            vault: SoftwareVault::new(),
            state_dir,
            device_spec: trimmed.to_owned(),
            auto_seeded_policy_id: None,
        })
    }

    /// Construct a controller directly from an optional [`NativeTpm2Backend`] (e.g. simulator in tests).
    pub fn from_backend(
        backend: Option<NativeTpm2Backend>,
        state_dir: PathBuf,
        device_spec: impl Into<String>,
    ) -> Self {
        Self {
            backend,
            vault: SoftwareVault::new(),
            state_dir,
            device_spec: device_spec.into(),
            auto_seeded_policy_id: None,
        }
    }

    /// Construct an honest non-TPM2 [`SoftwareVault`]-only controller.
    pub fn software_only(state_dir: PathBuf) -> Self {
        Self {
            backend: None,
            vault: SoftwareVault::new(),
            state_dir,
            device_spec: "software-vault".to_owned(),
            auto_seeded_policy_id: None,
        }
    }

    /// Returns `true` if `request` belongs to `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`).
    pub const fn is_tpm_ctl_request(request: u32) -> bool {
        is_tpm_ctl_ioctl(request)
    }

    /// Returns `true` iff a live TPM2 backend is attached.
    pub fn has_tpm2(&self) -> bool {
        self.backend.as_ref().is_some_and(AttestationBackend::has_tpm2)
    }

    /// Return the configured `--tpm2-device` specification string.
    pub fn device_spec(&self) -> &str {
        &self.device_spec
    }

    /// Return the host state directory where `tpm2-pcrlock.json` is persisted.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Borrow the active [`NativeTpm2Backend`], if present.
    pub fn backend(&self) -> Option<&NativeTpm2Backend> {
        self.backend.as_ref()
    }

    /// Mutably borrow the active [`NativeTpm2Backend`], if present.
    pub fn backend_mut(&mut self) -> Option<&mut NativeTpm2Backend> {
        self.backend.as_mut()
    }

    /// Return the current [`TpmStatusResp`] (delegating to `NativeTpm2Backend` or `SoftwareVault`).
    pub fn status(&self) -> Result<TpmStatusResp, Errno> {
        match self.backend.as_ref() {
            Some(b) => b.status(),
            None => self.vault.status(),
        }
    }

    /// Render the measured-boot event log as deterministic NDJSON suitable for
    /// `/run/log/systemd/tpm2-measure.log`.
    pub fn render_event_log_ndjson(&self) -> String {
        match self.backend.as_ref() {
            Some(b) => b.render_event_log_ndjson(),
            None => self
                .vault
                .event_log()
                .ok()
                .and_then(|log| log.to_ndjson().ok())
                .unwrap_or_default(),
        }
    }

    /// Measure all Stage 0/1 pre-unlock inputs into PCRs 11, 12, and 13 strictly BEFORE `early_init`
    /// unlocks/mounts `/var`. No-op returning `Ok(Vec::new())` when running on `SoftwareVault`.
    pub fn measure_pre_unlock(
        &mut self,
        input: &PreUnlockMeasurementInput,
    ) -> Result<Vec<TpmMeasureResp>, Errno> {
        let Some(backend) = self.backend.as_mut() else {
            return Ok(Vec::new());
        };
        let events = pre_unlock_measurement_events(input);
        let mut results = Vec::with_capacity(events.len());
        for ev in &events {
            results.push(backend.measure_event(ev)?);
        }
        Ok(results)
    }

    /// If a live TPM2 backend is attached and `$STATE/tpm2-pcrlock.json` has zero registered
    /// policies yet, automatically seed `update_pcrlock` with the active boot's live pre-unlock
    /// PCR 11–13 values keyed by `policy_id` so fresh TPM2 hosts start with an initialized
    /// `$STATE/tpm2-pcrlock.json` (`B2`).
    ///
    /// Returns `Ok(None)` when running on `SoftwareVault` or when `pcrlock` already contains at
    /// least one policy (never clobbering existing policies).
    pub fn seed_pcrlock_if_empty(
        &mut self,
        policy_id: &str,
    ) -> Result<Option<TpmPcrlockUpdateResp>, Errno> {
        let Some(backend) = self.backend.as_mut() else {
            return Ok(None);
        };
        if !backend.has_tpm2() || !backend.pcrlock_store().is_empty() {
            return Ok(None);
        }
        let live = backend.read_pcrs(&TpmReadPcrsReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(backend.active_bank()),
        })?;
        let clean_id = sanitize_pcrlock_policy_id(policy_id);
        let resp = backend.update_pcrlock(&TpmPcrlockUpdateReq {
            policy_id: clean_id.clone(),
            expected_pcrs: live.pcrs,
            prune_others: false,
        })?;
        self.auto_seeded_policy_id = Some(clean_id);
        Ok(Some(resp))
    }

    /// Measure verified Stage 1 early `confext` layers into PCR 13 (`PCR_EXTRA_SIDECARS`) strictly
    /// BEFORE `/var` unlock.
    pub fn measure_stage1_early_confexts(
        &mut self,
        early_confexts: &[ActiveExtInfo],
    ) -> Result<Vec<TpmMeasureResp>, Errno> {
        let Some(backend) = self.backend.as_mut() else {
            return Ok(Vec::new());
        };
        if early_confexts.is_empty() {
            return Ok(Vec::new());
        }
        let mut digests: Vec<PreUnlockStage1Confext> = early_confexts
            .iter()
            .map(PreUnlockStage1Confext::from)
            .collect();
        digests.sort();
        let mut results = Vec::with_capacity(digests.len());
        for ext in &digests {
            let req = stage1_early_confext_measure_req(ext);
            results.push(backend.measure_event(&req)?);
        }
        // If this fresh boot just auto-seeded its single initial pcrlock entry before Stage 1
        // early confexts were mounted, keep that single entry aligned with the post-early-confext
        // pre-unlock PCR 13 value (never modifying already-initialized / multi-policy stores).
        if let Some(ref seeded_id) = self.auto_seeded_policy_id {
            let ids = backend.pcrlock_store().policy_ids();
            if ids.len() == 1 && ids[0] == *seeded_id {
                let live = backend.read_pcrs(&TpmReadPcrsReq {
                    pcrs: PRE_UNLOCK_PCRS.to_vec(),
                    bank: Some(backend.active_bank()),
                })?;
                backend.update_pcrlock(&TpmPcrlockUpdateReq {
                    policy_id: seeded_id.clone(),
                    expected_pcrs: live.pcrs,
                    prune_others: false,
                })?;
            }
        }
        Ok(results)
    }

    /// Measure active Stage 2 `sysext`/`confext` state into PCR 14 (`STAGE2_EXT_PCR`) strictly
    /// AFTER `/var` unlocks/mounts.
    pub fn measure_stage2_extensions(
        &mut self,
        op_name: &str,
        active_sysext: &[ActiveExtInfo],
        active_confext: &[ActiveExtInfo],
    ) -> Result<Option<TpmMeasureResp>, Errno> {
        let Some(backend) = self.backend.as_mut() else {
            return Ok(None);
        };
        let req = stage2_ext_measure_req(op_name, active_sysext, active_confext);
        let resp = backend.measure_event(&req)?;
        Ok(Some(resp))
    }

    /// Verify common `/dev/tpm-ctl` `O_PATH`, character device `rdev`, `uid == 0`, and fd access
    /// mode security gates before dispatching any `TPM_IOC_*` request.
    pub async fn check_ioctl_gate(
        vfs: &Vfs,
        pid: u32,
        kfd: u32,
        request: u32,
    ) -> Result<(), abi::Error> {
        let file = vfs.get_file(pid, kfd).map_err(abi::Error::from)?;
        if file.access() == Access::Path {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let stat = vfs.fstat(pid, kfd).await.map_err(abi::Error::from)?;
        if (stat.mode & abi::S_IFMT) != abi::S_IFCHR || stat.rdev.as_deref() != Some(TPM_CTL_RDEV)
        {
            return Err(abi::Error::new(Errno::ENOTTY));
        }
        let Some(mutates) = tpm_ctl_ioctl_mutates(request) else {
            return Err(abi::Error::new(Errno::ENOTTY));
        };
        let cred = vfs.process_cred(pid).map_err(abi::Error::from)?;
        if mutates {
            if cred.identity.id != 0 {
                return Err(abi::Error::new(Errno::EPERM));
            }
            if !file.access().writes() {
                return Err(abi::Error::new(Errno::EBADF));
            }
        } else if !file.access().reads() {
            return Err(abi::Error::new(Errno::EBADF));
        }
        Ok(())
    }

    /// Decode a bounded JSON ioctl payload (`<= MAX_TPM_CTL_IOCTL_BYTES`), zeroizing on drop.
    pub fn decode_ioctl_arg_bytes(arg: &Value) -> Result<Zeroizing<Vec<u8>>, abi::Error> {
        let bytes = match arg {
            Value::Null => Zeroizing::new(b"{}".to_vec()),
            Value::String(s) => Zeroizing::new(s.as_bytes().to_vec()),
            other => Zeroizing::new(
                serde_json::to_vec(other).map_err(|_| abi::Error::new(Errno::EINVAL))?,
            ),
        };
        if bytes.len() > MAX_TPM_CTL_IOCTL_BYTES {
            return Err(abi::Error::new(Errno::E2BIG));
        }
        Ok(bytes)
    }

    /// Dispatch a `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`) ioctl, enforcing all security gates,
    /// delegating to `NativeTpm2Backend` (or `SoftwareVault` returning `ENODEV`), and refreshing
    /// `/run/log/systemd/tpm2-measure.log` (`0444`, NDJSON) after every successful `TPM_IOC_MEASURE`.
    pub async fn handle_ioctl(
        &mut self,
        vfs: &Vfs,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, abi::Error> {
        Self::check_ioctl_gate(vfs, pid, kfd, request).await?;
        let raw = Self::decode_ioctl_arg_bytes(&arg)?;

        match request {
            TPM_IOC_STATUS => {
                let resp = self.status().map_err(abi::Error::from)?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            TPM_IOC_READ_PCRS => {
                let req: TpmReadPcrsReq =
                    serde_json::from_slice(&raw).map_err(|_| abi::Error::new(Errno::EINVAL))?;
                let resp = match self.backend.as_ref() {
                    Some(b) => b.read_pcrs(&req),
                    None => self.vault.read_pcrs(&req),
                }
                .map_err(abi::Error::from)?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            TPM_IOC_EVENT_LOG => {
                let resp = match self.backend.as_ref() {
                    Some(b) => b.event_log(),
                    None => self.vault.event_log(),
                }
                .map_err(abi::Error::from)?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            TPM_IOC_QUOTE => {
                let req: TpmQuoteReq =
                    serde_json::from_slice(&raw).map_err(|_| abi::Error::new(Errno::EINVAL))?;
                let resp = match self.backend.as_mut() {
                    Some(b) => b.quote_attestation(&req),
                    None => self.vault.quote_attestation(&req),
                }
                .map_err(abi::Error::from)?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            TPM_IOC_MEASURE => {
                let req: TpmMeasureReq =
                    serde_json::from_slice(&raw).map_err(|_| abi::Error::new(Errno::EINVAL))?;
                let resp = match self.backend.as_mut() {
                    Some(b) => b.measure_event(&req),
                    None => self.vault.measure_event(&req),
                }
                .map_err(abi::Error::from)?;
                let ndjson = self.render_event_log_ndjson();
                project_tpm2_measure_log(vfs, &ndjson)
                    .await
                    .map_err(abi::Error::from)?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            TPM_IOC_SEAL => {
                let req: TpmSealReq =
                    serde_json::from_slice(&raw).map_err(|_| abi::Error::new(Errno::EINVAL))?;
                let resp = match self.backend.as_mut() {
                    Some(b) => b.seal_secret(&req),
                    None => self.vault.seal_secret(&req),
                }
                .map_err(abi::Error::from)?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            TPM_IOC_UNSEAL => {
                let req: TpmUnsealReq =
                    serde_json::from_slice(&raw).map_err(|_| abi::Error::new(Errno::EINVAL))?;
                let resp = match self.backend.as_mut() {
                    Some(b) => b.unseal_secret(&req),
                    None => self.vault.unseal_secret(&req),
                }
                .map_err(abi::Error::from)?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            TPM_IOC_PCRLOCK_UPDATE => {
                let req: TpmPcrlockUpdateReq =
                    serde_json::from_slice(&raw).map_err(|_| abi::Error::new(Errno::EINVAL))?;
                let resp = match self.backend.as_mut() {
                    Some(b) => b.update_pcrlock(&req),
                    None => self.vault.update_pcrlock(&req),
                }
                .map_err(abi::Error::from)?;
                self.auto_seeded_policy_id = None;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            _ => Err(abi::Error::new(Errno::ENOTTY)),
        }
    }
}

/// Atomically publish `/run/log/systemd/tpm2-measure.log` (`0444`, NDJSON) on `vfs`.
pub async fn project_tpm2_measure_log(vfs: &Vfs, ndjson: &str) -> vfs::Result<()> {
    for dir in ["/run", "/run/log", "/run/log/systemd"] {
        match vfs.mkdirat(1, StartAnchor::Root, dir, 0o755).await {
            Ok(_) | Err(Errno::EEXIST) => {}
            Err(e) => return Err(e),
        }
    }
    let tmp = "/run/log/systemd/.tpm2-measure.log.tmp";
    let _ = vfs.unlinkat(1, StartAnchor::Root, tmp, false).await;
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            tmp,
            abi::O_CREAT | abi::O_TRUNC | abi::O_WRONLY | abi::O_NOFOLLOW,
            0o600,
        )
        .await?;
    let bytes = ndjson.as_bytes();
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let n = match vfs.pwrite(1, fd, &bytes[off as usize..], off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, tmp, false).await;
                return Err(e);
            }
        };
        if n == 0 {
            let _ = vfs.close(1, fd).await;
            let _ = vfs.unlinkat(1, StartAnchor::Root, tmp, false).await;
            return Err(Errno::EIO);
        }
        off += n as u64;
    }
    vfs.close(1, fd).await?;
    let _ = vfs
        .setattrat(
            1,
            StartAnchor::Root,
            tmp,
            &SetAttr {
                mode: Some(0o444),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
            false,
        )
        .await;
    if let Err(e) = vfs
        .renameat(
            1,
            StartAnchor::Root,
            tmp,
            StartAnchor::Root,
            TPM_MEASURE_LOG_PATH,
            vfs::RenameFlags::empty(),
        )
        .await
    {
        let _ = vfs.unlinkat(1, StartAnchor::Root, tmp, false).await;
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::boot::ExtraSidecarEntry;
    use abi::fs::FsId;
    use abi::tpm_ctl::{
        PCR_CMDLINE_TRUST, PCR_EXTRA_SIDECARS, PCR_UKI, PcrBank, SOFTWARE_VAULT_BACKEND,
        TPM_CTL_DEVICE, TpmEventLogEntry, TpmEventLogResp, TpmQuoteResp, TpmReadPcrsResp,
        TpmSealResp, TpmUnsealResp,
    };
    use os_core::permissions::Identity;
    use os_tpm2::{
        PCRLOCK_STATE_FILENAME, SimTpm2Config, SimTpm2Transport, hash_for_bank, predict_pcr_extend,
    };
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::rc::Rc;
    use vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
    use vfs::fs::memfs::MemFs;
    use vfs::{Cred, Filesystem, FsType, MountBacking, MountFlags, Vfs};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "os-native-tpm-ctl-{tag}-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn build_test_vfs() -> Vfs {
        let root_fs = Rc::new(MemFs::new(
            FsId("memfs:tpm-root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs:tpm-dev".into()),
            2,
            Box::new(|| (1, 0)),
            DefaultDeviceBackend,
        ));
        let root_backing = Rc::new(MountBacking::new(
            Rc::clone(&root_fs) as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        let vfs = Vfs::boot(
            "tpm-ctl-test",
            root_backing,
            "tmpfs",
            Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1, 0)))),
        )
        .await
        .unwrap();
        vfs.mkdirat(1, StartAnchor::Root, "/dev", 0o755)
            .await
            .unwrap();
        vfs.mkdirat(1, StartAnchor::Root, "/run", 0o755)
            .await
            .unwrap();
        let sys_ns = vfs.system_namespace();
        vfs.mount_on_namespace(
            &sys_ns,
            &Cred::root(),
            Rc::new(MountBacking::new(
                Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        vfs
    }

    async fn read_vfs_text(vfs: &Vfs, path: &str) -> (String, u16) {
        let st = vfs
            .statat(1, StartAnchor::Root, path, false)
            .await
            .expect("stat projected file");
        let fd = vfs
            .openat(1, StartAnchor::Root, path, abi::O_RDONLY, 0)
            .await
            .expect("open projected file");
        let mut buf = vec![0u8; (st.size as usize).max(1) + 64];
        let n = vfs.pread(1, fd, &mut buf, 0).await.unwrap();
        vfs.close(1, fd).await.unwrap();
        (
            String::from_utf8(buf[..n].to_vec()).expect("valid UTF-8"),
            st.mode as u16 & 0o777,
        )
    }

    fn sample_boot_input(uki_byte: u8, sidecars: Vec<ExtraSidecarEntry>) -> PreUnlockMeasurementInput {
        PreUnlockMeasurementInput {
            uki_sha384: format!("{uki_byte:02x}").repeat(48),
            release_id: format!("rel-2026-{uki_byte:02x}"),
            initramfs_sha384: "11".repeat(48),
            effective_cmdline: "root=cowfs:var-vol os.usr=image:base quiet".to_owned(),
            committed_trust_sha384: Some("aa".repeat(48)),
            extra_sidecars: sidecars.iter().map(PreUnlockExtraSidecar::from).collect(),
            stage1_early_confexts: Vec::new(),
        }
    }

    #[test]
    fn software_vault_fallback_and_dev_tpm_ctl_security_gates() {
        let dir = unique_tmp_dir("swvault-gates");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = build_test_vfs().await;
            let mut ctl = NativeTpmCtlController::software_only(dir.clone());
            assert!(!ctl.has_tpm2());

            // 1. Honest SoftwareVault status & empty event log.
            let rw_fd = vfs
                .openat(1, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let status: TpmStatusResp = serde_json::from_value(
                ctl.handle_ioctl(&vfs, 1, rw_fd, TPM_IOC_STATUS, Value::Null)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(!status.has_tpm2);
            assert_eq!(status.backend, SOFTWARE_VAULT_BACKEND);
            assert_eq!(status.active_bank, None);
            assert_eq!(status.pre_unlock_pcrs, PRE_UNLOCK_PCRS.to_vec());
            assert_eq!(status.stage2_ext_pcr, STAGE2_EXT_PCR);

            let log: TpmEventLogResp = serde_json::from_value(
                ctl.handle_ioctl(&vfs, 1, rw_fd, TPM_IOC_EVENT_LOG, json!({}))
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(log.events.is_empty());

            // Hardware ops fail closed with ENODEV on SoftwareVault.
            let seal_req = json!({
                "pcrs": [11, 12, 13],
                "pre_unlock_only": true,
                "purpose": "var-luks2",
                "plaintext_b64": STANDARD.encode(b"var-master-key-32-bytes-01234567")
            });
            for (req, body) in [
                (TPM_IOC_READ_PCRS, json!({ "pcrs": [11, 12, 13] })),
                (
                    TPM_IOC_QUOTE,
                    json!({ "pcrs": [11, 12, 13], "nonce_b64": STANDARD.encode(b"nonce-1234") }),
                ),
                (
                    TPM_IOC_MEASURE,
                    json!({ "pcr": 11, "event_type": "test", "description": "x", "data_b64": "AQID" }),
                ),
                (TPM_IOC_SEAL, seal_req.clone()),
                (TPM_IOC_UNSEAL, json!({ "blob_b64": "AQID" })),
                (
                    TPM_IOC_PCRLOCK_UPDATE,
                    json!({
                        "policy_id": "slot-a",
                        "expected_pcrs": { "11": "a".repeat(96) },
                        "prune_others": false
                    }),
                ),
            ] {
                let err = ctl
                    .handle_ioctl(&vfs, 1, rw_fd, req, body)
                    .await
                    .unwrap_err();
                assert_eq!(err.errno, Errno::ENODEV, "ioctl 0x{req:x} must return ENODEV");
            }

            // 2. Oversized payload -> E2BIG.
            let huge = json!({ "pad": "x".repeat(MAX_TPM_CTL_IOCTL_BYTES + 128) });
            assert_eq!(
                ctl.handle_ioctl(&vfs, 1, rw_fd, TPM_IOC_STATUS, huge)
                    .await
                    .unwrap_err()
                    .errno,
                Errno::E2BIG
            );
            vfs.close(1, rw_fd).await.unwrap();

            // 3. O_PATH -> EBADF on both RO and privileged ioctls.
            let path_fd = vfs
                .openat(1, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_PATH, 0)
                .await
                .unwrap();
            for req in [TPM_IOC_STATUS, TPM_IOC_EVENT_LOG, TPM_IOC_MEASURE, TPM_IOC_SEAL] {
                assert_eq!(
                    ctl.handle_ioctl(&vfs, 1, path_fd, req, json!({}))
                        .await
                        .unwrap_err()
                        .errno,
                    Errno::EBADF
                );
            }
            vfs.close(1, path_fd).await.unwrap();

            // 4. Wrong char device (/dev/null) -> ENOTTY.
            let null_fd = vfs
                .openat(1, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                ctl.handle_ioctl(&vfs, 1, null_fd, TPM_IOC_STATUS, json!({}))
                    .await
                    .unwrap_err()
                    .errno,
                Errno::ENOTTY
            );
            vfs.close(1, null_fd).await.unwrap();

            // 5. Root on O_RDONLY -> privileged 0805..=0808 fail with EBADF.
            let ro_fd = vfs
                .openat(1, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDONLY, 0)
                .await
                .unwrap();
            for req in [
                TPM_IOC_MEASURE,
                TPM_IOC_SEAL,
                TPM_IOC_UNSEAL,
                TPM_IOC_PCRLOCK_UPDATE,
            ] {
                assert_eq!(
                    ctl.handle_ioctl(&vfs, 1, ro_fd, req, seal_req.clone())
                        .await
                        .unwrap_err()
                        .errno,
                    Errno::EBADF
                );
            }
            vfs.close(1, ro_fd).await.unwrap();

            // 6. Root on O_WRONLY -> RO STATUS fails with EBADF.
            let wo_fd = vfs
                .openat(1, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_WRONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                ctl.handle_ioctl(&vfs, 1, wo_fd, TPM_IOC_STATUS, json!({}))
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            vfs.close(1, wo_fd).await.unwrap();

            // 7. Unprivileged uid 1000 rejected with EPERM on 0805..=0808 even if chmod 0666.
            let user_cred = Cred {
                identity: Identity {
                    id: 1000,
                    group: 1000,
                    groups: [1000].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            vfs.spawn_process(2, 1, user_cred, Some(vfs.system_namespace()), None, None)
                .unwrap();
            vfs.setattrat(
                1,
                StartAnchor::Root,
                TPM_CTL_DEVICE,
                &SetAttr {
                    mode: Some(0o666),
                    ..SetAttr::default()
                },
                true,
            )
            .await
            .unwrap();
            let user_rw = vfs
                .openat(2, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            // RO status still allowed for non-root.
            assert!(
                ctl.handle_ioctl(&vfs, 2, user_rw, TPM_IOC_STATUS, json!({}))
                    .await
                    .is_ok()
            );
            for req in [
                TPM_IOC_MEASURE,
                TPM_IOC_SEAL,
                TPM_IOC_UNSEAL,
                TPM_IOC_PCRLOCK_UPDATE,
            ] {
                assert_eq!(
                    ctl.handle_ioctl(&vfs, 2, user_rw, req, seal_req.clone())
                        .await
                        .unwrap_err()
                        .errno,
                    Errno::EPERM
                );
            }
            vfs.close(2, user_rw).await.unwrap();
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tpm2_measured_boot_pre_unlock_sealing_pcr14_tamper_and_pcrlock_reboot_e2e() {
        let dir = unique_tmp_dir("sim-e2e");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = build_test_vfs().await;

            // Initialize real `SimTpm2Transport` persisted under `$STATE`.
            let sim = SimTpm2Transport::new(SimTpm2Config {
                state_file: Some(dir.join("tpm2-sim-state.json")),
                ..SimTpm2Config::default()
            })
            .expect("create SimTpm2Transport");
            let backend = NativeTpm2Backend::new(sim.into(), Some(&dir))
                .expect("init NativeTpm2Backend");
            let mut ctl = NativeTpmCtlController::from_backend(Some(backend), dir.clone(), "sim");
            assert!(ctl.has_tpm2());

            let rw_fd = vfs
                .openat(1, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();

            // 1. Pre-unlock PCR 11-13 measurement (UKI v1 + sorted sidecars) BEFORE `/var` unlock.
            let sidecars = vec![
                ExtraSidecarEntry {
                    name: "20-beta.confext.raw".into(),
                    kind: "confext".into(),
                    sha384: "22".repeat(48),
                    path: "loader/entries/os-v1.extra.d/20-beta.confext.raw".into(),
                },
                ExtraSidecarEntry {
                    name: "10-alpha.confext.raw".into(),
                    kind: "confext".into(),
                    sha384: "33".repeat(48),
                    path: "loader/entries/os-v1.extra.d/10-alpha.confext.raw".into(),
                },
            ];
            let boot_v1 = sample_boot_input(0x41, sidecars.clone());
            let measured = ctl.measure_pre_unlock(&boot_v1).expect("pre-unlock measure");
            assert!(measured.len() >= 7);
            project_tpm2_measure_log(&vfs, &ctl.render_event_log_ndjson())
                .await
                .expect("write /run/log/systemd/tpm2-measure.log");

            // Verify `/run/log/systemd/tpm2-measure.log` exists, is `0444`, and parses as NDJSON.
            let (ndjson, mode) = read_vfs_text(&vfs, TPM_MEASURE_LOG_PATH).await;
            assert_eq!(mode, 0o444, "tpm2-measure.log must be mode 0444");
            let log_lines: Vec<TpmEventLogEntry> = ndjson
                .lines()
                .map(|line| serde_json::from_str(line).expect("valid NDJSON event entry"))
                .collect();
            assert!(log_lines.iter().any(|e| e.pcr == PCR_UKI && e.event_type == "uki"));
            assert!(log_lines.iter().any(|e| e.pcr == PCR_CMDLINE_TRUST && e.event_type == "cmdline"));
            assert!(log_lines.iter().any(|e| e.pcr == PCR_EXTRA_SIDECARS && e.event_type == "extra-sidecar"));

            // Verify predicted PCRs 11-13 match live TPM PCRs bit-for-bit!
            let pcrs_v1_live: TpmReadPcrsResp = serde_json::from_value(
                ctl.handle_ioctl(&vfs, 1, rw_fd, TPM_IOC_READ_PCRS, json!({ "pcrs": [11, 12, 13, 14] }))
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(pcrs_v1_live.bank, PcrBank::Sha384);
            let predicted_v1 = predict_pre_unlock_pcrs(PcrBank::Sha384, &boot_v1).unwrap();
            for pcr in PRE_UNLOCK_PCRS {
                assert_eq!(pcrs_v1_live.pcrs[&pcr], predicted_v1[&pcr]);
            }
            // PCR 14 MUST still be all-zeros pre-unlock!
            assert_eq!(pcrs_v1_live.pcrs[&STAGE2_EXT_PCR], "00".repeat(48));

            // 2. Seal `/var` LUKS2 secret to pre-unlock PCRs 11-13 (`pre_unlock_only: true`).
            let var_secret = b"var-luks2-master-key-cnsa2-phase6-secret!";
            let sealed_v1: TpmSealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_SEAL,
                    json!({
                        "pcrs": [11, 12, 13],
                        "pre_unlock_only": true,
                        "purpose": "var-luks2",
                        "plaintext_b64": STANDARD.encode(var_secret),
                        "use_pcrlock": false
                    }),
                )
                .await
                .expect("seal /var secret to PCR 11-13"),
            )
            .unwrap();
            assert_eq!(sealed_v1.pcrs, vec![11, 12, 13]);

            // 3. Attempting to seal `/var` with PCR 14 (`STAGE2_EXT_PCR`) MUST be rejected EINVAL!
            let bad_seal_err = ctl
                .handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_SEAL,
                    json!({
                        "pcrs": [11, 12, 13, 14],
                        "pre_unlock_only": true,
                        "purpose": "var-luks2",
                        "plaintext_b64": STANDARD.encode(var_secret),
                        "use_pcrlock": false
                    }),
                )
                .await
                .unwrap_err();
            assert_eq!(
                bad_seal_err.errno,
                Errno::EINVAL,
                "pre_unlock_only seal including PCR 14 MUST reject with EINVAL"
            );

            // 4. Stage 2 `sysext` merge extends PCR 14 and refreshes `/run/log/systemd/tpm2-measure.log`:
            //    `/var` secret sealed to PCR 11-13 MUST STILL unseal cleanly (ZERO deadlock)!
            let sysext_info = ActiveExtInfo {
                name: "devtools".into(),
                version: "1.2.0".into(),
                path: "/var/lib/extensions/devtools_1.2.0.raw".into(),
                source_dir: "/var/lib/extensions".into(),
                hierarchies: vec!["/usr".into()],
                scope: vec![abi::ext_ctl::ExtensionScope::System],
                reload_manager: false,
                root_digest_sha384: "77".repeat(48),
                publisher: "official".into(),
            };
            let pcr14_resp = ctl
                .measure_stage2_extensions("merge", &[sysext_info], &[])
                .expect("measure Stage 2 sysext into PCR 14")
                .expect("TPM2 active");
            assert_eq!(pcr14_resp.pcr, STAGE2_EXT_PCR);
            assert_ne!(pcr14_resp.new_pcr_value_hex, "00".repeat(48));
            project_tpm2_measure_log(&vfs, &ctl.render_event_log_ndjson())
                .await
                .unwrap();

            let (ndjson_after_ext, _) = read_vfs_text(&vfs, TPM_MEASURE_LOG_PATH).await;
            assert!(ndjson_after_ext.contains("stage2-ext-merge"));
            assert!(ndjson_after_ext.contains("devtools@1.2.0"));

            let unsealed_after_ext: TpmUnsealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": sealed_v1.blob_b64,
                        "pcrs": [11, 12, 13],
                        "bank": "sha384",
                        "policy_hash_hex": sealed_v1.policy_hash_hex,
                        "purpose": "var-luks2"
                    }),
                )
                .await
                .expect("/var secret MUST still unseal after PCR 14 Stage 2 extension"),
            )
            .unwrap();
            assert_eq!(
                STANDARD.decode(&unsealed_after_ext.plaintext_b64).unwrap(),
                var_secret
            );

            // Also verify `TPM_IOC_MEASURE` refreshes `/run/log/systemd/tpm2-measure.log`!
            ctl.handle_ioctl(
                &vfs,
                1,
                rw_fd,
                TPM_IOC_MEASURE,
                json!({
                    "pcr": 15,
                    "event_type": "app-audit",
                    "description": "custom-pcr15-event",
                    "data_b64": STANDARD.encode(b"audit-payload")
                }),
            )
            .await
            .expect("TPM_IOC_MEASURE");
            let (ndjson_after_ioc, _) = read_vfs_text(&vfs, TPM_MEASURE_LOG_PATH).await;
            assert!(ndjson_after_ioc.contains("custom-pcr15-event"));

            // Verify `TPM_IOC_QUOTE` produces a valid verifiable attestation quote!
            let quote_nonce = b"phase6-quote-nonce-0123456789ab";
            let quote: TpmQuoteResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_QUOTE,
                    json!({
                        "pcrs": [11, 12, 13, 14],
                        "nonce_b64": STANDARD.encode(quote_nonce)
                    }),
                )
                .await
                .expect("TPM_IOC_QUOTE"),
            )
            .unwrap();
            ctl.backend_mut()
                .unwrap()
                .verify_quote(&quote, quote_nonce, None)
                .expect("TPM2 quote must verify cryptographically");

            // 5. `pcrlock` PolicyOR update authorizing BOTH UKI v1 AND updated UKI v2, persisted
            //    to `$STATE/tpm2-pcrlock.json`!
            let boot_v2 = sample_boot_input(0x42, sidecars.clone());
            let predicted_v2 = predict_pre_unlock_pcrs(PcrBank::Sha384, &boot_v2).unwrap();
            assert_ne!(predicted_v1[&PCR_UKI], predicted_v2[&PCR_UKI]);

            let upd1: TpmPcrlockUpdateResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_PCRLOCK_UPDATE,
                    json!({
                        "policy_id": "uki-v1",
                        "expected_pcrs": predicted_v1,
                        "prune_others": false
                    }),
                )
                .await
                .unwrap(),
            )
            .unwrap();
            assert_eq!(upd1.active_policies, vec!["uki-v1"]);

            let upd2: TpmPcrlockUpdateResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_PCRLOCK_UPDATE,
                    json!({
                        "policy_id": "uki-v2",
                        "expected_pcrs": predicted_v2,
                        "prune_others": false
                    }),
                )
                .await
                .unwrap(),
            )
            .unwrap();
            assert_eq!(upd2.active_policies, vec!["uki-v1", "uki-v2"]);
            assert!(
                dir.join(PCRLOCK_STATE_FILENAME).is_file(),
                "$STATE/tpm2-pcrlock.json must be persisted"
            );

            // Seal `/var` secret under `pcrlock` (`PolicyOR` over uki-v1 | uki-v2).
            let pcrlock_sealed: TpmSealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_SEAL,
                    json!({
                        "pcrs": [11, 12, 13],
                        "pre_unlock_only": true,
                        "purpose": "var-luks2-pcrlock",
                        "plaintext_b64": STANDARD.encode(var_secret),
                        "use_pcrlock": true
                    }),
                )
                .await
                .expect("seal with pcrlock PolicyOR"),
            )
            .unwrap();
            assert!(pcrlock_sealed.pcrlock);

            // 6. Simulated reboot into TAMPERED UKI (wrong PCR 11) -> BOTH direct seal AND
            //    pcrlock seal MUST fail closed with EACCES!
            ctl.backend_mut().unwrap().reset_sim_for_reboot().unwrap();
            let tampered_boot = sample_boot_input(0xff, sidecars.clone());
            ctl.measure_pre_unlock(&tampered_boot).unwrap();

            for (blob, use_pcrlock, purpose) in [
                (&sealed_v1.blob_b64, false, "var-luks2"),
                (&pcrlock_sealed.blob_b64, true, "var-luks2-pcrlock"),
            ] {
                let err = ctl
                    .handle_ioctl(
                        &vfs,
                        1,
                        rw_fd,
                        TPM_IOC_UNSEAL,
                        json!({
                            "blob_b64": blob,
                            "pcrs": [11, 12, 13],
                            "pcrlock": use_pcrlock,
                            "purpose": purpose
                        }),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.errno,
                    Errno::EACCES,
                    "tampered UKI must fail unseal with EACCES (pcrlock={use_pcrlock})"
                );
            }

            // 7. Simulated reboot into authorized UPDATED UKI v2 -> direct v1 seal fails EACCES,
            //    while `pcrlock` `PolicyOR` seal UNSEALS CLEANLY!
            ctl.backend_mut().unwrap().reset_sim_for_reboot().unwrap();
            ctl.measure_pre_unlock(&boot_v2).unwrap();

            assert_eq!(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": sealed_v1.blob_b64,
                        "pcrs": [11, 12, 13],
                        "purpose": "var-luks2"
                    }),
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EACCES
            );

            let unsealed_v2: TpmUnsealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": pcrlock_sealed.blob_b64,
                        "pcrs": [11, 12, 13],
                        "pcrlock": true,
                        "purpose": "var-luks2-pcrlock"
                    }),
                )
                .await
                .expect("pcrlock PolicyOR must allow unseal after reboot into updated UKI v2"),
            )
            .unwrap();
            assert!(unsealed_v2.pcrlock_used);
            assert_eq!(
                STANDARD.decode(&unsealed_v2.plaintext_b64).unwrap(),
                var_secret
            );

            vfs.close(1, rw_fd).await.unwrap();
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tpm2_pcrlock_upgrade_lifecycle_without_reseal_e2e() {
        let dir = unique_tmp_dir("pcrlock-upgrade-e2e");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = build_test_vfs().await;

            // Fresh native TPM2 host with ZERO `$STATE/tpm2-pcrlock.json` policies.
            let sim = SimTpm2Transport::new(SimTpm2Config {
                state_file: Some(dir.join("tpm2-sim-state.json")),
                ..SimTpm2Config::default()
            })
            .expect("create SimTpm2Transport");
            let backend = NativeTpm2Backend::new(sim.into(), Some(&dir))
                .expect("init NativeTpm2Backend");
            let mut ctl = NativeTpmCtlController::from_backend(Some(backend), dir.clone(), "sim");
            assert!(ctl.has_tpm2());
            assert!(
                !dir.join(PCRLOCK_STATE_FILENAME).exists(),
                "fresh host must start without tpm2-pcrlock.json"
            );

            let rw_fd = vfs
                .openat(1, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();

            let status0: TpmStatusResp = serde_json::from_value(
                ctl.handle_ioctl(&vfs, 1, rw_fd, TPM_IOC_STATUS, Value::Null)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(status0.pcrlock_policies.is_empty());

            let sidecars = vec![ExtraSidecarEntry {
                name: "10-base.confext.raw".into(),
                kind: "confext".into(),
                sha384: "33".repeat(48),
                path: "loader/entries/os-v1.extra.d/10-base.confext.raw".into(),
            }];
            let boot_v1 = sample_boot_input(0x11, sidecars.clone());
            let boot_v2 = sample_boot_input(0x22, sidecars.clone());
            let boot_v3 = sample_boot_input(0x33, sidecars.clone());

            // (a) Fresh os-native boot v1 (empty pcrlock!) -> measure_pre_unlock ->
            //     TPM_IOC_SEAL(use_pcrlock=true) MUST succeed with ZERO ENOENT (B2)!
            ctl.measure_pre_unlock(&boot_v1)
                .expect("pre-unlock measure boot v1");
            let var_secret = b"phase6-var-luks2-master-key-no-reseal-needed";
            let sealed_v1: TpmSealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_SEAL,
                    json!({
                        "pcrs": [11, 12, 13],
                        "pre_unlock_only": true,
                        "purpose": "var-luks2",
                        "plaintext_b64": STANDARD.encode(var_secret),
                        "use_pcrlock": true
                    }),
                )
                .await
                .expect("B2: fresh boot seal(use_pcrlock=true) must succeed without ENOENT"),
            )
            .unwrap();
            assert!(sealed_v1.pcrlock);
            assert!(
                dir.join(PCRLOCK_STATE_FILENAME).is_file(),
                "B2: $STATE/tpm2-pcrlock.json must be initialized on first pcrlock seal"
            );

            // Sanity-check unseal on v1 right after sealing.
            let unsealed_v1: TpmUnsealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": sealed_v1.blob_b64,
                        "pcrs": [11, 12, 13],
                        "pcrlock": true,
                        "purpose": "var-luks2"
                    }),
                )
                .await
                .expect("unseal original v1 blob on boot v1"),
            )
            .unwrap();
            assert!(unsealed_v1.pcrlock_used);
            assert_eq!(
                STANDARD.decode(&unsealed_v1.plaintext_b64).unwrap(),
                var_secret
            );

            // (b) Predict next boot v2 PCRs via canonical `os_tpm2::predict_pre_unlock_pcrs` AND
            //     verify exact parity with `build_pre_unlock_measurement_events` -> call
            //     `TPM_IOC_PCRLOCK_UPDATE(v2)` WITHOUT re-sealing the v1 blob (B3)!
            let predicted_v2 = os_tpm2::predict_pre_unlock_pcrs(PcrBank::Sha384, &boot_v2)
                .expect("predict v2 pre-unlock PCRs");
            let events_v2 = build_pre_unlock_measurement_events(&boot_v2);
            let mut by_pcr: BTreeMap<u8, Vec<Vec<u8>>> = BTreeMap::new();
            for pcr in PRE_UNLOCK_PCRS {
                by_pcr.insert(pcr, Vec::new());
            }
            for ev in &events_v2 {
                by_pcr
                    .entry(ev.pcr)
                    .or_default()
                    .push(hash_for_bank(PcrBank::Sha384, &ev.payload));
            }
            for pcr in PRE_UNLOCK_PCRS {
                let slices: Vec<&[u8]> = by_pcr[&pcr].iter().map(Vec::as_slice).collect();
                assert_eq!(
                    predicted_v2[&pcr],
                    predict_pcr_extend(PcrBank::Sha384, None, &slices).unwrap()
                );
            }

            let upd_v2: TpmPcrlockUpdateResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_PCRLOCK_UPDATE,
                    json!({
                        "policy_id": "local:os-v2.conf",
                        "expected_pcrs": predicted_v2,
                        "prune_others": false
                    }),
                )
                .await
                .expect("stage v2 pcrlock policy without re-sealing"),
            )
            .unwrap();
            assert!(upd_v2.active_policies.contains(&"local:os-v2.conf".to_owned()));
            assert_eq!(upd_v2.active_policies.len(), 2);

            // (c) Simulated reboot into v2 (real `measure_pre_unlock(&boot_v2)`) ->
            //     `TPM_IOC_UNSEAL` on the ORIGINAL v1 blob MUST SUCCEED without re-sealing!
            ctl.backend_mut().unwrap().reset_sim_for_reboot().unwrap();
            ctl.measure_pre_unlock(&boot_v2)
                .expect("pre-unlock measure boot v2");
            let unsealed_on_v2: TpmUnsealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": sealed_v1.blob_b64,
                        "pcrs": [11, 12, 13],
                        "pcrlock": true,
                        "purpose": "var-luks2"
                    }),
                )
                .await
                .expect("B3: original v1 blob MUST unseal cleanly after reboot into predicted v2"),
            )
            .unwrap();
            assert!(unsealed_on_v2.pcrlock_used);
            assert_eq!(
                STANDARD.decode(&unsealed_on_v2.plaintext_b64).unwrap(),
                var_secret
            );

            // (d) Simulated reboot into unpredicted v3 -> `TPM_IOC_UNSEAL` MUST fail with EACCES!
            ctl.backend_mut().unwrap().reset_sim_for_reboot().unwrap();
            ctl.measure_pre_unlock(&boot_v3)
                .expect("pre-unlock measure boot v3");
            let err_v3 = ctl
                .handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": sealed_v1.blob_b64,
                        "pcrs": [11, 12, 13],
                        "pcrlock": true,
                        "purpose": "var-luks2"
                    }),
                )
                .await
                .unwrap_err();
            assert_eq!(
                err_v3.errno,
                Errno::EACCES,
                "unpredicted boot v3 MUST fail unseal with EACCES"
            );

            // (e) Reboot back into blessed v2 -> `TPM_IOC_PCRLOCK_UPDATE(v2, prune_others=true)`
            //     (v2 still unseals) -> simulated reboot back into pruned v1 MUST fail EACCES!
            ctl.backend_mut().unwrap().reset_sim_for_reboot().unwrap();
            ctl.measure_pre_unlock(&boot_v2)
                .expect("pre-unlock measure blessed boot v2");
            let prune_resp: TpmPcrlockUpdateResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_PCRLOCK_UPDATE,
                    json!({
                        "policy_id": "local:os-v2.conf",
                        "expected_pcrs": predicted_v2,
                        "prune_others": true
                    }),
                )
                .await
                .expect("prune old v1 policy after blessing v2"),
            )
            .unwrap();
            assert_eq!(prune_resp.active_policies, vec!["local:os-v2.conf"]);
            assert_eq!(prune_resp.pruned_policies.len(), 1);

            // Blessed v2 still unseals the original v1 blob after pruning v1!
            let unsealed_v2_post_prune: TpmUnsealResp = serde_json::from_value(
                ctl.handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": sealed_v1.blob_b64,
                        "pcrs": [11, 12, 13],
                        "pcrlock": true,
                        "purpose": "var-luks2"
                    }),
                )
                .await
                .expect("blessed v2 must still unseal after pruning v1"),
            )
            .unwrap();
            assert_eq!(
                STANDARD.decode(&unsealed_v2_post_prune.plaintext_b64).unwrap(),
                var_secret
            );

            // Simulated reboot back into pruned v1 MUST fail closed with EACCES!
            ctl.backend_mut().unwrap().reset_sim_for_reboot().unwrap();
            ctl.measure_pre_unlock(&boot_v1)
                .expect("pre-unlock measure pruned boot v1");
            let err_v1_pruned = ctl
                .handle_ioctl(
                    &vfs,
                    1,
                    rw_fd,
                    TPM_IOC_UNSEAL,
                    json!({
                        "blob_b64": sealed_v1.blob_b64,
                        "pcrs": [11, 12, 13],
                        "pcrlock": true,
                        "purpose": "var-luks2"
                    }),
                )
                .await
                .unwrap_err();
            assert_eq!(
                err_v1_pruned.errno,
                Errno::EACCES,
                "reboot back into pruned v1 MUST fail unseal with EACCES"
            );

            vfs.close(1, rw_fd).await.unwrap();
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tpm2_boot_seed_pcrlock_if_empty_initializes_fresh_host_only_once() {
        let dir = unique_tmp_dir("boot-seed-pcrlock");

        // SoftwareVault controller is a clean no-op.
        let mut sw = NativeTpmCtlController::software_only(dir.clone());
        assert_eq!(sw.seed_pcrlock_if_empty("local:os-v1.conf").unwrap(), None);

        let sim = SimTpm2Transport::new(SimTpm2Config {
            state_file: Some(dir.join("tpm2-sim-state.json")),
            ..SimTpm2Config::default()
        })
        .expect("create SimTpm2Transport");
        let backend = NativeTpm2Backend::new(sim.into(), Some(&dir))
            .expect("init NativeTpm2Backend");
        let mut ctl = NativeTpmCtlController::from_backend(Some(backend), dir.clone(), "sim");

        let boot_v1 = sample_boot_input(0x51, Vec::new());
        ctl.measure_pre_unlock(&boot_v1).unwrap();
        assert!(!dir.join(PCRLOCK_STATE_FILENAME).exists());

        // Stage 1 boot seeding initializes `$STATE/tpm2-pcrlock.json` under the active entry ID.
        let seeded = ctl
            .seed_pcrlock_if_empty("local:os-v1.conf")
            .expect("seed_pcrlock_if_empty")
            .expect("fresh TPM2 host must seed initial policy");
        assert_eq!(seeded.policy_id, "local:os-v1.conf");
        assert_eq!(seeded.active_policies, vec!["local:os-v1.conf"]);
        assert!(dir.join(PCRLOCK_STATE_FILENAME).is_file());

        // Subsequent call on non-empty pcrlock MUST be a no-op (never clobbering existing state).
        assert_eq!(
            ctl.seed_pcrlock_if_empty("local:should-not-overwrite.conf")
                .unwrap(),
            None
        );
        assert_eq!(
            ctl.status().unwrap().pcrlock_policies,
            vec!["local:os-v1.conf"]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
