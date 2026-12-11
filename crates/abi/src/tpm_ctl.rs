#![forbid(unsafe_code)]
//! TPM 2.0 measured boot, pre-unlock PCR sealing, `pcrlock` policy update, remote quote
//! attestation, honest `SoftwareVault` fallback, and `/dev/tpm-ctl` JSON ioctl contract
//! (Phase 6 #137).
//!
//! Uses instance-local character device [`TPM_CTL_DEVICE`] (`/dev/tpm-ctl`) with strict typed
//! JSON ioctl payloads in the `0x5457_08xx` range so the frozen 74-variant `abi::Call` syscall
//! table remains unchanged and `crates/abi` carries zero crypto or native TPM2 dependencies.

use crate::Errno;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Instance-local character device node for TPM2 / attestation control ioctls (`0o644`).
pub const TPM_CTL_DEVICE: &str = "/dev/tpm-ctl";
/// Atomic read-only NDJSON measured-boot event log path (`/run/log/systemd/tpm2-measure.log`).
pub const TPM_MEASURE_LOG_PATH: &str = "/run/log/systemd/tpm2-measure.log";
/// Maximum permitted JSON payload byte length for any `/dev/tpm-ctl` ioctl request or response.
pub const MAX_TPM_CTL_IOCTL_BYTES: usize = 256 * 1024;
/// Maximum permitted decoded plaintext byte length accepted by [`TPM_IOC_SEAL`].
pub const MAX_TPM_SEAL_PLAINTEXT_BYTES: usize = 64 * 1024;
/// Maximum permitted decoded qualifying nonce byte length accepted by [`TPM_IOC_QUOTE`].
pub const MAX_TPM_QUOTE_NONCE_BYTES: usize = 64;
/// Maximum valid TCG TPM 2.0 PCR register index (`0..=23`).
pub const MAX_PCR_INDEX: u8 = 23;

/// Query TPM2 availability, active backend, PCR bank, pre-unlock policy invariants, and counts (RO).
pub const TPM_IOC_STATUS: u32 = 0x5457_0801;
/// Read current PCR digest values from the active (or requested) PCR bank (RO).
pub const TPM_IOC_READ_PCRS: u32 = 0x5457_0802;
/// Read the structured measured-boot event log (RO).
pub const TPM_IOC_EVENT_LOG: u32 = 0x5457_0803;
/// Produce a fresh TPM2 attestation quote over selected PCRs and a caller nonce (RO).
pub const TPM_IOC_QUOTE: u32 = 0x5457_0804;
/// Extend a PCR and append a measured-boot event log entry (RW, `uid == 0`).
pub const TPM_IOC_MEASURE: u32 = 0x5457_0805;
/// Seal a secret payload to a PCR policy (and optional `pcrlock` PolicyOR set) (RW, `uid == 0`).
pub const TPM_IOC_SEAL: u32 = 0x5457_0806;
/// Unseal a TPM2-sealed secret payload against current PCR state / `pcrlock` (RW, `uid == 0`).
pub const TPM_IOC_UNSEAL: u32 = 0x5457_0807;
/// Register or prune predicted next-boot pre-unlock PCR digests in `pcrlock` (RW, `uid == 0`).
pub const TPM_IOC_PCRLOCK_UPDATE: u32 = 0x5457_0808;

/// Pre-unlock PCR 11: UKI kernel digest, release manifest, and initramfs digest.
pub const PCR_UKI: u8 = 11;
/// Pre-unlock PCR 12: effective locked kernel command line and security/trust anchor.
pub const PCR_CMDLINE_TRUST: u8 = 12;
/// Pre-unlock PCR 13: sorted `<entry>.extra.d/` sidecar digests and Stage 1 early confexts.
pub const PCR_EXTRA_SIDECARS: u8 = 13;
/// Pre-unlock PCR set measured strictly before `/var` LUKS2 unlock (`[11, 12, 13]`).
pub const PRE_UNLOCK_PCRS: [u8; 3] = [PCR_UKI, PCR_CMDLINE_TRUST, PCR_EXTRA_SIDECARS];
/// Post-unlock Stage 2 extension PCR (`sysext`/`confext` digests); NEVER allowed in pre-unlock sealing.
pub const STAGE2_EXT_PCR: u8 = 14;

/// Backend identifier reported by [`SoftwareVault::status`].
pub const SOFTWARE_VAULT_BACKEND: &str = "software-vault";

/// LUKS2 JSON token `"type"` discriminator for systemd-compatible TPM2 tokens.
pub const LUKS2_TPM2_TOKEN_TYPE: &str = "systemd-tpm2";

const MAX_MEASURE_DESCRIPTION_BYTES: usize = 1024;

// ============================================================================
// Canonical Pre-Unlock Measured Boot Events (Zero Crypto Dependencies)
// ============================================================================

/// Canonical `<entry>.extra.d/` sidecar descriptor measured into [`PCR_EXTRA_SIDECARS`] (PCR 13).
///
/// Field order `(kind, name, sha384)` defines deterministic measurement ordering.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreUnlockExtraSidecar {
    pub kind: String,
    pub name: String,
    pub sha384: String,
}

impl From<&crate::boot::ExtraSidecarEntry> for PreUnlockExtraSidecar {
    fn from(entry: &crate::boot::ExtraSidecarEntry) -> Self {
        Self {
            kind: entry.kind.clone(),
            name: entry.name.clone(),
            sha384: entry.sha384.clone(),
        }
    }
}

/// Canonical Stage 1 early `confext` descriptor measured into [`PCR_EXTRA_SIDECARS`] (PCR 13)
/// strictly before `/var` LUKS2 unlock.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreUnlockStage1Confext {
    pub name: String,
    pub version: String,
    pub root_digest_sha384: String,
}

impl From<&crate::ext_ctl::ActiveExtInfo> for PreUnlockStage1Confext {
    fn from(info: &crate::ext_ctl::ActiveExtInfo) -> Self {
        Self {
            name: info.name.clone(),
            version: info.version.clone(),
            root_digest_sha384: info.root_digest_sha384.clone(),
        }
    }
}

/// Complete canonical inputs measured into pre-unlock PCRs 11, 12, and 13 strictly BEFORE
/// `early_init` unlocks or mounts `/var`.
///
/// Shared between live boot measurement (`os-native`) and next-boot `pcrlock` prediction
/// (`systemd-sysupdate`) so actual and predicted PCR digests are guaranteed identical.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreUnlockMeasurementInput {
    /// PCR 11: Stage 0 UKI / kernel SHA-384 digest.
    pub uki_sha384: String,
    /// PCR 11: Release manifest identifier.
    pub release_id: String,
    /// PCR 11: Verified `initramfs` SHA-384 digest.
    pub initramfs_sha384: String,
    /// PCR 12: Locked effective kernel command line (`locked_policy.effective_cmdline`).
    pub effective_cmdline: String,
    /// PCR 12: Security anchor digest (`security_state.committed_trust_sha384`), or `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_trust_sha384: Option<String>,
    /// PCR 13: `<entry>.extra.d/` sidecars (sorted deterministically by `(kind, name, sha384)`).
    #[serde(default)]
    pub extra_sidecars: Vec<PreUnlockExtraSidecar>,
    /// PCR 13: Optional Stage 1 early `confext` layers (sorted deterministically by
    /// `(name, version, root_digest_sha384)`).
    #[serde(default)]
    pub stage1_early_confexts: Vec<PreUnlockStage1Confext>,
}

/// Single canonical pre-unlock measured-boot event emitted by
/// [`build_pre_unlock_measurement_events`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreUnlockMeasurementEvent {
    pub pcr: u8,
    pub event_type: String,
    pub description: String,
    pub payload: Vec<u8>,
}

impl PreUnlockMeasurementEvent {
    /// Convert this canonical measurement event into a validated [`TpmMeasureReq`] carrying
    /// base64-encoded raw `payload` bytes and a control-char-sanitized `description`.
    pub fn to_measure_req(&self) -> TpmMeasureReq {
        TpmMeasureReq {
            pcr: self.pcr,
            event_type: self.event_type.clone(),
            description: sanitize_measure_description(&self.description),
            digest_hex: None,
            data_b64: Some(STANDARD.encode(&self.payload)),
        }
    }
}

fn sanitize_measure_description(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_MEASURE_DESCRIPTION_BYTES));
    for ch in raw.chars() {
        let safe = if ch == '\0' || ch.is_control() {
            ' '
        } else {
            ch
        };
        if cleaned.len() + safe.len_utf8() > MAX_MEASURE_DESCRIPTION_BYTES {
            break;
        }
        cleaned.push(safe);
    }
    cleaned
}

/// Build the single canonical [`PreUnlockMeasurementEvent`] for one Stage 1 early `confext`
/// measured into [`PCR_EXTRA_SIDECARS`] (PCR 13).
pub fn build_stage1_early_confext_event(ext: &PreUnlockStage1Confext) -> PreUnlockMeasurementEvent {
    PreUnlockMeasurementEvent {
        pcr: PCR_EXTRA_SIDECARS,
        event_type: "stage1-early-confext".to_owned(),
        description: format!(
            "stage1 early confext {}@{} sha384={}",
            ext.name, ext.version, ext.root_digest_sha384
        ),
        payload: format!(
            "os.measure.v1:pcr13:early-confext:{}:{}:{}",
            ext.name, ext.version, ext.root_digest_sha384
        )
        .into_bytes(),
    }
}

/// Build the exact canonical ordered list of pre-unlock [`PreUnlockMeasurementEvent`] entries
/// for PCRs 11, 12, and 13 using domain-separated `"os.measure.v1:..."` payloads.
///
/// Both live measured boot (`os-native`) and next-boot `pcrlock` prediction (`systemd-sysupdate`)
/// MUST consume this function so predicted PCR digests match actual booted PCRs bit-for-bit.
pub fn build_pre_unlock_measurement_events(
    input: &PreUnlockMeasurementInput,
) -> Vec<PreUnlockMeasurementEvent> {
    let mut events = Vec::with_capacity(
        6 + input.extra_sidecars.len() + input.stage1_early_confexts.len(),
    );

    // PCR 11 (`PCR_UKI`): Stage 0 UKI digest, release manifest ID, initramfs SHA-384.
    events.push(PreUnlockMeasurementEvent {
        pcr: PCR_UKI,
        event_type: "uki".to_owned(),
        description: format!("stage0 uki sha384={}", input.uki_sha384),
        payload: format!("os.measure.v1:pcr11:uki:{}", input.uki_sha384).into_bytes(),
    });
    events.push(PreUnlockMeasurementEvent {
        pcr: PCR_UKI,
        event_type: "release-manifest".to_owned(),
        description: format!("release manifest id={}", input.release_id),
        payload: format!("os.measure.v1:pcr11:release:{}", input.release_id).into_bytes(),
    });
    events.push(PreUnlockMeasurementEvent {
        pcr: PCR_UKI,
        event_type: "initramfs".to_owned(),
        description: format!("initramfs sha384={}", input.initramfs_sha384),
        payload: format!("os.measure.v1:pcr11:initramfs:{}", input.initramfs_sha384).into_bytes(),
    });

    // PCR 12 (`PCR_CMDLINE_TRUST`): locked effective cmdline + security trust anchor.
    events.push(PreUnlockMeasurementEvent {
        pcr: PCR_CMDLINE_TRUST,
        event_type: "cmdline".to_owned(),
        description: format!("effective cmdline={}", input.effective_cmdline),
        payload: format!("os.measure.v1:pcr12:cmdline:{}", input.effective_cmdline).into_bytes(),
    });
    let anchor = input
        .committed_trust_sha384
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    events.push(PreUnlockMeasurementEvent {
        pcr: PCR_CMDLINE_TRUST,
        event_type: "trust-anchor".to_owned(),
        description: format!("security trust anchor committed_trust_sha384={anchor}"),
        payload: format!("os.measure.v1:pcr12:trust-anchor:{anchor}").into_bytes(),
    });

    // PCR 13 (`PCR_EXTRA_SIDECARS`): sorted `<entry>.extra.d/` sidecars + Stage 1 early confexts.
    let mut sorted_sidecars = input.extra_sidecars.clone();
    sorted_sidecars.sort_by(|a, b| {
        (a.kind.as_str(), a.name.as_str(), a.sha384.as_str())
            .cmp(&(b.kind.as_str(), b.name.as_str(), b.sha384.as_str()))
    });
    if sorted_sidecars.is_empty() {
        events.push(PreUnlockMeasurementEvent {
            pcr: PCR_EXTRA_SIDECARS,
            event_type: "extra-sidecars-none".to_owned(),
            description: "stage0 extra.d sidecars=none".to_owned(),
            payload: b"os.measure.v1:pcr13:extra-sidecars:none".to_vec(),
        });
    } else {
        for sidecar in &sorted_sidecars {
            events.push(PreUnlockMeasurementEvent {
                pcr: PCR_EXTRA_SIDECARS,
                event_type: "extra-sidecar".to_owned(),
                description: format!(
                    "stage0 extra.d sidecar {}/{} sha384={}",
                    sidecar.kind, sidecar.name, sidecar.sha384
                ),
                payload: format!(
                    "os.measure.v1:pcr13:extra-sidecar:{}:{}:{}",
                    sidecar.kind, sidecar.name, sidecar.sha384
                )
                .into_bytes(),
            });
        }
    }

    let mut sorted_confexts = input.stage1_early_confexts.clone();
    sorted_confexts.sort();
    for confext in &sorted_confexts {
        events.push(build_stage1_early_confext_event(confext));
    }

    events
}

/// Returns `true` if `request` is a defined `/dev/tpm-ctl` ioctl command code.
pub const fn is_tpm_ctl_ioctl(request: u32) -> bool {
    matches!(
        request,
        TPM_IOC_STATUS
            | TPM_IOC_READ_PCRS
            | TPM_IOC_EVENT_LOG
            | TPM_IOC_QUOTE
            | TPM_IOC_MEASURE
            | TPM_IOC_SEAL
            | TPM_IOC_UNSEAL
            | TPM_IOC_PCRLOCK_UPDATE
    )
}

/// Returns `Some(true)` for privileged `/dev/tpm-ctl` ioctls (requiring writable fd + `uid == 0`),
/// `Some(false)` for read-only ioctls, or `None` for unknown request codes.
pub const fn tpm_ctl_ioctl_mutates(request: u32) -> Option<bool> {
    match request {
        TPM_IOC_STATUS | TPM_IOC_READ_PCRS | TPM_IOC_EVENT_LOG | TPM_IOC_QUOTE => Some(false),
        TPM_IOC_MEASURE | TPM_IOC_SEAL | TPM_IOC_UNSEAL | TPM_IOC_PCRLOCK_UPDATE => Some(true),
        _ => None,
    }
}

fn default_true() -> bool {
    true
}

fn is_lower_hex_of_len(raw: &str, expected_len: usize) -> bool {
    raw.len() == expected_len
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a general non-empty, duplicate-free TPM2 PCR index list (`0..=23`).
pub fn validate_pcr_list(pcrs: &[u8]) -> Result<(), Errno> {
    if pcrs.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut seen = BTreeSet::new();
    for &pcr in pcrs {
        if pcr > MAX_PCR_INDEX || !seen.insert(pcr) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

/// Validate a pre-unlock PCR selection for `/var` LUKS2 / early-boot sealing.
///
/// Rejects empty lists, duplicates, out-of-range indices, and any PCR outside
/// [`PRE_UNLOCK_PCRS`] (`[11, 12, 13]`) — explicitly rejecting [`STAGE2_EXT_PCR`] (`14`)
/// with [`Errno::EINVAL`] to prevent unlock deadlocks.
pub fn validate_pre_unlock_pcrs(pcrs: &[u8]) -> Result<(), Errno> {
    if pcrs.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut seen = BTreeSet::new();
    for &pcr in pcrs {
        if pcr > MAX_PCR_INDEX || !PRE_UNLOCK_PCRS.contains(&pcr) || !seen.insert(pcr) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

/// Supported TCG TPM 2.0 PCR hash algorithm banks (`SHA-384` preferred, explicit `SHA-256` fallback).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PcrBank {
    Sha384,
    Sha256,
}

impl PcrBank {
    /// Raw digest length in bytes (`48` for SHA-384, `32` for SHA-256).
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha256 => 32,
        }
    }

    /// Lowercase hexadecimal digest string length (`96` for SHA-384, `64` for SHA-256).
    pub const fn hex_len(self) -> usize {
        self.digest_len() * 2
    }

    /// TCG TPM 2.0 `TPM_ALG_ID` wire identifier (`0x000c` for SHA-384, `0x000b` for SHA-256).
    pub const fn tpm_alg_id(self) -> u16 {
        match self {
            Self::Sha384 => 0x000c,
            Self::Sha256 => 0x000b,
        }
    }

    /// Canonical lowercase bank name (`"sha384"` or `"sha256"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha384 => "sha384",
            Self::Sha256 => "sha256",
        }
    }

    /// Parse a canonical bank identifier (`"sha384"` or `"sha256"`, case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sha384" => Some(Self::Sha384),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    /// Returns `true` if `hex` is a valid lowercase hex digest of the exact length for this bank.
    pub fn is_valid_digest_hex(self, hex: &str) -> bool {
        is_lower_hex_of_len(hex, self.hex_len())
    }
}

impl fmt::Display for PcrBank {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ============================================================================
// `/dev/tpm-ctl` Typed Ioctl Request & Response DTOs
// ============================================================================

/// Response payload for [`TPM_IOC_STATUS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmStatusResp {
    pub has_tpm2: bool,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_bank: Option<PcrBank>,
    #[serde(default)]
    pub fallback_from_sha384: bool,
    pub pre_unlock_pcrs: Vec<u8>,
    pub stage2_ext_pcr: u8,
    #[serde(default)]
    pub pcrlock_policies: Vec<String>,
    #[serde(default)]
    pub event_count: u64,
}

/// Request payload for [`TPM_IOC_MEASURE`].
///
/// Callers supply either a pre-computed lowercase hex `digest_hex` matching the active PCR bank
/// or raw `data_b64` bytes for the backend to hash with its active bank before extending `pcr`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmMeasureReq {
    pub pcr: u8,
    pub event_type: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
}

impl TpmMeasureReq {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.pcr > MAX_PCR_INDEX {
            return Err(Errno::EINVAL);
        }
        if self.event_type.is_empty()
            || self.event_type.len() > 128
            || self.event_type.contains('\0')
            || self.event_type.chars().any(char::is_control)
        {
            return Err(Errno::EINVAL);
        }
        if self.description.len() > 1024
            || self.description.contains('\0')
            || self.description.chars().any(char::is_control)
        {
            return Err(Errno::EINVAL);
        }
        if self.digest_hex.is_none() && self.data_b64.is_none() {
            return Err(Errno::EINVAL);
        }
        if let Some(ref hex) = self.digest_hex
            && !(PcrBank::Sha384.is_valid_digest_hex(hex)
                || PcrBank::Sha256.is_valid_digest_hex(hex))
        {
            return Err(Errno::EINVAL);
        }
        if let Some(ref b64) = self.data_b64 {
            let decoded = STANDARD.decode(b64).map_err(|_| Errno::EINVAL)?;
            if decoded.len() > MAX_TPM_CTL_IOCTL_BYTES {
                return Err(Errno::EINVAL);
            }
        }
        Ok(())
    }
}

/// Response payload for [`TPM_IOC_MEASURE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmMeasureResp {
    pub sequence: u64,
    pub pcr: u8,
    pub bank: PcrBank,
    pub event_digest_hex: String,
    pub new_pcr_value_hex: String,
}

/// Request payload for [`TPM_IOC_READ_PCRS`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmReadPcrsReq {
    #[serde(default)]
    pub pcrs: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<PcrBank>,
}

impl TpmReadPcrsReq {
    pub fn validate(&self) -> Result<(), Errno> {
        if !self.pcrs.is_empty() {
            validate_pcr_list(&self.pcrs)?;
        }
        Ok(())
    }
}

/// Response payload for [`TPM_IOC_READ_PCRS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmReadPcrsResp {
    pub bank: PcrBank,
    pub pcrs: BTreeMap<u8, String>,
}

/// Structured measured-boot event log record written to [`TPM_MEASURE_LOG_PATH`] (NDJSON)
/// and returned by [`TPM_IOC_EVENT_LOG`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmEventLogEntry {
    pub sequence: u64,
    pub timestamp_sec: u64,
    pub pcr: u8,
    pub bank: PcrBank,
    pub event_type: String,
    pub description: String,
    pub event_digest_hex: String,
    pub pcr_after_hex: String,
}

/// Response payload for [`TPM_IOC_EVENT_LOG`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmEventLogResp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_bank: Option<PcrBank>,
    #[serde(default)]
    pub fallback_from_sha384: bool,
    #[serde(default)]
    pub events: Vec<TpmEventLogEntry>,
}

impl TpmEventLogResp {
    /// Serialize all measured-boot event log entries as deterministic NDJSON (one JSON object per line).
    pub fn to_ndjson(&self) -> Result<String, serde_json::Error> {
        let mut out = String::new();
        for entry in &self.events {
            out.push_str(&serde_json::to_string(entry)?);
            out.push('\n');
        }
        Ok(out)
    }
}

/// Request payload for [`TPM_IOC_SEAL`].
///
/// Custom [`fmt::Debug`] redacts `plaintext_b64` so sealed secret material is never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmSealReq {
    pub pcrs: Vec<u8>,
    #[serde(default = "default_true")]
    pub pre_unlock_only: bool,
    #[serde(default)]
    pub purpose: String,
    pub plaintext_b64: String,
    #[serde(default)]
    pub use_pcrlock: bool,
}

impl TpmSealReq {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.pre_unlock_only {
            validate_pre_unlock_pcrs(&self.pcrs)?;
        } else {
            validate_pcr_list(&self.pcrs)?;
        }
        if self.purpose.len() > 128
            || self.purpose.contains('\0')
            || self.purpose.chars().any(char::is_control)
        {
            return Err(Errno::EINVAL);
        }
        if self.plaintext_b64.is_empty() {
            return Err(Errno::EINVAL);
        }
        let decoded = STANDARD.decode(&self.plaintext_b64).map_err(|_| Errno::EINVAL)?;
        if decoded.is_empty() || decoded.len() > MAX_TPM_SEAL_PLAINTEXT_BYTES {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

impl fmt::Debug for TpmSealReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmSealReq")
            .field("pcrs", &self.pcrs)
            .field("pre_unlock_only", &self.pre_unlock_only)
            .field("purpose", &self.purpose)
            .field("plaintext_b64", &"<redacted>")
            .field("use_pcrlock", &self.use_pcrlock)
            .finish()
    }
}

/// Response payload for [`TPM_IOC_SEAL`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmSealResp {
    pub bank: PcrBank,
    pub pcrs: Vec<u8>,
    pub blob_b64: String,
    pub policy_hash_hex: String,
    #[serde(default)]
    pub pcrlock: bool,
}

/// Request payload for [`TPM_IOC_UNSEAL`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmUnsealReq {
    pub blob_b64: String,
    #[serde(default)]
    pub pcrs: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<PcrBank>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash_hex: Option<String>,
    #[serde(default)]
    pub pcrlock: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

impl TpmUnsealReq {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.blob_b64.is_empty() {
            return Err(Errno::EINVAL);
        }
        let decoded = STANDARD.decode(&self.blob_b64).map_err(|_| Errno::EINVAL)?;
        if decoded.is_empty() || decoded.len() > MAX_TPM_CTL_IOCTL_BYTES {
            return Err(Errno::EINVAL);
        }
        if !self.pcrs.is_empty() {
            validate_pcr_list(&self.pcrs)?;
        }
        if let Some(ref hex) = self.policy_hash_hex {
            let valid = match self.bank {
                Some(bank) => bank.is_valid_digest_hex(hex),
                None => {
                    PcrBank::Sha384.is_valid_digest_hex(hex)
                        || PcrBank::Sha256.is_valid_digest_hex(hex)
                }
            };
            if !valid {
                return Err(Errno::EINVAL);
            }
        }
        if let Some(ref purpose) = self.purpose
            && (purpose.len() > 128
                || purpose.contains('\0')
                || purpose.chars().any(char::is_control))
        {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// Response payload for [`TPM_IOC_UNSEAL`].
///
/// Custom [`fmt::Debug`] redacts `plaintext_b64` so unsealed secret material is never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmUnsealResp {
    pub plaintext_b64: String,
    pub bank: PcrBank,
    pub pcrs: Vec<u8>,
    #[serde(default)]
    pub pcrlock_used: bool,
}

impl fmt::Debug for TpmUnsealResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmUnsealResp")
            .field("plaintext_b64", &"<redacted>")
            .field("bank", &self.bank)
            .field("pcrs", &self.pcrs)
            .field("pcrlock_used", &self.pcrlock_used)
            .finish()
    }
}

/// Request payload for [`TPM_IOC_QUOTE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmQuoteReq {
    #[serde(default)]
    pub pcrs: Vec<u8>,
    pub nonce_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<PcrBank>,
}

impl TpmQuoteReq {
    pub fn validate(&self) -> Result<(), Errno> {
        if !self.pcrs.is_empty() {
            validate_pcr_list(&self.pcrs)?;
        }
        if self.nonce_b64.is_empty() {
            return Err(Errno::EINVAL);
        }
        let decoded = STANDARD.decode(&self.nonce_b64).map_err(|_| Errno::EINVAL)?;
        if decoded.is_empty() || decoded.len() > MAX_TPM_QUOTE_NONCE_BYTES {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// Response payload for [`TPM_IOC_QUOTE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmQuoteResp {
    pub bank: PcrBank,
    pub pcrs: BTreeMap<u8, String>,
    pub nonce_b64: String,
    pub quote_b64: String,
    pub signature_b64: String,
    pub ak_pub_b64: String,
    pub signature_alg: String,
}

/// Request payload for [`TPM_IOC_PCRLOCK_UPDATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmPcrlockUpdateReq {
    pub policy_id: String,
    pub expected_pcrs: BTreeMap<u8, String>,
    #[serde(default)]
    pub prune_others: bool,
}

impl TpmPcrlockUpdateReq {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.policy_id.is_empty()
            || self.policy_id.len() > 128
            || self.policy_id.contains('\0')
            || self.policy_id.chars().any(char::is_control)
        {
            return Err(Errno::EINVAL);
        }
        let keys: Vec<u8> = self.expected_pcrs.keys().copied().collect();
        validate_pre_unlock_pcrs(&keys)?;
        let mut expected_hex_len: Option<usize> = None;
        for digest in self.expected_pcrs.values() {
            let valid = PcrBank::Sha384.is_valid_digest_hex(digest)
                || PcrBank::Sha256.is_valid_digest_hex(digest);
            if !valid {
                return Err(Errno::EINVAL);
            }
            match expected_hex_len {
                None => expected_hex_len = Some(digest.len()),
                Some(len) if len == digest.len() => {}
                Some(_) => return Err(Errno::EINVAL),
            }
        }
        Ok(())
    }
}

/// Response payload for [`TPM_IOC_PCRLOCK_UPDATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmPcrlockUpdateResp {
    pub policy_id: String,
    pub bank: PcrBank,
    pub policy_hash_hex: String,
    pub active_policies: Vec<String>,
    #[serde(default)]
    pub pruned_policies: Vec<String>,
}

// ============================================================================
// LUKS2 `"systemd-tpm2"` JSON Token Schema
// ============================================================================

/// systemd-compatible LUKS2 `"systemd-tpm2"` JSON token payload stored in LUKS2 header tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Luks2Tpm2Token {
    #[serde(rename = "type")]
    pub token_type: String,
    pub keyslots: Vec<String>,
    #[serde(rename = "tpm2-pcrs")]
    pub tpm2_pcrs: Vec<u8>,
    #[serde(rename = "tpm2-pcr-bank")]
    pub tpm2_pcr_bank: PcrBank,
    #[serde(rename = "tpm2-blob")]
    pub tpm2_blob: String,
    #[serde(rename = "tpm2-policy-hash")]
    pub tpm2_policy_hash: String,
    #[serde(rename = "tpm2-pcrlock", default)]
    pub tpm2_pcrlock: bool,
}

impl Luks2Tpm2Token {
    /// Construct a [`Luks2Tpm2Token`] bound to `keyslot` from a [`TpmSealResp`].
    pub fn from_seal_resp(keyslot: u32, resp: &TpmSealResp) -> Self {
        Self {
            token_type: LUKS2_TPM2_TOKEN_TYPE.to_owned(),
            keyslots: vec![keyslot.to_string()],
            tpm2_pcrs: resp.pcrs.clone(),
            tpm2_pcr_bank: resp.bank,
            tpm2_blob: resp.blob_b64.clone(),
            tpm2_policy_hash: resp.policy_hash_hex.clone(),
            tpm2_pcrlock: resp.pcrlock,
        }
    }

    /// Convert this token into a [`TpmUnsealReq`] suitable for [`TPM_IOC_UNSEAL`].
    pub fn to_unseal_req(&self, purpose: Option<String>) -> TpmUnsealReq {
        TpmUnsealReq {
            blob_b64: self.tpm2_blob.clone(),
            pcrs: self.tpm2_pcrs.clone(),
            bank: Some(self.tpm2_pcr_bank),
            policy_hash_hex: Some(self.tpm2_policy_hash.clone()),
            pcrlock: self.tpm2_pcrlock,
            purpose,
        }
    }

    /// Validate token discriminator, keyslot IDs, PCR policy, base64 blob, and policy hash.
    ///
    /// When `pre_unlock_only` is `true`, enforces [`validate_pre_unlock_pcrs`] (rejecting PCR 14).
    pub fn validate(&self, pre_unlock_only: bool) -> Result<(), Errno> {
        if self.token_type != LUKS2_TPM2_TOKEN_TYPE {
            return Err(Errno::EINVAL);
        }
        if self.keyslots.is_empty()
            || !self
                .keyslots
                .iter()
                .all(|ks| !ks.is_empty() && ks.bytes().all(|b| b.is_ascii_digit()) && ks.parse::<u32>().is_ok())
        {
            return Err(Errno::EINVAL);
        }
        if pre_unlock_only {
            validate_pre_unlock_pcrs(&self.tpm2_pcrs)?;
        } else {
            validate_pcr_list(&self.tpm2_pcrs)?;
        }
        if self.tpm2_blob.is_empty() {
            return Err(Errno::EINVAL);
        }
        let decoded = STANDARD.decode(&self.tpm2_blob).map_err(|_| Errno::EINVAL)?;
        if decoded.is_empty() || decoded.len() > MAX_TPM_CTL_IOCTL_BYTES {
            return Err(Errno::EINVAL);
        }
        if !self.tpm2_pcr_bank.is_valid_digest_hex(&self.tpm2_policy_hash) {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

// ============================================================================
// Shared `AttestationBackend` Trait & Honest `SoftwareVault` Implementation
// ============================================================================

/// Shared hardware-or-fallback attestation & sealing seam implemented natively by `os-tpm2`
/// and honestly in WASM/browser environments by [`SoftwareVault`].
pub trait AttestationBackend {
    fn has_tpm2(&self) -> bool;
    fn status(&self) -> Result<TpmStatusResp, Errno>;
    fn measure_event(&mut self, req: &TpmMeasureReq) -> Result<TpmMeasureResp, Errno>;
    fn read_pcrs(&self, req: &TpmReadPcrsReq) -> Result<TpmReadPcrsResp, Errno>;
    fn event_log(&self) -> Result<TpmEventLogResp, Errno>;
    fn seal_secret(&mut self, req: &TpmSealReq) -> Result<TpmSealResp, Errno>;
    fn unseal_secret(&mut self, req: &TpmUnsealReq) -> Result<TpmUnsealResp, Errno>;
    fn quote_attestation(&mut self, req: &TpmQuoteReq) -> Result<TpmQuoteResp, Errno>;
    fn update_pcrlock(&mut self, req: &TpmPcrlockUpdateReq) -> Result<TpmPcrlockUpdateResp, Errno>;
}

/// Honest non-TPM2 software fallback used on browser/WASM hosts (and native hosts without a TPM2
/// device). Reports `has_tpm2() == false` and fails closed with [`Errno::ENODEV`] on every
/// hardware TPM2 operation — never emulating or faking hardware attestation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftwareVault;

impl SoftwareVault {
    pub const fn new() -> Self {
        Self
    }
}

impl AttestationBackend for SoftwareVault {
    fn has_tpm2(&self) -> bool {
        false
    }

    fn status(&self) -> Result<TpmStatusResp, Errno> {
        Ok(TpmStatusResp {
            has_tpm2: false,
            backend: SOFTWARE_VAULT_BACKEND.to_owned(),
            active_bank: None,
            fallback_from_sha384: false,
            pre_unlock_pcrs: PRE_UNLOCK_PCRS.to_vec(),
            stage2_ext_pcr: STAGE2_EXT_PCR,
            pcrlock_policies: Vec::new(),
            event_count: 0,
        })
    }

    fn measure_event(&mut self, _req: &TpmMeasureReq) -> Result<TpmMeasureResp, Errno> {
        Err(Errno::ENODEV)
    }

    fn read_pcrs(&self, _req: &TpmReadPcrsReq) -> Result<TpmReadPcrsResp, Errno> {
        Err(Errno::ENODEV)
    }

    fn event_log(&self) -> Result<TpmEventLogResp, Errno> {
        Ok(TpmEventLogResp {
            active_bank: None,
            fallback_from_sha384: false,
            events: Vec::new(),
        })
    }

    fn seal_secret(&mut self, _req: &TpmSealReq) -> Result<TpmSealResp, Errno> {
        Err(Errno::ENODEV)
    }

    fn unseal_secret(&mut self, _req: &TpmUnsealReq) -> Result<TpmUnsealResp, Errno> {
        Err(Errno::ENODEV)
    }

    fn quote_attestation(&mut self, _req: &TpmQuoteReq) -> Result<TpmQuoteResp, Errno> {
        Err(Errno::ENODEV)
    }

    fn update_pcrlock(
        &mut self,
        _req: &TpmPcrlockUpdateReq,
    ) -> Result<TpmPcrlockUpdateResp, Errno> {
        Err(Errno::ENODEV)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_constants_and_mutability_match_contract() {
        assert_eq!(TPM_CTL_DEVICE, "/dev/tpm-ctl");
        assert_eq!(TPM_MEASURE_LOG_PATH, "/run/log/systemd/tpm2-measure.log");
        assert_eq!(TPM_IOC_STATUS, 0x5457_0801);
        assert_eq!(TPM_IOC_READ_PCRS, 0x5457_0802);
        assert_eq!(TPM_IOC_EVENT_LOG, 0x5457_0803);
        assert_eq!(TPM_IOC_QUOTE, 0x5457_0804);
        assert_eq!(TPM_IOC_MEASURE, 0x5457_0805);
        assert_eq!(TPM_IOC_SEAL, 0x5457_0806);
        assert_eq!(TPM_IOC_UNSEAL, 0x5457_0807);
        assert_eq!(TPM_IOC_PCRLOCK_UPDATE, 0x5457_0808);

        for ro in [
            TPM_IOC_STATUS,
            TPM_IOC_READ_PCRS,
            TPM_IOC_EVENT_LOG,
            TPM_IOC_QUOTE,
        ] {
            assert!(is_tpm_ctl_ioctl(ro));
            assert_eq!(tpm_ctl_ioctl_mutates(ro), Some(false));
        }
        for rw in [
            TPM_IOC_MEASURE,
            TPM_IOC_SEAL,
            TPM_IOC_UNSEAL,
            TPM_IOC_PCRLOCK_UPDATE,
        ] {
            assert!(is_tpm_ctl_ioctl(rw));
            assert_eq!(tpm_ctl_ioctl_mutates(rw), Some(true));
        }
        assert!(!is_tpm_ctl_ioctl(0x5457_0800));
        assert!(!is_tpm_ctl_ioctl(0x5457_0809));
        assert_eq!(tpm_ctl_ioctl_mutates(0x5457_0809), None);
    }

    #[test]
    fn pcr_bank_properties_and_parsing() {
        assert_eq!(PcrBank::Sha384.digest_len(), 48);
        assert_eq!(PcrBank::Sha384.hex_len(), 96);
        assert_eq!(PcrBank::Sha384.tpm_alg_id(), 0x000c);
        assert_eq!(PcrBank::Sha384.as_str(), "sha384");
        assert_eq!(PcrBank::Sha384.to_string(), "sha384");
        assert_eq!(PcrBank::parse("sha384"), Some(PcrBank::Sha384));
        assert_eq!(PcrBank::parse("SHA384"), Some(PcrBank::Sha384));

        assert_eq!(PcrBank::Sha256.digest_len(), 32);
        assert_eq!(PcrBank::Sha256.hex_len(), 64);
        assert_eq!(PcrBank::Sha256.tpm_alg_id(), 0x000b);
        assert_eq!(PcrBank::Sha256.as_str(), "sha256");
        assert_eq!(PcrBank::Sha256.to_string(), "sha256");
        assert_eq!(PcrBank::parse("sha256"), Some(PcrBank::Sha256));
        assert_eq!(PcrBank::parse("SHA256"), Some(PcrBank::Sha256));

        assert_eq!(PcrBank::parse("sha1"), None);
        assert_eq!(PcrBank::parse(""), None);

        assert!(PcrBank::Sha384.is_valid_digest_hex(&"a".repeat(96)));
        assert!(!PcrBank::Sha384.is_valid_digest_hex(&"a".repeat(64)));
        assert!(!PcrBank::Sha384.is_valid_digest_hex(&"A".repeat(96)));
        assert!(PcrBank::Sha256.is_valid_digest_hex(&"0".repeat(64)));
        assert!(!PcrBank::Sha256.is_valid_digest_hex(&"g".repeat(64)));
    }

    #[test]
    fn validate_pre_unlock_pcrs_enforces_strict_pre_unlock_set_and_rejects_pcr_14() {
        assert_eq!(PCR_UKI, 11);
        assert_eq!(PCR_CMDLINE_TRUST, 12);
        assert_eq!(PCR_EXTRA_SIDECARS, 13);
        assert_eq!(PRE_UNLOCK_PCRS, [11, 12, 13]);
        assert_eq!(STAGE2_EXT_PCR, 14);

        // Valid subsets and full set.
        assert!(validate_pre_unlock_pcrs(&[11]).is_ok());
        assert!(validate_pre_unlock_pcrs(&[11, 12]).is_ok());
        assert!(validate_pre_unlock_pcrs(&[11, 12, 13]).is_ok());
        assert!(validate_pre_unlock_pcrs(&[13, 11]).is_ok());

        // Empty, duplicates, out-of-range, and non-pre-unlock PCRs (explicitly PCR 14!) MUST fail EINVAL.
        assert_eq!(validate_pre_unlock_pcrs(&[]), Err(Errno::EINVAL));
        assert_eq!(validate_pre_unlock_pcrs(&[11, 11]), Err(Errno::EINVAL));
        assert_eq!(validate_pre_unlock_pcrs(&[STAGE2_EXT_PCR]), Err(Errno::EINVAL));
        assert_eq!(
            validate_pre_unlock_pcrs(&[11, 12, 13, STAGE2_EXT_PCR]),
            Err(Errno::EINVAL)
        );
        assert_eq!(validate_pre_unlock_pcrs(&[0, 7]), Err(Errno::EINVAL));
        assert_eq!(validate_pre_unlock_pcrs(&[24]), Err(Errno::EINVAL));
        assert_eq!(validate_pre_unlock_pcrs(&[255]), Err(Errno::EINVAL));

        // General PCR list permits PCR 14 (e.g. post-unlock reads/quotes) while rejecting empty/dup/>23.
        assert!(validate_pcr_list(&[11, 12, 13, 14]).is_ok());
        assert_eq!(validate_pcr_list(&[]), Err(Errno::EINVAL));
        assert_eq!(validate_pcr_list(&[14, 14]), Err(Errno::EINVAL));
        assert_eq!(validate_pcr_list(&[24]), Err(Errno::EINVAL));
    }

    #[test]
    fn software_vault_honestly_reports_no_tpm2_and_returns_enodev_on_hw_ops() {
        let mut vault = SoftwareVault::new();
        assert!(!vault.has_tpm2());

        let status = vault.status().unwrap();
        assert!(!status.has_tpm2);
        assert_eq!(status.backend, "software-vault");
        assert_eq!(status.active_bank, None);
        assert!(!status.fallback_from_sha384);
        assert_eq!(status.pre_unlock_pcrs, vec![11, 12, 13]);
        assert_eq!(status.stage2_ext_pcr, 14);
        assert!(status.pcrlock_policies.is_empty());
        assert_eq!(status.event_count, 0);

        let log = vault.event_log().unwrap();
        assert_eq!(log.active_bank, None);
        assert!(!log.fallback_from_sha384);
        assert!(log.events.is_empty());
        assert_eq!(log.to_ndjson().unwrap(), "");

        let measure_req = TpmMeasureReq {
            pcr: PCR_UKI,
            event_type: "uki".into(),
            description: "vmlinuz".into(),
            digest_hex: Some("a".repeat(96)),
            data_b64: None,
        };
        assert_eq!(vault.measure_event(&measure_req), Err(Errno::ENODEV));

        let read_req = TpmReadPcrsReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha384),
        };
        assert_eq!(vault.read_pcrs(&read_req), Err(Errno::ENODEV));

        let seal_req = TpmSealReq {
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(b"secret-passphrase"),
            use_pcrlock: true,
        };
        assert!(seal_req.validate().is_ok());
        assert!(!format!("{seal_req:?}").contains("c2VjcmV0LXBhc3NwaHJhc2U"));
        assert!(format!("{seal_req:?}").contains("<redacted>"));
        assert_eq!(vault.seal_secret(&seal_req), Err(Errno::ENODEV));

        let unseal_req = TpmUnsealReq {
            blob_b64: STANDARD.encode(b"opaque-blob"),
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            bank: Some(PcrBank::Sha384),
            policy_hash_hex: Some("b".repeat(96)),
            pcrlock: true,
            purpose: Some("luks2-var".into()),
        };
        assert!(unseal_req.validate().is_ok());
        assert_eq!(vault.unseal_secret(&unseal_req), Err(Errno::ENODEV));

        let quote_req = TpmQuoteReq {
            pcrs: vec![11, 12, 13, 14],
            nonce_b64: STANDARD.encode(b"fresh-nonce-1234"),
            bank: None,
        };
        assert!(quote_req.validate().is_ok());
        assert_eq!(vault.quote_attestation(&quote_req), Err(Errno::ENODEV));

        let mut expected = BTreeMap::new();
        expected.insert(PCR_UKI, "c".repeat(96));
        expected.insert(PCR_CMDLINE_TRUST, "d".repeat(96));
        expected.insert(PCR_EXTRA_SIDECARS, "e".repeat(96));
        let pcrlock_req = TpmPcrlockUpdateReq {
            policy_id: "staged:os-v4.conf".into(),
            expected_pcrs: expected,
            prune_others: false,
        };
        assert!(pcrlock_req.validate().is_ok());
        assert_eq!(vault.update_pcrlock(&pcrlock_req), Err(Errno::ENODEV));
    }

    #[test]
    fn seal_and_pcrlock_validation_reject_pcr_14_and_malformed_inputs() {
        // Pre-unlock seal MUST reject PCR 14.
        let bad_seal = TpmSealReq {
            pcrs: vec![11, 12, 13, STAGE2_EXT_PCR],
            pre_unlock_only: true,
            purpose: "luks2-var".into(),
            plaintext_b64: STANDARD.encode(b"key"),
            use_pcrlock: false,
        };
        assert_eq!(bad_seal.validate(), Err(Errno::EINVAL));

        // Explicit non-pre-unlock seal (e.g. post-boot credential) allows PCR 14.
        let post_boot_seal = TpmSealReq {
            pre_unlock_only: false,
            ..bad_seal
        };
        assert!(post_boot_seal.validate().is_ok());

        // pcrlock update MUST always reject PCR 14 and mismatched bank digest lengths.
        let mut with_pcr14 = BTreeMap::new();
        with_pcr14.insert(PCR_UKI, "a".repeat(96));
        with_pcr14.insert(STAGE2_EXT_PCR, "b".repeat(96));
        let bad_pcrlock = TpmPcrlockUpdateReq {
            policy_id: "next".into(),
            expected_pcrs: with_pcr14,
            prune_others: false,
        };
        assert_eq!(bad_pcrlock.validate(), Err(Errno::EINVAL));

        let mut mixed_banks = BTreeMap::new();
        mixed_banks.insert(PCR_UKI, "a".repeat(96));
        mixed_banks.insert(PCR_CMDLINE_TRUST, "b".repeat(64));
        let bad_mixed = TpmPcrlockUpdateReq {
            policy_id: "next".into(),
            expected_pcrs: mixed_banks,
            prune_others: false,
        };
        assert_eq!(bad_mixed.validate(), Err(Errno::EINVAL));
    }

    #[test]
    fn luks2_tpm2_token_serde_roundtrip_and_validation() {
        let seal_resp = TpmSealResp {
            bank: PcrBank::Sha384,
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            blob_b64: STANDARD.encode(b"sealed-tpm2-private-public-blob"),
            policy_hash_hex: "f".repeat(96),
            pcrlock: true,
        };
        let token = Luks2Tpm2Token::from_seal_resp(0, &seal_resp);
        assert!(token.validate(true).is_ok());

        let json_val = serde_json::to_value(&token).unwrap();
        assert_eq!(json_val["type"], LUKS2_TPM2_TOKEN_TYPE);
        assert_eq!(json_val["keyslots"], serde_json::json!(["0"]));
        assert_eq!(json_val["tpm2-pcrs"], serde_json::json!([11, 12, 13]));
        assert_eq!(json_val["tpm2-pcr-bank"], serde_json::json!("sha384"));
        assert_eq!(json_val["tpm2-blob"], serde_json::json!(seal_resp.blob_b64));
        assert_eq!(
            json_val["tpm2-policy-hash"],
            serde_json::json!(seal_resp.policy_hash_hex)
        );
        assert_eq!(json_val["tpm2-pcrlock"], serde_json::json!(true));

        let decoded: Luks2Tpm2Token = serde_json::from_value(json_val.clone()).unwrap();
        assert_eq!(decoded, token);

        // Unknown fields are rejected fail-closed.
        let mut with_extra = json_val;
        with_extra["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Luks2Tpm2Token>(with_extra).is_err());

        // Roundtrip to TpmUnsealReq preserves bank, PCRs, policy hash, and pcrlock flag.
        let unseal_req = decoded.to_unseal_req(Some("luks2-var".into()));
        assert!(unseal_req.validate().is_ok());
        assert_eq!(unseal_req.bank, Some(PcrBank::Sha384));
        assert_eq!(unseal_req.pcrs, vec![11, 12, 13]);
        assert_eq!(unseal_req.policy_hash_hex.as_deref(), Some(seal_resp.policy_hash_hex.as_str()));
        assert!(unseal_req.pcrlock);

        // Token containing PCR 14 fails pre-unlock validation.
        let mut bad_token = token;
        bad_token.tpm2_pcrs.push(STAGE2_EXT_PCR);
        assert_eq!(bad_token.validate(true), Err(Errno::EINVAL));
        assert!(bad_token.validate(false).is_ok());
    }

    #[test]
    fn event_log_ndjson_and_unseal_resp_redaction() {
        let log = TpmEventLogResp {
            active_bank: Some(PcrBank::Sha384),
            fallback_from_sha384: false,
            events: vec![TpmEventLogEntry {
                sequence: 1,
                timestamp_sec: 1_700_000_000,
                pcr: PCR_UKI,
                bank: PcrBank::Sha384,
                event_type: "uki".into(),
                description: "os-local.conf".into(),
                event_digest_hex: "1".repeat(96),
                pcr_after_hex: "2".repeat(96),
            }],
        };
        let ndjson = log.to_ndjson().unwrap();
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: TpmEventLogEntry = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed, log.events[0]);

        let unseal_resp = TpmUnsealResp {
            plaintext_b64: STANDARD.encode(b"top-secret-key"),
            bank: PcrBank::Sha384,
            pcrs: PRE_UNLOCK_PCRS.to_vec(),
            pcrlock_used: true,
        };
        let dbg = format!("{unseal_resp:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("dG9wLXNlY3JldC1rZXk"));
    }

    #[test]
    fn canonical_pre_unlock_measurement_events_prefixes_and_deterministic_ordering() {
        // 1. Minimal input with absent trust anchor & empty sidecars.
        let minimal = PreUnlockMeasurementInput {
            uki_sha384: "aa".repeat(48),
            release_id: "rel-2026-01".into(),
            initramfs_sha384: "bb".repeat(48),
            effective_cmdline: "ro root=cowfs:var-vol quiet".into(),
            committed_trust_sha384: None,
            extra_sidecars: Vec::new(),
            stage1_early_confexts: Vec::new(),
        };
        let evs = build_pre_unlock_measurement_events(&minimal);
        assert_eq!(evs.len(), 6);
        assert_eq!(evs[0].pcr, PCR_UKI);
        assert_eq!(evs[0].event_type, "uki");
        assert_eq!(
            evs[0].payload,
            format!("os.measure.v1:pcr11:uki:{}", "aa".repeat(48)).into_bytes()
        );
        assert_eq!(evs[1].pcr, PCR_UKI);
        assert_eq!(evs[1].event_type, "release-manifest");
        assert_eq!(evs[1].payload, b"os.measure.v1:pcr11:release:rel-2026-01");
        assert_eq!(evs[2].pcr, PCR_UKI);
        assert_eq!(evs[2].event_type, "initramfs");
        assert_eq!(
            evs[2].payload,
            format!("os.measure.v1:pcr11:initramfs:{}", "bb".repeat(48)).into_bytes()
        );
        assert_eq!(evs[3].pcr, PCR_CMDLINE_TRUST);
        assert_eq!(evs[3].event_type, "cmdline");
        assert_eq!(
            evs[3].payload,
            b"os.measure.v1:pcr12:cmdline:ro root=cowfs:var-vol quiet"
        );
        assert_eq!(evs[4].pcr, PCR_CMDLINE_TRUST);
        assert_eq!(evs[4].event_type, "trust-anchor");
        assert_eq!(evs[4].payload, b"os.measure.v1:pcr12:trust-anchor:none");
        assert_eq!(evs[5].pcr, PCR_EXTRA_SIDECARS);
        assert_eq!(evs[5].event_type, "extra-sidecars-none");
        assert_eq!(evs[5].payload, b"os.measure.v1:pcr13:extra-sidecars:none");

        for ev in &evs {
            assert!(ev.to_measure_req().validate().is_ok());
        }

        // 2. Unsorted sidecars & Stage 1 early confexts sort deterministically by (kind, name, sha384)
        //    and (name, version, root_digest_sha384), independent of input order.
        let s_cred = PreUnlockExtraSidecar {
            kind: "credential".into(),
            name: "10-key.cred".into(),
            sha384: "11".repeat(48),
        };
        let s_conf_b = PreUnlockExtraSidecar {
            kind: "confext".into(),
            name: "20-beta.raw".into(),
            sha384: "22".repeat(48),
        };
        let s_conf_a = PreUnlockExtraSidecar {
            kind: "confext".into(),
            name: "10-alpha.raw".into(),
            sha384: "33".repeat(48),
        };
        let c_b = PreUnlockStage1Confext {
            name: "net-base".into(),
            version: "2.0".into(),
            root_digest_sha384: "44".repeat(48),
        };
        let c_a = PreUnlockStage1Confext {
            name: "audit-early".into(),
            version: "1.0".into(),
            root_digest_sha384: "55".repeat(48),
        };

        let input_order_1 = PreUnlockMeasurementInput {
            committed_trust_sha384: Some("cc".repeat(48)),
            extra_sidecars: vec![s_cred.clone(), s_conf_b.clone(), s_conf_a.clone()],
            stage1_early_confexts: vec![c_b.clone(), c_a.clone()],
            ..minimal.clone()
        };
        let input_order_2 = PreUnlockMeasurementInput {
            committed_trust_sha384: Some("cc".repeat(48)),
            extra_sidecars: vec![s_conf_a, s_cred, s_conf_b],
            stage1_early_confexts: vec![c_a, c_b],
            ..minimal
        };

        let evs1 = build_pre_unlock_measurement_events(&input_order_1);
        let evs2 = build_pre_unlock_measurement_events(&input_order_2);
        assert_eq!(evs1, evs2);
        assert_eq!(evs1.len(), 10);
        assert_eq!(
            evs1[4].payload,
            format!("os.measure.v1:pcr12:trust-anchor:{}", "cc".repeat(48)).into_bytes()
        );
        // Sorted order: (confext, 10-alpha.raw), (confext, 20-beta.raw), (credential, 10-key.cred).
        assert_eq!(
            evs1[5].payload,
            format!(
                "os.measure.v1:pcr13:extra-sidecar:confext:10-alpha.raw:{}",
                "33".repeat(48)
            )
            .into_bytes()
        );
        assert_eq!(
            evs1[6].payload,
            format!(
                "os.measure.v1:pcr13:extra-sidecar:confext:20-beta.raw:{}",
                "22".repeat(48)
            )
            .into_bytes()
        );
        assert_eq!(
            evs1[7].payload,
            format!(
                "os.measure.v1:pcr13:extra-sidecar:credential:10-key.cred:{}",
                "11".repeat(48)
            )
            .into_bytes()
        );
        assert_eq!(
            evs1[8].payload,
            format!(
                "os.measure.v1:pcr13:early-confext:audit-early:1.0:{}",
                "55".repeat(48)
            )
            .into_bytes()
        );
        assert_eq!(
            evs1[9].payload,
            format!(
                "os.measure.v1:pcr13:early-confext:net-base:2.0:{}",
                "44".repeat(48)
            )
            .into_bytes()
        );

        // Conversion from ExtraSidecarEntry preserves exact fields and control-char sanitization works.
        let boot_entry = crate::boot::ExtraSidecarEntry {
            name: "10-alpha.raw".into(),
            kind: "confext".into(),
            sha384: "33".repeat(48),
            path: "loader/entries/os-v1.extra.d/10-alpha.raw".into(),
        };
        let converted = PreUnlockExtraSidecar::from(&boot_entry);
        assert_eq!(converted.kind, "confext");
        assert_eq!(converted.name, "10-alpha.raw");
        assert_eq!(converted.sha384, "33".repeat(48));

        let with_ctrl = PreUnlockMeasurementEvent {
            pcr: PCR_CMDLINE_TRUST,
            event_type: "cmdline".into(),
            description: "line1\nline2\0tab\t".into(),
            payload: b"os.measure.v1:pcr12:cmdline:x".to_vec(),
        };
        let req = with_ctrl.to_measure_req();
        assert!(req.validate().is_ok());
        assert_eq!(req.description, "line1 line2 tab ");
    }
}
