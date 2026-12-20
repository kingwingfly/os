#![forbid(unsafe_code)]
//! Per-install boot-attempt state (`systemd-bless-boot`), out-of-`/var` anti-rollback security
//! floor (`SecurityStateRecord`), cryptographic factory reset, and Stage 2 PID 1
//! `systemd-soft-reboot` control contract (Phase 5 #136).
//!
//! Uses instance-local character device [`BOOT_CTL_DEVICE`] (`/dev/boot-ctl`) with strict typed
//! JSON ioctl payloads in the `0x5457_06xx` range so the frozen 74-variant `abi::Call` syscall
//! table remains unchanged.

use crate::Errno;
use crate::boot::{
    BlsEntrySource, is_lower_hex_sha384, parse_qualified_bls_id, valid_bls_source_segment,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Instance-local character device node for boot-state, security-floor, factory-reset, and
/// Stage 2 soft-reboot control.
pub const BOOT_CTL_DEVICE: &str = "/dev/boot-ctl";
/// Maximum permitted JSON payload byte length for any `/dev/boot-ctl` ioctl request or response.
pub const MAX_BOOT_CTL_IOCTL_BYTES: usize = 256 * 1024;

/// Current schema version for [`BootStateStore`].
pub const BOOT_STATE_VERSION: u32 = 1;
/// Current schema version for [`SecurityStateRecord`].
pub const SECURITY_STATE_VERSION: u32 = 1;
/// Default boot-attempt allowance stamped onto newly installed/updated BLS entries.
pub const DEFAULT_BOOT_TRIES: u32 = 3;
/// Maximum allowed `tries_left` value accepted by [`BOOT_IOC_REGISTER_TRIES`].
pub const MAX_BOOT_TRIES: u32 = 64;
/// Maximum number of tracked BLS entry records accepted in [`BootStateStore`].
pub const MAX_BOOT_ENTRIES_TRACKED: usize = 256;
/// Maximum number of revoked key or delegation IDs accepted in [`SecurityStateRecord`].
pub const MAX_REVOKED_IDS: usize = 4096;
/// Maximum number of tracked package repository anti-rollback floors in [`SecurityStateRecord`].
pub const MAX_REPO_GENERATIONS: usize = 256;
/// Required explicit confirmation string for [`BootFactoryResetReq::confirm`].
pub const FACTORY_RESET_CONFIRM: &str = "FACTORY-RESET";

/// Read-only runtime mirror of the active boot attempt (`/run/os/boot-attempt.json`, `0444`).
pub const BOOT_ATTEMPT_RUNTIME_PATH: &str = "/run/os/boot-attempt.json";
/// Read-only runtime mirror of the out-of-`/var` security floor (`/run/os/security-state.json`, `0444`).
pub const SECURITY_STATE_RUNTIME_PATH: &str = "/run/os/security-state.json";
/// Read-only runtime counter of completed Stage 2 soft-reboots (`/run/os/soft-reboot-count`).
pub const SOFT_REBOOT_COUNT_PATH: &str = "/run/os/soft-reboot-count";
/// Canonical staging directory for Stage 2 PID 1 `systemd-soft-reboot` rootfs cutover.
pub const SOFT_REBOOT_NEXTROOT_PATH: &str = "/run/nextroot";
/// Optional best-effort ESP mirror of [`BootStateStore`] when local `/boot` is writable.
pub const BOOT_STATE_ESP_PATH: &str = "/boot/loader/boot-state.json";
/// Optional best-effort ESP mirror of [`SecurityStateRecord`] when local `/boot` is writable.
pub const SECURITY_STATE_ESP_PATH: &str = "/boot/os-security-state.json";

/// Query active boot attempt, per-entry boot counters, soft-reboot count, and reset status (RO).
pub const BOOT_IOC_STATUS: u32 = 0x5457_0601;
/// Bless (`good` / `bad` / `indeterminate`) the exact active `attempt_id` (RW, `uid == 0`).
pub const BOOT_IOC_BLESS: u32 = 0x5457_0602;
/// Register or reset boot-attempt tries on a source-qualified BLS entry (RW, `uid == 0`).
pub const BOOT_IOC_REGISTER_TRIES: u32 = 0x5457_0603;
/// Query the effective out-of-`/var` [`SecurityStateRecord`] (RO).
pub const BOOT_IOC_GET_SECURITY_STATE: u32 = 0x5457_0604;
/// Verify dual-signed `Trust` (+ optional `TrustRotation`) and monotonically advance
/// [`SecurityStateRecord`] outside `/var` (RW, `uid == 0`).
pub const BOOT_IOC_SYNC_SECURITY_STATE: u32 = 0x5457_0605;
/// Execute cryptographic local (and optional cloud) `/var` factory reset while preserving
/// out-of-`/var` security state and `next_attempt_id` (RW, `uid == 0`).
pub const BOOT_IOC_FACTORY_RESET: u32 = 0x5457_0606;
/// Check whether a candidate BLS entry or staged `/run/nextroot` satisfies kernel/initrd digest
/// equality and security-floor requirements for Stage 2 soft-reboot (RO).
pub const BOOT_IOC_SOFT_REBOOT_CHECK: u32 = 0x5457_0607;
/// Stage a dual-verified next immutable root + `sysext`/`confext` stack at `/run/nextroot` and
/// record the soft-reboot plan after verifying kernel/initrd digest equality (RW, `uid == 0`).
pub const BOOT_IOC_SOFT_REBOOT_PREPARE: u32 = 0x5457_0608;
/// Execute the atomic Stage 2 PID 1 root-switch cutover and return the new init re-exec plan
/// (RW, strictly `pid == 1 && uid == 0`).
pub const BOOT_IOC_SOFT_REBOOT_EXEC: u32 = 0x5457_0609;
/// Monotonically advance out-of-`/var` per-repository `min_repo_generation` anti-rollback floor
/// after verifying a dual-PQC-signed package repository index (RW, `uid == 0`).
pub const BOOT_IOC_ADVANCE_REPO_GENERATION: u32 = 0x5457_060a;

/// Returns `true` if `request` is a defined `/dev/boot-ctl` ioctl command code.
pub const fn is_boot_ctl_ioctl(request: u32) -> bool {
    matches!(
        request,
        BOOT_IOC_STATUS
            | BOOT_IOC_BLESS
            | BOOT_IOC_REGISTER_TRIES
            | BOOT_IOC_GET_SECURITY_STATE
            | BOOT_IOC_SYNC_SECURITY_STATE
            | BOOT_IOC_FACTORY_RESET
            | BOOT_IOC_SOFT_REBOOT_CHECK
            | BOOT_IOC_SOFT_REBOOT_PREPARE
            | BOOT_IOC_SOFT_REBOOT_EXEC
            | BOOT_IOC_ADVANCE_REPO_GENERATION
    )
}

/// Returns `Some(true)` for mutating `/dev/boot-ctl` ioctls (requiring writable fd + `uid == 0`),
/// `Some(false)` for read-only ioctls, or `None` for unknown request codes.
pub const fn boot_ctl_ioctl_mutates(request: u32) -> Option<bool> {
    match request {
        BOOT_IOC_STATUS | BOOT_IOC_GET_SECURITY_STATE | BOOT_IOC_SOFT_REBOOT_CHECK => Some(false),
        BOOT_IOC_BLESS
        | BOOT_IOC_REGISTER_TRIES
        | BOOT_IOC_SYNC_SECURITY_STATE
        | BOOT_IOC_FACTORY_RESET
        | BOOT_IOC_SOFT_REBOOT_PREPARE
        | BOOT_IOC_SOFT_REBOOT_EXEC
        | BOOT_IOC_ADVANCE_REPO_GENERATION => Some(true),
        _ => None,
    }
}

/// Validate a canonical package repository identifier (e.g. `"core"`, `"extra"`, `"apps"`, `"org:acme"`).
pub fn valid_repo_id(repo_id: &str) -> bool {
    let b = repo_id.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && !repo_id.contains("..")
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(*c, b'-' | b'_' | b':'))
}

fn default_true() -> bool {
    true
}

// ============================================================================
// Boot-Attempt State & Pure Auto-Fallback State Machine
// ============================================================================

/// Lifecycle status of a tracked boot entry or active boot attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BootAttemptStatus {
    Good,
    Bad,
    Indeterminate,
    #[default]
    Unblessed,
}

impl BootAttemptStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Bad => "bad",
            Self::Indeterminate => "indeterminate",
            Self::Unblessed => "unblessed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "good" => Some(Self::Good),
            "bad" => Some(Self::Bad),
            "indeterminate" => Some(Self::Indeterminate),
            "unblessed" => Some(Self::Unblessed),
            _ => None,
        }
    }

    pub const fn is_good(self) -> bool {
        matches!(self, Self::Good)
    }
}

impl fmt::Display for BootAttemptStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit action accepted by [`BOOT_IOC_BLESS`] and `systemd-bless-boot`.
///
/// Intentionally excludes [`BootAttemptStatus::Unblessed`] so userspace cannot revert a blessed
/// attempt back to `unblessed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BootBlessAction {
    Good,
    Bad,
    Indeterminate,
}

impl BootBlessAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Bad => "bad",
            Self::Indeterminate => "indeterminate",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "good" => Some(Self::Good),
            "bad" => Some(Self::Bad),
            "indeterminate" => Some(Self::Indeterminate),
            _ => None,
        }
    }
}

impl From<BootBlessAction> for BootAttemptStatus {
    fn from(action: BootBlessAction) -> Self {
        match action {
            BootBlessAction::Good => Self::Good,
            BootBlessAction::Bad => Self::Bad,
            BootBlessAction::Indeterminate => Self::Indeterminate,
        }
    }
}

impl fmt::Display for BootBlessAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Currently active boot attempt bound to a single monotonic `attempt_id` and mirrored read-only
/// at [`BOOT_ATTEMPT_RUNTIME_PATH`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveBootAttempt {
    pub attempt_id: u64,
    pub qualified_id: String,
    pub source: BlsEntrySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    pub uki_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_sha384: Option<String>,
    pub started_at_sec: u64,
    pub status: BootAttemptStatus,
    #[serde(default)]
    pub fallback_used: bool,
}

impl ActiveBootAttempt {
    pub fn validate(&self) -> Result<(), String> {
        if self.attempt_id == 0 {
            return Err("active boot attempt_id must be >= 1".into());
        }
        let (parsed_source, _) = parse_qualified_bls_id(&self.qualified_id)?;
        if parsed_source != self.source {
            return Err(format!(
                "active boot attempt qualified_id '{}' does not match source",
                self.qualified_id
            ));
        }
        if !is_lower_hex_sha384(&self.uki_sha384) {
            return Err("active boot attempt uki_sha384 must be 96 lowercase hex chars".into());
        }
        if let Some(ref initrd) = self.initrd_sha384
            && !is_lower_hex_sha384(initrd)
        {
            return Err("active boot attempt initrd_sha384 must be 96 lowercase hex chars".into());
        }
        Ok(())
    }
}

/// Per-entry persistent boot-counting record stored inside [`BootStateStore::entries`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootEntryAttemptRecord {
    pub qualified_id: String,
    pub tries_left: u32,
    pub tries_done: u32,
    pub status: BootAttemptStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    pub last_attempt_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_blessed_attempt_id: Option<u64>,
    pub updated_at_sec: u64,
}

impl BootEntryAttemptRecord {
    pub fn validate(&self) -> Result<(), String> {
        parse_qualified_bls_id(&self.qualified_id)?;
        if let Some(blessed_id) = self.last_blessed_attempt_id {
            if blessed_id == 0 {
                return Err("last_blessed_attempt_id must be >= 1".into());
            }
            if self.last_attempt_id > 0 && blessed_id > self.last_attempt_id {
                return Err(format!(
                    "last_blessed_attempt_id {blessed_id} exceeds last_attempt_id {}",
                    self.last_attempt_id
                ));
            }
        }
        Ok(())
    }
}

/// Candidate BLS boot entry supplied by Stage 0 in priority order to
/// [`BootStateStore::begin_attempt_or_fallback`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootCandidate {
    pub qualified_id: String,
    pub source: BlsEntrySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    pub uki_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd_sha384: Option<String>,
    /// Whether dual PQC signature verification and key/delegation revocation checks passed.
    #[serde(default = "default_true")]
    pub signature_valid: bool,
}

impl BootCandidate {
    pub fn validate(&self) -> Result<(), String> {
        let (parsed_source, _) = parse_qualified_bls_id(&self.qualified_id)?;
        if parsed_source != self.source {
            return Err(format!(
                "boot candidate qualified_id '{}' does not match source",
                self.qualified_id
            ));
        }
        if !is_lower_hex_sha384(&self.uki_sha384) {
            return Err(format!(
                "boot candidate '{}' uki_sha384 must be 96 lowercase hex chars",
                self.qualified_id
            ));
        }
        if let Some(ref initrd) = self.initrd_sha384
            && !is_lower_hex_sha384(initrd)
        {
            return Err(format!(
                "boot candidate '{}' initrd_sha384 must be 96 lowercase hex chars",
                self.qualified_id
            ));
        }
        Ok(())
    }

    pub const fn meets_release_floor(&self, min_release_seq: u64) -> bool {
        if min_release_seq == 0 {
            true
        } else {
            matches!(self.release_seq, Some(seq) if seq >= min_release_seq)
        }
    }
}

/// Result returned by [`BootStateStore::begin_attempt_or_fallback`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootAttemptSelection {
    pub attempt: ActiveBootAttempt,
    pub fallback_used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_from_qualified_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

/// Error returned by pure [`BootStateStore`] transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootStateError {
    InvalidState(String),
    CandidateNotFound(String),
    NoActiveAttempt,
    AttemptIdMismatch {
        expected: u64,
        active: u64,
    },
    BootFallbackExhausted {
        primary_qualified_id: String,
        reason: String,
    },
}

impl BootStateError {
    pub const fn to_errno(&self) -> Errno {
        match self {
            Self::InvalidState(_) => Errno::EINVAL,
            Self::CandidateNotFound(_)
            | Self::NoActiveAttempt
            | Self::BootFallbackExhausted { .. } => Errno::ENOENT,
            Self::AttemptIdMismatch { .. } => Errno::ESTALE,
        }
    }
}

impl fmt::Display for BootStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState(msg) => write!(f, "invalid boot state: {msg}"),
            Self::CandidateNotFound(qid) => write!(f, "boot candidate not found: {qid}"),
            Self::NoActiveAttempt => f.write_str("no active boot attempt to bless"),
            Self::AttemptIdMismatch { expected, active } => write!(
                f,
                "boot attempt_id mismatch: expected {expected}, active is {active}"
            ),
            Self::BootFallbackExhausted {
                primary_qualified_id,
                reason,
            } => write!(
                f,
                "BootFallbackExhausted for '{primary_qualified_id}': {reason}; no eligible blessed/untracked entry >= min_release_seq in same source scope"
            ),
        }
    }
}

impl std::error::Error for BootStateError {}

/// Authoritative per-install boot-attempt store persisted outside `/var` (browser IDB
/// `os-boot-profile-v1/boot_state` or native `$STATE/boot-state.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootStateStore {
    pub version: u32,
    pub next_attempt_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_attempt: Option<ActiveBootAttempt>,
    #[serde(default)]
    pub entries: BTreeMap<String, BootEntryAttemptRecord>,
}

impl Default for BootStateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BootStateStore {
    pub fn new() -> Self {
        Self {
            version: BOOT_STATE_VERSION,
            next_attempt_id: 1,
            active_attempt: None,
            entries: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != BOOT_STATE_VERSION {
            return Err(format!(
                "unsupported boot state version {} (expected {BOOT_STATE_VERSION})",
                self.version
            ));
        }
        if self.next_attempt_id == 0 {
            return Err("boot state next_attempt_id must be >= 1".into());
        }
        if self.entries.len() > MAX_BOOT_ENTRIES_TRACKED {
            return Err(format!(
                "boot state tracks {} entries (max {MAX_BOOT_ENTRIES_TRACKED})",
                self.entries.len()
            ));
        }
        if let Some(ref active) = self.active_attempt {
            active.validate()?;
            if active.attempt_id >= self.next_attempt_id {
                return Err(format!(
                    "active attempt_id {} must be < next_attempt_id {}",
                    active.attempt_id, self.next_attempt_id
                ));
            }
        }
        for (key, rec) in &self.entries {
            if key != &rec.qualified_id {
                return Err(format!(
                    "boot state map key '{key}' disagrees with record qualified_id '{}'",
                    rec.qualified_id
                ));
            }
            rec.validate()?;
            if rec.last_attempt_id >= self.next_attempt_id {
                return Err(format!(
                    "entry '{}' last_attempt_id {} must be < next_attempt_id {}",
                    rec.qualified_id, rec.last_attempt_id, self.next_attempt_id
                ));
            }
        }
        Ok(())
    }

    fn allocate_attempt_id(&mut self) -> Result<u64, BootStateError> {
        if self.next_attempt_id == 0 {
            return Err(BootStateError::InvalidState(
                "next_attempt_id must be >= 1".into(),
            ));
        }
        let id = self.next_attempt_id;
        self.next_attempt_id = self.next_attempt_id.checked_add(1).ok_or_else(|| {
            BootStateError::InvalidState("next_attempt_id overflow".into())
        })?;
        Ok(id)
    }

    /// Stamp a source-qualified BLS entry with `tries_left` unblessed boot attempts (used by
    /// `updatectl` / [`BOOT_IOC_REGISTER_TRIES`]).
    pub fn register_tries(
        &mut self,
        qualified_id: &str,
        tries_left: u32,
        release_seq: Option<u64>,
        now_sec: u64,
    ) -> Result<BootEntryAttemptRecord, BootStateError> {
        self.validate().map_err(BootStateError::InvalidState)?;
        parse_qualified_bls_id(qualified_id).map_err(BootStateError::InvalidState)?;
        if tries_left == 0 || tries_left > MAX_BOOT_TRIES {
            return Err(BootStateError::InvalidState(format!(
                "tries_left must be in 1..={MAX_BOOT_TRIES} (got {tries_left})"
            )));
        }
        if !self.entries.contains_key(qualified_id)
            && self.entries.len() >= MAX_BOOT_ENTRIES_TRACKED
        {
            return Err(BootStateError::InvalidState(format!(
                "boot state entry limit ({MAX_BOOT_ENTRIES_TRACKED}) reached"
            )));
        }
        let prev_attempt = self
            .entries
            .get(qualified_id)
            .map_or(0, |r| r.last_attempt_id);
        let record = BootEntryAttemptRecord {
            qualified_id: qualified_id.to_string(),
            tries_left,
            tries_done: 0,
            status: BootAttemptStatus::Unblessed,
            release_seq,
            last_attempt_id: prev_attempt,
            last_blessed_attempt_id: None,
            updated_at_sec: now_sec,
        };
        self.entries
            .insert(qualified_id.to_string(), record.clone());
        Ok(record)
    }

    /// Stage 0 pre-launch transition: atomically allocate a fresh `attempt_id`, decrement remaining
    /// tries on unblessed entries, and automatically fall back after 3 unblessed failures (or
    /// signature/rollback failure) to the highest-priority blessed (or legacy untracked) candidate
    /// in the **exact same [`BlsEntrySource`] scope** satisfying `release_seq >= min_release_seq`.
    ///
    /// If neither the primary entry nor any eligible same-scope fallback can boot, marks an
    /// exhausted primary `Bad`, clears `active_attempt`, and returns
    /// [`BootStateError::BootFallbackExhausted`].
    pub fn begin_attempt_or_fallback(
        &mut self,
        primary_qualified_id: &str,
        candidates_in_priority_order: &[BootCandidate],
        min_release_seq: u64,
        now_sec: u64,
    ) -> Result<BootAttemptSelection, BootStateError> {
        self.validate().map_err(BootStateError::InvalidState)?;
        parse_qualified_bls_id(primary_qualified_id).map_err(BootStateError::InvalidState)?;
        for c in candidates_in_priority_order {
            c.validate().map_err(BootStateError::InvalidState)?;
        }

        let primary = candidates_in_priority_order
            .iter()
            .find(|c| c.qualified_id == primary_qualified_id)
            .ok_or_else(|| BootStateError::CandidateNotFound(primary_qualified_id.to_string()))?;

        let primary_failure: Option<String> = {
            let record_unblessed_failure = |this: &mut Self, qid: &str, rel_seq: Option<u64>| {
                if let Some(rec) = this.entries.get_mut(qid) {
                    if !rec.status.is_good() {
                        rec.tries_left = rec.tries_left.saturating_sub(1);
                        rec.tries_done = rec.tries_done.saturating_add(1);
                        rec.status = if rec.tries_left == 0 {
                            BootAttemptStatus::Bad
                        } else {
                            BootAttemptStatus::Unblessed
                        };
                        if rel_seq.is_some() {
                            rec.release_seq = rel_seq;
                        }
                        rec.updated_at_sec = now_sec;
                    }
                } else if this.entries.len() < MAX_BOOT_ENTRIES_TRACKED {
                    this.entries.insert(
                        qid.to_string(),
                        BootEntryAttemptRecord {
                            qualified_id: qid.to_string(),
                            tries_left: DEFAULT_BOOT_TRIES.saturating_sub(1),
                            tries_done: 1,
                            status: BootAttemptStatus::Unblessed,
                            release_seq: rel_seq,
                            last_attempt_id: 0,
                            last_blessed_attempt_id: None,
                            updated_at_sec: now_sec,
                        },
                    );
                }
            };
            if let Some(rec) = self.entries.get_mut(primary_qualified_id) {
                if rec.status == BootAttemptStatus::Bad
                    || (!rec.status.is_good() && rec.tries_left == 0)
                {
                    rec.status = BootAttemptStatus::Bad;
                    rec.tries_left = 0;
                    rec.updated_at_sec = now_sec;
                    Some("boot tries exhausted (entry marked bad)".into())
                } else if !primary.signature_valid {
                    record_unblessed_failure(self, primary_qualified_id, primary.release_seq);
                    Some("primary entry failed cryptographic/revocation verification".into())
                } else if !primary.meets_release_floor(min_release_seq) {
                    record_unblessed_failure(self, primary_qualified_id, primary.release_seq);
                    Some(format!(
                        "primary entry release_seq {:?} is below min_release_seq {min_release_seq}",
                        primary.release_seq
                    ))
                } else {
                    None
                }
            } else if !primary.signature_valid {
                record_unblessed_failure(self, primary_qualified_id, primary.release_seq);
                Some("primary entry failed cryptographic/revocation verification".into())
            } else if !primary.meets_release_floor(min_release_seq) {
                record_unblessed_failure(self, primary_qualified_id, primary.release_seq);
                Some(format!(
                    "primary entry release_seq {:?} is below min_release_seq {min_release_seq}",
                    primary.release_seq
                ))
            } else {
                None
            }
        };

        if let Some(reason) = primary_failure {
            return self.select_same_source_fallback(
                primary_qualified_id,
                &primary.source,
                candidates_in_priority_order,
                min_release_seq,
                reason,
                now_sec,
            );
        }

        let attempt = self.start_attempt_for_candidate(primary, false, now_sec)?;
        Ok(BootAttemptSelection {
            attempt,
            fallback_used: false,
            fallback_from_qualified_id: None,
            fallback_reason: None,
        })
    }

    fn select_same_source_fallback(
        &mut self,
        failed_qualified_id: &str,
        failed_source: &BlsEntrySource,
        candidates_in_priority_order: &[BootCandidate],
        min_release_seq: u64,
        reason: String,
        now_sec: u64,
    ) -> Result<BootAttemptSelection, BootStateError> {
        // Select highest-priority eligible fallback strictly within `failed_source`:
        // Tier 1: explicitly blessed `Good` entries; Tier 2: legacy untracked entries.
        let is_common_eligible = |c: &&BootCandidate| -> bool {
            c.qualified_id != failed_qualified_id
                && &c.source == failed_source
                && c.signature_valid
                && c.meets_release_floor(min_release_seq)
        };
        let fallback = candidates_in_priority_order
            .iter()
            .filter(is_common_eligible)
            .find(|c| {
                self.entries
                    .get(&c.qualified_id)
                    .is_some_and(|r| r.status == BootAttemptStatus::Good)
            })
            .or_else(|| {
                candidates_in_priority_order
                    .iter()
                    .filter(is_common_eligible)
                    .find(|c| !self.entries.contains_key(&c.qualified_id))
            });

        let Some(fb) = fallback else {
            self.active_attempt = None;
            return Err(BootStateError::BootFallbackExhausted {
                primary_qualified_id: failed_qualified_id.to_string(),
                reason,
            });
        };

        let attempt = self.start_attempt_for_candidate(fb, true, now_sec)?;
        Ok(BootAttemptSelection {
            attempt,
            fallback_used: true,
            fallback_from_qualified_id: Some(failed_qualified_id.to_string()),
            fallback_reason: Some(reason),
        })
    }

    /// Record a Stage 0 instantiation failure or Stage 1 pre-blessing failure on an unblessed
    /// candidate (preserving any already-decremented try or decrementing if not yet started) and
    /// immediately select the highest-priority eligible blessed `Good` (or untracked) fallback in
    /// the exact same [`BlsEntrySource`] scope with `release_seq >= min_release_seq`.
    pub fn fallback_after_boot_failure(
        &mut self,
        failed_qualified_id: &str,
        already_decremented: bool,
        candidates_in_priority_order: &[BootCandidate],
        min_release_seq: u64,
        reason: &str,
        now_sec: u64,
    ) -> Result<BootAttemptSelection, BootStateError> {
        self.validate().map_err(BootStateError::InvalidState)?;
        let (failed_source, _) =
            parse_qualified_bls_id(failed_qualified_id).map_err(BootStateError::InvalidState)?;
        for c in candidates_in_priority_order {
            c.validate().map_err(BootStateError::InvalidState)?;
        }
        if !already_decremented {
            if let Some(rec) = self.entries.get_mut(failed_qualified_id) {
                if !rec.status.is_good() {
                    rec.tries_left = rec.tries_left.saturating_sub(1);
                    rec.tries_done = rec.tries_done.saturating_add(1);
                    rec.status = if rec.tries_left == 0 {
                        BootAttemptStatus::Bad
                    } else {
                        BootAttemptStatus::Unblessed
                    };
                    rec.updated_at_sec = now_sec;
                }
            } else if self.entries.len() < MAX_BOOT_ENTRIES_TRACKED {
                let rel_seq = candidates_in_priority_order
                    .iter()
                    .find(|c| c.qualified_id == failed_qualified_id)
                    .and_then(|c| c.release_seq);
                self.entries.insert(
                    failed_qualified_id.to_string(),
                    BootEntryAttemptRecord {
                        qualified_id: failed_qualified_id.to_string(),
                        tries_left: DEFAULT_BOOT_TRIES.saturating_sub(1),
                        tries_done: 1,
                        status: BootAttemptStatus::Unblessed,
                        release_seq: rel_seq,
                        last_attempt_id: 0,
                        last_blessed_attempt_id: None,
                        updated_at_sec: now_sec,
                    },
                );
            }
        } else if let Some(rec) = self.entries.get_mut(failed_qualified_id)
            && !rec.status.is_good()
            && rec.tries_left == 0
        {
            rec.status = BootAttemptStatus::Bad;
            rec.updated_at_sec = now_sec;
        }
        self.select_same_source_fallback(
            failed_qualified_id,
            &failed_source,
            candidates_in_priority_order,
            min_release_seq,
            reason.to_string(),
            now_sec,
        )
    }

    fn start_attempt_for_candidate(
        &mut self,
        candidate: &BootCandidate,
        fallback_used: bool,
        now_sec: u64,
    ) -> Result<ActiveBootAttempt, BootStateError> {
        if !self.entries.contains_key(&candidate.qualified_id)
            && self.entries.len() >= MAX_BOOT_ENTRIES_TRACKED
        {
            return Err(BootStateError::InvalidState(format!(
                "boot state entry limit ({MAX_BOOT_ENTRIES_TRACKED}) reached"
            )));
        }
        let attempt_id = self.allocate_attempt_id()?;
        if let Some(rec) = self.entries.get_mut(&candidate.qualified_id) {
            if !rec.status.is_good() {
                rec.tries_left = rec.tries_left.saturating_sub(1);
                rec.status = BootAttemptStatus::Unblessed;
            }
            rec.tries_done = rec.tries_done.saturating_add(1);
            rec.last_attempt_id = attempt_id;
            if candidate.release_seq.is_some() {
                rec.release_seq = candidate.release_seq;
            }
            rec.updated_at_sec = now_sec;
        } else {
            self.entries.insert(
                candidate.qualified_id.clone(),
                BootEntryAttemptRecord {
                    qualified_id: candidate.qualified_id.clone(),
                    tries_left: DEFAULT_BOOT_TRIES.saturating_sub(1),
                    tries_done: 1,
                    status: BootAttemptStatus::Unblessed,
                    release_seq: candidate.release_seq,
                    last_attempt_id: attempt_id,
                    last_blessed_attempt_id: None,
                    updated_at_sec: now_sec,
                },
            );
        }

        let attempt = ActiveBootAttempt {
            attempt_id,
            qualified_id: candidate.qualified_id.clone(),
            source: candidate.source.clone(),
            release_seq: candidate.release_seq,
            uki_sha384: candidate.uki_sha384.clone(),
            initrd_sha384: candidate.initrd_sha384.clone(),
            started_at_sec: now_sec,
            status: BootAttemptStatus::Unblessed,
            fallback_used,
        };
        self.active_attempt = Some(attempt.clone());
        Ok(attempt)
    }

    /// Allocate a fresh monotonic `attempt_id` and record a Stage 2 soft-reboot boot attempt
    /// against a verified candidate (used by [`BOOT_IOC_SOFT_REBOOT_PREPARE`] /
    /// [`BOOT_IOC_SOFT_REBOOT_EXEC`]).
    pub fn record_soft_reboot_attempt(
        &mut self,
        candidate: &BootCandidate,
        now_sec: u64,
    ) -> Result<ActiveBootAttempt, BootStateError> {
        self.validate().map_err(BootStateError::InvalidState)?;
        candidate.validate().map_err(BootStateError::InvalidState)?;
        self.start_attempt_for_candidate(candidate, false, now_sec)
    }

    /// Bless the currently active boot attempt (`Good` / `Bad` / `Indeterminate`), strictly
    /// verifying that `expected_attempt_id` matches the live `active_attempt.attempt_id`.
    pub fn bless_attempt(
        &mut self,
        action: BootBlessAction,
        expected_attempt_id: u64,
        now_sec: u64,
    ) -> Result<(ActiveBootAttempt, BootEntryAttemptRecord), BootStateError> {
        self.validate().map_err(BootStateError::InvalidState)?;
        if expected_attempt_id == 0 {
            return Err(BootStateError::InvalidState(
                "expected_attempt_id must be >= 1".into(),
            ));
        }
        let active = self
            .active_attempt
            .as_mut()
            .ok_or(BootStateError::NoActiveAttempt)?;
        if active.attempt_id != expected_attempt_id {
            return Err(BootStateError::AttemptIdMismatch {
                expected: expected_attempt_id,
                active: active.attempt_id,
            });
        }
        let new_status: BootAttemptStatus = action.into();
        active.status = new_status;
        let active_snapshot = active.clone();

        let rec = self
            .entries
            .entry(active_snapshot.qualified_id.clone())
            .or_insert_with(|| BootEntryAttemptRecord {
                qualified_id: active_snapshot.qualified_id.clone(),
                tries_left: 0,
                tries_done: 1,
                status: new_status,
                release_seq: active_snapshot.release_seq,
                last_attempt_id: expected_attempt_id,
                last_blessed_attempt_id: None,
                updated_at_sec: now_sec,
            });
        rec.status = new_status;
        rec.last_attempt_id = rec.last_attempt_id.max(expected_attempt_id);
        if active_snapshot.release_seq.is_some() {
            rec.release_seq = active_snapshot.release_seq;
        }
        match action {
            BootBlessAction::Good => {
                rec.last_blessed_attempt_id = Some(expected_attempt_id);
            }
            BootBlessAction::Bad => {
                rec.tries_left = 0;
            }
            BootBlessAction::Indeterminate => {}
        }
        rec.updated_at_sec = now_sec;
        Ok((active_snapshot, rec.clone()))
    }
}

// ============================================================================
// Out-of-`/var` Monotonic Security State (Anti-Rollback + Revocations)
// ============================================================================

/// Monotonic security floor and revocation record persisted strictly outside resettable `/var`
/// so factory resets can never roll back `min_release_seq`, `min_repo_generation`, or re-enable
/// revoked keys/delegations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityStateRecord {
    pub version: u32,
    #[serde(default)]
    pub min_release_seq: u64,
    #[serde(default)]
    pub min_delegation_revocation_seq: u64,
    #[serde(default)]
    pub trust_epoch: u64,
    #[serde(default)]
    pub revoked_keys: BTreeSet<String>,
    #[serde(default)]
    pub revoked_delegations: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_trust_sha384: Option<String>,
    #[serde(default)]
    pub updated_at_sec: u64,
    /// Monotonic per-repository `repo_generation` anti-rollback floors persisted outside `/var`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_repo_generation: BTreeMap<String, u64>,
}

impl Default for SecurityStateRecord {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityStateRecord {
    pub fn new() -> Self {
        Self {
            version: SECURITY_STATE_VERSION,
            min_release_seq: 0,
            min_delegation_revocation_seq: 0,
            trust_epoch: 0,
            revoked_keys: BTreeSet::new(),
            revoked_delegations: BTreeSet::new(),
            committed_trust_sha384: None,
            updated_at_sec: 0,
            min_repo_generation: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != SECURITY_STATE_VERSION {
            return Err(format!(
                "unsupported security state version {} (expected {SECURITY_STATE_VERSION})",
                self.version
            ));
        }
        if self.revoked_keys.len() > MAX_REVOKED_IDS {
            return Err(format!(
                "security state revoked_keys exceeds max {MAX_REVOKED_IDS}"
            ));
        }
        for kid in &self.revoked_keys {
            if !is_lower_hex_sha384(kid) {
                return Err(format!(
                    "security state revoked key '{kid}' must be a 96-hex SHA-384 digest"
                ));
            }
        }
        if self.revoked_delegations.len() > MAX_REVOKED_IDS {
            return Err(format!(
                "security state revoked_delegations exceeds max {MAX_REVOKED_IDS}"
            ));
        }
        for del_id in &self.revoked_delegations {
            if !valid_bls_source_segment(del_id) {
                return Err(format!(
                    "security state revoked delegation id '{del_id}' is invalid"
                ));
            }
        }
        if let Some(ref sha) = self.committed_trust_sha384
            && !is_lower_hex_sha384(sha)
        {
            return Err(
                "security state committed_trust_sha384 must be a 96-hex SHA-384 digest".into(),
            );
        }
        if self.min_repo_generation.len() > MAX_REPO_GENERATIONS {
            return Err(format!(
                "security state min_repo_generation exceeds max {MAX_REPO_GENERATIONS}"
            ));
        }
        for (repo_id, &repo_gen) in &self.min_repo_generation {
            if !valid_repo_id(repo_id) {
                return Err(format!(
                    "security state min_repo_generation repo_id '{repo_id}' is invalid"
                ));
            }
            if repo_gen == 0 {
                return Err(format!(
                    "security state min_repo_generation for '{repo_id}' must be >= 1"
                ));
            }
        }
        Ok(())
    }

    /// Monotonically merge `other` into `self`:
    /// - `min_release_seq`, `min_delegation_revocation_seq`, `trust_epoch`, and each per-repo
    ///   `min_repo_generation` entry take the maximum,
    /// - `revoked_keys` and `revoked_delegations` take the set union,
    /// - `committed_trust_sha384` advances when `other` has a strictly newer `trust_epoch` (or
    ///   equal epoch when `self` lacks one or `other.updated_at_sec >= self.updated_at_sec`),
    /// - `updated_at_sec` takes the maximum.
    pub fn merge_monotonic(&mut self, other: &Self) {
        let prev_epoch = self.trust_epoch;
        let prev_updated = self.updated_at_sec;
        self.min_release_seq = self.min_release_seq.max(other.min_release_seq);
        self.min_delegation_revocation_seq = self
            .min_delegation_revocation_seq
            .max(other.min_delegation_revocation_seq);
        self.trust_epoch = self.trust_epoch.max(other.trust_epoch);
        self.revoked_keys.extend(other.revoked_keys.iter().cloned());
        self.revoked_delegations
            .extend(other.revoked_delegations.iter().cloned());
        if other.committed_trust_sha384.is_some()
            && (other.trust_epoch > prev_epoch
                || (other.trust_epoch == prev_epoch
                    && (self.committed_trust_sha384.is_none()
                        || other.updated_at_sec >= prev_updated)))
        {
            self.committed_trust_sha384 = other.committed_trust_sha384.clone();
        }
        self.updated_at_sec = self.updated_at_sec.max(other.updated_at_sec);
        for (repo_id, &repo_gen) in &other.min_repo_generation {
            if repo_gen > 0 && valid_repo_id(repo_id) {
                let entry = self.min_repo_generation.entry(repo_id.clone()).or_insert(0);
                *entry = (*entry).max(repo_gen);
            }
        }
    }

    pub fn is_key_revoked(&self, kid_hex: &str) -> bool {
        self.revoked_keys.contains(kid_hex)
    }

    pub fn is_delegation_revoked(&self, delegation_id: &str) -> bool {
        self.revoked_delegations.contains(delegation_id)
    }

    pub const fn allows_release_seq(&self, release_seq: Option<u64>) -> bool {
        if self.min_release_seq == 0 {
            true
        } else {
            matches!(release_seq, Some(seq) if seq >= self.min_release_seq)
        }
    }

    /// Return the persisted monotonic `min_repo_generation` floor for `repo_id` (`0` if unseen).
    pub fn min_repo_generation_for(&self, repo_id: &str) -> u64 {
        self.min_repo_generation.get(repo_id).copied().unwrap_or(0)
    }

    /// Return `true` iff `repo_generation` is >= 1 and does not regress behind the persisted floor.
    pub fn allows_repo_generation(&self, repo_id: &str, repo_generation: u64) -> bool {
        repo_generation >= 1 && repo_generation >= self.min_repo_generation_for(repo_id)
    }

    /// Monotonically advance `min_repo_generation` for `repo_id`, rejecting rollbacks or invalid IDs.
    pub fn advance_repo_generation(
        &mut self,
        repo_id: &str,
        repo_generation: u64,
        now_sec: u64,
    ) -> Result<(), String> {
        if !valid_repo_id(repo_id) {
            return Err(format!("invalid repo_id '{repo_id}'"));
        }
        if repo_generation == 0 {
            return Err("repo_generation must be >= 1".into());
        }
        let current = self.min_repo_generation_for(repo_id);
        if repo_generation < current {
            return Err(format!(
                "repository '{repo_id}' rollback rejected: generation {repo_generation} < persisted floor {current}"
            ));
        }
        if !self.min_repo_generation.contains_key(repo_id)
            && self.min_repo_generation.len() >= MAX_REPO_GENERATIONS
        {
            return Err(format!(
                "security state min_repo_generation limit ({MAX_REPO_GENERATIONS}) reached"
            ));
        }
        self.min_repo_generation
            .insert(repo_id.to_string(), repo_generation);
        self.updated_at_sec = self.updated_at_sec.max(now_sec);
        Ok(())
    }
}

// ============================================================================
// `/dev/boot-ctl` Strict JSON Ioctl DTOs
// ============================================================================

/// Response payload for [`BOOT_IOC_STATUS`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootStatusResp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_attempt: Option<ActiveBootAttempt>,
    #[serde(default)]
    pub entries: BTreeMap<String, BootEntryAttemptRecord>,
    #[serde(default)]
    pub soft_reboot_count: u64,
    #[serde(default)]
    pub factory_reset_pending: bool,
}

/// Request payload for [`BOOT_IOC_BLESS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootBlessReq {
    pub action: BootBlessAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_attempt_id: Option<u64>,
}

impl BootBlessReq {
    pub fn validate(&self) -> Result<(), String> {
        if self.expected_attempt_id == Some(0) {
            return Err("expected_attempt_id must be >= 1 when specified".into());
        }
        Ok(())
    }
}

/// Response payload for [`BOOT_IOC_BLESS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootBlessResp {
    pub attempt: ActiveBootAttempt,
    pub entry: BootEntryAttemptRecord,
}

/// Request payload for [`BOOT_IOC_REGISTER_TRIES`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootRegisterTriesReq {
    pub qualified_id: String,
    pub tries_left: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
}

impl BootRegisterTriesReq {
    pub fn validate(&self) -> Result<(), String> {
        parse_qualified_bls_id(&self.qualified_id)?;
        if self.tries_left == 0 || self.tries_left > MAX_BOOT_TRIES {
            return Err(format!(
                "tries_left must be in 1..={MAX_BOOT_TRIES} (got {})",
                self.tries_left
            ));
        }
        Ok(())
    }
}

/// Request payload for [`BOOT_IOC_SYNC_SECURITY_STATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSyncSecurityStateReq {
    pub trust_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_json: Option<String>,
}

impl BootSyncSecurityStateReq {
    pub fn validate(&self) -> Result<(), String> {
        if self.trust_json.trim().is_empty() {
            return Err("trust_json must not be empty".into());
        }
        if self.trust_json.len() > MAX_BOOT_CTL_IOCTL_BYTES {
            return Err("trust_json exceeds maximum ioctl size".into());
        }
        if let Some(ref rot) = self.rotation_json {
            if rot.trim().is_empty() {
                return Err("rotation_json must not be empty when provided".into());
            }
            if rot.len() > MAX_BOOT_CTL_IOCTL_BYTES {
                return Err("rotation_json exceeds maximum ioctl size".into());
            }
        }
        Ok(())
    }
}

/// Cryptographic factory reset scope for [`BOOT_IOC_FACTORY_RESET`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootFactoryResetScope {
    LocalVarOnly,
    LocalAndCloudVar,
}

impl BootFactoryResetScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalVarOnly => "local_var_only",
            Self::LocalAndCloudVar => "local_and_cloud_var",
        }
    }
}

impl fmt::Display for BootFactoryResetScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target Cloud `/var` volume identifier for [`BootFactoryResetScope::LocalAndCloudVar`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudVarTarget {
    pub tenant: String,
    pub volume_id: String,
}

impl CloudVarTarget {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_bls_source_segment(&self.tenant) {
            return Err(format!("invalid cloud_var tenant '{}'", self.tenant));
        }
        if !valid_bls_source_segment(&self.volume_id) {
            return Err(format!("invalid cloud_var volume_id '{}'", self.volume_id));
        }
        Ok(())
    }
}

/// Request payload for [`BOOT_IOC_FACTORY_RESET`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootFactoryResetReq {
    pub confirm: String,
    pub scope: BootFactoryResetScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_var: Option<CloudVarTarget>,
    #[serde(default)]
    pub reboot: bool,
}

impl BootFactoryResetReq {
    pub fn validate(&self) -> Result<(), String> {
        if self.confirm != FACTORY_RESET_CONFIRM {
            return Err(format!(
                "factory reset confirmation must equal '{FACTORY_RESET_CONFIRM}'"
            ));
        }
        match self.scope {
            BootFactoryResetScope::LocalVarOnly => {
                if self.cloud_var.is_some() {
                    return Err(
                        "cloud_var target must not be provided when scope is local_var_only".into(),
                    );
                }
            }
            BootFactoryResetScope::LocalAndCloudVar => {
                let target = self.cloud_var.as_ref().ok_or_else(|| {
                    "cloud_var target is required when scope is local_and_cloud_var".to_string()
                })?;
                target.validate()?;
            }
        }
        Ok(())
    }
}

/// Response payload for [`BOOT_IOC_FACTORY_RESET`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootFactoryResetResp {
    pub scope: BootFactoryResetScope,
    pub local_var_shredded: bool,
    pub cloud_var_purged: bool,
    #[serde(default)]
    pub purged_cloud_wraps: u64,
    #[serde(default)]
    pub purged_cloud_snapshots: u64,
    pub security_state_preserved: bool,
    pub preserved_min_release_seq: u64,
    pub preserved_next_attempt_id: u64,
    #[serde(default)]
    pub reboot_armed: bool,
}

/// Request payload for [`BOOT_IOC_SOFT_REBOOT_CHECK`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSoftRebootCheckReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_qualified_id: Option<String>,
    #[serde(default)]
    pub check_existing_nextroot: bool,
}

impl BootSoftRebootCheckReq {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref qid) = self.target_qualified_id {
            parse_qualified_bls_id(qid)?;
        }
        Ok(())
    }
}

/// Response payload for [`BOOT_IOC_SOFT_REBOOT_CHECK`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSoftRebootCheckResp {
    pub eligible: bool,
    pub kernel_match: bool,
    pub initrd_match: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_qualified_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Request payload for [`BOOT_IOC_SOFT_REBOOT_PREPARE`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSoftRebootPrepareReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_qualified_id: Option<String>,
    #[serde(default)]
    pub use_existing_nextroot: bool,
}

impl BootSoftRebootPrepareReq {
    pub fn validate(&self) -> Result<(), String> {
        if self.target_qualified_id.is_none() && !self.use_existing_nextroot {
            return Err(
                "soft-reboot prepare requires target_qualified_id or use_existing_nextroot=true"
                    .into(),
            );
        }
        if let Some(ref qid) = self.target_qualified_id {
            parse_qualified_bls_id(qid)?;
        }
        Ok(())
    }
}

/// Response payload for [`BOOT_IOC_SOFT_REBOOT_PREPARE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSoftRebootPrepareResp {
    pub prepared: bool,
    pub nextroot_path: String,
    pub target_qualified_id: String,
    pub attempt_id: u64,
    pub init_path: String,
}

/// Response payload for [`BOOT_IOC_SOFT_REBOOT_EXEC`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSoftRebootExecResp {
    pub reexec_path: String,
    pub soft_reboot_count: u64,
    pub attempt_id: u64,
}

/// Request payload for [`BOOT_IOC_ADVANCE_REPO_GENERATION`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootAdvanceRepoGenReq {
    pub repo_id: String,
    pub repo_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_sha384: Option<String>,
}

impl BootAdvanceRepoGenReq {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_repo_id(&self.repo_id) {
            return Err(format!("invalid repo_id '{}'", self.repo_id));
        }
        if self.repo_generation == 0 {
            return Err("repo_generation must be >= 1".into());
        }
        if let Some(ref sha) = self.index_sha384
            && !is_lower_hex_sha384(sha)
        {
            return Err("index_sha384 must be a 96-hex SHA-384 digest".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(tag: &str) -> String {
        os_sha256::sha384_hex(tag.as_bytes())
    }

    fn local_candidate(id: &str, release_seq: Option<u64>, valid: bool) -> BootCandidate {
        BootCandidate {
            qualified_id: format!("local:{id}"),
            source: BlsEntrySource::Local,
            release_seq,
            uki_sha384: sha(&format!("uki-{id}")),
            initrd_sha384: Some(sha(&format!("initrd-{id}"))),
            signature_valid: valid,
        }
    }

    fn cloud_candidate(
        tenant: &str,
        vol: &str,
        id: &str,
        release_seq: Option<u64>,
    ) -> BootCandidate {
        BootCandidate {
            qualified_id: format!("cloud:{tenant}/{vol}/{id}"),
            source: BlsEntrySource::Cloud {
                tenant: tenant.into(),
                volume_id: vol.into(),
            },
            release_seq,
            uki_sha384: sha(&format!("uki-cloud-{tenant}-{vol}-{id}")),
            initrd_sha384: Some(sha(&format!("initrd-cloud-{tenant}-{vol}-{id}"))),
            signature_valid: true,
        }
    }

    #[test]
    fn ioctl_numbers_and_mutability_match_contract() {
        assert_eq!(BOOT_CTL_DEVICE, "/dev/boot-ctl");
        assert_eq!(MAX_BOOT_CTL_IOCTL_BYTES, 256 * 1024);
        assert_eq!(BOOT_IOC_STATUS, 0x5457_0601);
        assert_eq!(BOOT_IOC_BLESS, 0x5457_0602);
        assert_eq!(BOOT_IOC_REGISTER_TRIES, 0x5457_0603);
        assert_eq!(BOOT_IOC_GET_SECURITY_STATE, 0x5457_0604);
        assert_eq!(BOOT_IOC_SYNC_SECURITY_STATE, 0x5457_0605);
        assert_eq!(BOOT_IOC_FACTORY_RESET, 0x5457_0606);
        assert_eq!(BOOT_IOC_SOFT_REBOOT_CHECK, 0x5457_0607);
        assert_eq!(BOOT_IOC_SOFT_REBOOT_PREPARE, 0x5457_0608);
        assert_eq!(BOOT_IOC_SOFT_REBOOT_EXEC, 0x5457_0609);
        assert_eq!(BOOT_IOC_ADVANCE_REPO_GENERATION, 0x5457_060a);

        for ro in [
            BOOT_IOC_STATUS,
            BOOT_IOC_GET_SECURITY_STATE,
            BOOT_IOC_SOFT_REBOOT_CHECK,
        ] {
            assert!(is_boot_ctl_ioctl(ro));
            assert_eq!(boot_ctl_ioctl_mutates(ro), Some(false));
        }
        for rw in [
            BOOT_IOC_BLESS,
            BOOT_IOC_REGISTER_TRIES,
            BOOT_IOC_SYNC_SECURITY_STATE,
            BOOT_IOC_FACTORY_RESET,
            BOOT_IOC_SOFT_REBOOT_PREPARE,
            BOOT_IOC_SOFT_REBOOT_EXEC,
            BOOT_IOC_ADVANCE_REPO_GENERATION,
        ] {
            assert!(is_boot_ctl_ioctl(rw));
            assert_eq!(boot_ctl_ioctl_mutates(rw), Some(true));
        }
        assert!(!is_boot_ctl_ioctl(0x5457_0600));
        assert!(!is_boot_ctl_ioctl(0x5457_060b));
        assert_eq!(boot_ctl_ioctl_mutates(0x5457_060b), None);
    }

    #[test]
    fn three_unblessed_crashes_auto_fallback_to_highest_blessed_above_floor() {
        let mut store = BootStateStore::new();
        let v3 = local_candidate("os-v3.conf", Some(3), true);
        let v2_good = local_candidate("os-v2.conf", Some(2), true);
        let v1_old = local_candidate("os-v1.conf", Some(1), true);
        let cloud_good = cloud_candidate("acme", "esp-1", "os-v9.conf", Some(9));

        // Seed v2 as blessed Good (attempt 1) and v1 as blessed Good (attempt 2), plus cloud Good.
        let s1 = store
            .begin_attempt_or_fallback(
                &v2_good.qualified_id,
                std::slice::from_ref(&v2_good),
                0,
                100,
            )
            .unwrap();
        assert_eq!(s1.attempt.attempt_id, 1);
        store.bless_attempt(BootBlessAction::Good, 1, 101).unwrap();

        let s2 = store
            .begin_attempt_or_fallback(&v1_old.qualified_id, std::slice::from_ref(&v1_old), 0, 102)
            .unwrap();
        assert_eq!(s2.attempt.attempt_id, 2);
        store.bless_attempt(BootBlessAction::Good, 2, 103).unwrap();

        let s3 = store
            .begin_attempt_or_fallback(
                &cloud_good.qualified_id,
                std::slice::from_ref(&cloud_good),
                0,
                104,
            )
            .unwrap();
        assert_eq!(s3.attempt.attempt_id, 3);
        store.bless_attempt(BootBlessAction::Good, 3, 105).unwrap();

        // Register v3 with default 3 tries.
        let rec = store
            .register_tries(&v3.qualified_id, DEFAULT_BOOT_TRIES, Some(3), 110)
            .unwrap();
        assert_eq!(rec.tries_left, 3);
        assert_eq!(rec.status, BootAttemptStatus::Unblessed);

        let candidates = vec![v3.clone(), cloud_good.clone(), v2_good.clone(), v1_old.clone()];

        // 3 consecutive unblessed crashes decrement tries 3 -> 2 -> 1 -> 0.
        for (crash_idx, expected_left) in [(1u32, 2u32), (2, 1), (3, 0)] {
            let sel = store
                .begin_attempt_or_fallback(
                    &v3.qualified_id,
                    &candidates,
                    2,
                    200 + u64::from(crash_idx),
                )
                .unwrap();
            assert!(!sel.fallback_used);
            assert_eq!(sel.attempt.qualified_id, v3.qualified_id);
            assert_eq!(sel.attempt.status, BootAttemptStatus::Unblessed);
            assert_eq!(store.entries[&v3.qualified_id].tries_left, expected_left);
            assert_eq!(store.entries[&v3.qualified_id].tries_done, crash_idx);
        }

        // 4th boot sees tries_left == 0 && status != Good -> marks v3 Bad and auto-falls back
        // strictly within BlsEntrySource::Local (skipping higher-release cloud_good!) to v2_good
        // (>= min_release_seq 2).
        let fb = store
            .begin_attempt_or_fallback(&v3.qualified_id, &candidates, 2, 210)
            .unwrap();
        assert!(fb.fallback_used);
        assert_eq!(fb.attempt.qualified_id, v2_good.qualified_id);
        assert_eq!(fb.attempt.source, BlsEntrySource::Local);
        assert!(fb.attempt.fallback_used);
        assert_eq!(
            fb.fallback_from_qualified_id.as_deref(),
            Some(v3.qualified_id.as_str())
        );
        assert_eq!(store.entries[&v3.qualified_id].status, BootAttemptStatus::Bad);
        assert_eq!(store.entries[&v3.qualified_id].tries_left, 0);

        // Wrong attempt_id rejected with AttemptIdMismatch (ESTALE); exact attempt_id succeeds.
        let err = store
            .bless_attempt(BootBlessAction::Good, fb.attempt.attempt_id - 1, 211)
            .unwrap_err();
        assert_eq!(
            err,
            BootStateError::AttemptIdMismatch {
                expected: fb.attempt.attempt_id - 1,
                active: fb.attempt.attempt_id,
            }
        );
        assert_eq!(err.to_errno(), Errno::ESTALE);

        let (blessed, entry) = store
            .bless_attempt(BootBlessAction::Good, fb.attempt.attempt_id, 212)
            .unwrap();
        assert_eq!(blessed.status, BootAttemptStatus::Good);
        assert_eq!(entry.status, BootAttemptStatus::Good);
        assert_eq!(entry.last_blessed_attempt_id, Some(fb.attempt.attempt_id));
        store.validate().unwrap();
    }

    #[test]
    fn auto_fallback_enforces_source_scope_signature_and_min_release_seq_floor() {
        let mut store = BootStateStore::new();
        let v3 = local_candidate("os-v3.conf", Some(3), true);
        let v1_below_floor = local_candidate("os-v1.conf", Some(1), true);
        let v2_revoked = local_candidate("os-v2.conf", Some(2), false);
        let cloud_v4 = cloud_candidate("acme", "esp-1", "os-v4.conf", Some(4));

        // Exhaust v3.
        store.register_tries(&v3.qualified_id, 1, Some(3), 10).unwrap();
        store
            .begin_attempt_or_fallback(&v3.qualified_id, std::slice::from_ref(&v3), 2, 11)
            .unwrap();

        // Only candidates left are below min_release_seq (v1), revoked (v2), or wrong source (cloud).
        // Must fail closed with BootFallbackExhausted.
        let candidates = vec![v3.clone(), cloud_v4, v2_revoked, v1_below_floor];
        let err = store
            .begin_attempt_or_fallback(&v3.qualified_id, &candidates, 2, 12)
            .unwrap_err();
        assert!(matches!(err, BootStateError::BootFallbackExhausted { .. }));
        assert_eq!(store.active_attempt, None);
        assert_eq!(store.entries[&v3.qualified_id].status, BootAttemptStatus::Bad);
    }

    #[test]
    fn bless_bad_zeroes_tries_and_triggers_immediate_fallback_next_boot() {
        let mut store = BootStateStore::new();
        let v2 = local_candidate("os-v2.conf", Some(2), true);
        let v1 = local_candidate("os-v1.conf", Some(1), true);
        let candidates = vec![v2.clone(), v1.clone()];

        let s1 = store
            .begin_attempt_or_fallback(&v1.qualified_id, &candidates, 1, 10)
            .unwrap();
        store
            .bless_attempt(BootBlessAction::Good, s1.attempt.attempt_id, 11)
            .unwrap();

        store.register_tries(&v2.qualified_id, 3, Some(2), 20).unwrap();
        let s2 = store
            .begin_attempt_or_fallback(&v2.qualified_id, &candidates, 1, 21)
            .unwrap();
        let (_, rec) = store
            .bless_attempt(BootBlessAction::Bad, s2.attempt.attempt_id, 22)
            .unwrap();
        assert_eq!(rec.status, BootAttemptStatus::Bad);
        assert_eq!(rec.tries_left, 0);

        let fb = store
            .begin_attempt_or_fallback(&v2.qualified_id, &candidates, 1, 23)
            .unwrap();
        assert!(fb.fallback_used);
        assert_eq!(fb.attempt.qualified_id, v1.qualified_id);
    }

    #[test]
    fn security_state_merge_is_strictly_monotonic_and_validated() {
        let k1 = sha("key-1");
        let k2 = sha("key-2");
        let t1 = sha("trust-1");
        let t2 = sha("trust-2");

        let mut host = SecurityStateRecord {
            version: SECURITY_STATE_VERSION,
            min_release_seq: 5,
            min_delegation_revocation_seq: 3,
            trust_epoch: 2,
            revoked_keys: BTreeSet::from([k1.clone()]),
            revoked_delegations: BTreeSet::from(["del-1".to_string()]),
            committed_trust_sha384: Some(t1.clone()),
            updated_at_sec: 1000,
            min_repo_generation: BTreeMap::from([("core".to_string(), 4)]),
        };
        host.validate().unwrap();

        // Older / lower record cannot roll back floors, epoch, trust sha, or drop revocations.
        let older = SecurityStateRecord {
            version: SECURITY_STATE_VERSION,
            min_release_seq: 2,
            min_delegation_revocation_seq: 1,
            trust_epoch: 1,
            revoked_keys: BTreeSet::from([k2.clone()]),
            revoked_delegations: BTreeSet::from(["del-2".to_string()]),
            committed_trust_sha384: Some(t2.clone()),
            updated_at_sec: 900,
            min_repo_generation: BTreeMap::from([("core".to_string(), 2), ("extra".to_string(), 3)]),
        };
        host.merge_monotonic(&older);
        assert_eq!(host.min_release_seq, 5);
        assert_eq!(host.min_delegation_revocation_seq, 3);
        assert_eq!(host.trust_epoch, 2);
        assert_eq!(host.committed_trust_sha384.as_deref(), Some(t1.as_str()));
        assert_eq!(host.min_repo_generation_for("core"), 4);
        assert_eq!(host.min_repo_generation_for("extra"), 3);
        assert!(!host.allows_repo_generation("core", 3));
        assert!(host.allows_repo_generation("core", 4));
        assert!(host.advance_repo_generation("core", 3, 1001).is_err());
        assert!(host.advance_repo_generation("core", 5, 1001).is_ok());
        assert_eq!(host.min_repo_generation_for("core"), 5);
        assert!(host.is_key_revoked(&k1));
        assert!(host.is_key_revoked(&k2));
        assert!(host.is_delegation_revoked("del-1"));
        assert!(host.is_delegation_revoked("del-2"));
        assert!(!host.allows_release_seq(None));
        assert!(!host.allows_release_seq(Some(4)));
        assert!(host.allows_release_seq(Some(5)));

        // Newer epoch advances floors and committed_trust_sha384 while keeping all revocations.
        let newer = SecurityStateRecord {
            version: SECURITY_STATE_VERSION,
            min_release_seq: 8,
            min_delegation_revocation_seq: 4,
            trust_epoch: 3,
            revoked_keys: BTreeSet::new(),
            revoked_delegations: BTreeSet::new(),
            committed_trust_sha384: Some(t2.clone()),
            updated_at_sec: 2000,
            min_repo_generation: BTreeMap::from([("core".to_string(), 7)]),
        };
        host.merge_monotonic(&newer);
        assert_eq!(host.min_release_seq, 8);
        assert_eq!(host.min_delegation_revocation_seq, 4);
        assert_eq!(host.trust_epoch, 3);
        assert_eq!(host.committed_trust_sha384.as_deref(), Some(t2.as_str()));
        assert_eq!(host.min_repo_generation_for("core"), 7);
        assert_eq!(host.min_repo_generation_for("extra"), 3);
        assert!(host.is_key_revoked(&k1));
        assert!(host.is_key_revoked(&k2));
        assert_eq!(host.updated_at_sec, 2000);
        host.validate().unwrap();

        // Invalid key digest or delegation id rejected.
        let mut bad = host.clone();
        bad.revoked_keys.insert("not-a-sha384".into());
        assert!(bad.validate().is_err());
        let mut bad_del = host;
        bad_del.revoked_delegations.insert("../escape".into());
        assert!(bad_del.validate().is_err());
    }

    #[test]
    fn ioctl_dtos_validate_and_deny_unknown_fields() {
        // BootBlessReq rejects unblessed and unknown fields.
        assert!(
            serde_json::from_str::<BootBlessReq>(r#"{"action":"unblessed"}"#).is_err()
        );
        assert!(
            serde_json::from_str::<BootBlessReq>(r#"{"action":"good","extra":1}"#).is_err()
        );
        let bless: BootBlessReq =
            serde_json::from_str(r#"{"action":"good","expected_attempt_id":7}"#).unwrap();
        bless.validate().unwrap();
        let bad_bless = BootBlessReq {
            action: BootBlessAction::Good,
            expected_attempt_id: Some(0),
        };
        assert!(bad_bless.validate().is_err());

        // BootRegisterTriesReq.
        let reg: BootRegisterTriesReq = serde_json::from_str(
            r#"{"qualified_id":"local:os-v2.conf","tries_left":3,"release_seq":4}"#,
        )
        .unwrap();
        reg.validate().unwrap();
        assert!(
            serde_json::from_str::<BootRegisterTriesReq>(
                r#"{"qualified_id":"local:os-v2.conf","tries_left":3,"bogus":true}"#
            )
            .is_err()
        );
        assert!(
            BootRegisterTriesReq {
                qualified_id: "bare.conf".into(),
                tries_left: 3,
                release_seq: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            BootRegisterTriesReq {
                qualified_id: "local:os-v2.conf".into(),
                tries_left: 0,
                release_seq: None,
            }
            .validate()
            .is_err()
        );

        // BootFactoryResetReq requires exact "FACTORY-RESET" and scope/cloud_var consistency.
        let local_reset: BootFactoryResetReq = serde_json::from_str(
            r#"{"confirm":"FACTORY-RESET","scope":"local_var_only","reboot":true}"#,
        )
        .unwrap();
        local_reset.validate().unwrap();

        let wrong_confirm = BootFactoryResetReq {
            confirm: "factory-reset".into(),
            scope: BootFactoryResetScope::LocalVarOnly,
            cloud_var: None,
            reboot: false,
        };
        assert!(wrong_confirm.validate().is_err());

        let cloud_missing_target = BootFactoryResetReq {
            confirm: FACTORY_RESET_CONFIRM.into(),
            scope: BootFactoryResetScope::LocalAndCloudVar,
            cloud_var: None,
            reboot: false,
        };
        assert!(cloud_missing_target.validate().is_err());

        let cloud_reset = BootFactoryResetReq {
            confirm: FACTORY_RESET_CONFIRM.into(),
            scope: BootFactoryResetScope::LocalAndCloudVar,
            cloud_var: Some(CloudVarTarget {
                tenant: "acme".into(),
                volume_id: "var-vol-1".into(),
            }),
            reboot: true,
        };
        cloud_reset.validate().unwrap();
        assert!(
            serde_json::from_str::<BootFactoryResetReq>(
                r#"{"confirm":"FACTORY-RESET","scope":"local_var_only","extra":1}"#
            )
            .is_err()
        );

        // Soft reboot request/response roundtrips and deny_unknown_fields.
        let prep_empty = BootSoftRebootPrepareReq::default();
        assert!(prep_empty.validate().is_err());
        let prep_ok = BootSoftRebootPrepareReq {
            target_qualified_id: Some("local:os-v2.conf".into()),
            use_existing_nextroot: false,
        };
        prep_ok.validate().unwrap();
        assert!(
            serde_json::from_str::<BootSoftRebootCheckReq>(r#"{"unknown":true}"#).is_err()
        );
        assert!(
            serde_json::from_str::<BootSoftRebootPrepareReq>(r#"{"unknown":true}"#).is_err()
        );
        let exec_resp = BootSoftRebootExecResp {
            reexec_path: "/usr/bin/init".into(),
            soft_reboot_count: 1,
            attempt_id: 9,
        };
        let encoded = serde_json::to_string(&exec_resp).unwrap();
        assert_eq!(
            serde_json::from_str::<BootSoftRebootExecResp>(&encoded).unwrap(),
            exec_resp
        );
    }

    #[test]
    fn multikernel_unblessed_verification_failure_decrements_tries_and_falls_back_same_source() {
        let mut store = BootStateStore::new();
        let min_seq = 5u64;
        let sha_a = "aa".repeat(48);
        let sha_b = "bb".repeat(48);
        let sha_c = "cc".repeat(48);
        let sha_cloud = "dd".repeat(48);

        let cand = |qid: &str, src: BlsEntrySource, seq: u64, sha: &str, ok: bool| BootCandidate {
            qualified_id: qid.into(),
            source: src,
            release_seq: Some(seq),
            uki_sha384: sha.into(),
            initrd_sha384: None,
            signature_valid: ok,
        };
        let cloud_src = BlsEntrySource::Cloud {
            tenant: "acme".into(),
            volume_id: "esp".into(),
        };

        // Bless Slot A (`local:os-slot-a.conf`, release_seq=5).
        let cands_a = vec![cand("local:os-slot-a.conf", BlsEntrySource::Local, 5, &sha_a, true)];
        let a_sel = store
            .begin_attempt_or_fallback("local:os-slot-a.conf", &cands_a, min_seq, 1_700_000_000)
            .unwrap();
        store
            .bless_attempt(BootBlessAction::Good, a_sel.attempt.attempt_id, 1_700_000_005)
            .unwrap();

        // Also bless a Cloud entry with higher seq to prove cross-source fallback NEVER happens.
        let cands_cloud = vec![cand(
            "cloud:acme/esp/os-cloud.conf",
            cloud_src.clone(),
            99,
            &sha_cloud,
            true,
        )];
        let c_sel = store
            .begin_attempt_or_fallback(
                "cloud:acme/esp/os-cloud.conf",
                &cands_cloud,
                min_seq,
                1_700_000_006,
            )
            .unwrap();
        store
            .bless_attempt(BootBlessAction::Good, c_sel.attempt.attempt_id, 1_700_000_007)
            .unwrap();

        // Register unblessed Slot B with 2 tries.
        store
            .register_tries("local:os-slot-b.conf", 2, Some(6), 1_700_000_010)
            .unwrap();

        let cands_b_bad = vec![
            cand("local:os-slot-b.conf", BlsEntrySource::Local, 6, &sha_b, false),
            cand("cloud:acme/esp/os-cloud.conf", cloud_src.clone(), 99, &sha_cloud, true),
            cand("local:os-slot-a.conf", BlsEntrySource::Local, 5, &sha_a, true),
        ];

        // Verification failure #1 on Slot B: decrements tries_left 2 -> 1 and falls back to Slot A.
        let fb1 = store
            .begin_attempt_or_fallback(
                "local:os-slot-b.conf",
                &cands_b_bad,
                min_seq,
                1_700_000_020,
            )
            .unwrap();
        assert_eq!(fb1.attempt.qualified_id, "local:os-slot-a.conf");
        assert!(fb1.fallback_used);
        assert_eq!(
            fb1.fallback_from_qualified_id.as_deref(),
            Some("local:os-slot-b.conf")
        );
        assert_eq!(store.entries["local:os-slot-b.conf"].tries_left, 1);
        assert_eq!(store.entries["local:os-slot-b.conf"].tries_done, 1);
        assert_eq!(
            store.entries["local:os-slot-b.conf"].status,
            BootAttemptStatus::Unblessed
        );

        // Verification failure #2 on Slot B: decrements tries_left 1 -> 0, marks Bad, falls back to Slot A.
        let fb2 = store
            .begin_attempt_or_fallback(
                "local:os-slot-b.conf",
                &cands_b_bad,
                min_seq,
                1_700_000_030,
            )
            .unwrap();
        assert_eq!(fb2.attempt.qualified_id, "local:os-slot-a.conf");
        assert!(fb2.fallback_used);
        assert_eq!(store.entries["local:os-slot-b.conf"].tries_left, 0);
        assert_eq!(store.entries["local:os-slot-b.conf"].status, BootAttemptStatus::Bad);

        // Stage 1 / instantiation boot failure fallback helper (`fallback_after_boot_failure`):
        store
            .register_tries("local:os-slot-c.conf", 1, Some(7), 1_700_000_040)
            .unwrap();
        let cands_c = vec![
            cand("local:os-slot-c.conf", BlsEntrySource::Local, 7, &sha_c, true),
            cand("cloud:acme/esp/os-cloud.conf", cloud_src, 99, &sha_cloud, true),
            cand("local:os-slot-a.conf", BlsEntrySource::Local, 5, &sha_a, true),
        ];
        let c_try = store
            .begin_attempt_or_fallback("local:os-slot-c.conf", &cands_c, min_seq, 1_700_000_050)
            .unwrap();
        assert_eq!(c_try.attempt.qualified_id, "local:os-slot-c.conf");
        assert_eq!(store.entries["local:os-slot-c.conf"].tries_left, 0);

        let fb3 = store
            .fallback_after_boot_failure(
                "local:os-slot-c.conf",
                true,
                &cands_c,
                min_seq,
                "stage1 boot failed",
                1_700_000_055,
            )
            .unwrap();
        assert_eq!(fb3.attempt.qualified_id, "local:os-slot-a.conf");
        assert!(fb3.fallback_used);
        assert_eq!(
            fb3.fallback_from_qualified_id.as_deref(),
            Some("local:os-slot-c.conf")
        );
        assert_eq!(store.entries["local:os-slot-c.conf"].status, BootAttemptStatus::Bad);
    }
}
