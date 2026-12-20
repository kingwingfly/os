//! `/dev/boot-ctl` (`0x5457_0601..0609`), atomic per-install boot-attempt counting
//! (`systemd-bless-boot`) with auto-rollback, out-of-`/var` monotonic anti-rollback security floor
//! (`SecurityStateRecord`), cryptographic factory reset (local + cloud `/var`), and true Stage 2
//! PID 1 `systemd-soft-reboot` cutover (Phase 5 #136).
//!
//! **CRITICAL ISOLATION INVARIANT:** This module NEVER imports `ml-kem`, `pqc-auth`, or
//! `os-image/signing`. All trust/rotation verification uses `os-image`'s verification-only
//! `Trust` API (`default-features = false`).

use crate::cowfs_bridge::{JsCowfsStore, now_timespec};
use crate::linux_boot::{
    BootPolicyCell, KernelVerificationPolicy, build_locked_boot_policy_with_pins,
    rewrite_locked_boot_policy_file_for_soft_reboot, verify_esp_boot_kernel_fs,
    verify_esp_boot_kernel_fs_with_primary,
};
#[cfg(test)]
use crate::linux_boot::build_locked_boot_policy;
use crate::{INIT, Kernel, fail, fill_csprng_bytes, log_kernel_warn, now_secs};
use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BlsEntry, EMPTY_SHA384, ESP_VOLUME_ID,
    LockedBootPolicy, WasmKernelDescriptor, cmdline_param, parse_bls_entry_with_source,
    parse_init_from_cmdline, parse_kernel_descriptor, parse_qualified_bls_id,
    parse_root_target_from_cmdline,
};
use abi::boot_ctl::{
    ActiveBootAttempt, BOOT_ATTEMPT_RUNTIME_PATH, BOOT_IOC_ADVANCE_REPO_GENERATION, BOOT_IOC_BLESS,
    BOOT_IOC_FACTORY_RESET, BOOT_IOC_GET_SECURITY_STATE, BOOT_IOC_REGISTER_TRIES,
    BOOT_IOC_SOFT_REBOOT_CHECK, BOOT_IOC_SOFT_REBOOT_EXEC, BOOT_IOC_SOFT_REBOOT_PREPARE,
    BOOT_IOC_STATUS, BOOT_IOC_SYNC_SECURITY_STATE, BOOT_STATE_ESP_PATH, BootAdvanceRepoGenReq,
    BootAttemptSelection, BootAttemptStatus, BootBlessReq, BootBlessResp, BootCandidate,
    BootEntryAttemptRecord, BootFactoryResetReq, BootFactoryResetResp, BootFactoryResetScope,
    BootRegisterTriesReq, BootSoftRebootCheckReq, BootSoftRebootCheckResp, BootSoftRebootExecResp,
    BootSoftRebootPrepareReq, BootSoftRebootPrepareResp, BootStateStore, BootStatusResp,
    BootSyncSecurityStateReq, DEFAULT_BOOT_TRIES, MAX_BOOT_CTL_IOCTL_BYTES,
    MAX_BOOT_ENTRIES_TRACKED, SECURITY_STATE_ESP_PATH, SECURITY_STATE_RUNTIME_PATH,
    SECURITY_STATE_VERSION, SOFT_REBOOT_COUNT_PATH, SOFT_REBOOT_NEXTROOT_PATH, SecurityStateRecord,
    boot_ctl_ioctl_mutates,
};
use abi::contract::{mount_flags, umount_flags};
use abi::fs::{FileType, FsId, Handle, OpenOptions, SetAttr, WriteAt};
use abi::{Errno, Error, S_IFDIR, S_IFREG};
use cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
use cowtree::{ArenaConfig, HeadStore, PackStore};
use os_luks2::header::{LUKS2_BIN_HDR_LEN, LUKS2_MAGIC_PRIMARY, VALID_HDR_SIZES};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::Arc;
use vfs::dmcrypt::DmCryptRegistry;
use vfs::memfs::MemFs;
use vfs::overlayfs::OverlayLayer;
use vfs::{Access, Cred, Filesystem, FsType, MountBacking, MountFlags, StartAnchor, Vfs, WalkResult};
use wasm_bindgen::prelude::*;

/// Mountpoints preserved across a Stage 2 PID 1 `systemd-soft-reboot` root cutover.
pub const SOFT_REBOOT_PRESERVE_MOUNTS: &[&str] = &[
    "/proc", "/dev", "/run", "/sys", "/boot", "/var", "/home", "/tmp",
];

/// Runtime sentinel path written when `BOOT_IOC_FACTORY_RESET(..., reboot: true)` arms a reboot.
pub const REBOOT_FACTORY_RESET_PATH: &str = "/run/os/reboot-factory-reset";

/// Optional kernel descriptor path inside a pre-staged `/run/nextroot` tree.
pub const NEXTROOT_KERNEL_DESC_PATH: &str = "/usr/lib/os-kernel.json";

/// Maximum size of a LUKS2 header + keyslot wipe region (16 MiB cap for safety).
const MAX_LUKS2_SHRED_BYTES: u64 = 16 * 1024 * 1024;
/// Fallback wipe size when a LUKS2 header is damaged or unreadable (288 KiB).
const FALLBACK_LUKS2_SHRED_BYTES: u64 = 2 * 16_384 + 256 * 1024;

/// Summary of the effective out-of-`/var` security floor exposed to Stage 0 UI and `boot_status`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFloorSummary {
    pub min_release_seq: u64,
    pub min_delegation_revocation_seq: u64,
    pub trust_epoch: u64,
    pub revoked_keys_count: usize,
    pub revoked_delegations_count: usize,
}

impl SecurityFloorSummary {
    pub fn from_record(sec: &SecurityStateRecord) -> Self {
        Self {
            min_release_seq: sec.min_release_seq,
            min_delegation_revocation_seq: sec.min_delegation_revocation_seq,
            trust_epoch: sec.trust_epoch,
            revoked_keys_count: sec.revoked_keys.len(),
            revoked_delegations_count: sec.revoked_delegations.len(),
        }
    }
}

/// Auto-fallback metadata reported to Stage 0 UI and `boot_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoFallbackNotice {
    pub from_qualified_id: String,
    pub to_qualified_id: String,
    pub reason: String,
}

/// Recorded Stage 2 PID 1 soft-reboot plan staged by `BOOT_IOC_SOFT_REBOOT_PREPARE`.
#[derive(Clone)]
pub struct SoftRebootPlan {
    pub target_qualified_id: String,
    pub nextroot_path: String,
    pub init_path: String,
    pub next_policy: LockedBootPolicy,
    pub next_entry: ActiveBootEntry,
    pub next_attempt: ActiveBootAttempt,
    pub prepared_at_sec: u64,
    pub(crate) staged_cowfs: Option<Rc<CowFs<JsCowfsStore, JsCowfsStore>>>,
    pub staged_volume_uuid: Option<String>,
}

impl std::fmt::Debug for SoftRebootPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftRebootPlan")
            .field("target_qualified_id", &self.target_qualified_id)
            .field("nextroot_path", &self.nextroot_path)
            .field("init_path", &self.init_path)
            .field("next_policy", &self.next_policy)
            .field("next_entry", &self.next_entry)
            .field("next_attempt", &self.next_attempt)
            .field("prepared_at_sec", &self.prepared_at_sec)
            .field("staged_cowfs", &self.staged_cowfs.is_some())
            .field("staged_volume_uuid", &self.staged_volume_uuid)
            .finish()
    }
}

/// Optional kernel runtime context passed into `BOOT_IOC_SOFT_REBOOT_PREPARE` so staging can mount
/// `CowfsLocal` volumes and copy baked base `/etc` + clean base `/usr` for `Ephemeral` targets.
#[derive(Clone, Default)]
pub(crate) struct SoftRebootStageCtx {
    pub cowfs_ctx: Option<Rc<RefCell<crate::vfs_engine::CowfsMountContext>>>,
    pub active_root_uuid: Option<String>,
    pub ext_state: Option<Rc<RefCell<crate::ext_bridge::ExtManagerState>>>,
}

/// Per-kernel runtime state for `/dev/boot-ctl`, boot-attempt counting, out-of-`/var`
/// security state, factory reset, and Stage 2 soft-reboot.
pub struct BootCtlState {
    pub boot_state: BootStateStore,
    pub security_state: SecurityStateRecord,
    pub boot_state_dirty: bool,
    pub security_state_dirty: bool,
    pub soft_reboot_count: u64,
    pub factory_reset_pending: bool,
    pub soft_reboot_plan: Option<SoftRebootPlan>,
    pub pending_soft_reboot_event: Option<BootSoftRebootExecResp>,
    pub last_auto_fallback: Option<AutoFallbackNotice>,
    /// Exact raw UTF-8 JSON bytes of the currently anchored `Trust` bundle, required by
    /// `image::Trust::verify_rotation` to validate `previous_trust_sha384`.
    pub committed_trust_raw: Option<Vec<u8>>,
    /// Test-only hook for driving `Operation::FactoryResetVolume` against a mock transport.
    #[cfg(test)]
    pub test_remote_reset_transport: Option<Rc<dyn cowfs::RemoteVolumeTransport>>,
}

impl Default for BootCtlState {
    fn default() -> Self {
        Self::new()
    }
}

impl BootCtlState {
    pub fn new() -> Self {
        Self {
            boot_state: BootStateStore::new(),
            security_state: SecurityStateRecord::new(),
            boot_state_dirty: false,
            security_state_dirty: false,
            soft_reboot_count: 0,
            factory_reset_pending: false,
            soft_reboot_plan: None,
            pending_soft_reboot_event: None,
            last_auto_fallback: None,
            committed_trust_raw: None,
            #[cfg(test)]
            test_remote_reset_transport: None,
        }
    }

    pub fn security_floor_summary(&self) -> SecurityFloorSummary {
        SecurityFloorSummary::from_record(&self.security_state)
    }

    pub fn mark_boot_state_dirty(&mut self) {
        self.boot_state_dirty = true;
        emit_boot_state_changed(&self.boot_state);
    }

    pub fn mark_security_state_dirty(&mut self) {
        self.security_state_dirty = true;
        emit_security_state_changed(&self.security_state);
    }

    /// Record an anchored raw trust bundle and monotonically merge its anti-rollback floor and
    /// revocations into `self.security_state`.
    pub fn anchor_trust(&mut self, trust: &image::Trust, raw_bytes: Option<&[u8]>, now_sec: u64) {
        let incoming = security_state_from_trust(trust, raw_bytes, now_sec);
        let prev = self.security_state.clone();
        self.security_state.merge_monotonic(&incoming);
        if let Some(raw) = raw_bytes {
            let should_update_raw = self.committed_trust_raw.is_none()
                || trust.epoch > prev.trust_epoch
                || (trust.epoch == prev.trust_epoch
                    && trust.min_release_seq >= prev.min_release_seq);
            if should_update_raw {
                self.committed_trust_raw = Some(raw.to_vec());
            }
        }
        if self.security_state != prev {
            self.mark_security_state_dirty();
        }
    }
}

// ============================================================================
// Optional Browser Host Push Callbacks
// ============================================================================

pub(crate) fn emit_boot_state_changed(store: &BootStateStore) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = store;
    }
    #[cfg(target_arch = "wasm32")]
    if let Ok((global, cb)) = crate::cloudfs::installed("onKernelBootStateChanged")
        && let Ok(text) = serde_json::to_string(store)
    {
        let _ = cb.call1(&global, &JsValue::from_str(&text));
    }
}

pub(crate) fn emit_security_state_changed(sec: &SecurityStateRecord) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = sec;
    }
    #[cfg(target_arch = "wasm32")]
    if let Ok((global, cb)) = crate::cloudfs::installed("onKernelSecurityStateChanged")
        && let Ok(text) = serde_json::to_string(sec)
    {
        let _ = cb.call1(&global, &JsValue::from_str(&text));
    }
}

pub(crate) fn emit_soft_reboot_event(resp: &BootSoftRebootExecResp) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = resp;
    }
    #[cfg(target_arch = "wasm32")]
    if let Ok((global, cb)) = crate::cloudfs::installed("onKernelSoftReboot")
        && let Ok(text) = serde_json::to_string(resp)
    {
        let _ = cb.call1(&global, &JsValue::from_str(&text));
    }
}

// ============================================================================
// Monotonic Hydration, Trust Verification, and Runtime / ESP Projections
// ============================================================================

fn sha384_hex(bytes: &[u8]) -> String {
    image::hex(&Sha384::digest(bytes))
}

/// Convert a parsed [`image::Trust`] bundle (+ optional exact raw JSON bytes) into a
/// [`SecurityStateRecord`].
pub fn security_state_from_trust(
    trust: &image::Trust,
    raw_trust_bytes: Option<&[u8]>,
    now_sec: u64,
) -> SecurityStateRecord {
    SecurityStateRecord {
        version: SECURITY_STATE_VERSION,
        min_release_seq: trust.min_release_seq,
        min_delegation_revocation_seq: trust.min_delegation_revocation_seq,
        trust_epoch: trust.epoch,
        revoked_keys: trust.revoked.clone(),
        revoked_delegations: trust.revoked_delegations.clone(),
        committed_trust_sha384: raw_trust_bytes.map(sha384_hex),
        updated_at_sec: now_sec,
        min_repo_generation: BTreeMap::new(),
    }
}

/// Produce an effective [`image::Trust`] with out-of-`/var` `SecurityStateRecord` floors and
/// revocations monotonically folded in so every kernel/UKI/extension check enforces them.
pub fn apply_security_state_to_trust(
    trust: &image::Trust,
    sec: &SecurityStateRecord,
) -> image::Trust {
    let mut eff = trust.clone();
    eff.min_release_seq = eff.min_release_seq.max(sec.min_release_seq);
    eff.min_delegation_revocation_seq = eff
        .min_delegation_revocation_seq
        .max(sec.min_delegation_revocation_seq);
    eff.revoked.extend(sec.revoked_keys.iter().cloned());
    eff.revoked_delegations
        .extend(sec.revoked_delegations.iter().cloned());
    eff
}

/// Monotonically merge `src` into `dst` (never decrementing `next_attempt_id` and never reviving
/// an exhausted `Bad` entry from an older mirror). Returns `true` if `dst` changed.
pub fn merge_boot_state_monotonic(dst: &mut BootStateStore, src: &BootStateStore) -> bool {
    let before = dst.clone();
    dst.next_attempt_id = dst.next_attempt_id.max(src.next_attempt_id);
    for (qid, srec) in &src.entries {
        match dst.entries.get_mut(qid) {
            Some(drec) => {
                let take_src = srec.last_attempt_id > drec.last_attempt_id
                    || (srec.last_attempt_id == drec.last_attempt_id
                        && (srec.updated_at_sec > drec.updated_at_sec
                            || (srec.updated_at_sec == drec.updated_at_sec
                                && (srec.tries_done > drec.tries_done
                                    || (srec.status == BootAttemptStatus::Bad
                                        && drec.status != BootAttemptStatus::Bad)
                                    || (srec.status == BootAttemptStatus::Good
                                        && drec.status == BootAttemptStatus::Unblessed)))));
                if take_src {
                    *drec = srec.clone();
                } else if drec.release_seq.is_none() && srec.release_seq.is_some() {
                    drec.release_seq = srec.release_seq;
                }
            }
            None => {
                if dst.entries.len() < MAX_BOOT_ENTRIES_TRACKED {
                    dst.entries.insert(qid.clone(), srec.clone());
                }
            }
        }
    }
    match (&dst.active_attempt, &src.active_attempt) {
        (None, Some(sa)) => dst.active_attempt = Some(sa.clone()),
        (Some(da), Some(sa))
            if sa.attempt_id > da.attempt_id
                || (sa.attempt_id == da.attempt_id
                    && sa.status != BootAttemptStatus::Unblessed
                    && da.status == BootAttemptStatus::Unblessed) =>
        {
            dst.active_attempt = Some(sa.clone());
        }
        _ => {}
    }
    *dst != before
}

/// Refresh exhausted (`Bad` or `tries_left == 0 && !Good`) boot-attempt tries for `qualified_id`
/// when a freshly dual-PQC-verified default release upgrades it to a strictly higher verified
/// `release_seq >= 1` (including upgrading from `None` after prior unsigned/legacy boot failures),
/// while strictly enforcing `new_release_seq >= min_release_seq`.
///
/// Never refreshes tries for the same or lower `release_seq`, unsequenced (`0`) releases,
/// releases below `min_release_seq`, or already-blessed `Good` entries.
pub fn refresh_exhausted_tries_for_signed_upgrade(
    store: &mut BootStateStore,
    qualified_id: &str,
    new_release_seq: u64,
    min_release_seq: u64,
    now_sec: u64,
) -> bool {
    if new_release_seq == 0 || new_release_seq < min_release_seq {
        return false;
    }
    let Some(rec) = store.entries.get_mut(qualified_id) else {
        return false;
    };
    let exhausted =
        rec.status == BootAttemptStatus::Bad || (!rec.status.is_good() && rec.tries_left == 0);
    if !exhausted {
        return false;
    }
    let strictly_newer = match rec.release_seq {
        None => true,
        Some(prev) => new_release_seq > prev,
    };
    if !strictly_newer {
        return false;
    }
    rec.tries_left = DEFAULT_BOOT_TRIES;
    rec.tries_done = 0;
    rec.status = BootAttemptStatus::Unblessed;
    rec.release_seq = Some(new_release_seq);
    rec.last_blessed_attempt_id = None;
    rec.updated_at_sec = now_sec.max(rec.updated_at_sec.saturating_add(1));
    true
}

/// Resolve an optional `release_seq` for a boot candidate in strict precedence order:
/// 1. Authenticated `release_seq` or `os.release_seq=<N>` inside the signed kernel/UKI descriptor,
/// 2. `primary_binding_seq` (ONLY supplied for a verified primary bundled entry `idx == 0` whose
///    descriptor/WASM digests match the dual-PQC-signed release manifest; NEVER inherited onto
///    non-primary fallback candidates — Phase 5 H1),
/// 3. Privileged `BOOT_IOC_REGISTER_TRIES` / `boot_state` record for `qualified_id`,
/// 4. BLS `options` `os.release_seq=<N>`.
pub fn resolve_candidate_release_seq(
    entry: &BlsEntry,
    kdesc: Option<&WasmKernelDescriptor>,
    boot_state: &BootStateStore,
    primary_binding_seq: Option<u64>,
) -> Option<u64> {
    if let Some(seq) = kdesc.and_then(|k| k.effective_release_seq()) {
        return Some(seq);
    }
    // P1 #7: Alternative non-bundled kernels (ESP-resident or staged) MUST carry authenticated
    // sequence evidence directly inside their signed descriptor; never inherit an unrelated slot's
    // previous boot-state record, unsigned BLS options, or the active release bundle sequence.
    if let Some(k) = kdesc
        && !abi::boot::is_bundled_kernel_wasm_path(&k.wasm_path)
    {
        return None;
    }
    if let Some(seq) = primary_binding_seq.filter(|&s| s > 0) {
        return Some(seq);
    }
    if let Ok(qid) = entry.effective_qualified_id()
        && let Some(seq) = boot_state.entries.get(&qid).and_then(|r| r.release_seq)
    {
        return Some(seq);
    }
    let opts = entry.options.join(" ");
    if let Some(raw) = cmdline_param(&opts, "os.release_seq")
        && let Ok(seq) = raw.trim().parse::<u64>()
        && seq > 0
    {
        return Some(seq);
    }
    None
}

/// Extract an optional `release_seq` for a BLS entry from either a prior `BOOT_IOC_REGISTER_TRIES`
/// record in `boot_state` or `os.release_seq=<N>` on its kernel options.
pub fn extract_entry_release_seq(entry: &BlsEntry, boot_state: &BootStateStore) -> Option<u64> {
    resolve_candidate_release_seq(entry, None, boot_state, None)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRotationEnvelope {
    rotation: Value,
    signature: Value,
}

/// Verify a `BOOT_IOC_SYNC_SECURITY_STATE` request against the live anchored trust bundle,
/// rejecting unsigned trust replacements and any attempt to lower `min_release_seq` or drop
/// revocations (`EACCES`/`EINVAL`). Returns `Ok(Some(new_trust))` when a dual-signed rotation
/// advanced the active trust anchor, or `Ok(None)` on an authenticated idempotent sync.
pub fn verify_and_sync_security_state(
    boot_ctl: &mut BootCtlState,
    current_trust: Option<&image::Trust>,
    req: &BootSyncSecurityStateReq,
    now_sec: u64,
) -> Result<Option<image::Trust>, Error> {
    req.validate()
        .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
    let incoming_raw = req.trust_json.as_bytes();
    let incoming_trust = image::Trust::parse(incoming_raw)
        .map_err(|e| Error::because(Errno::EINVAL, format!("invalid trust_json: {e}")))?;
    let incoming_sha = sha384_hex(incoming_raw);

    // Reject any attempt to lower floors or drop revocations before touching state.
    if incoming_trust.min_release_seq < boot_ctl.security_state.min_release_seq {
        return Err(Error::because(
            Errno::EACCES,
            format!(
                "refusing to lower min_release_seq from {} to {}",
                boot_ctl.security_state.min_release_seq, incoming_trust.min_release_seq
            ),
        ));
    }
    if incoming_trust.min_delegation_revocation_seq
        < boot_ctl.security_state.min_delegation_revocation_seq
    {
        return Err(Error::because(
            Errno::EACCES,
            "refusing to lower min_delegation_revocation_seq",
        ));
    }
    if !boot_ctl
        .security_state
        .revoked_keys
        .is_subset(&incoming_trust.revoked)
    {
        return Err(Error::because(
            Errno::EACCES,
            "refusing trust update that drops revoked keys",
        ));
    }
    if !boot_ctl
        .security_state
        .revoked_delegations
        .is_subset(&incoming_trust.revoked_delegations)
    {
        return Err(Error::because(
            Errno::EACCES,
            "refusing trust update that drops revoked delegations",
        ));
    }

    if let Some(ref rot_json) = req.rotation_json {
        let Some(current_raw) = boot_ctl.committed_trust_raw.as_deref() else {
            return Err(Error::because(
                Errno::EACCES,
                "cannot verify trust rotation without an anchored base trust bundle",
            ));
        };
        let (next_raw, verified_next) =
            if let Ok(rec) = serde_json::from_str::<image::TrustRotationRecord>(rot_json) {
                let (raw_payload, _rot, _next) = rec.validate_and_decode().map_err(|e| {
                    Error::because(Errno::EINVAL, format!("invalid TrustRotationRecord: {e}"))
                })?;
                let sig_bytes = serde_json::to_vec(&rec.signature)
                    .map_err(|_| Error::from(Errno::EINVAL))?;
                image::Trust::verify_rotation(current_raw, &raw_payload, &sig_bytes).map_err(
                    |e| {
                        Error::because(
                            Errno::EACCES,
                            format!("dual-signed trust rotation verification failed: {e}"),
                        )
                    },
                )?
            } else if let Ok(env) = serde_json::from_str::<RawRotationEnvelope>(rot_json) {
                let raw_rot = match env.rotation {
                    Value::String(s) => s.into_bytes(),
                    other => serde_json::to_vec(&other).map_err(|_| Error::from(Errno::EINVAL))?,
                };
                let raw_sig = match env.signature {
                    Value::String(s) => s.into_bytes(),
                    other => serde_json::to_vec(&other).map_err(|_| Error::from(Errno::EINVAL))?,
                };
                image::Trust::verify_rotation(current_raw, &raw_rot, &raw_sig).map_err(|e| {
                    Error::because(
                        Errno::EACCES,
                        format!("dual-signed trust rotation verification failed: {e}"),
                    )
                })?
            } else {
                return Err(Error::because(
                    Errno::EINVAL,
                    "malformed rotation_json (expected TrustRotationRecord or {rotation,signature})",
                ));
            };

        if verified_next != incoming_trust {
            return Err(Error::because(
                Errno::EACCES,
                "trust_json does not match dual-signed rotation payload",
            ));
        }
        let next_sec = security_state_from_trust(&verified_next, Some(&next_raw), now_sec);
        boot_ctl.security_state.merge_monotonic(&next_sec);
        boot_ctl.committed_trust_raw = Some(next_raw);
        boot_ctl.mark_security_state_dirty();
        return Ok(Some(verified_next));
    }

    // Without a dual-signed rotation, fail closed unless `trust_json` matches the already-anchored
    // trust bundle (either exact committed SHA-384 or identical active live `Trust`).
    let matches_committed_sha = boot_ctl
        .security_state
        .committed_trust_sha384
        .as_deref()
        .is_some_and(|sha| sha == incoming_sha);
    let matches_live_trust = current_trust.is_some_and(|cur| *cur == incoming_trust);
    if !matches_committed_sha && !matches_live_trust {
        return Err(Error::because(
            Errno::EACCES,
            "unsigned trust replacement rejected: provide dual-signed rotation_json",
        ));
    }
    let next_sec = security_state_from_trust(&incoming_trust, Some(incoming_raw), now_sec);
    boot_ctl.security_state.merge_monotonic(&next_sec);
    if boot_ctl.committed_trust_raw.is_none() {
        boot_ctl.committed_trust_raw = Some(incoming_raw.to_vec());
    }
    boot_ctl.mark_security_state_dirty();
    Ok(None)
}

fn esp_relative_path(path: &str) -> &str {
    path.strip_prefix("/boot").unwrap_or(path)
}

async fn read_fs_file_bounded<F: Filesystem + ?Sized>(
    fs: &F,
    rel_path: &str,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let cred = Cred::root();
    let mut handle = fs.root();
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    for (i, seg) in parts.iter().enumerate() {
        let entry = fs.lookup(&cred, &handle, seg).await.ok()?;
        if i + 1 < parts.len() {
            if entry.metadata.file_type != FileType::Dir {
                return None;
            }
            handle = entry.handle;
        } else {
            if entry.metadata.file_type != FileType::File
                || entry.metadata.size as usize > max_bytes
            {
                return None;
            }
            let mut ro_opts = OpenOptions::new();
            ro_opts.read(true);
            let open = fs.open(&cred, &entry.handle, &ro_opts).await.ok()?;
            let mut out = Vec::with_capacity(entry.metadata.size as usize);
            let mut off = 0u64;
            let mut chunk = vec![0u8; 32 * 1024];
            let read_res = loop {
                match fs.read_at(&open, &mut chunk, off).await {
                    Ok(0) => break Ok(()),
                    Ok(n) => {
                        if out.len() + n > max_bytes {
                            break Err(Errno::EFBIG);
                        }
                        out.extend_from_slice(&chunk[..n]);
                        off += n as u64;
                    }
                    Err(e) => break Err(e),
                }
            };
            let _ = fs.release(&open).await;
            return read_res.ok().map(|()| out);
        }
    }
    None
}

/// Read optional `/boot/loader/boot-state.json` mirror from an ESP filesystem (read-only safe).
pub async fn read_esp_boot_state_mirror<F: Filesystem + ?Sized>(
    esp_fs: &F,
) -> Option<BootStateStore> {
    let raw = read_fs_file_bounded(
        esp_fs,
        esp_relative_path(BOOT_STATE_ESP_PATH),
        MAX_BOOT_CTL_IOCTL_BYTES,
    )
    .await?;
    let parsed: BootStateStore = serde_json::from_slice(&raw).ok()?;
    parsed.validate().ok()?;
    Some(parsed)
}

/// Read optional `/boot/os-security-state.json` mirror from an ESP filesystem (read-only safe).
pub async fn read_esp_security_state_mirror<F: Filesystem + ?Sized>(
    esp_fs: &F,
) -> Option<SecurityStateRecord> {
    let raw = read_fs_file_bounded(
        esp_fs,
        esp_relative_path(SECURITY_STATE_ESP_PATH),
        MAX_BOOT_CTL_IOCTL_BYTES,
    )
    .await?;
    let parsed: SecurityStateRecord = serde_json::from_slice(&raw).ok()?;
    parsed.validate().ok()?;
    Some(parsed)
}

async fn write_esp_file_best_effort<H: HeadStore + 'static, P: PackStore + 'static>(
    esp_fs: &CowFs<H, P>,
    esp_ro: bool,
    rel_path: &str,
    bytes: &[u8],
) {
    if esp_ro || esp_fs.is_read_only() || esp_fs.is_closed() {
        return;
    }
    let cred = Cred::root();
    let parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    let mut dir = esp_fs.root();
    for seg in &parts[..parts.len() - 1] {
        match esp_fs.lookup(&cred, &dir, seg).await {
            Ok(e) if e.metadata.file_type == FileType::Dir => dir = e.handle,
            Ok(_) => return,
            Err(Errno::ENOENT) => match esp_fs.mkdir(&cred, &dir, seg, 0o755).await {
                Ok(e) => dir = e.handle,
                Err(e) => {
                    log_kernel_warn(&format!("best-effort ESP mirror mkdir {rel_path}: {e:?}"));
                    return;
                }
            },
            Err(e) => {
                log_kernel_warn(&format!("best-effort ESP mirror lookup {rel_path}: {e:?}"));
                return;
            }
        }
    }
    let fname = parts[parts.len() - 1];
    let tmp_name = format!(".{fname}.tmp");
    let _ = esp_fs.unlink(&cred, &dir, &tmp_name).await;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let open = match esp_fs.create(&cred, &dir, &tmp_name, 0o644, &opts).await {
        Ok((_, o)) => o,
        Err(e) => {
            log_kernel_warn(&format!("best-effort ESP mirror create {rel_path}: {e:?}"));
            return;
        }
    };
    let mut off = 0u64;
    let mut write_err = None;
    while (off as usize) < bytes.len() {
        match esp_fs
            .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
            .await
        {
            Ok(w) if w.len > 0 => off += w.len as u64,
            Ok(_) => {
                write_err = Some(Errno::EIO);
                break;
            }
            Err(e) => {
                write_err = Some(e);
                break;
            }
        }
    }
    let _ = esp_fs.release(&open).await;
    if let Some(e) = write_err {
        let _ = esp_fs.unlink(&cred, &dir, &tmp_name).await;
        log_kernel_warn(&format!("best-effort ESP mirror write {rel_path}: {e:?}"));
        return;
    }
    if let Err(e) = esp_fs
        .rename(&cred, &dir, &tmp_name, &dir, fname, vfs::RenameFlags::empty())
        .await
    {
        let _ = esp_fs.unlink(&cred, &dir, &tmp_name).await;
        log_kernel_warn(&format!("best-effort ESP mirror rename {rel_path}: {e:?}"));
        return;
    }
    if let Err(e) = esp_fs.commit_tx_group().await {
        log_kernel_warn(&format!("best-effort ESP mirror commit {rel_path}: {e:?}"));
    }
}

/// Best-effort write-through of [`BootStateStore`] to `/boot/loader/boot-state.json` on local ESP
/// when writable (`EROFS`/`EBUSY` strictly non-fatal!).
pub async fn write_esp_boot_state_mirror_best_effort<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    esp_fs: &CowFs<H, P>,
    esp_ro: bool,
    store: &BootStateStore,
) {
    if let Ok(bytes) = serde_json::to_vec_pretty(store) {
        write_esp_file_best_effort(esp_fs, esp_ro, esp_relative_path(BOOT_STATE_ESP_PATH), &bytes)
            .await;
    }
}

/// Best-effort write-through of [`SecurityStateRecord`] to `/boot/os-security-state.json` on
/// local ESP when writable (`EROFS`/`EBUSY` strictly non-fatal!).
pub async fn write_esp_security_state_mirror_best_effort<
    H: HeadStore + 'static,
    P: PackStore + 'static,
>(
    esp_fs: &CowFs<H, P>,
    esp_ro: bool,
    sec: &SecurityStateRecord,
) {
    if let Ok(bytes) = serde_json::to_vec_pretty(sec) {
        write_esp_file_best_effort(
            esp_fs,
            esp_ro,
            esp_relative_path(SECURITY_STATE_ESP_PATH),
            &bytes,
        )
        .await;
    }
}

async fn ensure_vfs_dir(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    if let Ok(st) = vfs.statat(INIT, StartAnchor::Root, path, false).await {
        return if st.kind() == S_IFDIR {
            Ok(())
        } else {
            Err(Errno::ENOTDIR)
        };
    }
    match vfs.mkdirat(INIT, StartAnchor::Root, path, mode).await {
        Ok(_) | Err(Errno::EEXIST) => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) async fn write_vfs_file_ro(
    vfs: &Vfs,
    path: &str,
    bytes: &[u8],
    mode: u16,
) -> vfs::Result<()> {
    let _ = vfs.unlinkat(INIT, StartAnchor::Root, path, false).await;
    let fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            path,
            abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
            mode,
        )
        .await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        match vfs.pwrite(INIT, fd, &bytes[off as usize..], off).await {
            Ok(0) => {
                let _ = vfs.close(INIT, fd).await;
                return Err(Errno::EIO);
            }
            Ok(n) => off += n as u64,
            Err(e) => {
                let _ = vfs.close(INIT, fd).await;
                return Err(e);
            }
        }
    }
    vfs.close(INIT, fd).await?;
    vfs.setattrat(
        INIT,
        StartAnchor::Root,
        path,
        &SetAttr {
            mode: Some(mode),
            uid: Some(0),
            gid: Some(0),
            ..SetAttr::default()
        },
        true,
    )
    .await?;
    Ok(())
}

async fn read_vfs_file_bounded(vfs: &Vfs, path: &str, max_bytes: usize) -> vfs::Result<Vec<u8>> {
    let fd = vfs
        .openat(INIT, StartAnchor::Root, path, abi::O_RDONLY, 0)
        .await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut chunk = vec![0u8; 32 * 1024];
    let res = loop {
        match vfs.pread(INIT, fd, &mut chunk, off).await {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if out.len() + n > max_bytes {
                    break Err(Errno::EFBIG);
                }
                out.extend_from_slice(&chunk[..n]);
                off += n as u64;
            }
            Err(e) => break Err(e),
        }
    };
    let _ = vfs.close(INIT, fd).await;
    res.map(|()| out)
}

/// Project `/run/os/boot-attempt.json` (`0444`), `/run/os/security-state.json` (`0444`), and
/// `/run/os/soft-reboot-count` (`0444`) into the live runtime VFS.
pub async fn publish_boot_ctl_runtime_files(
    vfs: &Vfs,
    boot_ctl: &BootCtlState,
) -> Result<(), Error> {
    ensure_vfs_dir(vfs, "/run", 0o755)
        .await
        .map_err(Error::from)?;
    ensure_vfs_dir(vfs, "/run/os", 0o755)
        .await
        .map_err(Error::from)?;
    let attempt_bytes = serde_json::to_vec_pretty(&boot_ctl.boot_state.active_attempt)
        .map_err(|_| Error::from(Errno::EIO))?;
    write_vfs_file_ro(vfs, BOOT_ATTEMPT_RUNTIME_PATH, &attempt_bytes, 0o444)
        .await
        .map_err(Error::from)?;
    let sec_bytes = serde_json::to_vec_pretty(&boot_ctl.security_state)
        .map_err(|_| Error::from(Errno::EIO))?;
    write_vfs_file_ro(vfs, SECURITY_STATE_RUNTIME_PATH, &sec_bytes, 0o444)
        .await
        .map_err(Error::from)?;
    let count_bytes = format!("{}\n", boot_ctl.soft_reboot_count).into_bytes();
    write_vfs_file_ro(vfs, SOFT_REBOOT_COUNT_PATH, &count_bytes, 0o444)
        .await
        .map_err(Error::from)?;
    Ok(())
}

// ============================================================================
// Stage 0 Boot-Attempt Selection & Auto-Fallback
// ============================================================================

/// Hydrate optional ESP boot-state and security-state mirrors + optional bundle trust into
/// `boot_ctl` monotonically.
pub async fn hydrate_boot_ctl_from_esp<F: Filesystem + ?Sized>(
    esp_fs: &F,
    boot_ctl: &mut BootCtlState,
    bundle_trust: Option<(&image::Trust, Option<&[u8]>)>,
    now_sec: u64,
) {
    if let Some((trust, raw)) = bundle_trust {
        boot_ctl.anchor_trust(trust, raw, now_sec);
    }
    if let Some(esp_sec) = read_esp_security_state_mirror(esp_fs).await {
        let prev = boot_ctl.security_state.clone();
        boot_ctl.security_state.merge_monotonic(&esp_sec);
        if boot_ctl.security_state != prev {
            boot_ctl.mark_security_state_dirty();
        }
    }
    if let Some(esp_boot) = read_esp_boot_state_mirror(esp_fs).await
        && merge_boot_state_monotonic(&mut boot_ctl.boot_state, &esp_boot)
    {
        boot_ctl.mark_boot_state_dirty();
    }
}

/// Non-mutating Stage 0 preview of whether the currently selected BLS entry would auto-fall back
/// due to exhausted tries (`tries_left == 0 && status != Good`), `status == Bad`, or
/// `release_seq < min_release_seq`.
pub fn preview_stage0_auto_fallback(
    boot_ctl: &BootCtlState,
    selected: &BlsEntry,
    all_entries: &[BlsEntry],
    release_seq_hint: Option<u64>,
) -> Option<AutoFallbackNotice> {
    let primary_qid = selected.effective_qualified_id().ok()?;
    let mut sim = boot_ctl.boot_state.clone();
    let mut candidates = Vec::with_capacity(all_entries.len());
    let mut seen = std::collections::BTreeSet::new();
    for (idx, entry) in std::iter::once(selected)
        .chain(all_entries.iter())
        .enumerate()
    {
        if entry.source != selected.source {
            continue;
        }
        let Ok(qid) = entry.effective_qualified_id() else {
            continue;
        };
        if !seen.insert(qid.clone()) {
            continue;
        }
        // Phase 5 H1: Inherit `release_seq_hint` ONLY for the primary selected entry (`idx == 0`),
        // never promoting untagged fallback candidates above `min_release_seq`.
        let rel_seq = resolve_candidate_release_seq(
            entry,
            None,
            &sim,
            if idx == 0 { release_seq_hint } else { None },
        );
        candidates.push(BootCandidate {
            qualified_id: qid,
            source: entry.source.clone(),
            release_seq: rel_seq,
            uki_sha384: EMPTY_SHA384.to_string(),
            initrd_sha384: None,
            signature_valid: true,
        });
    }
    match sim.begin_attempt_or_fallback(
        &primary_qid,
        &candidates,
        boot_ctl.security_state.min_release_seq,
        now_secs(),
    ) {
        Ok(sel) if sel.fallback_used => Some(AutoFallbackNotice {
            from_qualified_id: sel.fallback_from_qualified_id.unwrap_or(primary_qid),
            to_qualified_id: sel.attempt.qualified_id,
            reason: sel
                .fallback_reason
                .unwrap_or_else(|| "auto-fallback to blessed entry".into()),
        }),
        _ => None,
    }
}

/// Stage 0 pre-launch boot selection with atomic monotonic `attempt_id`, `tries_left` decrement,
/// and automatic same-source fallback to the highest-priority `Good` (or untracked) entry
/// satisfying `release_seq >= effective_security.min_release_seq` and unrevoked signatures.
///
/// Preserves fail-closed error propagation when an explicitly requested `oneshot` or custom preset
/// that is NOT exhausted/Bad fails signature verification (`EACCES`).
#[allow(clippy::too_many_arguments)]
pub async fn select_boot_attempt_with_fallback<F: Filesystem + ?Sized>(
    esp_fs: &F,
    boot_ctl: &mut BootCtlState,
    primary_entry: &BlsEntry,
    all_entries: &[BlsEntry],
    policy: &KernelVerificationPolicy<'_>,
    explicit_override_or_oneshot: bool,
    now_sec: u64,
) -> Result<(BlsEntry, WasmKernelDescriptor, BootAttemptSelection), Error> {
    let primary_qid = primary_entry
        .effective_qualified_id()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;

    let effective_trust_owned = policy
        .trust
        .map(|t| apply_security_state_to_trust(t, &boot_ctl.security_state));
    let effective_policy = KernelVerificationPolicy {
        trust: effective_trust_owned.as_ref(),
        binding: policy.binding,
        allow_unsigned_kernel: policy.allow_unsigned_kernel,
        dispatched_kernel_sha384: policy.dispatched_kernel_sha384,
    };

    let mut primary_exhausted_or_bad = boot_ctl
        .boot_state
        .entries
        .get(&primary_qid)
        .is_some_and(|r| r.status == BootAttemptStatus::Bad || (!r.status.is_good() && r.tries_left == 0));

    let primary_kernel_res =
        verify_esp_boot_kernel_fs(esp_fs, primary_entry, &effective_policy).await;

    let effective_min_release_seq = effective_trust_owned
        .as_ref()
        .map_or(boot_ctl.security_state.min_release_seq, |t| {
            t.min_release_seq.max(boot_ctl.security_state.min_release_seq)
        });

    // When a freshly dual-PQC-verified default bundled release upgrades an exhausted entry to a
    // strictly higher verified `release_seq >= 1` (or from `None` after prior unsigned boot
    // failures) while satisfying `effective_min_release_seq`, refresh its boot tries once.
    if primary_exhausted_or_bad
        && effective_policy.trust.is_some()
        && primary_entry.kernel_path() == abi::boot::BOOT_DEFAULT_KERNEL_PATH
        && let Ok(ref kdesc) = primary_kernel_res
        && abi::boot::is_bundled_kernel_wasm_path(&kdesc.wasm_path)
        && effective_policy
            .binding
            .is_some_and(|b| kdesc.sha384 == b.client_kernel_sha384)
        && let Some(new_seq) = kdesc
            .effective_release_seq()
            .or_else(|| effective_policy.binding.and_then(|b| b.release_seq))
        && refresh_exhausted_tries_for_signed_upgrade(
            &mut boot_ctl.boot_state,
            &primary_qid,
            new_seq,
            effective_min_release_seq,
            now_sec,
        )
    {
        boot_ctl.mark_boot_state_dirty();
        primary_exhausted_or_bad = false;
    }

    // If an explicit oneshot / custom entry was requested and has NOT exhausted its tries, fail
    // closed with its exact verification errno (e.g. EACCES for missing .sig) rather than
    // silently booting a different entry!
    if explicit_override_or_oneshot
        && !primary_exhausted_or_bad
        && let Err(errno) = primary_kernel_res
    {
        return Err(Error::because(
            errno,
            format!(
                "Cannot verify kernel {} for explicit boot entry '{}' ({errno:?})",
                primary_entry.kernel_path(),
                primary_qid
            ),
        ));
    }

    let mut ordered_entries: Vec<BlsEntry> = Vec::with_capacity(all_entries.len() + 1);
    let mut seen_qids = std::collections::BTreeSet::new();
    if seen_qids.insert(primary_qid.clone()) {
        ordered_entries.push(primary_entry.clone());
    }
    for entry in all_entries {
        if entry.source != primary_entry.source {
            continue;
        }
        if let Ok(qid) = entry.effective_qualified_id()
            && seen_qids.insert(qid)
        {
            ordered_entries.push(entry.clone());
        }
    }

    let mut verified_by_qid: BTreeMap<String, (BlsEntry, WasmKernelDescriptor)> = BTreeMap::new();
    let mut candidates: Vec<BootCandidate> = Vec::with_capacity(ordered_entries.len());

    for (idx, entry) in ordered_entries.into_iter().enumerate() {
        let is_primary = idx == 0;
        let qid = entry
            .effective_qualified_id()
            .map_err(|e| Error::because(Errno::EINVAL, e))?;
        let k_res = if is_primary {
            primary_kernel_res.clone()
        } else {
            // Phase 5 H1: Verify each non-primary fallback entry's OWN dual-signed UKI/initramfs
            // against active trust + revocations + runtime `client_kernel_sha384`/`initramfs_sha384`
            // without pinning primary's exact `kernel_descriptor_sha384`.
            verify_esp_boot_kernel_fs_with_primary(esp_fs, &entry, &effective_policy, false).await
        };
        match k_res {
            Ok(kdesc) => {
                // Phase 5 H1: Inherit `binding.release_seq` STRICTLY for the primary entry
                // (`is_primary`). Non-primary fallback candidates MUST carry their own verified
                // `release_seq` (signed UKI `default_cmdline`, `boot_state`, or BLS `options`) and
                // fail closed when `effective_min_release_seq > 0` and their `release_seq` is
                // absent or below the floor!
                let pinned_primary_desc = is_primary
                    && (effective_policy.dispatched_kernel_sha384.is_none()
                        || entry.kernel_path() == abi::boot::BOOT_DEFAULT_KERNEL_PATH);
                let bundled_matches_primary_binding = pinned_primary_desc
                    && abi::boot::is_bundled_kernel_wasm_path(&kdesc.wasm_path)
                    && effective_policy
                        .binding
                        .is_some_and(|b| kdesc.sha384 == b.client_kernel_sha384);
                let release_seq = resolve_candidate_release_seq(
                    &entry,
                    Some(&kdesc),
                    &boot_ctl.boot_state,
                    if bundled_matches_primary_binding {
                        effective_policy.binding.and_then(|b| b.release_seq)
                    } else {
                        None
                    },
                );
                let cand = BootCandidate {
                    qualified_id: qid.clone(),
                    source: entry.source.clone(),
                    release_seq,
                    uki_sha384: kdesc.sha384.clone(),
                    initrd_sha384: kdesc.initramfs_sha384.clone(),
                    signature_valid: true,
                };
                verified_by_qid.insert(qid, (entry, kdesc));
                candidates.push(cand);
            }
            Err(_) => {
                let fallback_seq =
                    resolve_candidate_release_seq(&entry, None, &boot_ctl.boot_state, None);
                candidates.push(BootCandidate {
                    qualified_id: qid,
                    source: entry.source.clone(),
                    release_seq: fallback_seq,
                    uki_sha384: EMPTY_SHA384.to_string(),
                    initrd_sha384: None,
                    signature_valid: false,
                });
            }
        }
    }

    let boot_state_before_attempt = boot_ctl.boot_state.clone();
    // If there are no alternative verified entries and primary failed crypto verification (not
    // tries exhaustion), surface the exact verification errno (e.g. EACCES) when no fallback
    // candidate exists and primary wasn't exhausted.
    let selection = match boot_ctl.boot_state.begin_attempt_or_fallback(
        &primary_qid,
        &candidates,
        effective_min_release_seq,
        now_sec,
    ) {
        Ok(sel) => sel,
        Err(err) => {
            boot_ctl.mark_boot_state_dirty();
            if !primary_exhausted_or_bad
                && let Err(errno) = primary_kernel_res
                && verified_by_qid.is_empty()
            {
                return Err(Error::because(
                    errno,
                    format!(
                        "Cannot verify kernel {} ({errno:?}); {err}",
                        primary_entry.kernel_path()
                    ),
                ));
            }
            return Err(Error::because(err.to_errno(), err.to_string()));
        }
    };

    let (chosen_entry, chosen_kernel) = verified_by_qid
        .remove(&selection.attempt.qualified_id)
        .ok_or_else(|| {
            boot_ctl.boot_state = boot_state_before_attempt.clone();
            Error::because(
                Errno::EIO,
                format!(
                    "selected boot entry '{}' missing verified descriptor",
                    selection.attempt.qualified_id
                ),
            )
        })?;
    let is_unsigned_loopback_placeholder = effective_policy.allow_unsigned_kernel
        && effective_policy.trust.is_none()
        && effective_policy.binding.is_none()
        && abi::boot::is_bundled_kernel_wasm_path(&chosen_kernel.wasm_path)
        && chosen_kernel.sha384 == EMPTY_SHA384;
    if !is_unsigned_loopback_placeholder {
        if let Some(dispatched_sha) = effective_policy.dispatched_kernel_sha384 {
            if chosen_kernel.sha384 != dispatched_sha {
                boot_ctl.boot_state = boot_state_before_attempt;
                return Err(Error::because(
                    Errno::EXDEV,
                    format!(
                        "selected kernel '{}' sha384 {} does not match Stage 0 dispatched kernel {}",
                        chosen_entry.kernel_path(),
                        chosen_kernel.sha384,
                        dispatched_sha
                    ),
                ));
            }
        } else if let Some(binding) = effective_policy.binding
            && !abi::boot::is_bundled_kernel_wasm_path(&chosen_kernel.wasm_path)
            && chosen_kernel.sha384 != binding.client_kernel_sha384
        {
            boot_ctl.boot_state = boot_state_before_attempt;
            return Err(Error::because(
                Errno::EXDEV,
                format!(
                    "alternative kernel '{}' sha384 {} requires fresh Stage 0 dispatch (active bundled kernel is {})",
                    chosen_entry.kernel_path(),
                    chosen_kernel.sha384,
                    binding.client_kernel_sha384
                ),
            ));
        }
    }

    boot_ctl.mark_boot_state_dirty();
    if selection.fallback_used {
        boot_ctl.last_auto_fallback = Some(AutoFallbackNotice {
            from_qualified_id: selection
                .fallback_from_qualified_id
                .clone()
                .unwrap_or_else(|| primary_qid.clone()),
            to_qualified_id: selection.attempt.qualified_id.clone(),
            reason: selection
                .fallback_reason
                .clone()
                .unwrap_or_else(|| "boot tries exhausted".into()),
        });
    } else {
        boot_ctl.last_auto_fallback = None;
    }

    Ok((chosen_entry, chosen_kernel, selection))
}

// ============================================================================
// Cryptographic Factory Reset (Local LUKS2 / os-cowfs `/var` + Cloud `/var`)
// ============================================================================

/// Overwrite a LUKS2 container file's primary header, secondary header, and keyslot areas with
/// CSPRNG bytes and call `fsync`, rendering all historical ciphertext cryptographically
/// unrecoverable.
pub async fn shred_luks2_backing_file_vfs(vfs: &Vfs, path: &str) -> Result<bool, Error> {
    let st = match vfs.statat(INIT, StartAnchor::Root, path, false).await {
        Ok(st) => st,
        Err(Errno::ENOENT | Errno::ENOTDIR) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if st.kind() != S_IFREG || st.size == 0 {
        return Ok(false);
    }
    let fd = vfs
        .openat(INIT, StartAnchor::Root, path, abi::O_RDWR, 0)
        .await
        .map_err(Error::from)?;

    let res = async {
        let mut hdr = vec![0u8; LUKS2_BIN_HDR_LEN];
        let mut hdr_read = 0usize;
        while hdr_read < hdr.len() && (hdr_read as u64) < st.size {
            let n = vfs
                .pread(INIT, fd, &mut hdr[hdr_read..], hdr_read as u64)
                .await?;
            if n == 0 {
                break;
            }
            hdr_read += n;
        }
        let wipe_len = if hdr_read >= 16 && hdr[0..6] == LUKS2_MAGIC_PRIMARY {
            let hdr_size = u64::from_be_bytes(hdr[8..16].try_into().unwrap_or([0; 8]));
            let valid_hdr = if VALID_HDR_SIZES.contains(&hdr_size) {
                hdr_size
            } else {
                16_384
            };
            // Parse JSON area to find the true `data_offset` (covering primary header + secondary
            // header + all keyslot binary areas). Fall back to `2 * hdr_size + 4 MiB` if JSON is
            // unreadable.
            let mut json_buf = vec![0u8; (valid_hdr as usize).saturating_sub(LUKS2_BIN_HDR_LEN)];
            let mut jread = 0usize;
            while jread < json_buf.len() {
                let n = vfs
                    .pread(
                        INIT,
                        fd,
                        &mut json_buf[jread..],
                        (LUKS2_BIN_HDR_LEN + jread) as u64,
                    )
                    .await
                    .unwrap_or(0);
                if n == 0 {
                    break;
                }
                jread += n;
            }
            let json_end = json_buf[..jread]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(jread);
            let parsed_data_offset = serde_json::from_slice::<Value>(&json_buf[..json_end])
                .ok()
                .and_then(|v| {
                    v.get("segments")?
                        .as_object()?
                        .values()
                        .filter_map(|seg| seg.get("offset")?.as_str()?.parse::<u64>().ok())
                        .max()
                });
            parsed_data_offset
                .unwrap_or(valid_hdr.saturating_mul(2).saturating_add(4 * 1024 * 1024))
                .min(st.size)
                .min(MAX_LUKS2_SHRED_BYTES)
        } else {
            FALLBACK_LUKS2_SHRED_BYTES.min(st.size)
        };

        let mut buf = vec![0u8; 64 * 1024];
        let mut off = 0u64;
        while off < wipe_len {
            let step = ((wipe_len - off) as usize).min(buf.len());
            fill_csprng_bytes(&mut buf[..step])?;
            let mut written = 0usize;
            while written < step {
                let n = vfs
                    .pwrite(INIT, fd, &buf[written..step], off + written as u64)
                    .await?;
                if n == 0 {
                    return Err(Errno::EIO);
                }
                written += n;
            }
            off += step as u64;
        }
        vfs.fsync(INIT, fd).await?;
        Ok::<bool, Errno>(true)
    }
    .await;

    let _ = vfs.close(INIT, fd).await;
    res.map_err(Error::from)
}

async fn shred_and_wipe_dir_contents(vfs: &Vfs, dir_path: &str, depth: usize) {
    if depth > 16 {
        return;
    }
    let Ok(dir_entries) = vfs.readdir(INIT, StartAnchor::Root, dir_path).await else {
        return;
    };
    let entries: Vec<String> = dir_entries
        .into_iter()
        .map(|ent| ent.name)
        .filter(|name| name != "." && name != "..")
        .collect();

    for name in entries {
        let child = if dir_path == "/" {
            format!("/{name}")
        } else {
            format!("{dir_path}/{name}")
        };
        let Ok(st) = vfs.statat(INIT, StartAnchor::Root, &child, false).await else {
            continue;
        };
        if st.kind() == S_IFDIR {
            Box::pin(shred_and_wipe_dir_contents(vfs, &child, depth + 1)).await;
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &child, true).await;
        } else {
            if st.kind() == S_IFREG
                && st.size > 0
                && st.size <= 4 * 1024 * 1024
                && let Ok(wfd) = vfs
                    .openat(INIT, StartAnchor::Root, &child, abi::O_WRONLY, 0)
                    .await
            {
                let mut buf = vec![0u8; (st.size as usize).min(64 * 1024)];
                let mut off = 0u64;
                while off < st.size {
                    let step = ((st.size - off) as usize).min(buf.len());
                    if fill_csprng_bytes(&mut buf[..step]).is_ok() {
                        let _ = vfs.pwrite(INIT, wfd, &buf[..step], off).await;
                    }
                    off += step as u64;
                }
                let _ = vfs.fsync(INIT, wfd).await;
                let _ = vfs.close(INIT, wfd).await;
            }
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &child, false).await;
        }
    }
}

async fn seed_blank_var_tree(vfs: &Vfs) {
    let _ = ensure_vfs_dir(vfs, "/var", 0o755).await;
    for (dir, mode) in [
        ("/var/tmp", 0o1777u16),
        ("/var/log", 0o755),
        ("/var/lib", 0o755),
        ("/var/lib/os", 0o755),
        ("/var/lib/credstore.encrypted", 0o700),
        ("/var/lib/extensions", 0o755),
        ("/var/lib/confexts", 0o755),
        ("/var/lib/machines", 0o755),
        ("/var/cache", 0o755),
        ("/var/cache/sysupdate", 0o755),
        ("/var/spool", 0o755),
    ] {
        let _ = ensure_vfs_dir(vfs, dir, mode).await;
    }
}

/// Cryptographically shred any LUKS2 `dm-crypt` mapping backing `/var` (removing the mapping to
/// zeroize `VolumeKey`, then overwriting primary+secondary LUKS2 headers and keyslot areas with
/// CSPRNG bytes + `fsync`).
pub async fn shred_luks2_var_mappings(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
) -> Result<bool, Error> {
    let mut shredded = false;
    let var_mappings: Vec<(String, String)> = dm_reg
        .list_devices()
        .into_iter()
        .filter(|st| {
            st.name == "var"
                || st.name == "repart-var"
                || st.name.starts_with("var-")
                || st.backing_path.contains("/var.img")
        })
        .map(|st| (st.name, st.backing_path))
        .collect();

    if !var_mappings.is_empty() {
        let _ = vfs.umount2(INIT, "/var", umount_flags::MNT_DETACH).await;
    }
    let root_cred = Cred::root();
    for (name, source) in var_mappings {
        match dm_reg.remove_mapping(&root_cred, &name).await {
            Ok(()) | Err(Errno::ENOENT) => {
                shredded = true;
            }
            Err(e) => {
                return Err(Error::because(
                    e,
                    format!("failed to remove dm-crypt mapping '{name}' during factory reset"),
                ));
            }
        }
        if source.starts_with('/') && shred_luks2_backing_file_vfs(vfs, &source).await? {
            shredded = true;
        }
    }
    for candidate in ["/boot/volumes/var.img", "/var/lib/os/volumes/var.img"] {
        if shred_luks2_backing_file_vfs(vfs, candidate).await? {
            shredded = true;
        }
    }
    Ok(shredded)
}

/// Delete local `os-cowfs` `var` / `FactoryReset=yes` volumes (and all their snapshots) from a
/// `HeadStore`/`PackStore`, returning the list of deleted volume IDs. NEVER deletes `ESP_VOLUME_ID`
/// or `active_root_uuid`.
pub async fn delete_local_var_cowfs_volumes<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: Rc<H>,
    pack_store: Rc<P>,
    active_root_uuid: Option<&str>,
    clock: cowfs::CowFsClock,
) -> Result<Vec<String>, Error> {
    let heads = head_store.list_volumes().await.map_err(Error::from)?;
    let mut to_delete = Vec::new();
    for head in heads {
        let vid = head.volume.0.as_str();
        if vid == ESP_VOLUME_ID || active_root_uuid == Some(vid) {
            continue;
        }
        let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
            .with_arena(ArenaConfig::fixed_32mib())
            .with_defer_orphan_reap(true);
        let Ok(fs) = CowFs::open(
            Rc::clone(&head_store),
            Rc::clone(&pack_store),
            head.volume.clone(),
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await
        else {
            continue;
        };
        let is_var_role = fs.volume_role().await.ok().flatten().as_deref() == Some("var");
        let is_repart_var = fs.repart_type().await.ok().flatten().as_deref() == Some("var");
        let is_factory_reset = fs.repart_factory_reset().await.ok().flatten() == Some(true);
        let _ = fs.close_clean().await;
        if is_var_role || is_repart_var || is_factory_reset {
            to_delete.push(head.volume);
        }
    }
    let mut deleted = Vec::new();
    for vol in to_delete {
        if let Ok(snaps) = head_store.list_snapshots(&vol).await {
            for snap in snaps {
                let _ = head_store.delete_snapshot(&vol, &snap.name).await;
            }
        }
        match head_store.delete_volume(&vol).await {
            Ok(()) | Err(Errno::ENOENT) => deleted.push(vol.0),
            Err(e) => return Err(Error::from(e)),
        }
    }
    Ok(deleted)
}

/// Reset the `@var` subvolume on any unmounted local `os-cowfs` root volume in `head_store`
/// (e.g. during Stage 0 `stage0_factory_reset` before the root volume is mounted), recreating a
/// clean blank `@var` with standard FHS directories while strictly preserving `/`, `/etc`,
/// `etc_sha384`, `@home`, `@root`, and the ESP volume.
pub async fn reset_local_root_var_subvols<H: HeadStore + 'static, P: PackStore + 'static>(
    head_store: Rc<H>,
    pack_store: Rc<P>,
    active_root_uuid: Option<&str>,
    clock: cowfs::CowFsClock,
) -> Result<Vec<String>, Error> {
    let heads = head_store.list_volumes().await.map_err(Error::from)?;
    let mut to_reset = Vec::new();
    for head in heads {
        let vid = head.volume.0.as_str();
        if vid == ESP_VOLUME_ID || active_root_uuid == Some(vid) {
            continue;
        }
        let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
            .with_arena(ArenaConfig::fixed_32mib())
            .with_defer_orphan_reap(true);
        let Ok(fs) = CowFs::open(
            Rc::clone(&head_store),
            Rc::clone(&pack_store),
            head.volume.clone(),
            CowFsOpenMode::ReadOnly,
            cfg,
        )
        .await
        else {
            continue;
        };
        let has_var = fs.has_subvol("@var");
        let _ = fs.close_clean().await;
        if has_var {
            to_reset.push(head.volume);
        }
    }
    let mut reset = Vec::new();
    for vol in to_reset {
        let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
            .with_arena(ArenaConfig::fixed_32mib());
        let fs = Rc::new(
            CowFs::open(
                Rc::clone(&head_store),
                Rc::clone(&pack_store),
                vol.clone(),
                CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                cfg,
            )
            .await
            .map_err(Error::from)?,
        );
        let op_res: vfs::Result<()> = async {
            if fs.has_subvol("@var") {
                fs.delete_subvol("@var").await?;
            }
            crate::cowfs_bridge::ensure_amutable_subvols(&fs).await?;
            fs.commit_tx_group().await?;
            Ok(())
        }
        .await;
        let close_res = fs.close_clean().await;
        op_res.map_err(Error::from)?;
        close_res.map_err(Error::from)?;
        reset.push(vol.0);
    }
    Ok(reset)
}

async fn unlink_esp_credstore_host_key<H: HeadStore + 'static, P: PackStore + 'static>(
    esp: &CowFs<H, P>,
) {
    if esp.is_read_only() || esp.is_closed() {
        return;
    }
    let root_cred = Cred::root();
    if let Ok(os_dir) = esp.lookup(&root_cred, &esp.root(), "os").await
        && let Ok(cs_dir) = esp.lookup(&root_cred, &os_dir.handle, "credstore").await
        && esp
            .unlink(&root_cred, &cs_dir.handle, "host.mlkem1024.key")
            .await
            .is_ok()
    {
        let _ = esp.commit_tx_group().await;
    }
}

// ============================================================================
// Stage 2 PID 1 `systemd-soft-reboot` Helpers
// ============================================================================

/// Unmount and remove all `/run/credentials/*` RAM `tmpfs` mounts.
pub async fn teardown_run_credentials_mounts(vfs: &Vfs) -> usize {
    let Ok(dir_entries) = vfs
        .readdir(INIT, StartAnchor::Root, "/run/credentials")
        .await
    else {
        return 0;
    };
    let names: Vec<String> = dir_entries
        .into_iter()
        .map(|ent| ent.name)
        .filter(|name| name != "." && name != "..")
        .collect();

    let mut torn = 0usize;
    for name in names {
        let unit_dir = format!("/run/credentials/{name}");
        if vfs
            .umount2(INIT, &unit_dir, umount_flags::MNT_DETACH)
            .await
            .is_ok()
        {
            torn += 1;
        }
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &unit_dir, true).await;
    }
    torn
}

/// Validate that `nextroot_path` is a distinct mounted filesystem (not `/` and not a plain dir on
/// `/run`), that every currently mounted preserve-path has a directory mountpoint inside it, and
/// that `<nextroot_path><init_path>` exists and begins with `\0asm` (`[0x00, b'a', b's', b'm']`).
pub async fn validate_nextroot_mount_and_init(
    vfs: &Vfs,
    nextroot_path: &str,
    init_path: &str,
) -> Result<(), Error> {
    let run_stat = vfs
        .statat(INIT, StartAnchor::Root, "/run", false)
        .await
        .map_err(Error::from)?;
    let nr_stat = match vfs.statat(INIT, StartAnchor::Root, nextroot_path, false).await {
        Ok(st) => st,
        Err(Errno::ENOENT) => {
            return Err(Error::because(
                Errno::ENOENT,
                format!("{nextroot_path} does not exist"),
            ));
        }
        Err(e) => return Err(Error::from(e)),
    };
    if nr_stat.kind() != S_IFDIR {
        return Err(Error::because(
            Errno::ENOTDIR,
            format!("{nextroot_path} is not a directory"),
        ));
    }
    let root_stat = vfs
        .statat(INIT, StartAnchor::Root, "/", false)
        .await
        .map_err(Error::from)?;
    if nr_stat.dev == run_stat.dev || nr_stat.dev == root_stat.dev {
        return Err(Error::because(
            Errno::EINVAL,
            format!("{nextroot_path} must be a distinct mounted filesystem"),
        ));
    }

    // Verify every currently mounted path in `SOFT_REBOOT_PRESERVE_MOUNTS` has a directory
    // mountpoint inside `nextroot_path` so `Vfs::soft_reboot_move` succeeds atomically.
    for preserve in SOFT_REBOOT_PRESERVE_MOUNTS {
        if let Ok(src_st) = vfs.statat(INIT, StartAnchor::Root, preserve, false).await
            && src_st.dev != root_stat.dev
        {
            let target_dir = format!("{nextroot_path}{preserve}");
            let dst_st = vfs
                .statat(INIT, StartAnchor::Root, &target_dir, false)
                .await
                .map_err(|_| {
                    Error::because(
                        Errno::ENOENT,
                        format!("soft-reboot target missing mountpoint {target_dir}"),
                    )
                })?;
            if dst_st.kind() != S_IFDIR {
                return Err(Error::because(
                    Errno::ENOTDIR,
                    format!("soft-reboot mountpoint {target_dir} is not a directory"),
                ));
            }
        }
    }

    let full_init = format!("{nextroot_path}{init_path}");
    let init_fd = vfs
        .openat(INIT, StartAnchor::Root, &full_init, abi::O_RDONLY, 0)
        .await
        .map_err(|e| {
            Error::because(
                if e == Errno::ENOENT {
                    Errno::ENOENT
                } else {
                    Errno::ENOEXEC
                },
                format!("cannot open soft-reboot init '{full_init}' ({e:?})"),
            )
        })?;
    let mut magic = [0u8; 4];
    let n = vfs.pread(INIT, init_fd, &mut magic, 0).await.unwrap_or(0);
    let _ = vfs.close(INIT, init_fd).await;
    if n < 4 || magic != [0x00, b'a', b's', b'm'] {
        return Err(Error::because(
            Errno::ENOEXEC,
            format!("soft-reboot init '{full_init}' is not a valid Wasm executable (\\0asm)"),
        ));
    }
    Ok(())
}

/// Inspect an optional kernel descriptor placed inside a pre-staged `/run/nextroot`
/// (`/run/nextroot/usr/lib/os-kernel.json` or `/run/nextroot/boot/vmlinuz-*`).
/// Returns `Ok(None)` when absent (meaning the pre-staged root reuses the running kernel/initrd).
pub async fn inspect_nextroot_kernel_descriptor(
    vfs: &Vfs,
    nextroot_path: &str,
) -> Result<Option<WasmKernelDescriptor>, Error> {
    let primary_path = format!("{nextroot_path}{NEXTROOT_KERNEL_DESC_PATH}");
    if let Ok(raw) = read_vfs_file_bounded(vfs, &primary_path, MAX_BOOT_CTL_IOCTL_BYTES).await {
        let desc = parse_kernel_descriptor(&raw).map_err(|e| {
            Error::because(
                Errno::EINVAL,
                format!("invalid nextroot kernel descriptor {primary_path}: {e}"),
            )
        })?;
        return Ok(Some(desc));
    }
    let boot_dir = format!("{nextroot_path}/boot");
    if let Ok(batch) = vfs.readdir(INIT, StartAnchor::Root, &boot_dir).await {
        let mut names: Vec<String> = batch
            .into_iter()
            .map(|ent| ent.name)
            .filter(|name| name.starts_with("vmlinuz-") && !name.ends_with(".sig"))
            .collect();
        names.sort();
        if let Some(first) = names.first() {
            let p = format!("{boot_dir}/{first}");
            let raw = read_vfs_file_bounded(vfs, &p, MAX_BOOT_CTL_IOCTL_BYTES)
                .await
                .map_err(Error::from)?;
            let desc = parse_kernel_descriptor(&raw).map_err(|e| {
                Error::because(
                    Errno::EINVAL,
                    format!("invalid nextroot kernel descriptor {p}: {e}"),
                )
            })?;
            return Ok(Some(desc));
        }
    }
    Ok(None)
}

async fn inspect_nextroot_release_seq(vfs: &Vfs, nextroot_path: &str) -> Option<u64> {
    for rel in ["/usr/lib/os-release", "/etc/os-release"] {
        let path = format!("{nextroot_path}{rel}");
        if let Ok(raw) = read_vfs_file_bounded(vfs, &path, 64 * 1024).await
            && let Ok(text) = std::str::from_utf8(&raw)
        {
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(val) = trimmed
                    .strip_prefix("OS_RELEASE_SEQ=")
                    .or_else(|| trimmed.strip_prefix("RELEASE_SEQ="))
                {
                    let cleaned = val.trim().trim_matches('"').trim_matches('\'');
                    if let Ok(seq) = cleaned.parse::<u64>() {
                        return Some(seq);
                    }
                }
            }
        }
    }
    None
}

async fn load_bls_entry_from_boot_vfs(vfs: &Vfs, qid: &str) -> Result<BlsEntry, Error> {
    let (source, entry_id) =
        parse_qualified_bls_id(qid).map_err(|msg| Error::because(Errno::EINVAL, msg))?;
    let path = format!("/boot/loader/entries/{entry_id}");
    let raw = read_vfs_file_bounded(vfs, &path, 64 * 1024)
        .await
        .map_err(|e| Error::because(e, format!("cannot read BLS entry {path}")))?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| Error::because(Errno::EINVAL, "BLS entry is not UTF-8"))?;
    parse_bls_entry_with_source(source, &entry_id, text)
        .map_err(|msg| Error::because(Errno::EINVAL, msg))
}

async fn read_boot_kernel_desc_from_vfs(
    vfs: &Vfs,
    entry: &BlsEntry,
    trust: Option<&image::Trust>,
    security_state: &SecurityStateRecord,
) -> Result<WasmKernelDescriptor, Error> {
    let kpath = entry.kernel_path();
    let full = if kpath.starts_with("/boot/") {
        kpath.to_string()
    } else {
        format!("/boot/{}", kpath.trim_start_matches('/'))
    };
    let raw = read_vfs_file_bounded(vfs, &full, MAX_BOOT_CTL_IOCTL_BYTES)
        .await
        .map_err(|e| Error::because(e, format!("cannot read candidate kernel {full}")))?;
    let desc = parse_kernel_descriptor(&raw)
        .map_err(|e| Error::because(Errno::EINVAL, format!("invalid kernel descriptor {full}: {e}")))?;
    if let Some(t) = trust {
        let eff_trust = apply_security_state_to_trust(t, security_state);
        let sig_path = format!("{full}.sig");
        let sig = read_vfs_file_bounded(vfs, &sig_path, 64 * 1024)
            .await
            .map_err(|_| {
                Error::because(
                    Errno::EACCES,
                    format!("missing kernel signature {sig_path}"),
                )
            })?;
        eff_trust
            .verify_dual(image::SIGNING_DOMAIN_KERNEL_V4, &raw, &sig)
            .map_err(|e| {
                Error::because(
                    Errno::EACCES,
                    format!("candidate kernel signature verification failed: {e}"),
                )
            })?;
    }
    Ok(desc)
}

const MAX_EPHEMERAL_ETC_DEPTH: usize = 16;
const MAX_EPHEMERAL_ETC_ENTRIES: usize = 4096;
const MAX_EPHEMERAL_ETC_FILE_BYTES: u64 = 4 * 1024 * 1024;

const VERIFIED_SERVICE_BINS: &[&str] = &[
    "init",
    "supervise",
    "mountd",
    "exportd",
    "kubelet",
    "netd",
    "compositor",
    "desktop-shell",
    "greeter",
    "gui-sample-doc",
    "terminal",
    "files",
    "mounts",
    "settings",
    "editor",
    "preview",
    "present-app",
    "sysmon",
];

async fn read_fs_handle_bounded(
    fs: &dyn Filesystem,
    handle: &Handle,
    max_bytes: usize,
) -> vfs::Result<Vec<u8>> {
    let cred = Cred::root();
    let mut opts = OpenOptions::new();
    opts.read(true);
    let open = fs.open(&cred, handle, &opts).await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut chunk = vec![0u8; 32 * 1024];
    let res = loop {
        match fs.read_at(&open, &mut chunk, off).await {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if out.len() + n > max_bytes {
                    break Err(Errno::EFBIG);
                }
                out.extend_from_slice(&chunk[..n]);
                off += n as u64;
            }
            Err(e) => break Err(e),
        }
    };
    let _ = fs.release(&open).await;
    res.map(|()| out)
}

fn copy_fs_dir_into_memfs<'a>(
    src_fs: &'a dyn Filesystem,
    src_dir: &'a Handle,
    dst_fs: &'a MemFs,
    dst_dir: &'a Handle,
    depth: usize,
    budget: &'a mut usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = vfs::Result<()>> + 'a>> {
    Box::pin(async move {
        if depth > MAX_EPHEMERAL_ETC_DEPTH {
            return Err(Errno::ELOOP);
        }
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let entries = src_fs.read_dir(&root_cred, src_dir).await?;
        for ent in entries {
            if ent.name == "." || ent.name == ".." {
                continue;
            }
            *budget = budget.checked_sub(1).ok_or(Errno::ENOSPC)?;
            let child = match src_fs.lookup(&root_cred, src_dir, &ent.name).await {
                Ok(c) => c,
                Err(Errno::ENOENT) => continue,
                Err(e) => return Err(e),
            };
            match child.metadata.file_type {
                FileType::Dir => {
                    let dst_child = match dst_fs.lookup(&root_cred, dst_dir, &ent.name).await {
                        Ok(e) if e.metadata.file_type == FileType::Dir => e,
                        Ok(_) => {
                            let _ = dst_fs.unlink(&root_cred, dst_dir, &ent.name).await;
                            dst_fs
                                .mkdir(&root_cred, dst_dir, &ent.name, child.metadata.mode & 0o7777)
                                .await?
                        }
                        Err(Errno::ENOENT) => {
                            dst_fs
                                .mkdir(&root_cred, dst_dir, &ent.name, child.metadata.mode & 0o7777)
                                .await?
                        }
                        Err(e) => return Err(e),
                    };
                    let _ = dst_fs
                        .setattr(
                            &root_cred,
                            &dst_child.handle,
                            &SetAttr {
                                mode: Some(child.metadata.mode & 0o7777),
                                uid: Some(child.metadata.uid),
                                gid: Some(child.metadata.gid),
                                ..SetAttr::default()
                            },
                        )
                        .await;
                    copy_fs_dir_into_memfs(
                        src_fs,
                        &child.handle,
                        dst_fs,
                        &dst_child.handle,
                        depth + 1,
                        budget,
                    )
                    .await?;
                }
                FileType::File => {
                    if child.metadata.size > MAX_EPHEMERAL_ETC_FILE_BYTES {
                        return Err(Errno::EFBIG);
                    }
                    let data = read_fs_handle_bounded(
                        src_fs,
                        &child.handle,
                        MAX_EPHEMERAL_ETC_FILE_BYTES as usize,
                    )
                    .await?;
                    let _ = dst_fs.unlink(&root_cred, dst_dir, &ent.name).await;
                    let mut wopts = OpenOptions::new();
                    wopts.write(true).create(true).truncate(true);
                    let (created, open) = dst_fs
                        .create(
                            &root_cred,
                            dst_dir,
                            &ent.name,
                            child.metadata.mode & 0o7777,
                            &wopts,
                        )
                        .await?;
                    let mut off = 0u64;
                    while (off as usize) < data.len() {
                        match dst_fs
                            .write_at(&open, &data[off as usize..], WriteAt::Offset(off))
                            .await
                        {
                            Ok(w) if w.len > 0 => off += w.len as u64,
                            Ok(_) => {
                                let _ = dst_fs.release(&open).await;
                                return Err(Errno::EIO);
                            }
                            Err(e) => {
                                let _ = dst_fs.release(&open).await;
                                return Err(e);
                            }
                        }
                    }
                    dst_fs.release(&open).await?;
                    let _ = dst_fs
                        .setattr(
                            &root_cred,
                            &created.handle,
                            &SetAttr {
                                mode: Some(child.metadata.mode & 0o7777),
                                uid: Some(child.metadata.uid),
                                gid: Some(child.metadata.gid),
                                ..SetAttr::default()
                            },
                        )
                        .await;
                }
                FileType::Symlink => {
                    let target = src_fs.read_link(&root_cred, &child.handle).await?;
                    let _ = dst_fs.unlink(&root_cred, dst_dir, &ent.name).await;
                    dst_fs
                        .symlink(&root_cred, dst_dir, &ent.name, &target)
                        .await?;
                }
                _ => {}
            }
        }
        Ok(())
    })
}

async fn mount_clean_base_usr_onto(
    vfs: &Vfs,
    ext_state: Option<&Rc<RefCell<crate::ext_bridge::ExtManagerState>>>,
    nextroot_path: &str,
) -> Result<(), Error> {
    let nr_usr = format!("{nextroot_path}/usr");
    let base_usr_under_overlay = ext_state.and_then(|st| {
        let ext = st.borrow();
        if ext.overlay_mount_ids.contains_key("/usr") {
            ext.base_layers.get("/usr").cloned()
        } else {
            None
        }
    });
    if let Some(base_usr) = base_usr_under_overlay {
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let subroot = if base_usr.root == base_usr.fs.root() {
            None
        } else {
            Some((base_usr.root.clone(), "/usr".to_string()))
        };
        let backing = Rc::new(
            MountBacking::new(Rc::clone(&base_usr.fs), FsType::Image).with_ceilings(true, false),
        );
        vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            backing,
            subroot,
            "usr",
            &nr_usr,
            MountFlags {
                rdonly: true,
                nodev: true,
                ..MountFlags::default()
            },
            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
            None,
        )
        .await
        .map_err(Error::from)?;
        return Ok(());
    }
    vfs.mount(
        INIT,
        "/usr",
        &nr_usr,
        None,
        mount_flags::MS_BIND | mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
        None,
    )
    .await
    .map_err(Error::from)?;
    Ok(())
}

async fn resolve_base_dir_layer_on_vfs(vfs: &Vfs, path: &str) -> Option<OverlayLayer> {
    match vfs
        .resolve_open(INIT, StartAnchor::Root, path, abi::O_PATH)
        .await
    {
        Ok(WalkResult::Found { pin, entry, .. }) if entry.metadata.file_type == FileType::Dir => {
            Some(OverlayLayer {
                fs: Rc::clone(pin.fs()),
                root: entry.handle,
                label: format!("base:{path}"),
            })
        }
        _ => None,
    }
}

async fn read_immutable_os_release_post_pivot(
    vfs: &Vfs,
    base_etc: Option<&OverlayLayer>,
    base_usr: Option<&OverlayLayer>,
) -> Option<abi::ext_ctl::OsRelease> {
    if let Ok(WalkResult::Found { pin, entry, .. }) = vfs
        .resolve_open(INIT, StartAnchor::Root, "/", abi::O_PATH)
        .await
        && let Ok(Some(rel)) =
            crate::ext_bridge::read_immutable_os_release_opt_at(&**pin.fs(), &entry.handle).await
    {
        return Some(rel);
    }
    let cred = Cred::root();
    if let Some(etc) = base_etc
        && let Ok(ent) = etc.fs.lookup(&cred, &etc.root, "os-release").await
        && ent.metadata.file_type == FileType::File
        && ent.metadata.size <= abi::ext_ctl::MAX_OS_RELEASE_BYTES as u64
        && let Ok(bytes) = read_fs_handle_bounded(
            &*etc.fs,
            &ent.handle,
            abi::ext_ctl::MAX_OS_RELEASE_BYTES,
        )
        .await
        && let Ok(parsed) = abi::ext_ctl::OsRelease::parse_bytes(&bytes)
    {
        return Some(parsed);
    }
    if let Some(usr) = base_usr
        && let Ok(lib) = usr.fs.lookup(&cred, &usr.root, "lib").await
        && lib.metadata.file_type == FileType::Dir
        && let Ok(ent) = usr.fs.lookup(&cred, &lib.handle, "os-release").await
        && ent.metadata.file_type == FileType::File
        && ent.metadata.size <= abi::ext_ctl::MAX_OS_RELEASE_BYTES as u64
        && let Ok(bytes) = read_fs_handle_bounded(
            &*usr.fs,
            &ent.handle,
            abi::ext_ctl::MAX_OS_RELEASE_BYTES,
        )
        .await
        && let Ok(parsed) = abi::ext_ctl::OsRelease::parse_bytes(&bytes)
    {
        return Some(parsed);
    }
    None
}

async fn compute_verified_service_digests_from_usr(
    usr_fs: &dyn Filesystem,
    usr_handle: &Handle,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let cred = Cred::root();
    let Ok(bin_dir) = usr_fs.lookup(&cred, usr_handle, "bin").await else {
        return out;
    };
    if bin_dir.metadata.file_type != FileType::Dir {
        return out;
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    let mut buf = vec![0u8; 64 * 1024];
    for &name in VERIFIED_SERVICE_BINS {
        let mut entry = match usr_fs.lookup(&cred, &bin_dir.handle, name).await {
            Ok(e) => e,
            Err(Errno::ENOENT) => {
                let wasm_name = format!("{name}.wasm");
                match usr_fs.lookup(&cred, &bin_dir.handle, &wasm_name).await {
                    Ok(e) => e,
                    Err(_) => continue,
                }
            }
            Err(_) => continue,
        };
        if entry.metadata.file_type == FileType::Symlink {
            let Ok(target) = usr_fs.read_link(&cred, &entry.handle).await else {
                continue;
            };
            if target.is_empty()
                || target.contains('/')
                || target == "."
                || target == ".."
            {
                continue;
            }
            let Ok(resolved) = usr_fs.lookup(&cred, &bin_dir.handle, &target).await else {
                continue;
            };
            entry = resolved;
        }
        if entry.metadata.file_type != FileType::File
            || entry.metadata.size == 0
            || entry.metadata.size > abi::EXEC_MAX
        {
            continue;
        }
        let Ok(open) = usr_fs.open(&cred, &entry.handle, &ro).await else {
            continue;
        };
        let mut hasher = Sha384::new();
        let mut off = 0u64;
        let mut ok = true;
        loop {
            match usr_fs.read_at(&open, &mut buf, off).await {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    off += n as u64;
                    if off > abi::EXEC_MAX {
                        ok = false;
                        break;
                    }
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        let _ = usr_fs.release(&open).await;
        if ok && off > 0 {
            out.insert(format!("/usr/bin/{name}"), image::hex(&hasher.finalize()));
        }
    }
    out
}

/// Core RO check for `BOOT_IOC_SOFT_REBOOT_CHECK` (`0x5457_0607`).
pub async fn soft_reboot_check_core(
    vfs: &Vfs,
    boot_policy: &BootPolicyCell,
    boot_ctl: &BootCtlState,
    trust: Option<&image::Trust>,
    req: &BootSoftRebootCheckReq,
) -> Result<BootSoftRebootCheckResp, Error> {
    req.validate()
        .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
    let Some(locked) = boot_policy.get() else {
        return Ok(BootSoftRebootCheckResp {
            eligible: false,
            kernel_match: false,
            initrd_match: false,
            target_qualified_id: req.target_qualified_id.clone(),
            reason: Some("no active locked boot policy".into()),
        });
    };

    if let Some(ref qid) = req.target_qualified_id {
        let entry = match load_bls_entry_from_boot_vfs(vfs, qid).await {
            Ok(e) => e,
            Err(e) => {
                return Ok(BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match: false,
                    initrd_match: false,
                    target_qualified_id: Some(qid.clone()),
                    reason: Some(e.to_string()),
                });
            }
        };
        let kdesc = match read_boot_kernel_desc_from_vfs(
            vfs,
            &entry,
            trust,
            &boot_ctl.security_state,
        )
        .await
        {
            Ok(d) => d,
            Err(e) => {
                return Ok(BootSoftRebootCheckResp {
                    eligible: false,
                    kernel_match: false,
                    initrd_match: false,
                    target_qualified_id: Some(qid.clone()),
                    reason: Some(e.to_string()),
                });
            }
        };
        let release_seq =
            resolve_candidate_release_seq(&entry, Some(&kdesc), &boot_ctl.boot_state, None);
        if !boot_ctl.security_state.allows_release_seq(release_seq) {
            return Ok(BootSoftRebootCheckResp {
                eligible: false,
                kernel_match: false,
                initrd_match: false,
                target_qualified_id: Some(qid.clone()),
                reason: Some(format!(
                    "candidate release_seq {:?} is below min_release_seq {}",
                    release_seq, boot_ctl.security_state.min_release_seq
                )),
            });
        }
        let (kernel_match, initrd_match) = locked.matches_kernel_descriptor(&kdesc);
        if let Err(msg) =
            locked.check_soft_reboot_kernel_compat(&kdesc.sha384, kdesc.initramfs_sha384.as_deref())
        {
            return Ok(BootSoftRebootCheckResp {
                eligible: false,
                kernel_match,
                initrd_match,
                target_qualified_id: Some(qid.clone()),
                reason: Some(msg),
            });
        }
        if let Err(msg) = abi::boot::check_uki_requested_root_conflict(&entry, &kdesc, None, false)
            .and_then(|()| {
                let cmd = abi::boot::resolve_effective_cmdline_with_kernel(
                    &entry,
                    Some(&kdesc),
                    None,
                )?;
                abi::boot::verify_uki_cmdline_authority(&kdesc, &cmd)
            })
        {
            return Ok(BootSoftRebootCheckResp {
                eligible: false,
                kernel_match: true,
                initrd_match: true,
                target_qualified_id: Some(qid.clone()),
                reason: Some(msg),
            });
        }
        return Ok(BootSoftRebootCheckResp {
            eligible: true,
            kernel_match: true,
            initrd_match: true,
            target_qualified_id: Some(qid.clone()),
            reason: None,
        });
    }

    // No explicit BLS target: inspect pre-staged `/run/nextroot` (or an already-recorded plan).
    let init_path = boot_ctl
        .soft_reboot_plan
        .as_ref()
        .map(|p| p.init_path.as_str())
        .unwrap_or(locked.init_path.as_str());
    if let Err(e) = validate_nextroot_mount_and_init(vfs, SOFT_REBOOT_NEXTROOT_PATH, init_path).await
    {
        return Ok(BootSoftRebootCheckResp {
            eligible: false,
            kernel_match: true,
            initrd_match: true,
            target_qualified_id: Some(locked.qualified_id.clone()),
            reason: Some(e.to_string()),
        });
    }
    if let Some(nr_seq) = inspect_nextroot_release_seq(vfs, SOFT_REBOOT_NEXTROOT_PATH).await
        && !boot_ctl.security_state.allows_release_seq(Some(nr_seq))
    {
        return Ok(BootSoftRebootCheckResp {
            eligible: false,
            kernel_match: true,
            initrd_match: true,
            target_qualified_id: Some(locked.qualified_id.clone()),
            reason: Some(format!(
                "nextroot release_seq {nr_seq} is below min_release_seq {}",
                boot_ctl.security_state.min_release_seq
            )),
        });
    }
    if let Some(cand_desc) =
        inspect_nextroot_kernel_descriptor(vfs, SOFT_REBOOT_NEXTROOT_PATH).await?
    {
        let (kernel_match, initrd_match) = locked.matches_kernel_descriptor(&cand_desc);
        if let Err(msg) = locked.check_soft_reboot_kernel_compat(
            &cand_desc.sha384,
            cand_desc.initramfs_sha384.as_deref(),
        ) {
            return Ok(BootSoftRebootCheckResp {
                eligible: false,
                kernel_match,
                initrd_match,
                target_qualified_id: Some(locked.qualified_id.clone()),
                reason: Some(msg),
            });
        }
    }
    Ok(BootSoftRebootCheckResp {
        eligible: true,
        kernel_match: true,
        initrd_match: true,
        target_qualified_id: Some(
            boot_ctl
                .soft_reboot_plan
                .as_ref()
                .map(|p| p.target_qualified_id.clone())
                .unwrap_or_else(|| locked.qualified_id.clone()),
        ),
        reason: None,
    })
}

/// Core RW staging & plan creation for `BOOT_IOC_SOFT_REBOOT_PREPARE` (`0x5457_0608`).
/// Strictly enforces kernel (`uki_sha384`) and initrd (`initrd_sha384`) digest equality against
/// `boot_policy` — failing closed with `Errno::EXDEV` on ANY mismatch!
pub async fn soft_reboot_prepare_core(
    vfs: &Vfs,
    boot_policy: &BootPolicyCell,
    boot_ctl: &mut BootCtlState,
    trust: Option<&image::Trust>,
    req: &BootSoftRebootPrepareReq,
    now_sec: u64,
) -> Result<BootSoftRebootPrepareResp, Error> {
    soft_reboot_prepare_with_ctx(
        vfs,
        boot_policy,
        boot_ctl,
        trust,
        req,
        now_sec,
        &SoftRebootStageCtx::default(),
    )
    .await
}

pub(crate) async fn soft_reboot_prepare_with_ctx(
    vfs: &Vfs,
    boot_policy: &BootPolicyCell,
    boot_ctl: &mut BootCtlState,
    trust: Option<&image::Trust>,
    req: &BootSoftRebootPrepareReq,
    now_sec: u64,
    stage_ctx: &SoftRebootStageCtx,
) -> Result<BootSoftRebootPrepareResp, Error> {
    req.validate()
        .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
    let locked = boot_policy
        .get()
        .ok_or_else(|| Error::because(Errno::EPERM, "no active locked boot policy"))?
        .clone();

    // Idempotent reuse when `PREPARE(target_qualified_id: None, use_existing_nextroot: true)` is
    // called after an earlier `PREPARE` already staged a valid plan.
    if req.target_qualified_id.is_none()
        && req.use_existing_nextroot
        && let Some(ref existing) = boot_ctl.soft_reboot_plan
        && validate_nextroot_mount_and_init(vfs, &existing.nextroot_path, &existing.init_path)
            .await
            .is_ok()
    {
        return Ok(BootSoftRebootPrepareResp {
            prepared: true,
            nextroot_path: existing.nextroot_path.clone(),
            target_qualified_id: existing.target_qualified_id.clone(),
            attempt_id: existing.next_attempt.attempt_id,
            init_path: existing.init_path.clone(),
        });
    }

    let mut staged_cowfs: Option<Rc<CowFs<JsCowfsStore, JsCowfsStore>>> = None;
    let mut staged_volume_uuid: Option<String> = None;
    let mut mounted_nextroot_here = false;

    let (target_qid, source, release_seq, next_entry, mut next_policy, init_path) =
        if let Some(ref qid) = req.target_qualified_id {
            let entry = load_bls_entry_from_boot_vfs(vfs, qid).await?;
            let kdesc =
                read_boot_kernel_desc_from_vfs(vfs, &entry, trust, &boot_ctl.security_state)
                    .await?;
            let rel_seq =
                resolve_candidate_release_seq(&entry, Some(&kdesc), &boot_ctl.boot_state, None);
            if !boot_ctl.security_state.allows_release_seq(rel_seq) {
                return Err(Error::because(
                    Errno::EACCES,
                    format!(
                        "candidate '{qid}' release_seq {rel_seq:?} is below min_release_seq {}",
                        boot_ctl.security_state.min_release_seq
                    ),
                ));
            }
            // FAIL-CLOSED `EXDEV` GATE on kernel/initrd mismatch!
            locked
                .check_soft_reboot_kernel_compat(&kdesc.sha384, kdesc.initramfs_sha384.as_deref())
                .map_err(|msg| Error::because(Errno::EXDEV, msg))?;

            // Phase 5 B3: Honor BLS entry `options` even when `default_cmdline` exists on non-UKI
            // kernels, and enforce UKI root-conflict + authority checks via the shared ABI helpers.
            abi::boot::check_uki_requested_root_conflict(&entry, &kdesc, None, false)
                .map_err(|msg| Error::because(Errno::EPERM, msg))?;
            let effective_cmdline =
                abi::boot::resolve_effective_cmdline_with_kernel(&entry, Some(&kdesc), None)
                    .map_err(|msg| Error::because(Errno::EPERM, msg))?;
            abi::boot::verify_uki_cmdline_authority(&kdesc, &effective_cmdline)
                .map_err(|msg| Error::because(Errno::EPERM, msg))?;
            let init_path = parse_init_from_cmdline(&effective_cmdline);
            let mut policy = build_locked_boot_policy_with_pins(
                &entry,
                &kdesc,
                locked.extra_sidecars.clone(),
                locked.homed_signer_pins.clone(),
                &effective_cmdline,
            )?;
            policy.locked_at_stage = "soft-reboot".to_string();
            let active_entry = ActiveBootEntry {
                entry_id: entry.id.clone(),
                qualified_id: qid.clone(),
                source: entry.source.clone(),
                title: entry.title.clone(),
                version: entry.version.clone().unwrap_or_default(),
                linux: entry.kernel_path().to_string(),
                initrd: entry.initrd.clone(),
                cmdline: effective_cmdline,
                oneshot_used: false,
                fallback_used: false,
                release_seq: kdesc.effective_release_seq(),
                kernel: Some(kdesc.clone()),
            };

            // Stage `/run/nextroot` freshly when `use_existing_nextroot` is false.
            if !req.use_existing_nextroot {
                ensure_vfs_dir(vfs, SOFT_REBOOT_NEXTROOT_PATH, 0o755)
                    .await
                    .map_err(Error::from)?;
                let parsed_target = parse_root_target_from_cmdline(&active_entry.cmdline)
                    .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
                let _ = vfs
                    .umount2(
                        INIT,
                        &format!("{SOFT_REBOOT_NEXTROOT_PATH}/usr"),
                        umount_flags::MNT_DETACH,
                    )
                    .await;
                let _ = vfs
                    .umount2(INIT, SOFT_REBOOT_NEXTROOT_PATH, umount_flags::MNT_DETACH)
                    .await;
                let sys_ns = vfs.system_namespace();
                let mut root_cred = Cred::root();
                root_cred.umask = 0;

                match parsed_target {
                    abi::boot::RootTarget::Ephemeral => {
                        let mem = Rc::new(MemFs::new(
                            FsId("tmpfs:soft-reboot-nextroot".to_string()),
                            9195,
                            0,
                            0,
                            0o755,
                            Box::new(|| {
                                let ts = now_timespec();
                                (ts.sec, ts.nsec)
                            }),
                        ));
                        // Seed standard root layout, symlinks, and fallback `/etc/*` defaults so
                        // respawned PID 1 NEVER hits an empty `/etc` at `init.rs:4247`!
                        crate::local_accounts::seed_fresh_cowfs_root(&*mem)
                            .await
                            .map_err(Error::from)?;
                        let mem_root = mem.root();
                        for dir in SOFT_REBOOT_PRESERVE_MOUNTS
                            .iter()
                            .copied()
                            .chain(["/usr", "/etc", "/opt", "/.extra"])
                        {
                            let name = dir.trim_start_matches('/');
                            if mem.lookup(&root_cred, &mem_root, name).await.is_err() {
                                let _ = mem.mkdir(&root_cred, &mem_root, name, 0o755).await;
                            }
                        }
                        // Copy baked `/etc` (preferring immutable base layer from `ext_state`,
                        // falling back to live `/etc`) into the staged ephemeral root.
                        let baked_etc: Option<(Rc<dyn Filesystem>, Handle)> = stage_ctx
                            .ext_state
                            .as_ref()
                            .and_then(|st| {
                                st.borrow()
                                    .base_layers
                                    .get("/etc")
                                    .map(|l| (Rc::clone(&l.fs), l.root.clone()))
                            });
                        let src_etc = match baked_etc {
                            Some(pair) => Some(pair),
                            None => match vfs
                                .resolve_open(INIT, StartAnchor::Root, "/etc", abi::O_PATH)
                                .await
                            {
                                Ok(WalkResult::Found { pin, entry, .. })
                                    if entry.metadata.file_type == FileType::Dir =>
                                {
                                    Some((Rc::clone(pin.fs()), entry.handle))
                                }
                                _ => None,
                            },
                        };
                        if let Some((src_fs, src_handle)) = src_etc
                            && let Ok(dst_etc) = mem.lookup(&root_cred, &mem_root, "etc").await
                        {
                            let mut budget = MAX_EPHEMERAL_ETC_ENTRIES;
                            copy_fs_dir_into_memfs(
                                &*src_fs,
                                &src_handle,
                                &mem,
                                &dst_etc.handle,
                                0,
                                &mut budget,
                            )
                            .await
                            .map_err(Error::from)?;
                        }
                        let backing = Rc::new(
                            MountBacking::new(mem as Rc<dyn Filesystem>, FsType::TmpFs)
                                .with_ceilings(true, false),
                        );
                        vfs.mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            backing,
                            None,
                            "tmpfs:nextroot",
                            SOFT_REBOOT_NEXTROOT_PATH,
                            MountFlags {
                                rdonly: true,
                                nodev: true,
                                ..MountFlags::default()
                            },
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                            None,
                        )
                        .await
                        .map_err(Error::from)?;
                        mounted_nextroot_here = true;
                        if let Err(e) = mount_clean_base_usr_onto(
                            vfs,
                            stage_ctx.ext_state.as_ref(),
                            SOFT_REBOOT_NEXTROOT_PATH,
                        )
                        .await
                        {
                            let _ = vfs
                                .umount2(INIT, SOFT_REBOOT_NEXTROOT_PATH, umount_flags::MNT_DETACH)
                                .await;
                            return Err(e);
                        }
                    }
                    abi::boot::RootTarget::CowfsLocal {
                        volume_uuid,
                        subvol,
                        ..
                    } => {
                        let resolved_uuid = match volume_uuid.as_deref() {
                            None | Some("") | Some("auto") => {
                                stage_ctx.active_root_uuid.clone().ok_or_else(|| {
                                    Error::because(
                                        Errno::ENOENT,
                                        "cannot resolve root=cowfs:UUID=auto without active root volume",
                                    )
                                })?
                            }
                            Some(explicit) => explicit.to_string(),
                        };
                        if resolved_uuid.is_empty()
                            || resolved_uuid.contains(['/', '\\', '\0'])
                            || resolved_uuid == "."
                            || resolved_uuid == ".."
                        {
                            return Err(Error::because(
                                Errno::EINVAL,
                                format!("invalid CowfsLocal volume UUID '{resolved_uuid}'"),
                            ));
                        }
                        let store_opt = stage_ctx
                            .cowfs_ctx
                            .as_ref()
                            .and_then(|c| c.borrow().store.clone());
                        if let Some(store) = store_opt {
                            let clock: cowfs::CowFsClock = Rc::new(now_timespec);
                            let mut cfg = CowFsConfig::local_browser(clock)
                                .with_arena(ArenaConfig::fixed_32mib());
                            if !subvol.is_empty() {
                                cfg = cfg.with_subvol(&subvol);
                            }
                            let cf = Rc::new(
                                CowFs::open(
                                    Rc::clone(&store),
                                    Rc::clone(&store),
                                    cowtree::VolumeId(resolved_uuid.clone()),
                                    CowFsOpenMode::ReadOnly,
                                    cfg,
                                )
                                .await
                                .map_err(Error::from)?,
                            );
                            if kdesc.expected_root_kind.as_deref()
                                == Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT)
                                && let Some(expected_root) = kdesc.expected_root_sha384.as_deref()
                            {
                                let actual = cf.current_head().root.to_hex();
                                if actual != expected_root {
                                    let _ = cf.close_clean().await;
                                    return Err(Error::because(
                                        Errno::EACCES,
                                        format!(
                                            "CowfsLocal volume '{resolved_uuid}' root digest mismatch (expected {expected_root}, got {actual})"
                                        ),
                                    ));
                                }
                            }
                            let dev = Rc::new(cowfs::CowFsVolumeDevice::from_mounted(Rc::clone(&cf)));
                            let backing = Rc::new(
                                MountBacking::new(
                                    Rc::clone(&cf) as Rc<dyn Filesystem>,
                                    FsType::Cowfs,
                                )
                                .with_ceilings(true, false)
                                .with_volume_device(dev),
                            );
                            if let Err(e) = vfs
                                .mount_on_namespace(
                                    &sys_ns,
                                    &root_cred,
                                    backing,
                                    None,
                                    &format!("volume:{resolved_uuid}"),
                                    SOFT_REBOOT_NEXTROOT_PATH,
                                    MountFlags {
                                        rdonly: true,
                                        nodev: true,
                                        ..MountFlags::default()
                                    },
                                    mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                                    None,
                                )
                                .await
                            {
                                let _ = cf.close_clean().await;
                                return Err(Error::from(e));
                            }
                            staged_cowfs = Some(cf);
                        } else {
                            let mount_data = if subvol.is_empty() {
                                None
                            } else {
                                Some(format!("subvol={subvol}"))
                            };
                            vfs.mount(
                                INIT,
                                &format!("volume:{resolved_uuid}"),
                                SOFT_REBOOT_NEXTROOT_PATH,
                                Some("cowfs"),
                                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                                mount_data.as_deref(),
                            )
                            .await
                            .map_err(Error::from)?;
                        }
                        staged_volume_uuid = Some(resolved_uuid);
                        mounted_nextroot_here = true;
                        // If the mounted CowFS volume follows the split root + immutable `/usr`
                        // layout (no `/usr/bin/init` baked directly inside the CowFS volume),
                        // mount the clean un-overlaid base `/usr` RO at `/run/nextroot/usr`.
                        let next_init_full = format!("{SOFT_REBOOT_NEXTROOT_PATH}{init_path}");
                        if vfs
                            .statat(INIT, StartAnchor::Root, &next_init_full, true)
                            .await
                            .is_err()
                            && let Err(e) = mount_clean_base_usr_onto(
                                vfs,
                                stage_ctx.ext_state.as_ref(),
                                SOFT_REBOOT_NEXTROOT_PATH,
                            )
                            .await
                        {
                            let _ = vfs
                                .umount2(INIT, SOFT_REBOOT_NEXTROOT_PATH, umount_flags::MNT_DETACH)
                                .await;
                            if let Some(cf) = staged_cowfs.take() {
                                let _ = cf.close_clean().await;
                            }
                            return Err(e);
                        }
                    }
                    other => {
                        return Err(Error::because(
                            Errno::EOPNOTSUPP,
                            format!(
                                "unsupported soft-reboot root target {other:?}; pre-stage {SOFT_REBOOT_NEXTROOT_PATH} with use_existing_nextroot=true"
                            ),
                        ));
                    }
                }
            }

            (
                qid.clone(),
                entry.source.clone(),
                rel_seq,
                active_entry,
                policy,
                init_path,
            )
        } else {
            // `use_existing_nextroot: true` without explicit `target_qualified_id`.
            if let Some(cand_desc) =
                inspect_nextroot_kernel_descriptor(vfs, SOFT_REBOOT_NEXTROOT_PATH).await?
            {
                locked
                    .check_soft_reboot_kernel_compat(
                        &cand_desc.sha384,
                        cand_desc.initramfs_sha384.as_deref(),
                    )
                    .map_err(|msg| Error::because(Errno::EXDEV, msg))?;
            }
            let nr_seq = inspect_nextroot_release_seq(vfs, SOFT_REBOOT_NEXTROOT_PATH).await;
            if let Some(seq) = nr_seq
                && !boot_ctl.security_state.allows_release_seq(Some(seq))
            {
                return Err(Error::because(
                    Errno::EACCES,
                    format!(
                        "staged nextroot release_seq {seq} is below min_release_seq {}",
                        boot_ctl.security_state.min_release_seq
                    ),
                ));
            }
            let init_path = locked.init_path.clone();
            let active_entry = ActiveBootEntry {
                entry_id: locked.entry_id.clone(),
                qualified_id: locked.qualified_id.clone(),
                source: locked.source.clone(),
                title: format!("Soft-Reboot ({})", locked.entry_id),
                version: String::new(),
                linux: abi::boot::BOOT_DEFAULT_KERNEL_PATH.to_string(),
                initrd: locked
                    .initrd_sha384
                    .as_ref()
                    .map(|_| vec![abi::boot::BOOT_DEFAULT_INITRD_PATH.to_string()])
                    .unwrap_or_default(),
                cmdline: locked.effective_cmdline.clone(),
                oneshot_used: false,
                fallback_used: false,
                release_seq: nr_seq,
                kernel: None,
            };
            let rel_seq = nr_seq.or_else(|| {
                boot_ctl
                    .boot_state
                    .entries
                    .get(&locked.qualified_id)
                    .and_then(|r| r.release_seq)
            });
            let mut next_pol = locked.clone();
            next_pol.locked_at_stage = "soft-reboot".to_string();
            (
                locked.qualified_id.clone(),
                locked.source.clone(),
                rel_seq,
                active_entry,
                next_pol,
                init_path,
            )
        };

    // Always verify `/run/nextroot` is a valid mountpoint with a `\0asm` init binary and all
    // required preserve mountpoint directories.
    if let Err(err) = validate_nextroot_mount_and_init(vfs, SOFT_REBOOT_NEXTROOT_PATH, &init_path).await
    {
        if mounted_nextroot_here {
            let _ = vfs
                .umount2(
                    INIT,
                    &format!("{SOFT_REBOOT_NEXTROOT_PATH}/usr"),
                    umount_flags::MNT_DETACH,
                )
                .await;
            let _ = vfs
                .umount2(INIT, SOFT_REBOOT_NEXTROOT_PATH, umount_flags::MNT_DETACH)
                .await;
            if let Some(cf) = staged_cowfs.take() {
                let _ = cf.close_clean().await;
            }
        }
        return Err(err);
    }

    // Reserve a fresh monotonic `attempt_id` without overwriting the currently running
    // `active_attempt` until `BOOT_IOC_SOFT_REBOOT_EXEC` commits the cutover!
    let attempt_id = boot_ctl.boot_state.next_attempt_id;
    boot_ctl.boot_state.next_attempt_id = attempt_id
        .checked_add(1)
        .ok_or_else(|| Error::because(Errno::ENOSPC, "next_attempt_id overflow"))?;
    next_policy = next_policy
        .with_attempt_id(attempt_id)
        .map_err(|msg| Error::because(Errno::EINVAL, msg))?;

    let next_attempt = ActiveBootAttempt {
        attempt_id,
        qualified_id: target_qid.clone(),
        source,
        release_seq,
        uki_sha384: next_policy.uki_sha384.clone(),
        initrd_sha384: next_policy.initrd_sha384.clone(),
        started_at_sec: now_sec,
        status: BootAttemptStatus::Unblessed,
        fallback_used: false,
    };
    next_attempt
        .validate()
        .map_err(|msg| Error::because(Errno::EINVAL, msg))?;

    let plan = SoftRebootPlan {
        target_qualified_id: target_qid.clone(),
        nextroot_path: SOFT_REBOOT_NEXTROOT_PATH.to_string(),
        init_path: init_path.clone(),
        next_policy,
        next_entry,
        next_attempt,
        prepared_at_sec: now_sec,
        staged_cowfs,
        staged_volume_uuid,
    };
    boot_ctl.soft_reboot_plan = Some(plan);
    boot_ctl.mark_boot_state_dirty();

    Ok(BootSoftRebootPrepareResp {
        prepared: true,
        nextroot_path: SOFT_REBOOT_NEXTROOT_PATH.to_string(),
        target_qualified_id: target_qid,
        attempt_id,
        init_path,
    })
}

/// Commit a prepared [`SoftRebootPlan`]'s `next_attempt` into `boot_state` at `EXEC` cutover.
pub fn commit_soft_reboot_attempt(
    boot_ctl: &mut BootCtlState,
    attempt: &ActiveBootAttempt,
    now_sec: u64,
) -> Result<(), Error> {
    if let Some(rec) = boot_ctl.boot_state.entries.get_mut(&attempt.qualified_id) {
        if !rec.status.is_good() {
            rec.tries_left = rec.tries_left.saturating_sub(1);
            rec.status = BootAttemptStatus::Unblessed;
        }
        rec.tries_done = rec.tries_done.saturating_add(1);
        rec.last_attempt_id = attempt.attempt_id;
        if attempt.release_seq.is_some() {
            rec.release_seq = attempt.release_seq;
        }
        rec.updated_at_sec = now_sec;
    } else if boot_ctl.boot_state.entries.len() < MAX_BOOT_ENTRIES_TRACKED {
        boot_ctl.boot_state.entries.insert(
            attempt.qualified_id.clone(),
            BootEntryAttemptRecord {
                qualified_id: attempt.qualified_id.clone(),
                tries_left: DEFAULT_BOOT_TRIES.saturating_sub(1),
                tries_done: 1,
                status: BootAttemptStatus::Unblessed,
                release_seq: attempt.release_seq,
                last_attempt_id: attempt.attempt_id,
                last_blessed_attempt_id: None,
                updated_at_sec: now_sec,
            },
        );
    }
    boot_ctl.boot_state.active_attempt = Some(attempt.clone());
    boot_ctl
        .boot_state
        .validate()
        .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
    boot_ctl.soft_reboot_count = boot_ctl.soft_reboot_count.saturating_add(1);
    boot_ctl.mark_boot_state_dirty();
    Ok(())
}

// ============================================================================
// `Kernel` `/dev/boot-ctl` Ioctl Dispatch & `#[wasm_bindgen]` Host Bridge
// ============================================================================

impl Kernel {
    /// Dispatch `/dev/boot-ctl` (`0x5457_0601..0609`) ioctls with strict `S_IFCHR`/`rdev`,
    /// `O_PATH`, 256 KiB payload cap, `uid == 0` + writable FD, and `pid == 1 && uid == 0`
    /// (`BOOT_IOC_SOFT_REBOOT_EXEC`) gates.
    pub(crate) async fn boot_ctl_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        raw_fd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, Error> {
        let cred = vfs.process_cred(pid)?;
        let (access, is_virtual, meta) = {
            let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
            if file.access() == Access::Path {
                return Err(Errno::EBADF.into());
            }
            if file.is_virtual() {
                return Err(Errno::ENOTTY.into());
            }
            let access = file.access();
            let meta = file.metadata_as(&cred).await?;
            // Drop `file` immediately so `BOOT_IOC_SOFT_REBOOT_EXEC`'s `close_non_stdio_fds(1)`
            // and `soft_reboot_move` never see a lingering `FileRef` / `MountPin`!
            (access, false, meta)
        };
        let _ = is_virtual;
        if meta.file_type != FileType::CharDevice || meta.rdev.as_deref() != Some("boot-ctl") {
            return Err(Errno::ENOTTY.into());
        }

        let payload_bytes = if arg.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&arg).map_err(|_| Error::from(Errno::EINVAL))?
        };
        if payload_bytes.len() > MAX_BOOT_CTL_IOCTL_BYTES {
            return Err(Errno::E2BIG.into());
        }

        let mutates = boot_ctl_ioctl_mutates(request).ok_or(Errno::ENOTTY)?;
        if mutates {
            if !access.writes() {
                return Err(Errno::EBADF.into());
            }
            if cred.identity.id != 0 {
                return Err(Errno::EPERM.into());
            }
        } else if !access.reads() && cred.identity.id != 0 {
            return Err(Errno::EBADF.into());
        }

        match request {
            BOOT_IOC_STATUS => {
                let resp = {
                    let rt = self.vfs_rt.borrow();
                    BootStatusResp {
                        active_attempt: rt.boot_ctl.boot_state.active_attempt.clone(),
                        entries: rt.boot_ctl.boot_state.entries.clone(),
                        soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                        factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                    }
                };
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_BLESS => {
                let req: BootBlessReq = serde_json::from_slice(&payload_bytes)
                    .map_err(|e| Error::because(Errno::EINVAL, format!("invalid BootBlessReq: {e}")))?;
                req.validate()
                    .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
                let (resp, esp_opt, esp_ro, boot_state_snap) = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    let policy_attempt_id = rt.boot_policy.get().and_then(|p| p.attempt_id());
                    let expected_id = match (req.expected_attempt_id, policy_attempt_id) {
                        (Some(exp), Some(live)) if exp != live => {
                            return Err(Error::because(
                                Errno::ESTALE,
                                format!(
                                    "boot attempt_id mismatch against LockedBootPolicy: expected {exp}, active {live}"
                                ),
                            ));
                        }
                        (Some(exp), _) => exp,
                        (None, Some(live)) => live,
                        (None, None) => rt
                            .boot_ctl
                            .boot_state
                            .active_attempt
                            .as_ref()
                            .map(|a| a.attempt_id)
                            .ok_or_else(|| {
                                Error::because(Errno::ENOENT, "no active boot attempt to bless")
                            })?,
                    };
                    let (attempt, entry) = rt
                        .boot_ctl
                        .boot_state
                        .bless_attempt(req.action, expected_id, now_secs())
                        .map_err(|e| Error::because(e.to_errno(), e.to_string()))?;
                    rt.boot_ctl.mark_boot_state_dirty();
                    (
                        BootBlessResp { attempt, entry },
                        rt.esp_cowfs.clone(),
                        rt.esp_mount_read_only,
                        rt.boot_ctl.boot_state.clone(),
                    )
                };
                let attempt_bytes = serde_json::to_vec_pretty(&Some(&resp.attempt))
                    .map_err(|_| Error::from(Errno::EIO))?;
                let _ = ensure_vfs_dir(vfs, "/run/os", 0o755).await;
                let _ = write_vfs_file_ro(vfs, BOOT_ATTEMPT_RUNTIME_PATH, &attempt_bytes, 0o444)
                    .await;
                if let Some(esp) = esp_opt {
                    write_esp_boot_state_mirror_best_effort(&esp, esp_ro, &boot_state_snap).await;
                }
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_REGISTER_TRIES => {
                let req: BootRegisterTriesReq = serde_json::from_slice(&payload_bytes).map_err(
                    |e| {
                        Error::because(
                            Errno::EINVAL,
                            format!("invalid BootRegisterTriesReq: {e}"),
                        )
                    },
                )?;
                req.validate()
                    .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
                let (record, esp_opt, esp_ro, boot_state_snap) = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    let rec = rt
                        .boot_ctl
                        .boot_state
                        .register_tries(
                            &req.qualified_id,
                            req.tries_left,
                            req.release_seq,
                            now_secs(),
                        )
                        .map_err(|e| Error::because(e.to_errno(), e.to_string()))?;
                    rt.boot_ctl.mark_boot_state_dirty();
                    (
                        rec,
                        rt.esp_cowfs.clone(),
                        rt.esp_mount_read_only,
                        rt.boot_ctl.boot_state.clone(),
                    )
                };
                if let Some(esp) = esp_opt {
                    write_esp_boot_state_mirror_best_effort(&esp, esp_ro, &boot_state_snap).await;
                }
                serde_json::to_value(record).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_GET_SECURITY_STATE => {
                let sec = self.vfs_rt.borrow().boot_ctl.security_state.clone();
                serde_json::to_value(sec).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_SYNC_SECURITY_STATE => {
                let req: BootSyncSecurityStateReq = serde_json::from_slice(&payload_bytes)
                    .map_err(|e| {
                        Error::because(
                            Errno::EINVAL,
                            format!("invalid BootSyncSecurityStateReq: {e}"),
                        )
                    })?;
                let live_trust = {
                    let inst = self.state.borrow().instance_id.clone();
                    crate::oci_trust_for_instance(&inst).trust
                };
                let (sec_snap, advanced_trust, esp_opt, esp_ro) = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    let advanced = verify_and_sync_security_state(
                        &mut rt.boot_ctl,
                        live_trust.as_ref(),
                        &req,
                        now_secs(),
                    )?;
                    if let Some(ref t) = advanced {
                        rt.ext_state.borrow_mut().set_boot_trust(Some(t.clone()));
                    }
                    (
                        rt.boot_ctl.security_state.clone(),
                        advanced,
                        rt.esp_cowfs.clone(),
                        rt.esp_mount_read_only,
                    )
                };
                if let Some(t) = advanced_trust {
                    self.install_boot_trust(t);
                }
                let sec_bytes =
                    serde_json::to_vec_pretty(&sec_snap).map_err(|_| Error::from(Errno::EIO))?;
                let _ = ensure_vfs_dir(vfs, "/run/os", 0o755).await;
                let _ =
                    write_vfs_file_ro(vfs, SECURITY_STATE_RUNTIME_PATH, &sec_bytes, 0o444).await;
                if let Some(esp) = esp_opt {
                    write_esp_security_state_mirror_best_effort(&esp, esp_ro, &sec_snap).await;
                }
                serde_json::to_value(sec_snap).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_ADVANCE_REPO_GENERATION => {
                let req: BootAdvanceRepoGenReq = serde_json::from_slice(&payload_bytes)
                    .map_err(|e| {
                        Error::because(
                            Errno::EINVAL,
                            format!("invalid BootAdvanceRepoGenReq: {e}"),
                        )
                    })?;
                req.validate()
                    .map_err(|e| Error::because(Errno::EINVAL, e))?;
                let (sec_snap, esp_opt, esp_ro) = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    rt.boot_ctl
                        .security_state
                        .advance_repo_generation(&req.repo_id, req.repo_generation, now_secs())
                        .map_err(|e| Error::because(Errno::EPERM, e))?;
                    rt.boot_ctl.mark_security_state_dirty();
                    (
                        rt.boot_ctl.security_state.clone(),
                        rt.esp_cowfs.clone(),
                        rt.esp_mount_read_only,
                    )
                };
                let sec_bytes =
                    serde_json::to_vec_pretty(&sec_snap).map_err(|_| Error::from(Errno::EIO))?;
                let _ = ensure_vfs_dir(vfs, "/run/os", 0o755).await;
                let _ =
                    write_vfs_file_ro(vfs, SECURITY_STATE_RUNTIME_PATH, &sec_bytes, 0o444).await;
                if let Some(esp) = esp_opt {
                    write_esp_security_state_mirror_best_effort(&esp, esp_ro, &sec_snap).await;
                }
                serde_json::to_value(sec_snap).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_FACTORY_RESET => {
                let req: BootFactoryResetReq = serde_json::from_slice(&payload_bytes).map_err(
                    |e| {
                        Error::because(
                            Errno::EINVAL,
                            format!("invalid BootFactoryResetReq: {e}"),
                        )
                    },
                )?;
                let resp = self
                    .execute_factory_reset_core(Some(pid), &cred, None, &req)
                    .await?;
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_SOFT_REBOOT_CHECK => {
                let req: BootSoftRebootCheckReq = if payload_bytes.is_empty() {
                    BootSoftRebootCheckReq::default()
                } else {
                    serde_json::from_slice(&payload_bytes).map_err(|e| {
                        Error::because(
                            Errno::EINVAL,
                            format!("invalid BootSoftRebootCheckReq: {e}"),
                        )
                    })?
                };
                let live_trust = {
                    let inst = self.state.borrow().instance_id.clone();
                    crate::oci_trust_for_instance(&inst).trust
                };
                let (boot_policy_snap, boot_ctl_snap) = {
                    let rt = self.vfs_rt.borrow();
                    (
                        rt.boot_policy.clone(),
                        BootCtlState {
                            boot_state: rt.boot_ctl.boot_state.clone(),
                            security_state: rt.boot_ctl.security_state.clone(),
                            boot_state_dirty: false,
                            security_state_dirty: false,
                            soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                            factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                            soft_reboot_plan: rt.boot_ctl.soft_reboot_plan.clone(),
                            pending_soft_reboot_event: None,
                            last_auto_fallback: None,
                            committed_trust_raw: None,
                            #[cfg(test)]
                            test_remote_reset_transport: None,
                        },
                    )
                };
                let resp = soft_reboot_check_core(
                    vfs,
                    &boot_policy_snap,
                    &boot_ctl_snap,
                    live_trust.as_ref(),
                    &req,
                )
                .await?;
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_SOFT_REBOOT_PREPARE => {
                let req: BootSoftRebootPrepareReq = serde_json::from_slice(&payload_bytes)
                    .map_err(|e| {
                        Error::because(
                            Errno::EINVAL,
                            format!("invalid BootSoftRebootPrepareReq: {e}"),
                        )
                    })?;
                let live_trust = {
                    let inst = self.state.borrow().instance_id.clone();
                    crate::oci_trust_for_instance(&inst).trust
                };
                let (boot_policy_snap, mut boot_ctl_work, stage_ctx) = {
                    let rt = self.vfs_rt.borrow();
                    let active_root = rt
                        .root_cowfs
                        .as_ref()
                        .map(|r| r.volume_id().0.clone())
                        .or_else(|| rt.mounted_root.as_ref().map(|m| m.volume_uuid.clone()));
                    (
                        rt.boot_policy.clone(),
                        BootCtlState {
                            boot_state: rt.boot_ctl.boot_state.clone(),
                            security_state: rt.boot_ctl.security_state.clone(),
                            boot_state_dirty: rt.boot_ctl.boot_state_dirty,
                            security_state_dirty: rt.boot_ctl.security_state_dirty,
                            soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                            factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                            soft_reboot_plan: rt.boot_ctl.soft_reboot_plan.clone(),
                            pending_soft_reboot_event: None,
                            last_auto_fallback: None,
                            committed_trust_raw: rt.boot_ctl.committed_trust_raw.clone(),
                            #[cfg(test)]
                            test_remote_reset_transport: None,
                        },
                        SoftRebootStageCtx {
                            cowfs_ctx: Some(Rc::clone(&rt.cowfs_ctx)),
                            active_root_uuid: active_root,
                            ext_state: Some(Rc::clone(&rt.ext_state)),
                        },
                    )
                };
                let resp = soft_reboot_prepare_with_ctx(
                    vfs,
                    &boot_policy_snap,
                    &mut boot_ctl_work,
                    live_trust.as_ref(),
                    &req,
                    now_secs(),
                    &stage_ctx,
                )
                .await?;
                {
                    let mut rt = self.vfs_rt.borrow_mut();
                    rt.boot_ctl.boot_state.next_attempt_id = rt
                        .boot_ctl
                        .boot_state
                        .next_attempt_id
                        .max(boot_ctl_work.boot_state.next_attempt_id);
                    rt.boot_ctl.soft_reboot_plan = boot_ctl_work.soft_reboot_plan;
                    rt.boot_ctl.mark_boot_state_dirty();
                }
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }

            BOOT_IOC_SOFT_REBOOT_EXEC => {
                // Strictly require PID 1 AND uid 0!
                if pid != INIT || cred.identity.id != 0 {
                    return Err(Error::because(
                        Errno::EPERM,
                        "BOOT_IOC_SOFT_REBOOT_EXEC requires pid == 1 and uid == 0",
                    ));
                }
                let resp = self.execute_soft_reboot_cutover_core().await?;
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }

            _ => Err(Errno::ENOTTY.into()),
        }
    }

    /// Execute cryptographic factory reset (local `/var` + optional cloud `/var`) while strictly
    /// preserving `SecurityStateRecord` (`min_release_seq`, revocations) and
    /// `BootStateStore.next_attempt_id`.
    pub(crate) async fn execute_factory_reset_core(
        &self,
        caller_pid: Option<u32>,
        cred: &Cred,
        explicit_store: Option<Rc<JsCowfsStore>>,
        req: &BootFactoryResetReq,
    ) -> Result<BootFactoryResetResp, Error> {
        req.validate()
            .map_err(|msg| Error::because(Errno::EINVAL, msg))?;

        // 0. Phase 5 H2: When `scope == LocalAndCloudVar`, execute and authorize Cloud `/var`
        //    cryptographic factory reset FIRST BEFORE touching ANY local `/var` data (homed,
        //    LUKS2 headers/keyslots, local `os-cowfs` `var` volumes, or `/var` files). A Cloud
        //    auth/permission (`EACCES`) or transport failure therefore NEVER leaves local `/var`
        //    shredded while Cloud DEK wraps & snapshots survive intact!
        let (cloud_var_purged, purged_cloud_wraps, purged_cloud_snapshots) =
            if req.scope == BootFactoryResetScope::LocalAndCloudVar {
                let target = req.cloud_var.as_ref().ok_or_else(|| {
                    Error::because(Errno::EINVAL, "missing cloud_var target")
                })?;
                #[cfg(test)]
                let test_transport = self
                    .vfs_rt
                    .borrow()
                    .boot_ctl
                    .test_remote_reset_transport
                    .clone();
                #[cfg(not(test))]
                let test_transport = None;
                let remote_resp = crate::remote_volume_bridge::factory_reset_remote_volume(
                    Rc::clone(&self.state),
                    caller_pid,
                    cred,
                    &target.tenant,
                    &target.volume_id,
                    test_transport,
                )
                .await
                .map_err(Error::from)?;
                (
                    true,
                    remote_resp.purged_wraps,
                    remote_resp.purged_snapshots,
                )
            } else {
                (false, 0, 0)
            };

        let (
            vfs,
            dm_reg,
            root_cowfs,
            esp_cowfs,
            esp_ro,
            homed_state,
            store_opt,
            active_root_uuid,
            preserved_min_release_seq,
            preserved_next_attempt_id,
        ) = {
            let rt = self.vfs_rt.borrow();
            let store = explicit_store.or_else(|| rt.cowfs_ctx.borrow().store.clone());
            let active_root = rt
                .root_cowfs
                .as_ref()
                .map(|r| r.volume_id().0.clone())
                .or_else(|| rt.mounted_root.as_ref().map(|m| m.volume_uuid.clone()));
            (
                rt.vfs.clone(),
                Arc::clone(&rt.dm_reg),
                rt.root_cowfs.clone(),
                rt.esp_cowfs.clone(),
                rt.esp_mount_read_only,
                Rc::clone(&rt.homed_state),
                store,
                active_root,
                rt.boot_ctl.security_state.min_release_seq,
                rt.boot_ctl.boot_state.next_attempt_id,
            )
        };

        // 1. Deactivate active homed bindings so `/var/home` or `/var/lib/os` handles release.
        let active_homed_users: Vec<String> = homed_state
            .borrow()
            .active_mounts
            .keys()
            .cloned()
            .collect();
        for user in active_homed_users {
            let _ = crate::homed_bridge::deactivate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                &user,
                false,
            )
            .await;
        }
        // Teardown any runtime RAM credentials under `/run/credentials/*`.
        let _ = teardown_run_credentials_mounts(&vfs).await;

        // 2. Shred LUKS2 `dm-crypt` `/var` mappings & headers (zeroizing VolumeKey + CSPRNG
        //    overwrite of primary+secondary headers & keyslot areas + fsync).
        let luks_shredded = shred_luks2_var_mappings(&vfs, &dm_reg).await?;

        // 3. Close any mounted DPS `var` CowFs handles and unmount `/var`.
        let mut dps_var_to_close = Vec::new();
        let existing_dps = std::mem::take(&mut self.vfs_rt.borrow_mut().dps_cowfs);
        let mut keep = Vec::with_capacity(existing_dps.len());
        for fs in existing_dps {
            let is_var = fs.volume_role().await.ok().flatten().as_deref() == Some("var")
                || fs.repart_type().await.ok().flatten().as_deref() == Some("var")
                || fs.repart_factory_reset().await.ok().flatten() == Some(true);
            if is_var {
                dps_var_to_close.push(fs);
            } else {
                keep.push(fs);
            }
        }
        self.vfs_rt.borrow_mut().dps_cowfs.extend(keep);
        let _ = vfs.umount2(INIT, "/var", umount_flags::MNT_DETACH).await;
        for fs in dps_var_to_close {
            let _ = fs.close_clean().await;
        }

        // 4. Delete local `os-cowfs` `var` / `FactoryReset=yes` volumes & snapshots from store,
        //    and reset `@var` subvolumes on any unmounted local root volumes (Stage 0 factory
        //    reset runs before `root_cowfs` is mounted, so `@var` lives inside the closed local
        //    `amutable-v1` root volume!).
        let mut cowfs_var_shredded = false;
        let clock: cowfs::CowFsClock = Rc::new(now_timespec);
        if let Some(ref js_store) = store_opt {
            let deleted = delete_local_var_cowfs_volumes(
                Rc::clone(js_store),
                Rc::clone(js_store),
                active_root_uuid.as_deref(),
                Rc::clone(&clock),
            )
            .await?;
            if !deleted.is_empty() {
                cowfs_var_shredded = true;
            }
            let reset_subvols = reset_local_root_var_subvols(
                Rc::clone(js_store),
                Rc::clone(js_store),
                active_root_uuid.as_deref(),
                Rc::clone(&clock),
            )
            .await?;
            if !reset_subvols.is_empty() {
                cowfs_var_shredded = true;
            }
        }

        // 5. If local root `CowFs` has a `@var` subvolume, delete & recreate a blank `@var`!
        if let Some(ref root_fs) = root_cowfs
            && !root_fs.is_read_only()
            && !root_fs.is_closed()
            && root_fs.list_subvols().iter().any(|(name, _)| name == "@var")
        {
            let _ = root_fs.delete_subvol("@var").await;
            let _ = crate::cowfs_bridge::ensure_amutable_subvols(root_fs).await;
            let _ = root_fs.commit_tx_group().await;
            cowfs_var_shredded = true;
        }

        // 6. Shred writable `/var` directory contents (incl. `/var/lib/os/credstore*`,
        //    `/var/lib/credstore.encrypted*`) and re-provision a clean blank `/var`!
        shred_and_wipe_dir_contents(&vfs, "/var", 0).await;
        // Also unlink early-boot host credstore private key on writable ESP if present, NEVER
        // touching `/boot/os-security-state.json` or `/boot/loader/boot-state.json`!
        if let Some(ref esp) = esp_cowfs {
            if !esp_ro {
                unlink_esp_credstore_host_key(esp).await;
            }
        } else if let Some(ref js_store) = store_opt {
            let ro_cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                .with_arena(ArenaConfig::fixed_32mib())
                .with_defer_orphan_reap(true);
            let has_esp_key = if let Ok(ro_esp) = CowFs::open(
                Rc::clone(js_store),
                Rc::clone(js_store),
                cowtree::VolumeId(ESP_VOLUME_ID.to_string()),
                CowFsOpenMode::ReadOnly,
                ro_cfg,
            )
            .await
            {
                let root_cred = Cred::root();
                let found = matches!(
                    ro_esp.lookup(&root_cred, &ro_esp.root(), "os").await,
                    Ok(os_dir)
                        if matches!(
                            ro_esp.lookup(&root_cred, &os_dir.handle, "credstore").await,
                            Ok(cs_dir)
                                if ro_esp
                                    .lookup(&root_cred, &cs_dir.handle, "host.mlkem1024.key")
                                    .await
                                    .is_ok()
                        )
                );
                let _ = ro_esp.close_clean().await;
                found
            } else {
                false
            };
            if has_esp_key {
                let rw_cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(ArenaConfig::fixed_32mib());
                if let Ok(rw_esp) = CowFs::open(
                    Rc::clone(js_store),
                    Rc::clone(js_store),
                    cowtree::VolumeId(ESP_VOLUME_ID.to_string()),
                    CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    rw_cfg,
                )
                .await
                {
                    unlink_esp_credstore_host_key(&rw_esp).await;
                    let _ = rw_esp.close_clean().await;
                }
            }
        }

        // Re-provision blank `/var` (mount fresh blank tmpfs/directory when live Stage 2).
        if !req.reboot && self.vfs_rt.borrow().boot_stage == crate::boot_stage::BootStage::Stage2 {
            if luks_shredded || cowfs_var_shredded {
                let _ = ensure_vfs_dir(&vfs, "/var", 0o755).await;
                let _ = vfs
                    .mount(
                        INIT,
                        "tmpfs:var-reset",
                        "/var",
                        Some("tmpfs"),
                        mount_flags::MS_NODEV,
                        None,
                    )
                    .await;
            }
            seed_blank_var_tree(&vfs).await;
        }

        // 7. Arm reboot marker if requested.
        if req.reboot {
            self.vfs_rt.borrow_mut().boot_ctl.factory_reset_pending = true;
            let _ = ensure_vfs_dir(&vfs, "/run/os", 0o755).await;
            let _ = write_vfs_file_ro(&vfs, REBOOT_FACTORY_RESET_PATH, b"1\n", 0o444).await;
        }

        // Assert preservation invariants: `security_state` and `next_attempt_id` MUST be intact!
        let (final_min_seq, final_next_attempt) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.boot_ctl.security_state.min_release_seq,
                rt.boot_ctl.boot_state.next_attempt_id,
            )
        };
        debug_assert!(final_min_seq >= preserved_min_release_seq);
        debug_assert!(final_next_attempt >= preserved_next_attempt_id);

        Ok(BootFactoryResetResp {
            scope: req.scope,
            local_var_shredded: true,
            cloud_var_purged,
            purged_cloud_wraps,
            purged_cloud_snapshots,
            security_state_preserved: true,
            preserved_min_release_seq: final_min_seq,
            preserved_next_attempt_id: final_next_attempt,
            reboot_armed: req.reboot,
        })
    }

    /// Execute the atomic Stage 2 PID 1 `systemd-soft-reboot` cutover on this kernel instance
    /// (retiring stray processes, non-system namespaces, non-stdio FDs, runtime credentials,
    /// pivoting `/` via `Vfs::soft_reboot_move`, updating `BootPolicyCell` & `/run/os/*`, and
    /// returning `BootSoftRebootExecResp` for in-place PID 1 `execve` on the SAME Web Worker).
    pub(crate) async fn execute_soft_reboot_cutover_core(
        &self,
    ) -> Result<BootSoftRebootExecResp, Error> {
        let vfs = self.vfs_rt.borrow().vfs.clone();

        // Ensure a valid `SoftRebootPlan` exists; if caller skipped `PREPARE`, run the exact same
        // strict `use_existing_nextroot: true` validation gate before mutating any state!
        let plan = {
            let existing = self.vfs_rt.borrow().boot_ctl.soft_reboot_plan.clone();
            match existing {
                Some(p) => {
                    validate_nextroot_mount_and_init(&vfs, &p.nextroot_path, &p.init_path).await?;
                    p
                }
                None => {
                    let live_trust = {
                        let inst = self.state.borrow().instance_id.clone();
                        crate::oci_trust_for_instance(&inst).trust
                    };
                    let (boot_policy_snap, mut boot_ctl_work) = {
                        let rt = self.vfs_rt.borrow();
                        (
                            rt.boot_policy.clone(),
                            BootCtlState {
                                boot_state: rt.boot_ctl.boot_state.clone(),
                                security_state: rt.boot_ctl.security_state.clone(),
                                boot_state_dirty: rt.boot_ctl.boot_state_dirty,
                                security_state_dirty: rt.boot_ctl.security_state_dirty,
                                soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                                factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                                soft_reboot_plan: None,
                                pending_soft_reboot_event: None,
                                last_auto_fallback: None,
                                committed_trust_raw: rt.boot_ctl.committed_trust_raw.clone(),
                                #[cfg(test)]
                                test_remote_reset_transport: None,
                            },
                        )
                    };
                    let _ = soft_reboot_prepare_core(
                        &vfs,
                        &boot_policy_snap,
                        &mut boot_ctl_work,
                        live_trust.as_ref(),
                        &BootSoftRebootPrepareReq {
                            target_qualified_id: None,
                            use_existing_nextroot: true,
                        },
                        now_secs(),
                    )
                    .await?;
                    let built = boot_ctl_work
                        .soft_reboot_plan
                        .ok_or_else(|| Error::from(Errno::ENOENT))?;
                    {
                        let mut rt = self.vfs_rt.borrow_mut();
                        rt.boot_ctl.boot_state.next_attempt_id = rt
                            .boot_ctl
                            .boot_state
                            .next_attempt_id
                            .max(boot_ctl_work.boot_state.next_attempt_id);
                        rt.boot_ctl.soft_reboot_plan = Some(built.clone());
                    }
                    built
                }
            }
        };

        // Double-check kernel & initrd digest compatibility BEFORE tearing anything down!
        {
            let rt = self.vfs_rt.borrow();
            let cur = rt.boot_policy.get().ok_or_else(|| {
                Error::because(Errno::EPERM, "no active locked boot policy for soft-reboot")
            })?;
            cur.check_soft_reboot_kernel_compat(
                plan.next_policy.uki_sha384(),
                plan.next_policy.initrd_sha384(),
            )
            .map_err(|msg| Error::because(Errno::EXDEV, msg))?;
        }

        // 1. Kill and reap any stray `pid != 1` in both `LocalProcessTable` and `Vfs`.
        let stray_pids: Vec<(u32, String)> = {
            let st = self.state.borrow();
            st.table
                .all_pids()
                .into_iter()
                .filter(|&p| p != INIT)
                .map(|p| {
                    let host = st
                        .table
                        .proc(p)
                        .map(|pr| pr.owner_host.clone())
                        .unwrap_or_default();
                    (p, host)
                })
                .collect()
        };
        let now_kill = now_secs();
        for (stray, owner_host) in stray_pids {
            self.exports.release_process(stray).await;
            let _ = vfs.exit_process(stray).await;
            self.vfs_rt.borrow_mut().proc_meta.remove(&stray);
            let mut st = self.state.borrow_mut();
            if let Ok((_, rev)) = st.table.kill_with_revocations(
                &os_core::permissions::Identity::root(),
                None,
                abi::Target::Pid(stray),
                abi::SIGKILL,
                now_kill,
            ) {
                for tok in rev {
                    st.retire_revoked_remote_token(&tok);
                    if !st.pending_revocations.contains(&tok) {
                        st.pending_revocations.push(tok);
                    }
                }
            }
            if !owner_host.is_empty() {
                let _ = st.table.waitpid(&owner_host, INIT, stray as i32, 1);
                let _ = st.table.reap_init_child(
                    &owner_host,
                    &os_core::permissions::Identity::root(),
                    stray,
                );
            }
            st.proc_account_epoch.remove(&stray);
            st.explicit_proc_scope_ceilings.remove(&stray);
        }

        // 2. Drop all per-login-session namespaces, guest sessions, and cached exec/read handles.
        let (dm_reg, homed_state) = {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.sessions.clear();
            rt.pending_session_nss.clear();
            rt.guest_page = None;
            rt.shared_user_mounts.clear();
            rt.gui_pinned_fds.borrow_mut().clear();
            (Arc::clone(&rt.dm_reg), Rc::clone(&rt.homed_state))
        };

        // 3. Deactivate all active `homed` bindings and unmount all `/run/credentials/*` mounts.
        let active_homed_users: Vec<String> = homed_state
            .borrow()
            .active_mounts
            .keys()
            .cloned()
            .collect();
        for user in active_homed_users {
            let _ = crate::homed_bridge::deactivate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                &user,
                false,
            )
            .await;
        }
        let _ = teardown_run_credentials_mounts(&vfs).await;

        // 4. Retire all non-system mount namespaces.
        let _retired_ns = vfs.retire_non_system_namespaces();

        // 5. Revoke all runtime credentials (`RemoteCredRef`, scope ceilings, sudo timestamps).
        let dropped_tokens = {
            let mut st = self.state.borrow_mut();
            let mut tokens = st.table.active_remote_tokens();
            st.clear_all_remote_cred_tracking();
            st.sudo_timestamps.clear();
            st.explicit_proc_scope_ceilings.clear();
            for tok in &tokens {
                st.retire_revoked_remote_token(tok);
                if !st.pending_revocations.contains(tok) {
                    st.pending_revocations.push(tok.clone());
                }
            }
            tokens.sort();
            tokens.dedup();
            tokens
        };
        if !dropped_tokens.is_empty() {
            crate::revoke_remote_tokens_state(&self.state, dropped_tokens).await;
        }
        self.sync_vfs_proc_creds(INIT);

        // 6. Close all non-stdio FDs (`kfd > 2`) on PID 1 and flush deferred releases.
        let _closed_fds = vfs.close_non_stdio_fds(INIT).await.map_err(Error::from)?;

        // 6b. Phase 5 B3: Snapshot preserved boot trust / ESP pin state + weak reference to the
        //     pre-cutover `/usr` filesystem, then replace `rt.ext_state` with a fresh empty
        //     `ExtManagerState` and clear cached exec tickets BEFORE `soft_reboot_move` so zero
        //     stale overlay backings or pinned extension FileRefs hold old mounts across cutover!
        let (
            prev_boot_trust,
            prev_esp_pins_state,
            old_usr_weak,
            old_usr_fs_id,
            old_usr_blob_paths,
            old_trusted_service_digests,
        ) = {
            let (prev_trust, prev_esp_pins, old_usr_base_fs, usr_id, usr_blobs, trusted_digests) = {
                let mut rt = self.vfs_rt.borrow_mut();
                let (pt, pe, ouf) = {
                    let old_ext = rt.ext_state.borrow();
                    (
                        old_ext.boot_trust.clone(),
                        old_ext.esp_publisher_pins_state(),
                        old_ext.base_layers.get("/usr").map(|l| Rc::clone(&l.fs)),
                    )
                };
                rt.ext_state = Rc::new(RefCell::new(crate::ext_bridge::ExtManagerState::new()));
                rt.clear_exec_tickets();
                (
                    pt,
                    pe,
                    ouf,
                    rt.usr_fs_id.clone(),
                    Rc::clone(&rt.usr_blob_paths),
                    rt.trusted_service_digests.clone(),
                )
            };
            let resolved_old_usr: Option<Rc<dyn Filesystem>> = match old_usr_base_fs {
                Some(fs) => Some(fs),
                None => match vfs
                    .resolve_open(INIT, StartAnchor::Root, "/usr", abi::O_PATH)
                    .await
                {
                    Ok(WalkResult::Found { pin, .. }) => Some(Rc::clone(pin.fs())),
                    _ => None,
                },
            };
            let weak = resolved_old_usr.as_ref().map(Rc::downgrade);
            drop(resolved_old_usr);
            (prev_trust, prev_esp_pins, weak, usr_id, usr_blobs, trusted_digests)
        };

        // 7. Execute atomic cycle-free root pivot onto `/run/nextroot`.
        vfs.soft_reboot_move(&plan.nextroot_path, SOFT_REBOOT_PRESERVE_MOUNTS)
            .await
            .map_err(Error::from)?;

        // 7b. Phase 5 B3: Capture the newly pivoted root's pristine base layers (`/etc`, `/usr`,
        //     `/opt`), immutable `host_os_release`, base publisher pins, and verified service
        //     SHA-384 digests directly from the new root BEFORE any Stage 2 extension auto-merge!
        let base_etc_layer = resolve_base_dir_layer_on_vfs(&vfs, "/etc").await;
        let base_usr_layer = resolve_base_dir_layer_on_vfs(&vfs, "/usr").await;
        let base_opt_layer = resolve_base_dir_layer_on_vfs(&vfs, "/opt").await;
        let new_host_os_release = read_immutable_os_release_post_pivot(
            &vfs,
            base_etc_layer.as_ref(),
            base_usr_layer.as_ref(),
        )
        .await;
        let new_base_publisher_pins = match &base_etc_layer {
            Some(etc_l) => crate::ext_bridge::read_base_publisher_pins(&*etc_l.fs, &etc_l.root)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let live_trust = {
            let inst = self.state.borrow().instance_id.clone();
            crate::oci_trust_for_instance(&inst).trust
        }
        .or(prev_boot_trust);
        let volatile = plan.next_policy.volatile_mode;
        vfs.set_volatile_overlay_allowed(volatile);

        let mut fresh_ext = crate::ext_bridge::ExtManagerState::new();
        fresh_ext.configure_boot(
            new_host_os_release,
            volatile,
            plan.next_policy.sysext_selectors.clone(),
            plan.next_policy.confext_selectors.clone(),
            live_trust.clone(),
            new_base_publisher_pins,
        );
        fresh_ext.set_esp_publisher_pins_state(prev_esp_pins_state);
        if let Some(ref etc_l) = base_etc_layer {
            fresh_ext.set_base_layer("/etc", etc_l.clone());
        }
        if let Some(ref usr_l) = base_usr_layer {
            fresh_ext.set_base_layer("/usr", usr_l.clone());
        }
        if let Some(ref opt_l) = base_opt_layer {
            fresh_ext.set_base_layer("/opt", opt_l.clone());
        }

        // If the new boot policy enables `systemd.volatile=yes`, mount fresh ephemeral tmpfs upper
        // overlays over the newly captured base layers so writes remain volatile-only.
        if volatile {
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            for (hier, label, layer_opt) in [
                ("/etc", "etc", &base_etc_layer),
                ("/usr", "usr", &base_usr_layer),
                ("/opt", "opt", &base_opt_layer),
            ] {
                if let Some(base_l) = layer_opt
                    && let Ok(u) = crate::ext_bridge::make_ephemeral_volatile_upper(
                        label,
                        Box::new(|| {
                            let ts = now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    )
                    .await
                    && let Ok((ov_backing, ov_flags, ov_locked)) =
                        crate::ext_bridge::build_hierarchy_overlay(
                            hier,
                            vec![base_l.clone()],
                            Some(u.clone()),
                        )
                    && let Ok(ov_id) = vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            Rc::clone(&ov_backing),
                            None,
                            "overlay",
                            hier,
                            ov_flags,
                            ov_locked,
                            None,
                        )
                        .await
                {
                    fresh_ext.volatile_uppers.insert(hier.to_string(), u);
                    fresh_ext.record_overlay_mount(hier, ov_id, ov_backing);
                }
            }
        }

        // Recompute `usr_fs_id`, `usr_blob_paths`, and `trusted_service_digests` cleanly for the
        // newly mounted `/usr` so PID 1 retains `meta.supervisor == true` on `reexec` and system
        // services retain `verified_service == true` across OS version switches!
        let (new_usr_fs_id, new_usr_blob_paths, new_trusted_service_digests) =
            if let Some(ref usr_l) = base_usr_layer {
                let new_id = usr_l.fs.id().clone();
                let same_usr_instance = old_usr_weak
                    .as_ref()
                    .and_then(|w| w.upgrade())
                    .is_some_and(|old| Rc::ptr_eq(&old, &usr_l.fs));
                if same_usr_instance && new_id == old_usr_fs_id && !old_usr_blob_paths.is_empty() {
                    (new_id, old_usr_blob_paths, HashMap::new())
                } else {
                    let mut digests =
                        compute_verified_service_digests_from_usr(&*usr_l.fs, &usr_l.root).await;
                    if digests.is_empty()
                        && same_usr_instance
                        && new_id == old_usr_fs_id
                        && !old_trusted_service_digests.is_empty()
                    {
                        digests = old_trusted_service_digests;
                    }
                    (new_id, Rc::new(HashMap::new()), digests)
                }
            } else {
                (old_usr_fs_id, Rc::new(HashMap::new()), HashMap::new())
            };

        // Reload base `/etc/os/homed-keys` + pinned `/boot/homed-keys` for the newly pivoted root.
        let etc_homed_keys = match &base_etc_layer {
            Some(etc_l) => crate::homed_bridge::read_base_etc_homed_signers(&*etc_l.fs, &etc_l.root)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let mut esp_homed_pins = Vec::new();
        for pin in &plan.next_policy.homed_signer_pins {
            if let Ok(raw) = read_vfs_file_bounded(&vfs, &pin.path, MAX_BOOT_CTL_IOCTL_BYTES).await
            {
                esp_homed_pins.push((pin.clone(), raw));
            }
        }
        if !etc_homed_keys.is_empty() || !esp_homed_pins.is_empty() || live_trust.is_some() {
            let _ = homed_state.borrow_mut().load_pinned_signers(
                live_trust.as_ref(),
                &etc_homed_keys,
                &esp_homed_pins,
            );
        }

        // 8. Swap `BootPolicyCell`, commit `attempt_id`, increment `soft_reboot_count`, install
        //    fresh `ext_state`, update `/usr` trust state & `root_cowfs`, and queue cutover event.
        let now = now_secs();
        let (resp, esp_opt, esp_ro, boot_state_snap) = {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.ext_state = Rc::new(RefCell::new(fresh_ext));
            rt.usr_fs_id = new_usr_fs_id;
            rt.usr_blob_paths = new_usr_blob_paths;
            rt.trusted_service_digests = new_trusted_service_digests;
            if let Some(cf) = plan.staged_cowfs.clone() {
                rt.root_dirty_guard = None;
                rt.root_cowfs = Some(cf);
                if let Some(ref vol_uuid) = plan.staged_volume_uuid {
                    rt.mounted_root = Some(crate::boot_stage::MountedRootInfo {
                        fstype: "cowfs".to_string(),
                        volume_uuid: vol_uuid.clone(),
                        forked_from: None,
                        base_epoch: 0,
                        ephemeral_if_unmodified: false,
                        first_boot_seeded: false,
                        writer_mode: crate::boot_stage::BootWriterMode::Exclusive,
                        mounted_at: now,
                    });
                }
            } else if let Some(ref vol_uuid) = plan.staged_volume_uuid {
                rt.root_dirty_guard = None;
                rt.root_cowfs = None;
                rt.mounted_root = Some(crate::boot_stage::MountedRootInfo {
                    fstype: "cowfs".to_string(),
                    volume_uuid: vol_uuid.clone(),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    first_boot_seeded: false,
                    writer_mode: crate::boot_stage::BootWriterMode::Exclusive,
                    mounted_at: now,
                });
            } else if matches!(plan.next_policy.root_target, abi::boot::RootTarget::Ephemeral) {
                rt.root_dirty_guard = None;
                rt.root_cowfs = None;
                rt.mounted_root = Some(crate::boot_stage::MountedRootInfo {
                    fstype: "tmpfs".to_string(),
                    volume_uuid: "ephemeral".to_string(),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: true,
                    first_boot_seeded: true,
                    writer_mode: crate::boot_stage::BootWriterMode::ForkOnBusy,
                    mounted_at: now,
                });
            }
            rt.boot_policy
                .replace_for_soft_reboot(plan.next_policy.clone())?;
            rt.active_boot_entry = Some(plan.next_entry.clone());
            rt.boot_ctl.soft_reboot_plan = None;
            commit_soft_reboot_attempt(&mut rt.boot_ctl, &plan.next_attempt, now)?;
            let exec_resp = BootSoftRebootExecResp {
                reexec_path: plan.init_path.clone(),
                soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                attempt_id: plan.next_attempt.attempt_id,
            };
            rt.boot_ctl.pending_soft_reboot_event = Some(exec_resp.clone());
            (
                exec_resp,
                rt.esp_cowfs.clone(),
                rt.esp_mount_read_only,
                rt.boot_ctl.boot_state.clone(),
            )
        };
        self.vfs_rt.borrow_mut().clear_negative_account_caches();
        self.refresh_local_account_caches(&vfs).await;

        // 9. Rewrite `/run/os/{boot-policy,boot-entry,boot-attempt,security-state}.json`,
        //    `/run/os/soft-reboot-count`, `/proc/cmdline`, and clear stale `/run/os/boot-healthy`.
        let _ = vfs
            .unlinkat(INIT, StartAnchor::Root, "/run/os/boot-healthy", false)
            .await;
        rewrite_locked_boot_policy_file_for_soft_reboot(&vfs, &plan.next_policy).await?;
        let entry_bytes =
            serde_json::to_vec_pretty(&plan.next_entry).map_err(|_| Error::from(Errno::EIO))?;
        write_vfs_file_ro(&vfs, ACTIVE_BOOT_ENTRY_PATH, &entry_bytes, 0o444)
            .await
            .map_err(Error::from)?;
        let runtime_ctl_snap = {
            let rt = self.vfs_rt.borrow();
            BootCtlState {
                boot_state: rt.boot_ctl.boot_state.clone(),
                security_state: rt.boot_ctl.security_state.clone(),
                boot_state_dirty: false,
                security_state_dirty: false,
                soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                soft_reboot_plan: None,
                pending_soft_reboot_event: None,
                last_auto_fallback: None,
                committed_trust_raw: None,
                #[cfg(test)]
                test_remote_reset_transport: None,
            }
        };
        publish_boot_ctl_runtime_files(&vfs, &runtime_ctl_snap).await?;
        if let Some(esp) = esp_opt {
            write_esp_boot_state_mirror_best_effort(&esp, esp_ro, &boot_state_snap).await;
        }

        emit_soft_reboot_event(&resp);
        Ok(resp)
    }
    /// Derive the effective Stage 0 credential for `stage0_factory_reset`: for `LocalAndCloudVar`,
    /// only attach the active cloud session's `page_token` when the session is live and grants
    /// explicit RW volume scope for `target.volume_id` (Phase 5 H2).
    fn stage0_factory_reset_cred(&self, req: &BootFactoryResetReq) -> Cred {
        let mut cred = Cred::root();
        if let Some(cs) = self.state.borrow().cloud_session.as_ref()
            && !cs.revoked
            && !cs.page_token.is_empty()
        {
            let allow_token = match (&req.scope, &req.cloud_var) {
                (BootFactoryResetScope::LocalAndCloudVar, Some(target)) => {
                    cs.scope.allows_volume(&target.volume_id, true)
                }
                _ => true,
            };
            if allow_token {
                cred.token = Some(cs.page_token.clone());
            }
        }
        cred
    }
}

#[wasm_bindgen]
impl Kernel {
    /// Hydrate / monotonically merge persisted `BootStateStore` JSON from host IndexedDB
    /// (`os-boot-profile-v1/boot_state`) before Stage 0 selection.
    pub fn set_boot_state_json(&self, json_str: &str) -> Result<(), JsValue> {
        let parsed: BootStateStore = serde_json::from_str(json_str)
            .map_err(|e| fail(Error::because(Errno::EINVAL, format!("invalid boot_state JSON: {e}"))))?;
        parsed
            .validate()
            .map_err(|msg| fail(Error::because(Errno::EINVAL, msg)))?;
        let mut rt = self.vfs_rt.borrow_mut();
        merge_boot_state_monotonic(&mut rt.boot_ctl.boot_state, &parsed);
        Ok(())
    }

    /// Return the current authoritative `BootStateStore` serialized as JSON.
    pub fn get_boot_state_json(&self) -> String {
        serde_json::to_string(&self.vfs_rt.borrow().boot_ctl.boot_state)
            .unwrap_or_else(|_| "{}".to_string())
    }

    /// Return pending mutated `BootStateStore` JSON if changed since the last flush, clearing the
    /// dirty flag.
    pub fn take_pending_boot_state_json(&self) -> Option<String> {
        let mut rt = self.vfs_rt.borrow_mut();
        if !rt.boot_ctl.boot_state_dirty {
            return None;
        }
        rt.boot_ctl.boot_state_dirty = false;
        serde_json::to_string(&rt.boot_ctl.boot_state).ok()
    }

    /// Hydrate / monotonically merge persisted `SecurityStateRecord` JSON from host IndexedDB
    /// (`os-boot-profile-v1/security_state`) outside `/var`. Never lowers `min_release_seq` or
    /// drops revocations.
    pub fn set_security_state_json(&self, json_str: &str) -> Result<(), JsValue> {
        let parsed: SecurityStateRecord = serde_json::from_str(json_str).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid security_state JSON: {e}"),
            ))
        })?;
        parsed
            .validate()
            .map_err(|msg| fail(Error::because(Errno::EINVAL, msg)))?;
        let mut rt = self.vfs_rt.borrow_mut();
        rt.boot_ctl.security_state.merge_monotonic(&parsed);
        Ok(())
    }

    /// Return the current effective `SecurityStateRecord` serialized as JSON.
    pub fn get_security_state_json(&self) -> String {
        serde_json::to_string(&self.vfs_rt.borrow().boot_ctl.security_state)
            .unwrap_or_else(|_| "{}".to_string())
    }

    /// Return pending advanced `SecurityStateRecord` JSON if mutated since the last flush,
    /// clearing the dirty flag.
    pub fn take_pending_security_state_json(&self) -> Option<String> {
        let mut rt = self.vfs_rt.borrow_mut();
        if !rt.boot_ctl.security_state_dirty {
            return None;
        }
        rt.boot_ctl.security_state_dirty = false;
        serde_json::to_string(&rt.boot_ctl.security_state).ok()
    }

    /// Stage 0 / Host cryptographic factory reset (`local_var_only` or `local_and_cloud_var`).
    /// Validates `confirm == "FACTORY-RESET"`, shreds local `/var` (LUKS2 headers/keyslots +
    /// local `os-cowfs` `var` volumes/snapshots), optionally purges Cloud `/var` wraps & snapshots,
    /// and strictly preserves `SecurityStateRecord` (`min_release_seq`, revocations) and
    /// `BootStateStore.next_attempt_id`.
    pub async fn stage0_factory_reset(
        &self,
        store: Option<JsValue>,
        req_json: String,
    ) -> Result<String, JsValue> {
        let _guard = self.esp_lock.lock().await;
        let req: BootFactoryResetReq = serde_json::from_str(&req_json).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid BootFactoryResetReq JSON: {e}"),
            ))
        })?;
        let explicit_store = store
            .filter(|v| !v.is_null() && !v.is_undefined())
            .map(|obj| Rc::new(JsCowfsStore { obj }));
        if let Some(ref s) = explicit_store {
            self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(s));
        }
        let cred = self.stage0_factory_reset_cred(&req);
        let resp = self
            .execute_factory_reset_core(None, &cred, explicit_store, &req)
            .await
            .map_err(fail)?;
        serde_json::to_string(&resp).map_err(|_| fail(Error::from(Errno::EIO)))
    }

    /// Return the latest completed Stage 2 `BootSoftRebootExecResp` JSON once per cutover
    /// (clearing the pending flag) so `web/kernel/client.js` detects in-place PID 1 `reexec` on
    /// the SAME Web Worker without restarting the Worker or reloading the page.
    pub fn take_soft_reboot_event(&self) -> Option<String> {
        let ev = self
            .vfs_rt
            .borrow_mut()
            .boot_ctl
            .pending_soft_reboot_event
            .take()?;
        serde_json::to_string(&ev).ok()
    }

    /// Direct JS-callable fallback wrapper for executing Stage 2 soft-reboot cutover (returning
    /// `BootSoftRebootExecResp` JSON).
    pub async fn stage2_soft_reboot_exec(&self) -> Result<String, JsValue> {
        let resp = self
            .execute_soft_reboot_cutover_core()
            .await
            .map_err(fail)?;
        serde_json::to_string(&resp).map_err(|_| fail(Error::from(Errno::EIO)))
    }
}

/// Build the `stage0_inspect` additive JSON fields (`boot_attempts`, `security_floor`,
/// `auto_fallback`) from `boot_ctl` and the inspected ESP entries.
pub(crate) fn stage0_boot_ctl_json_fields(
    boot_ctl: &BootCtlState,
    selected: &BlsEntry,
    entries: &[BlsEntry],
    release_seq_hint: Option<u64>,
) -> (Value, Value, Value) {
    let attempts = serde_json::to_value(&boot_ctl.boot_state.entries).unwrap_or_else(|_| json!({}));
    let floor = serde_json::to_value(boot_ctl.security_floor_summary()).unwrap_or_else(|_| json!({}));
    let preview = preview_stage0_auto_fallback(boot_ctl, selected, entries, release_seq_hint)
        .or_else(|| boot_ctl.last_auto_fallback.clone());
    let fallback = serde_json::to_value(preview).unwrap_or(Value::Null);
    (attempts, floor, fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::boot_ctl::{BootAttemptStatus, BootBlessAction, CloudVarTarget};
    use abi::contract::cowfs_ioctl;
    use abi::remote_volume::{
        FactoryResetResp, Operation as RemoteVolOp, Request as RemoteVolReq,
        Response as RemoteVolResp,
    };
    use abi::repart::RepartPartitionType;
    use abi::volume::{RepartGrowReq, RepartGrowResp, RepartListResp, VolumeRole};
    use cowfs::{RemoteHttpReply, RemoteVolumeTransport};
    use kernel::proc_table::{LocalCred, SpawnSpec};
    use os_core::permissions::Identity;
    use vfs::{BoxFuture, SetAttr, now_or_never};

    const WASM_STUB: &[u8] = b"\0asm\x01\x00\x00\x00";

    fn make_test_luks2_image(total_bytes: usize, pass: &[u8]) -> Vec<u8> {
        let mut raw = vec![0u8; total_bytes];
        let mut cur = std::io::Cursor::new(raw.as_mut_slice());
        os_luks2::format_to_writer(
            &mut cur,
            pass,
            &os_luks2::FormatOptions {
                data_offset: Some(1024 * 1024),
                hdr_size: Some(65_536),
                kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                    hash: "sha512".into(),
                    iterations: 1_000,
                },
                ..os_luks2::FormatOptions::default()
            },
        )
        .expect("format test LUKS2 image");
        raw
    }

    fn test_locked_policy(
        qualified_id: &str,
        uki_sha384: &str,
        initrd_sha384: Option<&str>,
        attempt_id: u64,
    ) -> LockedBootPolicy {
        let (source, entry_id) = parse_qualified_bls_id(qualified_id).expect("valid qid");
        let entry = BlsEntry {
            id: entry_id,
            source,
            qualified_id: qualified_id.into(),
            title: "Test OS".into(),
            version: Some("1.0".into()),
            linux: abi::boot::BOOT_DEFAULT_KERNEL_PATH.into(),
            initrd: initrd_sha384
                .map(|_| vec![abi::boot::BOOT_DEFAULT_INITRD_PATH.into()])
                .unwrap_or_default(),
            options: vec!["root=ephemeral".into(), "init=/usr/bin/init".into()],
            sort_key: None,
            machine_id: None,
            architecture: None,
        };
        let desc = WasmKernelDescriptor {
            abi_version: abi::boot::KERNEL_ABI_VERSION,
            kind: abi::boot::KERNEL_KIND_KERNEL.into(),
            name: "test-kernel".into(),
            version: "1.0".into(),
            architecture: "wasm32".into(),
            wasm_path: "/client_kernel_bg.wasm".into(),
            sha384: uki_sha384.into(),
            initramfs: initrd_sha384.map(|_| abi::boot::BOOT_DEFAULT_INITRD_PATH.into()),
            initramfs_sha384: initrd_sha384.map(str::to_string),
            default_cmdline: Some("root=ephemeral init=/usr/bin/init".into()),
            expected_root_sha384: None,
            expected_root_kind: None,
            release_seq: None,
            js_glue_path: None,
            js_glue_sha384: None,
            capabilities: Vec::new(),
        };
        build_locked_boot_policy(&entry, &desc, Vec::new(), "root=ephemeral init=/usr/bin/init")
            .expect("build locked policy")
            .with_attempt_id(attempt_id)
            .expect("attach attempt_id")
    }

    #[test]
    fn boot_ctl_security_gates_reject_non_boot_ctl_opath_oversized_non_root_and_non_pid1_exec() {
        let kernel = Kernel::new("boot-p5-gates", "inst-p5-gates").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];
        now_or_never(async {
            // 1. Wrong char device (`/dev/null`) MUST fail with `ENOTTY`.
            let null_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    null_fd,
                    BOOT_IOC_STATUS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ENOTTY);
            vfs.close(INIT, null_fd).await.unwrap();

            // 2. `O_PATH` descriptor on `/dev/boot-ctl` MUST fail with `EBADF`.
            let path_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/boot-ctl",
                    abi::O_PATH | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    path_fd,
                    BOOT_IOC_STATUS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EBADF);
            vfs.close(INIT, path_fd).await.unwrap();

            // 3. Oversized payload (> 256 KiB) MUST fail with `E2BIG`.
            let rw_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            let oversized = json!({ "pad": "A".repeat(MAX_BOOT_CTL_IOCTL_BYTES + 64) });
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    rw_fd,
                    BOOT_IOC_STATUS,
                    oversized,
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::E2BIG);
            vfs.close(INIT, rw_fd).await.unwrap();

            // 4. Read-only FD on mutating ioctl MUST fail with `EBADF`, while RO ioctl works.
            let ro_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDONLY, 0)
                .await
                .unwrap();
            kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ro_fd,
                    BOOT_IOC_STATUS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .expect("BOOT_IOC_STATUS allowed on RO fd");
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ro_fd,
                    BOOT_IOC_REGISTER_TRIES,
                    json!({"qualified_id": "local:os-v1.conf", "tries_left": 3}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EBADF);
            vfs.close(INIT, ro_fd).await.unwrap();

            // 5. Non-root (`uid == 1000`) even with writable fd (`chmod 0666`) is allowed on RO
            //    ioctls (`STATUS`, `GET_SECURITY_STATE`) and MUST get `EPERM` on all mutating ops.
            vfs.setattrat(
                INIT,
                StartAnchor::Root,
                "/dev/boot-ctl",
                &SetAttr {
                    mode: Some(0o666),
                    ..SetAttr::default()
                },
                true,
            )
            .await
            .unwrap();
            let user_pid = 42u32;
            let user_cred = Cred {
                identity: Identity {
                    id: 1000,
                    group: 1000,
                    groups: [1000].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            vfs.spawn_process(
                user_pid,
                INIT,
                user_cred,
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();
            let u_fd = vfs
                .openat(user_pid, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            kernel
                .eval_ioctl(
                    &vfs,
                    user_pid,
                    false,
                    u_fd,
                    BOOT_IOC_STATUS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .expect("non-root RO status allowed");
            kernel
                .eval_ioctl(
                    &vfs,
                    user_pid,
                    false,
                    u_fd,
                    BOOT_IOC_GET_SECURITY_STATE,
                    json!({}),
                    &empty_refs,
                )
                .await
                .expect("non-root RO security state allowed");
            for (req_code, payload) in [
                (
                    BOOT_IOC_REGISTER_TRIES,
                    json!({"qualified_id": "local:os-v1.conf", "tries_left": 3}),
                ),
                (
                    BOOT_IOC_BLESS,
                    json!({"action": "good", "expected_attempt_id": 1}),
                ),
                (
                    BOOT_IOC_SYNC_SECURITY_STATE,
                    json!({"trust_json": "{}"}),
                ),
                (
                    BOOT_IOC_FACTORY_RESET,
                    json!({"scope": "local_var_only", "confirm": "FACTORY-RESET"}),
                ),
                (
                    BOOT_IOC_SOFT_REBOOT_PREPARE,
                    json!({"use_existing_nextroot": true}),
                ),
                (BOOT_IOC_SOFT_REBOOT_EXEC, json!({})),
            ] {
                let err = kernel
                    .eval_ioctl(
                        &vfs,
                        user_pid,
                        false,
                        u_fd,
                        req_code,
                        payload,
                        &empty_refs,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.errno,
                    Errno::EPERM,
                    "mutating boot-ctl ioctl 0x{req_code:x} must reject uid != 0 with EPERM"
                );
            }
            vfs.close(user_pid, u_fd).await.unwrap();
            let _ = vfs.exit_process(user_pid).await;

            // 6. Root (`uid == 0`) with `pid != 1` MUST still be rejected with `EPERM` on
            //    `BOOT_IOC_SOFT_REBOOT_EXEC`!
            let root_child_pid = 22u32;
            vfs.spawn_process(
                root_child_pid,
                INIT,
                Cred::root(),
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();
            let rc_fd = vfs
                .openat(
                    root_child_pid,
                    StartAnchor::Root,
                    "/dev/boot-ctl",
                    abi::O_RDWR,
                    0,
                )
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    root_child_pid,
                    false,
                    rc_fd,
                    BOOT_IOC_SOFT_REBOOT_EXEC,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(
                err.errno,
                Errno::EPERM,
                "BOOT_IOC_SOFT_REBOOT_EXEC must strictly require pid == 1"
            );
            vfs.close(root_child_pid, rc_fd).await.unwrap();
            let _ = vfs.exit_process(root_child_pid).await;
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_bless_register_tries_and_attempt_id_estale_enforcement() {
        let kernel = Kernel::new("boot-p5-bless", "inst-p5-bless").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];

        // Hydrate initial state via JS hook and confirm monotonic merge.
        let seed_store = BootStateStore {
            next_attempt_id: 10,
            ..Default::default()
        };
        let seed_json = serde_json::to_string(&seed_store).unwrap();
        kernel.set_boot_state_json(&seed_json).unwrap();
        assert!(kernel.take_pending_boot_state_json().is_none());

        now_or_never(async {
            let fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // 1. Register tries for a newly installed entry via `BOOT_IOC_REGISTER_TRIES`.
            let reg_val = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    fd,
                    BOOT_IOC_REGISTER_TRIES,
                    serde_json::to_value(&BootRegisterTriesReq {
                        qualified_id: "local:os-v2.conf".into(),
                        tries_left: 3,
                        release_seq: Some(2),
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .expect("register tries");
            let reg_rec: abi::boot_ctl::BootEntryAttemptRecord =
                serde_json::from_value(reg_val).unwrap();
            assert_eq!(reg_rec.tries_left, 3);
            assert_eq!(reg_rec.release_seq, Some(2));
            assert_eq!(reg_rec.status, BootAttemptStatus::Unblessed);
            assert!(
                kernel.take_pending_boot_state_json().is_some(),
                "register_tries must mark boot_state pending for IDB persistence"
            );
            assert!(kernel.take_pending_boot_state_json().is_none());

            // 2. Begin a live boot attempt (`attempt_id = 10`) and bind into `LockedBootPolicy`.
            let attempt = {
                let mut rt = kernel.vfs_rt.borrow_mut();
                let min_seq = rt.boot_ctl.security_state.min_release_seq;
                let outcome = rt
                    .boot_ctl
                    .boot_state
                    .begin_attempt_or_fallback(
                        "local:os-v2.conf",
                        &[BootCandidate {
                            qualified_id: "local:os-v2.conf".into(),
                            source: abi::boot::BlsEntrySource::Local,
                            release_seq: Some(2),
                            uki_sha384: "aa".repeat(48),
                            initrd_sha384: Some("bb".repeat(48)),
                            signature_valid: true,
                        }],
                        min_seq,
                        1_700_000_100,
                    )
                    .expect("begin attempt");
                assert_eq!(outcome.attempt.attempt_id, 10);
                let policy = test_locked_policy(
                    "local:os-v2.conf",
                    &"aa".repeat(48),
                    Some(&"bb".repeat(48)),
                    outcome.attempt.attempt_id,
                );
                rt.boot_policy.lock(policy).unwrap();
                outcome.attempt
            };

            // 3. `BOOT_IOC_STATUS` reflects the live attempt and decremented tries_left (2).
            let st_val = kernel
                .eval_ioctl(&vfs, INIT, false, fd, BOOT_IOC_STATUS, json!({}), &empty_refs)
                .await
                .unwrap();
            let status: BootStatusResp = serde_json::from_value(st_val).unwrap();
            assert_eq!(
                status.active_attempt.as_ref().map(|a| a.attempt_id),
                Some(attempt.attempt_id)
            );
            assert_eq!(status.entries["local:os-v2.conf"].tries_left, 2);

            // 4. `BOOT_IOC_BLESS` with stale `expected_attempt_id` MUST fail with `ESTALE`!
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    fd,
                    BOOT_IOC_BLESS,
                    serde_json::to_value(&BootBlessReq {
                        action: BootBlessAction::Good,
                        expected_attempt_id: Some(999),
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ESTALE);

            // 5. `BOOT_IOC_BLESS` with exact live `attempt_id` transitions entry to `Good`,
            //    updates `/run/os/boot-attempt.json`, and marks pending IDB flush!
            let bless_val = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    fd,
                    BOOT_IOC_BLESS,
                    serde_json::to_value(&BootBlessReq {
                        action: BootBlessAction::Good,
                        expected_attempt_id: Some(attempt.attempt_id),
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .expect("bless active attempt");
            let bless: BootBlessResp = serde_json::from_value(bless_val).unwrap();
            assert_eq!(bless.attempt.status, BootAttemptStatus::Good);
            assert_eq!(bless.entry.status, BootAttemptStatus::Good);
            assert!(kernel.take_pending_boot_state_json().is_some());

            let raw_run = read_vfs_file_bounded(&vfs, BOOT_ATTEMPT_RUNTIME_PATH, 16 * 1024)
                .await
                .expect("/run/os/boot-attempt.json written");
            let on_disk: abi::boot_ctl::ActiveBootAttempt =
                serde_json::from_slice(&raw_run).unwrap();
            assert_eq!(on_disk.attempt_id, attempt.attempt_id);
            assert_eq!(on_disk.status, BootAttemptStatus::Good);

            vfs.close(INIT, fd).await.unwrap();
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_security_state_monotonic_sync_rejects_unsigned_and_downgrade() {
        let kernel = Kernel::new("boot-p5-sec", "inst-p5-sec").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];

        // Build anchored epoch-1 dual-signed Trust (`min_release_seq = 2`) with root + release keys.
        let root_mldsa_seed = [0x11u8; image::ML_DSA_87_SEED_LEN];
        let root_slh_sk = crate::linux_boot::test_slh_sk(0);
        let rel_mldsa_seed = [0x22u8; image::ML_DSA_87_SEED_LEN];
        let (mut trust_v1, _) = crate::linux_boot::test_dual_trust(&rel_mldsa_seed, 1, 2);
        trust_v1
            .add_root_mldsa_key(&image::mldsa87_public_key_from_seed(&root_mldsa_seed))
            .unwrap();
        trust_v1
            .add_root_slh_key(&image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap())
            .unwrap();
        let trust_v1_bytes = serde_json::to_vec(&trust_v1).unwrap();
        let trust_v1_str = String::from_utf8(trust_v1_bytes.clone()).unwrap();

        // Anchor v1 trust onto the kernel.
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.boot_ctl.anchor_trust(&trust_v1, Some(&trust_v1_bytes), 1_700_000_000);
        }
        kernel.install_boot_trust(trust_v1.clone());

        // Build epoch-2 Trust raising `min_release_seq = 5` and adding a revoked key + delegation.
        let mut trust_v2 = trust_v1.clone();
        trust_v2.epoch = 2;
        trust_v2.min_release_seq = 5;
        trust_v2.min_delegation_revocation_seq = 3;
        trust_v2.revoked.insert("deadbeef".repeat(12));
        trust_v2.revoked_delegations.insert("del-revoked-01".into());
        let trust_v2_bytes = serde_json::to_vec(&trust_v2).unwrap();
        let trust_v2_str = String::from_utf8(trust_v2_bytes.clone()).unwrap();

        let (rot_bytes, sig_bytes) = image::sign_trust_rotation(
            &trust_v1_bytes,
            &trust_v2_bytes,
            &root_mldsa_seed,
            &root_slh_sk,
        )
        .expect("dual-sign trust rotation");
        let rot_envelope = json!({
            "rotation": String::from_utf8(rot_bytes).unwrap(),
            "signature": String::from_utf8(sig_bytes).unwrap(),
        })
        .to_string();

        now_or_never(async {
            let fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // 1. Unsigned replacement to v2 without `rotation_json` MUST fail with `EACCES`.
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    fd,
                    BOOT_IOC_SYNC_SECURITY_STATE,
                    serde_json::to_value(&BootSyncSecurityStateReq {
                        trust_json: trust_v2_str.clone(),
                        rotation_json: None,
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EACCES);

            // 2. Valid dual-signed rotation advances `min_release_seq` & revocations monotonically,
            //    updates `/run/os/security-state.json`, and marks pending IDB flush.
            let sync_val = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    fd,
                    BOOT_IOC_SYNC_SECURITY_STATE,
                    serde_json::to_value(&BootSyncSecurityStateReq {
                        trust_json: trust_v2_str.clone(),
                        rotation_json: Some(rot_envelope),
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .expect("dual-signed trust rotation succeeds");
            let sec: SecurityStateRecord = serde_json::from_value(sync_val).unwrap();
            assert_eq!(sec.min_release_seq, 5);
            assert_eq!(sec.min_delegation_revocation_seq, 3);
            assert!(sec.revoked_keys.contains(&"deadbeef".repeat(12)));
            assert!(sec.revoked_delegations.contains("del-revoked-01"));
            assert!(kernel.take_pending_security_state_json().is_some());

            let run_sec_raw = read_vfs_file_bounded(&vfs, SECURITY_STATE_RUNTIME_PATH, 32 * 1024)
                .await
                .expect("/run/os/security-state.json exists");
            let run_sec: SecurityStateRecord = serde_json::from_slice(&run_sec_raw).unwrap();
            assert_eq!(run_sec.min_release_seq, 5);

            // 3. Replaying v1 (lower floor `2 < 5` & missing revocations) MUST fail with `EACCES`.
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    fd,
                    BOOT_IOC_SYNC_SECURITY_STATE,
                    serde_json::to_value(&BootSyncSecurityStateReq {
                        trust_json: trust_v1_str,
                        rotation_json: None,
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EACCES);

            // 4. `set_security_state_json` with a lower floor merges monotonically (never lowers!).
            let lower_sec = SecurityStateRecord {
                min_release_seq: 1,
                ..SecurityStateRecord::default()
            };
            kernel
                .set_security_state_json(&serde_json::to_string(&lower_sec).unwrap())
                .unwrap();
            let got: SecurityStateRecord =
                serde_json::from_str(&kernel.get_security_state_json()).unwrap();
            assert_eq!(got.min_release_seq, 5);
            assert!(got.revoked_keys.contains(&"deadbeef".repeat(12)));
            assert!(got.revoked_delegations.contains("del-revoked-01"));

            vfs.close(INIT, fd).await.unwrap();
        })
        .expect("future ready");
    }

    struct MockFactoryResetTransport {
        calls: std::cell::RefCell<Vec<(String, String, RemoteVolReq)>>,
    }

    impl RemoteVolumeTransport for MockFactoryResetTransport {
        fn monotonic_seconds(&self) -> u64 {
            1_700_000_000
        }

        fn fetch<'a>(
            &'a self,
            method: &'a str,
            path: &'a str,
            _headers: &'a [(String, String)],
            body: &'a [u8],
        ) -> BoxFuture<'a, RemoteHttpReply> {
            let method = method.to_string();
            let path = path.to_string();
            let body = body.to_vec();
            Box::pin(async move {
                let req: RemoteVolReq = serde_json::from_slice(&body).map_err(|_| Errno::EINVAL)?;
                self.calls.borrow_mut().push((method, path, req));
                let reply_body = serde_json::to_vec(&RemoteVolResp::FactoryReset(
                    FactoryResetResp {
                        purged_wraps: 3,
                        purged_snapshots: 2,
                        purged_keyrings: 1,
                        new_incarnation: 2,
                        new_origin_lineage_id: Some(cowtree::generate_lineage_id().unwrap()),
                    },
                ))
                .unwrap();
                Ok(RemoteHttpReply {
                    status: 200,
                    body: reply_body,
                    content_length: None,
                })
            })
        }
    }

    #[test]
    fn boot_ctl_factory_reset_shreds_luks2_var_and_cloud_var_while_preserving_security_floor() {
        let kernel = Kernel::new("boot-p5-reset", "inst-p5-reset").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let mock_transport = Rc::new(MockFactoryResetTransport {
            calls: std::cell::RefCell::new(Vec::new()),
        });
        let empty_refs: [Option<u32>; 0] = [];

        // Seed security floor + attempt counter that MUST survive cryptographic factory reset.
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.boot_ctl.security_state.min_release_seq = 7;
            rt.boot_ctl.security_state.min_delegation_revocation_seq = 4;
            rt.boot_ctl
                .security_state
                .revoked_keys
                .insert("cafebabe".repeat(12));
            rt.boot_ctl
                .security_state
                .revoked_delegations
                .insert("del-77".into());
            rt.boot_ctl.boot_state.next_attempt_id = 42;
            rt.boot_ctl.test_remote_reset_transport =
                Some(Rc::clone(&mock_transport) as Rc<dyn RemoteVolumeTransport>);
        }

        now_or_never(async {
            let rcred = Cred::root();
            ensure_vfs_dir(&vfs, "/boot", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/boot/volumes", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/var", 0o755).await.unwrap();

            // Create & unlock a real LUKS2 `/boot/volumes/var.img` mapped at `/dev/mapper/var`,
            // format as CowFS, mount RW at `/var`, and store a secret credential file inside `/var`.
            let pass = b"var-reset-pass";
            let raw = make_test_luks2_image(2 * 1024 * 1024, pass);
            let img_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/boot/volumes/var.img",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            vfs.write(INIT, img_fd, &raw).await.unwrap();
            let backing_file = vfs.process_fds(INIT).unwrap().borrow().get(img_fd).unwrap();
            vfs.close(INIT, img_fd).await.unwrap();

            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                pass,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "var".into(),
                    "/boot/volumes/var.img".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();

            let dm_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "repart_factory_reset": true}),
                    &empty_refs,
                )
                .await
                .expect("format /dev/mapper/var");
            vfs.close(INIT, dm_fd).await.unwrap();

            kernel
                .sys_mount_core(
                    INIT,
                    Some("/dev/mapper/var".into()),
                    "/var".into(),
                    Some("cowfs".into()),
                    0,
                    None,
                )
                .await
                .expect("mount /dev/mapper/var at /var");
            ensure_vfs_dir(&vfs, "/var/lib", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/var/lib/os", 0o755).await.unwrap();
            write_vfs_file_ro(&vfs, "/var/lib/os/secret.txt", b"customer-secret", 0o600)
                .await
                .unwrap();

            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // 1. Invalid `confirm` MUST fail with `EINVAL` leaving `/dev/mapper/var` intact.
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_FACTORY_RESET,
                    json!({
                        "scope": "local_var_only",
                        "confirm": "WRONG",
                        "reboot": false
                    }),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EINVAL);
            assert!(dm_reg.get_device("var").is_some());

            // 2. Valid `BOOT_IOC_FACTORY_RESET` (`local_and_cloud_var`) shreds local LUKS2 `/var`
            //    and sends `Operation::FactoryResetVolume` for Cloud `/var`!
            let val = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_FACTORY_RESET,
                    serde_json::to_value(&BootFactoryResetReq {
                        scope: BootFactoryResetScope::LocalAndCloudVar,
                        confirm: abi::boot_ctl::FACTORY_RESET_CONFIRM.into(),
                        reboot: true,
                        cloud_var: Some(CloudVarTarget {
                            tenant: "org-acme".into(),
                            volume_id: "vol-cloud-var".into(),
                        }),
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .expect("factory reset must succeed");
            let resp: BootFactoryResetResp = serde_json::from_value(val).unwrap();
            assert!(resp.local_var_shredded);
            assert!(resp.cloud_var_purged);
            assert_eq!(resp.purged_cloud_wraps, 3);
            assert_eq!(resp.purged_cloud_snapshots, 2);
            assert!(resp.security_state_preserved);
            assert_eq!(resp.preserved_min_release_seq, 7);
            assert_eq!(resp.preserved_next_attempt_id, 42);
            assert!(resp.reboot_armed);

            // Mapping removed (zeroizing `VolumeKey`).
            assert!(
                dm_reg.get_device("var").is_none(),
                "dm-crypt mapping 'var' must be removed on factory reset"
            );

            // LUKS2 headers & keyslots overwritten with CSPRNG -> `parse_raw` & `open_from_reader` MUST fail!
            let shredded_img =
                read_vfs_file_bounded(&vfs, "/boot/volumes/var.img", 2 * 1024 * 1024)
                    .await
                    .unwrap();
            let primary_hdr: &[u8; 4096] = shredded_img[..4096].try_into().unwrap();
            assert!(
                os_luks2::header::BinaryHeader::parse_raw(primary_hdr, false, 0).is_err(),
                "primary LUKS2 header must be destroyed"
            );
            let secondary_hdr: &[u8; 4096] = shredded_img[65_536..65_536 + 4096].try_into().unwrap();
            assert!(
                os_luks2::header::BinaryHeader::parse_raw(secondary_hdr, true, 65_536).is_err(),
                "secondary LUKS2 header must be destroyed"
            );
            assert!(
                os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(shredded_img.as_slice()),
                    pass,
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .is_err(),
                "shredded LUKS2 container must be cryptographically unrecoverable"
            );

            // Cloud `Operation::FactoryResetVolume` was dispatched on `POST /api/volumes/rpc`.
            {
                let calls = mock_transport.calls.borrow();
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].0, "POST");
                assert_eq!(calls[0].1, "/api/volumes/rpc");
                assert_eq!(calls[0].2.volume.0, "vol-cloud-var");
                assert!(matches!(
                    calls[0].2.call,
                    RemoteVolOp::FactoryResetVolume {
                        force_evict_readers: true,
                        ..
                    }
                ));
            }

            // Reboot marker written & security floor + `next_attempt_id` strictly preserved!
            assert!(
                vfs.statat(INIT, StartAnchor::Root, REBOOT_FACTORY_RESET_PATH, false)
                    .await
                    .is_ok()
            );
            let sec_after: SecurityStateRecord =
                serde_json::from_str(&kernel.get_security_state_json()).unwrap();
            assert_eq!(sec_after.min_release_seq, 7);
            assert_eq!(sec_after.min_delegation_revocation_seq, 4);
            assert!(sec_after.revoked_keys.contains(&"cafebabe".repeat(12)));
            assert!(sec_after.revoked_delegations.contains("del-77"));
            let boot_after: BootStateStore =
                serde_json::from_str(&kernel.get_boot_state_json()).unwrap();
            assert_eq!(boot_after.next_attempt_id, 42);

            vfs.close(INIT, ctl_fd).await.unwrap();
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_soft_reboot_rejects_kernel_mismatch_exdev_and_pivots_in_place_retiring_state() {
        let kernel = Kernel::new("boot-p5-sr", "inst-p5-sr").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];
        let live_uki_sha = "11".repeat(48);
        let live_initrd_sha = "22".repeat(48);

        // Lock Stage 2 boot policy (`attempt_id = 5`).
        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.boot_stage = crate::boot_stage::BootStage::Stage2;
            rt.boot_ctl.boot_state.next_attempt_id = 6;
            let policy = test_locked_policy(
                "local:os-v1.conf",
                &live_uki_sha,
                Some(&live_initrd_sha),
                5,
            );
            rt.boot_policy.lock(policy).unwrap();
        }

        now_or_never(async {
            // Stage a distinct `/run/nextroot` filesystem with preserve mountpoints + `\0asm` init.
            ensure_vfs_dir(&vfs, "/run", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, SOFT_REBOOT_NEXTROOT_PATH, 0o755)
                .await
                .unwrap();
            vfs.mount(
                INIT,
                "tmpfs:nextroot-test",
                SOFT_REBOOT_NEXTROOT_PATH,
                Some("tmpfs"),
                mount_flags::MS_NODEV,
                None,
            )
            .await
            .unwrap();
            for dir in SOFT_REBOOT_PRESERVE_MOUNTS
                .iter()
                .copied()
                .chain(["/usr", "/usr/bin", "/usr/lib", "/etc"])
            {
                let p = format!("{SOFT_REBOOT_NEXTROOT_PATH}{dir}");
                ensure_vfs_dir(&vfs, &p, 0o755).await.unwrap();
            }
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/usr/bin/init"),
                WASM_STUB,
                0o755,
            )
            .await
            .unwrap();
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/etc/nextroot-version"),
                b"v2-soft-reboot\n",
                0o444,
            )
            .await
            .unwrap();

            // Populate PID 1 stdio FDs (0, 1, 2) so we can verify soft-reboot preserves stdio
            // while closing all non-stdio FDs (`kfd > 2`).
            for expected_fd in 0..3u32 {
                let sfd = vfs
                    .openat(INIT, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                    .await
                    .unwrap();
                assert_eq!(sfd, expected_fd);
            }

            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert!(ctl_fd > 2);

            // 1. Kernel digest mismatch -> `CHECK` returns `eligible: false, kernel_match: false`,
            //    `PREPARE` fails closed with `Errno::EXDEV`!
            let bad_kernel_desc = WasmKernelDescriptor {
                abi_version: abi::boot::KERNEL_ABI_VERSION,
                kind: abi::boot::KERNEL_KIND_KERNEL.into(),
                name: "test-kernel-v2".into(),
                version: "2.0".into(),
                architecture: "wasm32".into(),
                wasm_path: "/client_kernel_bg.wasm".into(),
                sha384: "99".repeat(48),
                initramfs: Some(abi::boot::BOOT_DEFAULT_INITRD_PATH.into()),
                initramfs_sha384: Some(live_initrd_sha.clone()),
                default_cmdline: Some("root=ephemeral init=/usr/bin/init".into()),
                expected_root_sha384: None,
                expected_root_kind: None,
                release_seq: None,
                js_glue_path: None,
                js_glue_sha384: None,
                capabilities: Vec::new(),
            };
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}{NEXTROOT_KERNEL_DESC_PATH}"),
                &serde_json::to_vec(&bad_kernel_desc).unwrap(),
                0o444,
            )
            .await
            .unwrap();
            let chk_val = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_CHECK,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap();
            let chk: BootSoftRebootCheckResp = serde_json::from_value(chk_val).unwrap();
            assert!(!chk.eligible);
            assert!(!chk.kernel_match);
            assert!(chk.initrd_match);
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_PREPARE,
                    json!({"use_existing_nextroot": true}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EXDEV);

            // 2. Initrd digest mismatch -> `CHECK` reports `kernel_match: true, initrd_match: false`,
            //    `PREPARE` fails closed with `Errno::EXDEV`!
            let bad_initrd_desc = WasmKernelDescriptor {
                sha384: live_uki_sha.clone(),
                initramfs_sha384: Some("88".repeat(48)),
                ..bad_kernel_desc.clone()
            };
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}{NEXTROOT_KERNEL_DESC_PATH}"),
                &serde_json::to_vec(&bad_initrd_desc).unwrap(),
                0o444,
            )
            .await
            .unwrap();
            let chk2: BootSoftRebootCheckResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        ctl_fd,
                        BOOT_IOC_SOFT_REBOOT_CHECK,
                        json!({}),
                        &empty_refs,
                    )
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(!chk2.eligible);
            assert!(chk2.kernel_match);
            assert!(!chk2.initrd_match);
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_PREPARE,
                    json!({"use_existing_nextroot": true}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EXDEV);

            // 3. Matching kernel & initrd digests -> `CHECK` eligible, `PREPARE` allocates fresh
            //    `attempt_id = 6` and is idempotent on repeat calls!
            let good_desc = WasmKernelDescriptor {
                sha384: live_uki_sha.clone(),
                initramfs_sha384: Some(live_initrd_sha.clone()),
                ..bad_kernel_desc
            };
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}{NEXTROOT_KERNEL_DESC_PATH}"),
                &serde_json::to_vec(&good_desc).unwrap(),
                0o444,
            )
            .await
            .unwrap();
            let chk3: BootSoftRebootCheckResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        ctl_fd,
                        BOOT_IOC_SOFT_REBOOT_CHECK,
                        json!({}),
                        &empty_refs,
                    )
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(chk3.eligible && chk3.kernel_match && chk3.initrd_match);

            let prep1: BootSoftRebootPrepareResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        ctl_fd,
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"use_existing_nextroot": true}),
                        &empty_refs,
                    )
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(prep1.prepared);
            assert_eq!(prep1.attempt_id, 6);
            assert_eq!(prep1.init_path, "/usr/bin/init");

            let prep2: BootSoftRebootPrepareResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        ctl_fd,
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"use_existing_nextroot": true}),
                        &empty_refs,
                    )
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(prep2.attempt_id, prep1.attempt_id);

            // 4. Seed stray `pid != 1`, non-system mount ns, extra PID 1 high fd (> 2), sudo
            //    timestamp, explicit scope ceiling, and `/run/credentials/demo.service` tmpfs.
            let stray_pid = {
                let mut st = kernel.state.borrow_mut();
                let proc_rec = st
                    .table
                    .spawn(
                        SpawnSpec::new(
                            "/usr/bin/sleep",
                            LocalCred::local_only(Identity::root(), 0o022),
                            "host-sr",
                        ),
                        1_700_000_000,
                    )
                    .expect("spawn stray proc");
                st.sudo_timestamps.insert((1000, 1), 1_700_000_000);
                st.explicit_proc_scope_ceilings
                    .insert(INIT, abi::auth_v2::RemoteScope::default());
                proc_rec.pid
            };
            assert_ne!(stray_pid, INIT);
            let (cloned_ns, _root_slot) = vfs.clone_namespace(&vfs.system_namespace());
            vfs.spawn_process(
                stray_pid,
                INIT,
                Cred::root(),
                Some(Rc::clone(&cloned_ns)),
                None,
                None,
            )
            .unwrap();

            let extra_pid1_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/null", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert!(extra_pid1_fd > 2);

            ensure_vfs_dir(&vfs, "/run/credentials", 0o700).await.unwrap();
            ensure_vfs_dir(&vfs, "/run/credentials/demo.service", 0o700)
                .await
                .unwrap();
            vfs.mount(
                INIT,
                "tmpfs:cred-demo",
                "/run/credentials/demo.service",
                Some("tmpfs"),
                mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                None,
            )
            .await
            .unwrap();
            write_vfs_file_ro(
                &vfs,
                "/run/credentials/demo.service/api.token",
                b"ephemeral-cred",
                0o400,
            )
            .await
            .unwrap();

            // 5. Execute `BOOT_IOC_SOFT_REBOOT_EXEC` from PID 1 (`uid == 0`)!
            let exec_val = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_EXEC,
                    json!({}),
                    &empty_refs,
                )
                .await
                .expect("BOOT_IOC_SOFT_REBOOT_EXEC must succeed");
            let exec_resp: BootSoftRebootExecResp = serde_json::from_value(exec_val).unwrap();
            assert_eq!(exec_resp.reexec_path, "/usr/bin/init");
            assert_eq!(exec_resp.soft_reboot_count, 1);
            assert_eq!(exec_resp.attempt_id, 6);

            // `take_soft_reboot_event()` yields the event exactly once for JS PID 1 respawn.
            let ev_json = kernel
                .take_soft_reboot_event()
                .expect("pending soft-reboot event must be queued");
            let ev: BootSoftRebootExecResp = serde_json::from_str(&ev_json).unwrap();
            assert_eq!(ev, exec_resp);
            assert!(kernel.take_soft_reboot_event().is_none());

            // Verify atomic root pivot: `/etc/nextroot-version` is live at `/`!
            let ver = read_vfs_file_bounded(&vfs, "/etc/nextroot-version", 1024)
                .await
                .expect("pivoted root must expose /etc/nextroot-version");
            assert_eq!(ver, b"v2-soft-reboot\n");

            // Preserved `/run/os/*` updated cleanly.
            let cnt = read_vfs_file_bounded(&vfs, SOFT_REBOOT_COUNT_PATH, 128)
                .await
                .unwrap();
            assert_eq!(cnt, b"1\n");
            let attempt_json =
                read_vfs_file_bounded(&vfs, BOOT_ATTEMPT_RUNTIME_PATH, 16 * 1024)
                    .await
                    .unwrap();
            let active_attempt: abi::boot_ctl::ActiveBootAttempt =
                serde_json::from_slice(&attempt_json).unwrap();
            assert_eq!(active_attempt.attempt_id, 6);
            assert_eq!(active_attempt.status, BootAttemptStatus::Unblessed);

            // Locked boot policy preserved exact kernel/initrd hashes and updated `attempt_id`.
            {
                let rt = kernel.vfs_rt.borrow();
                let p = rt.boot_policy.get().expect("policy stays locked");
                assert_eq!(p.uki_sha384(), live_uki_sha.as_str());
                assert_eq!(p.initrd_sha384(), Some(live_initrd_sha.as_str()));
                assert_eq!(p.attempt_id(), Some(6));
            }

            // Verify complete teardown of stray PID, non-system namespaces, PID 1 high FDs,
            // sudo timestamps, scope ceilings, and `/run/credentials/*`!
            {
                let st = kernel.state.borrow();
                assert!(
                    !st.table.all_pids().contains(&stray_pid),
                    "stray pid != 1 must be killed and reaped"
                );
                assert!(st.sudo_timestamps.is_empty());
                assert!(st.explicit_proc_scope_ceilings.is_empty());
            }
            assert_eq!(
                vfs.retire_non_system_namespaces(),
                0,
                "all non-system mount namespaces must already be retired"
            );
            assert_eq!(
                vfs.close(INIT, extra_pid1_fd).await.unwrap_err(),
                Errno::EBADF,
                "PID 1 non-stdio FD must be closed"
            );
            assert_eq!(
                vfs.close(INIT, ctl_fd).await.unwrap_err(),
                Errno::EBADF,
                "PID 1 /dev/boot-ctl FD must also be closed on cutover"
            );
            // Stdio FDs (0, 1, 2) MUST remain open across soft-reboot cutover.
            for stdio_fd in 0..3u32 {
                vfs.fstat(INIT, stdio_fd)
                    .await
                    .expect("PID 1 stdio FD must survive soft-reboot");
            }
            assert_eq!(
                vfs.statat(INIT, StartAnchor::Root, "/run/credentials/demo.service", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT,
                "/run/credentials/* RAM mounts must be torn down"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn extra_d_cred_sidecar_stages_into_dot_extra_credentials() {
        let cred_bytes = b"sealed-credential-blob".to_vec();
        let cred_sha = image::digest(&cred_bytes);
        let sidecar_entry = abi::boot::ExtraSidecarEntry {
            name: "service.cred".into(),
            kind: "cred".into(),
            sha384: cred_sha,
            path: "/boot/loader/entries/os-v1.conf.extra.d/service.cred".into(),
        };
        let mut policy = test_locked_policy(
            "local:os-v1.conf",
            &"aa".repeat(48),
            None,
            1,
        );
        policy.extra_sidecars = vec![sidecar_entry.clone()];
        let discovered = vec![crate::linux_boot::DiscoveredEspSidecar {
            entry: sidecar_entry,
            bytes: cred_bytes.clone(),
        }];

        now_or_never(async {
            let extra_fs = crate::linux_boot::verify_and_stage_extra_sidecars(
                &policy,
                &discovered,
                Box::new(|| (1_700_000_000, 0)),
            )
            .await
            .expect("verify and stage .extra.d sidecars");

            let rcred = Cred::root();
            let root = extra_fs.root();
            // Old buggy `/.extra/cred` path MUST NOT exist!
            assert_eq!(
                extra_fs.lookup(&rcred, &root, "cred").await.unwrap_err(),
                Errno::ENOENT
            );
            // Canonical `/.extra/credentials/service.cred` MUST exist (`0o700` dir, `0o400` file)!
            let dir = extra_fs
                .lookup(&rcred, &root, "credentials")
                .await
                .expect("credentials dir must exist");
            assert_eq!(dir.metadata.mode & 0o777, 0o700);
            let file = extra_fs
                .lookup(&rcred, &dir.handle, "service.cred")
                .await
                .expect("service.cred must exist under /.extra/credentials");
            assert_eq!(file.metadata.mode & 0o777, 0o400);
            let mut ro = OpenOptions::new();
            ro.read(true);
            let open = extra_fs.open(&rcred, &file.handle, &ro).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = extra_fs.read_at(&open, &mut buf, 0).await.unwrap();
            extra_fs.release(&open).await.unwrap();
            assert_eq!(&buf[..n], cred_bytes.as_slice());
        })
        .expect("future ready");
    }

    #[test]
    fn dm_crypt_repart_list_and_grow_calls_block_store_grow_to_and_persists_factory_reset() {
        let kernel = Kernel::new("boot-p5-repart", "inst-p5-repart").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let empty_refs: [Option<u32>; 0] = [];

        now_or_never(async {
            let rcred = Cred::root();
            ensure_vfs_dir(&vfs, "/img", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/mnt", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/mnt/repart", 0o755).await.unwrap();

            // 1. Create a 2 MiB LUKS2 backing file (1 MiB encrypted data region) & unlock.
            let pass = b"repart-pass";
            let raw = make_test_luks2_image(2 * 1024 * 1024, pass);
            let img_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/img/repart.img",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            vfs.write(INIT, img_fd, &raw).await.unwrap();
            let backing_file = vfs.process_fds(INIT).unwrap().borrow().get(img_fd).unwrap();
            vfs.close(INIT, img_fd).await.unwrap();

            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                pass,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "repartvar".into(),
                    "/img/repart.img".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();

            // 2. Format with `repart_factory_reset = true` and verify via `COWFS_IOC_REPART_LIST`.
            let dm_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/repartvar",
                    abi::O_RDWR | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "repart-var", "repart_factory_reset": true}),
                    &empty_refs,
                )
                .await
                .expect("COWFS_IOC_MKFS must persist repart_factory_reset");

            let list1: RepartListResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        dm_fd,
                        cowfs_ioctl::COWFS_IOC_REPART_LIST,
                        json!({}),
                        &empty_refs,
                    )
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(list1.volumes.len(), 1);
            assert!(list1.volumes[0].factory_reset);
            assert_eq!(list1.volumes[0].role, Some(VolumeRole::Var));
            assert_eq!(list1.volumes[0].size_bytes, 1024 * 1024);
            vfs.close(INIT, dm_fd).await.unwrap();

            // 3. Extend backing LUKS2 file from 2 MiB -> 4 MiB (3 MiB encrypted data region) and
            //    re-open dm-crypt mapping so `BlockStore::grow_to` has room to grow!
            dm_reg.remove_mapping(&rcred, "repartvar").await.unwrap();
            let ext_fd = vfs
                .openat(INIT, StartAnchor::Root, "/img/repart.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            vfs.ftruncate(INIT, ext_fd, 4 * 1024 * 1024).await.unwrap();
            let ext_backing = vfs.process_fds(INIT).unwrap().borrow().get(ext_fd).unwrap();
            let mut hdr_buf = vec![0u8; 1024 * 1024];
            let hn = vfs.pread(INIT, ext_fd, &mut hdr_buf, 0).await.unwrap();
            vfs.close(INIT, ext_fd).await.unwrap();

            let unlocked2 = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(&hdr_buf[..hn]),
                pass,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    ext_backing,
                    "repartvar".into(),
                    "/img/repart.img".into(),
                    unlocked2,
                    false,
                )
                .await
                .unwrap();

            let dm_fd2 = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/repartvar",
                    abi::O_RDWR | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();

            // Shrink -> `EINVAL`; beyond backing -> `ENOSPC`.
            let err_shrink = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd2,
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    serde_json::to_value(&RepartGrowReq {
                        volume: None,
                        new_size_bytes: 512 * 1024,
                        repart_type: None,
                        repart_uuid: None,
                        factory_reset: None,
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err_shrink.errno, Errno::EINVAL);

            let err_nospc = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd2,
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    serde_json::to_value(&RepartGrowReq {
                        volume: None,
                        new_size_bytes: 8 * 1024 * 1024,
                        repart_type: None,
                        repart_uuid: None,
                        factory_reset: None,
                    })
                    .unwrap(),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err_nospc.errno, Errno::ENOSPC);

            // 4. Grow from 1 MiB -> 3 MiB via `COWFS_IOC_REPART_GROW` (`BlockStore::grow_to`).
            let grow: RepartGrowResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        dm_fd2,
                        cowfs_ioctl::COWFS_IOC_REPART_GROW,
                        serde_json::to_value(&RepartGrowReq {
                            volume: None,
                            new_size_bytes: 3 * 1024 * 1024,
                            repart_type: Some(RepartPartitionType::Var),
                            repart_uuid: Some("4d21b016-b534-45c2-a9fb-5c16e091fd2d".into()),
                            factory_reset: Some(true),
                        })
                        .unwrap(),
                        &empty_refs,
                    )
                    .await
                    .expect("COWFS_IOC_REPART_GROW must grow BlockStore"),
            )
            .unwrap();
            assert_eq!(grow.old_size_bytes, 1024 * 1024);
            assert_eq!(grow.new_size_bytes, 3 * 1024 * 1024);
            assert!(grow.grew);
            assert!(grow.factory_reset);

            // 5. `COWFS_IOC_REPART_LIST` confirms persisted grown size, type, UUID, and factory_reset.
            let list2: RepartListResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        dm_fd2,
                        cowfs_ioctl::COWFS_IOC_REPART_LIST,
                        json!({}),
                        &empty_refs,
                    )
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(list2.volumes[0].size_bytes, 3 * 1024 * 1024);
            assert_eq!(list2.volumes[0].repart_type, Some(RepartPartitionType::Var));
            assert_eq!(
                list2.volumes[0].repart_uuid.as_deref(),
                Some("4d21b016-b534-45c2-a9fb-5c16e091fd2d")
            );
            assert!(list2.volumes[0].factory_reset);
            vfs.close(INIT, dm_fd2).await.unwrap();

            // 6. Mount RW after grow to prove `BlockStore` superblock & CowFs tree stay valid.
            kernel
                .sys_mount_core(
                    INIT,
                    Some("/dev/mapper/repartvar".into()),
                    "/mnt/repart".into(),
                    Some("cowfs".into()),
                    0,
                    None,
                )
                .await
                .expect("mount RW after BlockStore::grow_to must succeed");
            vfs.umount2(INIT, "/mnt/repart", 0).await.unwrap();
            dm_reg.remove_mapping(&rcred, "repartvar").await.unwrap();
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_soft_reboot_resets_ext_state_and_refreshes_usr_digests_preserving_pid1_supervisor() {
        let kernel = Kernel::new("boot-p5-b3-cutover", "inst-p5-b3-cutover").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];
        let live_uki_sha = "11".repeat(48);
        let live_initrd_sha = "22".repeat(48);

        let v1_init_bytes = b"\0asm\x01\x00\x00\x00v1-init-image";
        let v1_mountd_bytes = b"\0asm\x01\x00\x00\x00v1-mountd-image";
        let v2_init_bytes = b"\0asm\x01\x00\x00\x00v2-init-image";
        let v2_mountd_bytes = b"\0asm\x01\x00\x00\x00v2-mountd-image";
        let v1_init_sha = image::digest(v1_init_bytes);
        let v1_mountd_sha = image::digest(v1_mountd_bytes);
        let v2_init_sha = image::digest(v2_init_bytes);
        let v2_mountd_sha = image::digest(v2_mountd_bytes);
        let pinned_esp_hash = [0x55u8; 48];

        now_or_never(async {
            // Seed pre-soft-reboot v1 `ext_state` (with stale base layers, merged flags, and
            // preserved trust/ESP pin state) and v1 `trusted_service_digests`.
            let old_mem = Rc::new(MemFs::new(
                FsId("tmpfs:old-v1-root".into()),
                7001,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let rcred = Cred::root();
            let old_etc = old_mem.mkdir(&rcred, &old_mem.root(), "etc", 0o755).await.unwrap();
            let old_usr = old_mem.mkdir(&rcred, &old_mem.root(), "usr", 0o755).await.unwrap();
            let old_opt = old_mem.mkdir(&rcred, &old_mem.root(), "opt", 0o755).await.unwrap();

            {
                let mut rt = kernel.vfs_rt.borrow_mut();
                rt.boot_stage = crate::boot_stage::BootStage::Stage2;
                rt.boot_ctl.boot_state.next_attempt_id = 12;
                let policy = test_locked_policy(
                    "local:os-v1.conf",
                    &live_uki_sha,
                    Some(&live_initrd_sha),
                    11,
                );
                rt.boot_policy.lock(policy).unwrap();
                Rc::make_mut(&mut rt.usr_blob_paths).insert(999, "/usr/bin/init.wasm".into());
                rt.trusted_service_digests
                    .insert("/usr/bin/init".into(), v1_init_sha.clone());
                rt.trusted_service_digests
                    .insert("/usr/bin/mountd".into(), v1_mountd_sha.clone());

                let mut ext = rt.ext_state.borrow_mut();
                ext.configure_boot(
                    Some(
                        abi::ext_ctl::OsRelease::parse_bytes(b"ID=os\nVERSION_ID=\"1.0\"\n")
                            .unwrap(),
                    ),
                    false,
                    Vec::new(),
                    Vec::new(),
                    Some(crate::ext_bridge::empty_v4_trust()),
                    Vec::new(),
                );
                ext.set_esp_publisher_pins_state(crate::ext_bridge::EspPinBootState::Present(
                    pinned_esp_hash,
                ));
                ext.set_base_layer(
                    "/etc",
                    OverlayLayer {
                        fs: Rc::clone(&old_mem) as Rc<dyn Filesystem>,
                        root: old_etc.handle,
                        label: "old:/etc".into(),
                    },
                );
                ext.set_base_layer(
                    "/usr",
                    OverlayLayer {
                        fs: Rc::clone(&old_mem) as Rc<dyn Filesystem>,
                        root: old_usr.handle,
                        label: "old:/usr".into(),
                    },
                );
                ext.set_base_layer(
                    "/opt",
                    OverlayLayer {
                        fs: Rc::clone(&old_mem) as Rc<dyn Filesystem>,
                        root: old_opt.handle,
                        label: "old:/opt".into(),
                    },
                );
                ext.stage2_confext_merged = true;
                ext.stage2_sysext_merged = true;
                ext.confext_merged = true;
                ext.sysext_merged = true;
            }

            // Stage a distinct v2 `/run/nextroot` with new `/etc/os-release`, `/opt/v2-marker`,
            // and new v2 `/usr/bin/init` + `/usr/bin/mountd` binaries.
            ensure_vfs_dir(&vfs, "/run", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, SOFT_REBOOT_NEXTROOT_PATH, 0o755)
                .await
                .unwrap();
            vfs.mount(
                INIT,
                "tmpfs:nextroot-v2",
                SOFT_REBOOT_NEXTROOT_PATH,
                Some("tmpfs"),
                mount_flags::MS_NODEV,
                None,
            )
            .await
            .unwrap();
            for dir in SOFT_REBOOT_PRESERVE_MOUNTS
                .iter()
                .copied()
                .chain(["/usr", "/usr/bin", "/usr/lib", "/etc", "/opt"])
            {
                let p = format!("{SOFT_REBOOT_NEXTROOT_PATH}{dir}");
                ensure_vfs_dir(&vfs, &p, 0o755).await.unwrap();
            }
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/etc/os-release"),
                b"ID=os\nVERSION_ID=\"2.0\"\n",
                0o444,
            )
            .await
            .unwrap();
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/etc/passwd"),
                b"root:x:0:0:root:/root:/usr/bin/sh\n",
                0o644,
            )
            .await
            .unwrap();
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/opt/v2-marker"),
                b"opt-v2\n",
                0o444,
            )
            .await
            .unwrap();
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/usr/bin/init"),
                v2_init_bytes,
                0o755,
            )
            .await
            .unwrap();
            write_vfs_file_ro(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/usr/bin/mountd"),
                v2_mountd_bytes,
                0o755,
            )
            .await
            .unwrap();

            for _ in 0..3 {
                let _ = vfs
                    .openat(INIT, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                    .await
                    .unwrap();
            }
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_PREPARE,
                    json!({"use_existing_nextroot": true}),
                    &empty_refs,
                )
                .await
                .expect("PREPARE must succeed");
            kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_EXEC,
                    json!({}),
                    &empty_refs,
                )
                .await
                .expect("EXEC must succeed");

            // 1. Root pivoted to v2 and `rt.ext_state` was replaced with fresh v2 base layers!
            {
                let rt = kernel.vfs_rt.borrow();
                let ext = rt.ext_state.borrow();
                assert!(!ext.stage2_confext_merged);
                assert!(!ext.stage2_sysext_merged);
                assert!(!ext.confext_merged);
                assert!(!ext.sysext_merged);
                assert!(ext.overlay_backings.is_empty());
                assert!(ext.overlay_mount_ids.is_empty());
                assert!(ext.active_sysext.is_empty());
                assert!(ext.active_confext.is_empty());
                assert!(ext.boot_trust.is_some());
                assert_eq!(
                    ext.esp_publisher_pins_state(),
                    crate::ext_bridge::EspPinBootState::Present(pinned_esp_hash)
                );
                assert_eq!(
                    ext.host_os_release
                        .as_ref()
                        .and_then(|r| r.version_id.as_deref()),
                    Some("2.0")
                );
                assert!(ext.base_layers.contains_key("/etc"));
                assert!(ext.base_layers.contains_key("/usr"));
                assert!(ext.base_layers.contains_key("/opt"));
                assert_ne!(
                    ext.base_layers["/etc"].fs.id(),
                    old_mem.id(),
                    "ext_state /etc base layer must point to new root, never pre-soft-reboot root"
                );
                assert_ne!(
                    ext.base_layers["/usr"].fs.id(),
                    old_mem.id(),
                    "ext_state /usr base layer must point to new root"
                );
                assert_ne!(
                    ext.base_layers["/opt"].fs.id(),
                    old_mem.id(),
                    "ext_state /opt base layer must point to new root"
                );

                // 2. `/usr` tracking & verified service digests refreshed to v2!
                assert!(rt.usr_blob_paths.is_empty());
                assert_eq!(
                    rt.trusted_service_digests.get("/usr/bin/init").map(String::as_str),
                    Some(v2_init_sha.as_str())
                );
                assert_eq!(
                    rt.trusted_service_digests.get("/usr/bin/mountd").map(String::as_str),
                    Some(v2_mountd_sha.as_str())
                );
            }

            // Confirm `ext_state.base_layers["/opt"]` actually sees `/opt/v2-marker`.
            let opt_layer = kernel
                .vfs_rt
                .borrow()
                .ext_state
                .borrow()
                .base_layers["/opt"]
                .clone();
            assert!(
                opt_layer
                    .fs
                    .lookup(&rcred, &opt_layer.root, "v2-marker")
                    .await
                    .is_ok()
            );

            // 3. PID 1 `resolve_init_exec` + `Kernel::reexec(1, ...)` preserves `meta.supervisor == true`!
            let init_resolved = kernel
                .resolve_init_exec("/usr/bin/init")
                .await
                .expect("resolve_init_exec after soft-reboot");
            assert_eq!(
                init_resolved["local"]["digest"].as_str(),
                Some(v2_init_sha.as_str())
            );
            let local_json = serde_json::to_string(&init_resolved["local"]).unwrap();
            kernel
                .reexec(
                    INIT,
                    &local_json,
                    "/usr/bin/init",
                    r#"["/usr/bin/init"]"#,
                    "[]",
                    "/",
                    "",
                    "boot",
                )
                .await
                .expect("PID 1 reexec into v2 /usr/bin/init must succeed");
            assert!(
                kernel
                    .vfs_rt
                    .borrow()
                    .proc_meta
                    .get(&INIT)
                    .is_some_and(|m| m.supervisor),
                "PID 1 must preserve meta.supervisor == true across OS version soft-reboot"
            );

            // 4. Verified service check matches v2 `mountd` and rejects old v1 `mountd`!
            let trusted = kernel.vfs_rt.borrow().trusted_service_digests.clone();
            let make_exec = |path: &str, digest: &str, size: u64| abi::Exec {
                pid: 9,
                boot: None,
                login_scope: None,
                token: String::new(),
                local: Some(abi::LocalExecutable {
                    digest: digest.into(),
                    size,
                    cloud: false,
                }),
                fd: None,
                asset: None,
                path: Some(path.into()),
                size,
                token_read: None,
                version: None,
                cgroup: "/".into(),
                placement: abi::Placement {
                    cluster: "local".into(),
                    executor: "browser".into(),
                    cgroup: "/".into(),
                },
            };
            assert_eq!(
                crate::verified_service(
                    &make_exec("/usr/bin/mountd", &v2_mountd_sha, v2_mountd_bytes.len() as u64),
                    &trusted,
                ),
                Some("mountd")
            );
            assert_eq!(
                crate::verified_service(
                    &make_exec("/usr/bin/mountd", &v1_mountd_sha, v1_mountd_bytes.len() as u64),
                    &trusted,
                ),
                None,
                "pre-soft-reboot v1 service digest must no longer verify after cutover"
            );
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_soft_reboot_prepare_honors_bls_options_stages_cowfs_local_and_ephemeral_etc() {
        let kernel = Kernel::new("boot-p5-b3-prep", "inst-p5-b3-prep").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];
        let live_uki_sha = "33".repeat(48);
        let live_initrd_sha = "44".repeat(48);
        let cowfs_init_bytes = b"\0asm\x01\x00\x00\x00cowfs-slot-b-init";
        let cowfs_init_sha = image::digest(cowfs_init_bytes);

        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.boot_stage = crate::boot_stage::BootStage::Stage2;
            rt.boot_ctl.boot_state.next_attempt_id = 20;
            let policy = test_locked_policy(
                "local:os-v1.conf",
                &live_uki_sha,
                Some(&live_initrd_sha),
                19,
            );
            rt.boot_policy.lock(policy).unwrap();
        }

        now_or_never(async {
            // Prepare a real in-memory CowFS volume `slot-b-vol` and register a `FsType::Cowfs`
            // mounter on `vfs` so `BOOT_IOC_SOFT_REBOOT_PREPARE` mounts `CowfsLocal` cleanly!
            let head_store = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack_store = Rc::new(cowtree::memory::MemoryPackStore::new());
            let now_ts = abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            };
            let clk: cowfs::CowFsClock = Rc::new(move || now_ts);
            let slot_vol = cowtree::VolumeId("slot-b-vol".to_string());
            CowFs::format_volume(&*head_store, &*pack_store, slot_vol.clone(), 0, 0, 0o755, now_ts)
                .await
                .unwrap();
            let slot_cfg = CowFsConfig::local_browser(Rc::clone(&clk))
                .with_arena(ArenaConfig::fixed_32mib());
            let slot_fs = CowFs::open(
                Rc::clone(&head_store),
                Rc::clone(&pack_store),
                slot_vol.clone(),
                CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                slot_cfg,
            )
            .await
            .unwrap();
            crate::local_accounts::seed_fresh_cowfs_root(&slot_fs)
                .await
                .unwrap();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let slot_root = slot_fs.root();
            let etc_e = slot_fs.lookup(&rcred, &slot_root, "etc").await.unwrap();
            let _ = slot_fs.unlink(&rcred, &etc_e.handle, "os-release").await;
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true).truncate(true);
            let (_, osr_open) = slot_fs
                .create(&rcred, &etc_e.handle, "os-release", 0o444, &wopts)
                .await
                .unwrap();
            slot_fs
                .write_at(
                    &osr_open,
                    b"ID=os\nVERSION_ID=\"2.0-cowfs\"\n",
                    WriteAt::Offset(0),
                )
                .await
                .unwrap();
            slot_fs.release(&osr_open).await.unwrap();
            let usr_e = slot_fs.lookup(&rcred, &slot_root, "usr").await.unwrap();
            let bin_e = slot_fs
                .mkdir(&rcred, &usr_e.handle, "bin", 0o755)
                .await
                .unwrap();
            let (_, init_open) = slot_fs
                .create(&rcred, &bin_e.handle, "init", 0o755, &wopts)
                .await
                .unwrap();
            slot_fs
                .write_at(&init_open, cowfs_init_bytes, WriteAt::Offset(0))
                .await
                .unwrap();
            slot_fs.release(&init_open).await.unwrap();
            slot_fs.commit_tx_group().await.unwrap();
            slot_fs.close_clean().await.unwrap();

            // Wire `head_store`/`pack_store` into the kernel's `CowfsMountContext` so the real
            // `FsType::Cowfs` mounter mounts `volume:slot-b-vol` cleanly onto `/run/nextroot`.
            kernel
                .vfs_rt
                .borrow()
                .cowfs_ctx
                .borrow_mut()
                .test_mem_stores = Some((Rc::clone(&head_store), Rc::clone(&pack_store)));

            // Stage `/boot/vmlinuz-os-wasm` (non-UKI with `default_cmdline` pointing to
            // `root=ephemeral`!) and BLS entry `os-slot-b.conf` whose `options` specify
            // `root=cowfs:UUID=slot-b-vol ro init=/usr/bin/init os.release_seq=2`.
            ensure_vfs_dir(&vfs, "/boot", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/boot/loader", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/boot/loader/entries", 0o755)
                .await
                .unwrap();
            let kdesc = WasmKernelDescriptor {
                abi_version: abi::boot::KERNEL_ABI_VERSION,
                kind: abi::boot::KERNEL_KIND_KERNEL.into(),
                name: "test-kernel".into(),
                version: "2.0".into(),
                architecture: "wasm32".into(),
                wasm_path: "/client_kernel_bg.wasm".into(),
                sha384: live_uki_sha.clone(),
                initramfs: Some(abi::boot::BOOT_DEFAULT_INITRD_PATH.into()),
                initramfs_sha384: Some(live_initrd_sha.clone()),
                default_cmdline: Some("root=ephemeral init=/usr/bin/init".into()),
                expected_root_sha384: None,
                expected_root_kind: None,
                release_seq: None,
                js_glue_path: None,
                js_glue_sha384: None,
                capabilities: Vec::new(),
            };
            write_vfs_file_ro(
                &vfs,
                abi::boot::BOOT_DEFAULT_KERNEL_PATH,
                &serde_json::to_vec(&kdesc).unwrap(),
                0o444,
            )
            .await
            .unwrap();
            write_vfs_file_ro(
                &vfs,
                "/boot/loader/entries/os-slot-b.conf",
                b"title Slot B\nversion 2.0\nlinux /boot/vmlinuz-os-wasm\noptions root=cowfs:UUID=slot-b-vol ro init=/usr/bin/init os.release_seq=2\n",
                0o644,
            )
            .await
            .unwrap();

            // Also stage a baked `/etc` (with custom unit & passwd) and test `/usr` for Part B!
            let baked_etc_fs = Rc::new(MemFs::new(
                FsId("tmpfs:baked-etc".into()),
                7002,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let be_root = baked_etc_fs.root();
            let (_, pw_open) = baked_etc_fs
                .create(&rcred, &be_root, "passwd", 0o644, &wopts)
                .await
                .unwrap();
            baked_etc_fs
                .write_at(
                    &pw_open,
                    b"root:x:0:0:root:/root:/usr/bin/sh\nexportd:x:998:998:exportd:/run/export:/usr/bin/sh\n",
                    WriteAt::Offset(0),
                )
                .await
                .unwrap();
            baked_etc_fs.release(&pw_open).await.unwrap();
            let init_d = baked_etc_fs
                .mkdir(&rcred, &be_root, "init", 0o755)
                .await
                .unwrap();
            let units_d = baked_etc_fs
                .mkdir(&rcred, &init_d.handle, "units", 0o755)
                .await
                .unwrap();
            let (_, unit_open) = baked_etc_fs
                .create(&rcred, &units_d.handle, "custom.service", 0o644, &wopts)
                .await
                .unwrap();
            baked_etc_fs
                .write_at(&unit_open, b"[Unit]\nDescription=BakedUnit\n", WriteAt::Offset(0))
                .await
                .unwrap();
            baked_etc_fs.release(&unit_open).await.unwrap();
            kernel.vfs_rt.borrow().ext_state.borrow_mut().set_base_layer(
                "/etc",
                OverlayLayer {
                    fs: Rc::clone(&baked_etc_fs) as Rc<dyn Filesystem>,
                    root: be_root,
                    label: "baked:/etc".into(),
                },
            );

            // Mount a readable test `/usr` so `Ephemeral` staging binds a valid `\0asm` init.
            let test_usr_fs = Rc::new(MemFs::new(
                FsId("tmpfs:test-usr".into()),
                7003,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            let tu_bin = test_usr_fs
                .mkdir(&rcred, &test_usr_fs.root(), "bin", 0o755)
                .await
                .unwrap();
            let (_, tu_init) = test_usr_fs
                .create(&rcred, &tu_bin.handle, "init", 0o755, &wopts)
                .await
                .unwrap();
            test_usr_fs
                .write_at(&tu_init, WASM_STUB, WriteAt::Offset(0))
                .await
                .unwrap();
            test_usr_fs.release(&tu_init).await.unwrap();
            let sys_ns = vfs.system_namespace();
            vfs.mount_on_namespace(
                &sys_ns,
                &rcred,
                Rc::new(
                    MountBacking::new(test_usr_fs as Rc<dyn Filesystem>, FsType::TmpFs)
                        .with_ceilings(true, false),
                ),
                None,
                "usr-test",
                "/usr",
                MountFlags {
                    rdonly: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                None,
            )
            .await
            .unwrap();

            for _ in 0..3 {
                let _ = vfs
                    .openat(INIT, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                    .await
                    .unwrap();
            }
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // Part B first: Ephemeral target copies baked `/etc` (passwd, units) + mounts `/usr`!
            write_vfs_file_ro(
                &vfs,
                "/boot/loader/entries/os-eph.conf",
                b"title Ephemeral\nversion 2.0\nlinux /boot/vmlinuz-os-wasm\noptions root=ephemeral init=/usr/bin/init os.release_seq=2\n",
                0o644,
            )
            .await
            .unwrap();
            let eph_prep: BootSoftRebootPrepareResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        ctl_fd,
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": "local:os-eph.conf", "use_existing_nextroot": false}),
                        &empty_refs,
                    )
                    .await
                    .expect("Ephemeral PREPARE must succeed"),
            )
            .unwrap();
            assert!(eph_prep.prepared);
            let nr_passwd = read_vfs_file_bounded(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/etc/passwd"),
                4096,
            )
            .await
            .expect("staged Ephemeral root must have populated /etc/passwd");
            assert!(
                std::str::from_utf8(&nr_passwd)
                    .unwrap()
                    .contains("exportd:x:998:998"),
                "staged Ephemeral /etc/passwd must preserve baked entries"
            );
            let nr_unit = read_vfs_file_bounded(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/etc/init/units/custom.service"),
                4096,
            )
            .await
            .expect("staged Ephemeral root must copy baked /etc/init/units/*");
            assert_eq!(nr_unit, b"[Unit]\nDescription=BakedUnit\n");

            // Part A: `CowfsLocal` target honors BLS `options` (overriding non-UKI
            // `default_cmdline`), mounts `slot-b-vol` RO onto `/run/nextroot`, and pivots cleanly!
            let cow_prep: BootSoftRebootPrepareResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        ctl_fd,
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": "local:os-slot-b.conf", "use_existing_nextroot": false}),
                        &empty_refs,
                    )
                    .await
                    .expect("CowfsLocal PREPARE must honor BLS options and mount slot-b-vol"),
            )
            .unwrap();
            assert!(cow_prep.prepared);
            {
                let rt = kernel.vfs_rt.borrow();
                let plan = rt.boot_ctl.soft_reboot_plan.as_ref().unwrap();
                assert!(
                    plan.next_policy
                        .effective_cmdline
                        .contains("root=cowfs:UUID=slot-b-vol"),
                    "BLS options must override non-UKI default_cmdline: {}",
                    plan.next_policy.effective_cmdline
                );
                assert!(matches!(
                    plan.next_policy.root_target,
                    abi::boot::RootTarget::CowfsLocal {
                        volume_uuid: Some(ref u),
                        ..
                    } if u == "slot-b-vol"
                ));
            }
            let staged_osr = read_vfs_file_bounded(
                &vfs,
                &format!("{SOFT_REBOOT_NEXTROOT_PATH}/etc/os-release"),
                4096,
            )
            .await
            .expect("CowfsLocal volume must be mounted at /run/nextroot");
            assert_eq!(staged_osr, b"ID=os\nVERSION_ID=\"2.0-cowfs\"\n");

            kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_EXEC,
                    json!({}),
                    &empty_refs,
                )
                .await
                .expect("EXEC onto CowfsLocal slot-b-vol must succeed");
            let live_osr = read_vfs_file_bounded(&vfs, "/etc/os-release", 4096)
                .await
                .unwrap();
            assert_eq!(live_osr, b"ID=os\nVERSION_ID=\"2.0-cowfs\"\n");
            assert_eq!(
                kernel
                    .vfs_rt
                    .borrow()
                    .trusted_service_digests
                    .get("/usr/bin/init")
                    .map(String::as_str),
                Some(cowfs_init_sha.as_str())
            );
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_fallback_rejects_untagged_candidate_above_floor_and_boots_distinct_signed_uki() {
        let mldsa_seed = [0x42u8; image::ML_DSA_87_SEED_LEN];
        let (trust, slh_sk) = crate::linux_boot::test_dual_trust(&mldsa_seed, 1, 2);
        let client_kernel_sha = "aa".repeat(48);
        let initramfs_sha = "bb".repeat(48);

        let make_uki = |name: &str, ver: &str, cmdline: &str| -> (Vec<u8>, Vec<u8>) {
            let desc = WasmKernelDescriptor {
                abi_version: abi::boot::KERNEL_ABI_VERSION,
                kind: abi::boot::KERNEL_KIND_UKI.into(),
                name: name.into(),
                version: ver.into(),
                architecture: "wasm32".into(),
                wasm_path: "/client_kernel_bg.wasm".into(),
                sha384: client_kernel_sha.clone(),
                initramfs: Some(abi::boot::BOOT_DEFAULT_INITRD_PATH.into()),
                initramfs_sha384: Some(initramfs_sha.clone()),
                default_cmdline: Some(cmdline.into()),
                expected_root_sha384: None,
                expected_root_kind: None,
                release_seq: None,
                js_glue_path: None,
                js_glue_sha384: None,
                capabilities: Vec::new(),
            };
            let raw = serde_json::to_vec(&desc).unwrap();
            let sig = crate::linux_boot::test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &raw,
                &mldsa_seed,
                &slh_sk,
            );
            (raw, sig)
        };

        let initrd_desc = WasmKernelDescriptor {
            abi_version: abi::boot::KERNEL_ABI_VERSION,
            kind: abi::boot::KERNEL_KIND_INITRAMFS.into(),
            name: "initramfs".into(),
            version: "3.0".into(),
            architecture: "wasm32".into(),
            wasm_path: "/initramfs.img".into(),
            sha384: initramfs_sha.clone(),
            initramfs: None,
            initramfs_sha384: None,
            default_cmdline: None,
            expected_root_sha384: None,
            expected_root_kind: None,
            release_seq: None,
            js_glue_path: None,
            js_glue_sha384: None,
            capabilities: Vec::new(),
        };
        let initrd_raw = serde_json::to_vec(&initrd_desc).unwrap();
        let initrd_sig = crate::linux_boot::test_sign_dual_bytes(
            image::SIGNING_DOMAIN_KERNEL_V4,
            &initrd_raw,
            &mldsa_seed,
            &slh_sk,
        );

        let (v3_raw, v3_sig) = make_uki(
            "os-uki-v3",
            "3.0",
            "root=ephemeral init=/usr/bin/init os.release_seq=3",
        );
        let (legacy_raw, legacy_sig) =
            make_uki("os-uki-legacy", "0.9", "root=ephemeral init=/usr/bin/init");
        let (v2_raw, v2_sig) = make_uki(
            "os-uki-v2",
            "2.0",
            "root=ephemeral init=/usr/bin/init os.release_seq=2",
        );
        assert_ne!(
            image::digest(&v2_raw),
            image::digest(&v3_raw),
            "fallback UKI must have a distinct descriptor SHA-384 from primary"
        );

        let binding = crate::linux_boot::ReleaseKernelBinding {
            client_kernel_sha384: client_kernel_sha,
            initramfs_sha384: initramfs_sha,
            kernel_descriptor_sha384: image::digest(&v3_raw),
            initramfs_descriptor_sha384: image::digest(&initrd_raw),
            root_template_sha384: None,
            release_seq: Some(3),
        };
        let policy = KernelVerificationPolicy {
            trust: Some(&trust),
            binding: Some(&binding),
            allow_unsigned_kernel: false,
            dispatched_kernel_sha384: None,
        };

        let make_entry = |id: &str, linux: &str, opts: &[&str]| BlsEntry {
            id: id.into(),
            source: abi::boot::BlsEntrySource::Local,
            qualified_id: format!("local:{id}"),
            title: id.into(),
            version: Some("1.0".into()),
            linux: linux.into(),
            initrd: vec![abi::boot::BOOT_DEFAULT_INITRD_PATH.into()],
            options: opts.iter().map(|s| (*s).to_string()).collect(),
            sort_key: None,
            machine_id: None,
            architecture: None,
        };
        let entry_v3 = make_entry("os-v3.conf", "/boot/vmlinuz-uki-v3", &["root=ephemeral"]);
        let entry_legacy = make_entry(
            "os-legacy.conf",
            "/boot/vmlinuz-uki-legacy",
            &["root=ephemeral"],
        );
        let entry_v2 = make_entry("os-v2.conf", "/boot/vmlinuz-uki-v2", &["root=ephemeral"]);

        now_or_never(async {
            let esp = MemFs::new(
                FsId("tmpfs:esp-h1".into()),
                7101,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            );
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let root = esp.root();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true).truncate(true);
            for (name, bytes) in [
                ("vmlinuz-uki-v3", v3_raw.as_slice()),
                ("vmlinuz-uki-v3.sig", v3_sig.as_slice()),
                ("vmlinuz-uki-legacy", legacy_raw.as_slice()),
                ("vmlinuz-uki-legacy.sig", legacy_sig.as_slice()),
                ("vmlinuz-uki-v2", v2_raw.as_slice()),
                ("vmlinuz-uki-v2.sig", v2_sig.as_slice()),
                ("initramfs-os.img", initrd_raw.as_slice()),
                ("initramfs-os.img.sig", initrd_sig.as_slice()),
            ] {
                let (_, open) = esp
                    .create(&rcred, &root, name, 0o444, &wopts)
                    .await
                    .unwrap();
                esp.write_at(&open, bytes, WriteAt::Offset(0))
                    .await
                    .unwrap();
                esp.release(&open).await.unwrap();
            }

            // (a) Untagged fallback MUST be rejected when `min_release_seq > 0` (must NOT inherit
            //     primary's `binding.release_seq = Some(3)`!).
            let mut ctl_a = BootCtlState::new();
            ctl_a.boot_state.next_attempt_id = 10;
            ctl_a.security_state.min_release_seq = 2;
            ctl_a.boot_state.entries.insert(
                "local:os-v3.conf".into(),
                BootEntryAttemptRecord {
                    qualified_id: "local:os-v3.conf".into(),
                    tries_left: 0,
                    tries_done: 3,
                    status: BootAttemptStatus::Bad,
                    release_seq: Some(3),
                    last_attempt_id: 3,
                    last_blessed_attempt_id: None,
                    updated_at_sec: 1_700_000_000,
                },
            );
            ctl_a.boot_state.entries.insert(
                "local:os-legacy.conf".into(),
                BootEntryAttemptRecord {
                    qualified_id: "local:os-legacy.conf".into(),
                    tries_left: 0,
                    tries_done: 1,
                    status: BootAttemptStatus::Good,
                    release_seq: None,
                    last_attempt_id: 1,
                    last_blessed_attempt_id: Some(1),
                    updated_at_sec: 1_700_000_000,
                },
            );
            let err_untagged = select_boot_attempt_with_fallback(
                &esp,
                &mut ctl_a,
                &entry_v3,
                &[entry_v3.clone(), entry_legacy.clone()],
                &policy,
                false,
                1_700_000_100,
            )
            .await
            .expect_err("untagged fallback must be rejected when min_release_seq > 0");
            assert_eq!(
                err_untagged.errno,
                Errno::ENOENT,
                "untagged fallback rejection must exhaust fallback candidates (ENOENT), got: {err_untagged}"
            );

            // (b) After 3 unblessed primary crashes on `os-v3.conf`, untagged `os-legacy.conf` is
            //     skipped and distinct-UKI blessed `os-v2.conf` (`release_seq == 2 >= 2`) boots!
            let mut ctl_b = BootCtlState::new();
            ctl_b.boot_state.next_attempt_id = 10;
            ctl_b.security_state.min_release_seq = 2;
            ctl_b
                .boot_state
                .register_tries("local:os-v3.conf", 3, Some(3), 1_700_000_000)
                .unwrap();
            ctl_b.boot_state.entries.insert(
                "local:os-legacy.conf".into(),
                BootEntryAttemptRecord {
                    qualified_id: "local:os-legacy.conf".into(),
                    tries_left: 0,
                    tries_done: 1,
                    status: BootAttemptStatus::Good,
                    release_seq: None,
                    last_attempt_id: 1,
                    last_blessed_attempt_id: Some(1),
                    updated_at_sec: 1_700_000_000,
                },
            );
            ctl_b.boot_state.entries.insert(
                "local:os-v2.conf".into(),
                BootEntryAttemptRecord {
                    qualified_id: "local:os-v2.conf".into(),
                    tries_left: 0,
                    tries_done: 1,
                    status: BootAttemptStatus::Good,
                    release_seq: Some(2),
                    last_attempt_id: 2,
                    last_blessed_attempt_id: Some(2),
                    updated_at_sec: 1_700_000_000,
                },
            );
            let all = vec![entry_v3.clone(), entry_legacy.clone(), entry_v2.clone()];
            for crash_idx in 1..=3u64 {
                let (chosen, kdesc, sel) = select_boot_attempt_with_fallback(
                    &esp,
                    &mut ctl_b,
                    &entry_v3,
                    &all,
                    &policy,
                    false,
                    1_700_000_100 + crash_idx,
                )
                .await
                .expect("primary crash boot must select primary while tries remain");
                assert_eq!(chosen.qualified_id, "local:os-v3.conf");
                assert_eq!(kdesc.version, "3.0");
                assert!(!sel.fallback_used);
            }
            let (fb_entry, fb_kdesc, fb_sel) = select_boot_attempt_with_fallback(
                &esp,
                &mut ctl_b,
                &entry_v3,
                &all,
                &policy,
                false,
                1_700_000_200,
            )
            .await
            .expect("distinct-UKI blessed fallback >= min_release_seq must boot after 3 crashes");
            assert_eq!(fb_entry.qualified_id, "local:os-v2.conf");
            assert_eq!(fb_kdesc.version, "2.0");
            assert!(fb_sel.fallback_used);
            assert_eq!(
                ctl_b.boot_state.entries["local:os-v3.conf"].status,
                BootAttemptStatus::Bad
            );
        })
        .expect("future ready");
    }

    struct FailingFactoryResetTransport {
        status: u16,
    }

    impl RemoteVolumeTransport for FailingFactoryResetTransport {
        fn monotonic_seconds(&self) -> u64 {
            1_700_000_000
        }

        fn fetch<'a>(
            &'a self,
            _method: &'a str,
            _path: &'a str,
            _headers: &'a [(String, String)],
            _body: &'a [u8],
        ) -> BoxFuture<'a, RemoteHttpReply> {
            let status = self.status;
            Box::pin(async move {
                Ok(RemoteHttpReply {
                    status,
                    body: br#"{"errno":"EACCES","error":"denied"}"#.to_vec(),
                    content_length: None,
                })
            })
        }
    }

    #[test]
    fn boot_ctl_factory_reset_cloud_eacces_leaves_local_var_and_luks2_intact() {
        let kernel = Kernel::new("boot-p5-h2-eacces", "inst-p5-h2-eacces").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let empty_refs: [Option<u32>; 0] = [];

        now_or_never(async {
            let rcred = Cred::root();
            ensure_vfs_dir(&vfs, "/boot", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/boot/volumes", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/var", 0o755).await.unwrap();

            let pass = b"keep-local-var-safe";
            let raw = make_test_luks2_image(2 * 1024 * 1024, pass);
            let img_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/boot/volumes/var.img",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            vfs.write(INIT, img_fd, &raw).await.unwrap();
            let backing_file = vfs.process_fds(INIT).unwrap().borrow().get(img_fd).unwrap();
            vfs.close(INIT, img_fd).await.unwrap();

            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                pass,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "var".into(),
                    "/boot/volumes/var.img".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();

            let dm_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/dev/mapper/var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    dm_fd,
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "repart_factory_reset": true}),
                    &empty_refs,
                )
                .await
                .unwrap();
            vfs.close(INIT, dm_fd).await.unwrap();

            kernel
                .sys_mount_core(
                    INIT,
                    Some("/dev/mapper/var".into()),
                    "/var".into(),
                    Some("cowfs".into()),
                    0,
                    None,
                )
                .await
                .unwrap();
            ensure_vfs_dir(&vfs, "/var/lib", 0o755).await.unwrap();
            ensure_vfs_dir(&vfs, "/var/lib/os", 0o755).await.unwrap();
            write_vfs_file_ro(
                &vfs,
                "/var/lib/os/secret.txt",
                b"must-survive-cloud-eacces",
                0o600,
            )
            .await
            .unwrap();

            let req = BootFactoryResetReq {
                scope: BootFactoryResetScope::LocalAndCloudVar,
                confirm: abi::boot_ctl::FACTORY_RESET_CONFIRM.into(),
                reboot: true,
                cloud_var: Some(CloudVarTarget {
                    tenant: "org-acme".into(),
                    volume_id: "vol-cloud-var".into(),
                }),
            };

            // (a) Cloud HTTP 403 -> EACCES MUST fail BEFORE touching local `/var` or LUKS2!
            kernel.vfs_rt.borrow_mut().boot_ctl.test_remote_reset_transport =
                Some(Rc::new(FailingFactoryResetTransport { status: 403 }));
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    ctl_fd,
                    BOOT_IOC_FACTORY_RESET,
                    serde_json::to_value(&req).unwrap(),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EACCES);

            // (b) Stage 0 call with NO cloud token (`caller_pid = None`, `cred.token = None`)
            //     AND with a stale RO Stage 0 Cloud ESP session (`volumes_ro = true`) both fail
            //     closed with `Errno::EACCES` before touching local `/var`!
            kernel.vfs_rt.borrow_mut().boot_ctl.test_remote_reset_transport = None;
            let err_stage0 = kernel
                .execute_factory_reset_core(None, &Cred::root(), None, &req)
                .await
                .unwrap_err();
            assert_eq!(err_stage0.errno, Errno::EACCES);

            // Install a stale RO Cloud ESP session: `stage0_factory_reset`'s scope check must NOT
            // attach its RO token for `LocalAndCloudVar`, failing closed immediately with EACCES!
            {
                let mut st = kernel.state.borrow_mut();
                st.cloud_session = Some(crate::CloudSession {
                    cloud_user: "root".into(),
                    cloud_uid: 0,
                    cloud_gid: 0,
                    cloud_groups: vec![0],
                    local_uid: 0,
                    login_generation: st.account_epoch,
                    scope: abi::auth_v2::RemoteScope {
                        volumes: true,
                        volumes_ro: true,
                        volume_ids: vec!["vol-cloud-var".into()],
                        ..Default::default()
                    },
                    page_token: "ro-stage0-esp-token".into(),
                    signed_in_at: 1_700_000_000,
                    revoked: false,
                });
            }
            let ro_cred = kernel.stage0_factory_reset_cred(&req);
            assert!(
                ro_cred.token.is_none(),
                "RO Cloud ESP session must not supply a token for RW Cloud /var factory reset"
            );
            let err_ro = kernel
                .execute_factory_reset_core(None, &ro_cred, None, &req)
                .await
                .unwrap_err();
            assert_eq!(err_ro.errno, Errno::EACCES);

            // Confirm an explicit RW Cloud session scoped to `vol-cloud-var` IS accepted by
            // `stage0_factory_reset_cred` (matching `web/kernel/client.js` Stage 0 RW sign-in).
            {
                let mut st = kernel.state.borrow_mut();
                st.cloud_session.as_mut().unwrap().scope.volumes_ro = false;
                st.cloud_session.as_mut().unwrap().page_token = "rw-stage0-reset-token".into();
            }
            let rw_cred = kernel.stage0_factory_reset_cred(&req);
            assert_eq!(rw_cred.token.as_deref(), Some("rw-stage0-reset-token"));

            // Verify local LUKS2 mapping, header, and `/var/lib/os/secret.txt` are 100% intact!
            assert!(
                dm_reg.get_device("var").is_some(),
                "dm-crypt mapping 'var' must remain intact when Cloud reset fails EACCES"
            );
            let intact_secret = read_vfs_file_bounded(&vfs, "/var/lib/os/secret.txt", 1024)
                .await
                .expect("/var/lib/os/secret.txt must survive Cloud EACCES");
            assert_eq!(intact_secret, b"must-survive-cloud-eacces");
            let intact_img =
                read_vfs_file_bounded(&vfs, "/boot/volumes/var.img", 2 * 1024 * 1024)
                    .await
                    .unwrap();
            os_luks2::open_from_reader(
                &mut std::io::Cursor::new(intact_img.as_slice()),
                pass,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .expect("LUKS2 header and keyslots must remain intact after Cloud EACCES");
            assert_eq!(
                vfs.statat(INIT, StartAnchor::Root, REBOOT_FACTORY_RESET_PATH, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT,
                "reboot marker must not be armed on failed factory reset"
            );

            vfs.close(INIT, ctl_fd).await.unwrap();
            let _ = vfs.umount2(INIT, "/var", umount_flags::MNT_DETACH).await;
            let _ = dm_reg.remove_mapping(&rcred, "var").await;
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_nextroot_session_ns_bridge_soft_reboot_check_remount_and_umount() {
        let kernel = Kernel::new("boot-p5-r4-bridge", "inst-p5-r4-bridge").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];
        let live_uki_sha = "11".repeat(48);
        let live_initrd_sha = "22".repeat(48);

        {
            let mut rt = kernel.vfs_rt.borrow_mut();
            rt.boot_stage = crate::boot_stage::BootStage::Stage2;
            rt.boot_ctl.boot_state.next_attempt_id = 6;
            let policy = test_locked_policy(
                "local:os-v1.conf",
                &live_uki_sha,
                Some(&live_initrd_sha),
                5,
            );
            rt.boot_policy.lock(policy).unwrap();
        }

        now_or_never(async {
            let sys_ns = vfs.system_namespace();
            let (sess_ns, _) = vfs.clone_namespace(&sys_ns);
            assert_ne!(
                sess_ns.borrow().id(),
                sys_ns.borrow().id(),
                "session namespace must be distinct from system namespace"
            );

            // Spawn a root (`uid == 0`) process and a non-root (`uid == 1000`) process inside
            // the private cloned session namespace (`sess_ns`), mirroring desktop shells and
            // `window.os.exec(..., { sudo: true })`.
            let root_pid = 42u32;
            let user_pid = 43u32;
            vfs.spawn_process(
                root_pid,
                INIT,
                Cred::root(),
                Some(Rc::clone(&sess_ns)),
                None,
                None,
            )
            .unwrap();
            let user_cred = Cred {
                identity: vfs::Identity {
                    id: 1000,
                    group: 1000,
                    groups: std::collections::BTreeSet::from([1000]),
                },
                umask: 0o022,
                token: None,
            };
            vfs.spawn_process(
                user_pid,
                INIT,
                user_cred,
                Some(Rc::clone(&sess_ns)),
                None,
                None,
            )
            .unwrap();

            // 1. Root process in `sess_ns` creates `/run/nextroot`.
            vfs.mkdirat(root_pid, StartAnchor::Root, SOFT_REBOOT_NEXTROOT_PATH, 0o755)
                .await
                .unwrap();

            // 2. Non-root (`uid == 1000`) MUST NOT mount onto `/run/nextroot` (`EPERM`).
            let unpriv_mnt = kernel
                .sys_mount_core(
                    user_pid,
                    Some("tmpfs".into()),
                    SOFT_REBOOT_NEXTROOT_PATH.into(),
                    Some("tmpfs".into()),
                    0,
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(unpriv_mnt, Errno::EPERM);

            // 3. Root in `sess_ns` mounts `tmpfs` on `/run/nextroot` via `sys_mount_core`.
            kernel
                .sys_mount_core(
                    root_pid,
                    Some("tmpfs-nextroot".into()),
                    SOFT_REBOOT_NEXTROOT_PATH.into(),
                    Some("tmpfs".into()),
                    mount_flags::MS_NODEV,
                    None,
                )
                .await
                .unwrap();

            // Verify BOTH `sess_ns` and `sys_ns` share the EXACT same `MountBacking`, `MountFlags`,
            // and `source` label, and `INIT` sees `/run/nextroot` on a distinct device from `/run`!
            let run_stat = vfs
                .statat(INIT, StartAnchor::Root, "/run", false)
                .await
                .unwrap();
            let sys_nr_stat = vfs
                .statat(INIT, StartAnchor::Root, SOFT_REBOOT_NEXTROOT_PATH, false)
                .await
                .unwrap();
            let sess_nr_stat = vfs
                .statat(root_pid, StartAnchor::Root, SOFT_REBOOT_NEXTROOT_PATH, false)
                .await
                .unwrap();
            assert_ne!(sys_nr_stat.dev, run_stat.dev);
            assert_eq!(sys_nr_stat.dev, sess_nr_stat.dev);

            {
                let WalkResult::Found { pin: sys_pin, .. } = vfs
                    .resolve_open(
                        INIT,
                        StartAnchor::Root,
                        SOFT_REBOOT_NEXTROOT_PATH,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected /run/nextroot in sys_ns");
                };
                let WalkResult::Found { pin: sess_pin, .. } = vfs
                    .resolve_open(
                        root_pid,
                        StartAnchor::Root,
                        SOFT_REBOOT_NEXTROOT_PATH,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected /run/nextroot in sess_ns");
                };
                assert!(
                    Rc::ptr_eq(sys_pin.backing(), sess_pin.backing()),
                    "sess_ns and sys_ns /run/nextroot MUST share exact same MountBacking"
                );
                assert_eq!(sys_pin.flags(), sess_pin.flags());
                let sys_src = sys_ns
                    .borrow()
                    .entry(sys_pin.id())
                    .map(|e| e.source.clone());
                let sess_src = sess_ns
                    .borrow()
                    .entry(sess_pin.id())
                    .map(|e| e.source.clone());
                assert_eq!(sys_src.as_deref(), Some("tmpfs-nextroot"));
                assert_eq!(sess_src.as_deref(), Some("tmpfs-nextroot"));
            }

            // 4. Write preserved mountpoint directories, `/run/nextroot/usr/bin/init` (`\0asm`),
            //    and a mismatched `/run/nextroot/usr/lib/os-kernel.json` FROM `root_pid` (`sess_ns`).
            for dir in SOFT_REBOOT_PRESERVE_MOUNTS
                .iter()
                .copied()
                .chain(["/usr", "/usr/bin", "/usr/lib"])
            {
                let p = format!("{SOFT_REBOOT_NEXTROOT_PATH}{dir}");
                vfs.mkdirat(root_pid, StartAnchor::Root, &p, 0o755)
                    .await
                    .unwrap();
            }
            let init_fd = vfs
                .openat(
                    root_pid,
                    StartAnchor::Root,
                    "/run/nextroot/usr/bin/init",
                    abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                    0o755,
                )
                .await
                .unwrap();
            vfs.write(root_pid, init_fd, WASM_STUB).await.unwrap();
            vfs.close(root_pid, init_fd).await.unwrap();

            let bad_desc = abi::boot::default_uki_descriptor(
                "9.9-mismatch",
                &"0".repeat(96),
                EMPTY_SHA384,
                None,
                None,
            );
            let bad_desc_bytes = serde_json::to_vec(&bad_desc).unwrap();
            let kdesc_fd = vfs
                .openat(
                    root_pid,
                    StartAnchor::Root,
                    "/run/nextroot/usr/lib/os-kernel.json",
                    abi::O_CREAT | abi::O_WRONLY | abi::O_TRUNC,
                    0o644,
                )
                .await
                .unwrap();
            vfs.write(root_pid, kdesc_fd, &bad_desc_bytes).await.unwrap();
            vfs.close(root_pid, kdesc_fd).await.unwrap();

            // 5. `BOOT_IOC_SOFT_REBOOT_CHECK` observes the distinct mounted `/run/nextroot` and
            //    fails fast with `eligible == false, kernel_match == false` (NOT missing mount!),
            //    and `BOOT_IOC_SOFT_REBOOT_PREPARE` fails closed with `Errno::EXDEV`!
            let ctl_fd = vfs
                .openat(root_pid, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            let chk_val = kernel
                .eval_ioctl(
                    &vfs,
                    root_pid,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_CHECK,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap();
            let chk: BootSoftRebootCheckResp = serde_json::from_value(chk_val).unwrap();
            assert!(!chk.eligible);
            assert!(
                !chk.kernel_match,
                "expected kernel_match == false, got {chk:?}"
            );
            let reason = chk.reason.as_deref().unwrap_or("");
            assert!(
                !reason.contains("distinct mounted filesystem"),
                "must reach os-kernel.json check rather than failing mount check: {reason:?}"
            );

            let prep_err = kernel
                .eval_ioctl(
                    &vfs,
                    root_pid,
                    false,
                    ctl_fd,
                    BOOT_IOC_SOFT_REBOOT_PREPARE,
                    json!({ "use_existing_nextroot": true }),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(prep_err.errno, Errno::EXDEV);
            vfs.close(root_pid, ctl_fd).await.unwrap();

            // 6. Symmetric `MS_REMOUNT` on both namespaces + atomic `sys_ns` rollback on `EBUSY`.
            let hold_fd = vfs
                .openat(
                    root_pid,
                    StartAnchor::Root,
                    "/run/nextroot/hold.txt",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            let busy_remount = kernel
                .sys_mount_core(
                    root_pid,
                    None,
                    SOFT_REBOOT_NEXTROOT_PATH.into(),
                    None,
                    mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(busy_remount, Errno::EBUSY);
            {
                let WalkResult::Found { pin: sys_pin, .. } = vfs
                    .resolve_open(
                        INIT,
                        StartAnchor::Root,
                        SOFT_REBOOT_NEXTROOT_PATH,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected /run/nextroot in sys_ns");
                };
                assert!(
                    !sys_pin.effective_rdonly(),
                    "failed MS_REMOUNT on sess_ns must roll back sys_ns flags to rw"
                );
            }
            vfs.close(root_pid, hold_fd).await.unwrap();

            kernel
                .sys_mount_core(
                    root_pid,
                    None,
                    SOFT_REBOOT_NEXTROOT_PATH.into(),
                    None,
                    mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
                    None,
                )
                .await
                .unwrap();
            {
                let WalkResult::Found { pin: sys_pin, .. } = vfs
                    .resolve_open(
                        INIT,
                        StartAnchor::Root,
                        SOFT_REBOOT_NEXTROOT_PATH,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected /run/nextroot in sys_ns");
                };
                let WalkResult::Found { pin: sess_pin, .. } = vfs
                    .resolve_open(
                        root_pid,
                        StartAnchor::Root,
                        SOFT_REBOOT_NEXTROOT_PATH,
                        abi::O_PATH | abi::O_NOFOLLOW,
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected /run/nextroot in sess_ns");
                };
                assert!(sys_pin.effective_rdonly());
                assert!(sess_pin.effective_rdonly());
            }
            kernel
                .sys_mount_core(
                    root_pid,
                    None,
                    SOFT_REBOOT_NEXTROOT_PATH.into(),
                    None,
                    mount_flags::MS_REMOUNT | mount_flags::MS_NODEV,
                    None,
                )
                .await
                .unwrap();

            // 7. Nested `/run/nextroot/sub` bridge mount & unmount.
            vfs.mkdirat(root_pid, StartAnchor::Root, "/run/nextroot/sub", 0o755)
                .await
                .unwrap();
            kernel
                .sys_mount_core(
                    root_pid,
                    Some("tmpfs-sub".into()),
                    "/run/nextroot/sub".into(),
                    Some("tmpfs".into()),
                    0,
                    None,
                )
                .await
                .unwrap();
            let sub_sys_stat = vfs
                .statat(INIT, StartAnchor::Root, "/run/nextroot/sub", false)
                .await
                .unwrap();
            assert_ne!(sub_sys_stat.dev, sys_nr_stat.dev);
            // Non-root MUST NOT umount `/run/nextroot/sub` or `/run/nextroot` (`EPERM`).
            assert_eq!(
                kernel
                    .sys_umount_core(user_pid, "/run/nextroot/sub".into(), 0)
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
            assert_eq!(
                kernel
                    .sys_umount_core(user_pid, SOFT_REBOOT_NEXTROOT_PATH.into(), 0)
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
            // Unmount `/run/nextroot/sub` cleanly from BOTH namespaces.
            kernel
                .sys_umount_core(root_pid, "/run/nextroot/sub".into(), 0)
                .await
                .unwrap();
            let sub_sys_after = vfs
                .statat(INIT, StartAnchor::Root, "/run/nextroot/sub", false)
                .await
                .unwrap();
            assert_eq!(sub_sys_after.dev, sys_nr_stat.dev);
            vfs.unlinkat(root_pid, StartAnchor::Root, "/run/nextroot/sub", true)
                .await
                .unwrap();

            // 8. Root `umount /run/nextroot` unmounts from BOTH `sess_ns` and `sys_ns` so
            //    `rmdir /run/nextroot` leaves `sys_ns` completely clean!
            kernel
                .sys_umount_core(root_pid, SOFT_REBOOT_NEXTROOT_PATH.into(), 0)
                .await
                .unwrap();
            let sys_after_umount = vfs
                .statat(INIT, StartAnchor::Root, SOFT_REBOOT_NEXTROOT_PATH, false)
                .await
                .unwrap();
            let sess_after_umount = vfs
                .statat(root_pid, StartAnchor::Root, SOFT_REBOOT_NEXTROOT_PATH, false)
                .await
                .unwrap();
            assert_eq!(sys_after_umount.dev, run_stat.dev);
            assert_eq!(sess_after_umount.dev, run_stat.dev);

            vfs.unlinkat(root_pid, StartAnchor::Root, SOFT_REBOOT_NEXTROOT_PATH, true)
                .await
                .unwrap();
            assert_eq!(
                vfs.statat(INIT, StartAnchor::Root, SOFT_REBOOT_NEXTROOT_PATH, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
        })
        .expect("future ready");
    }

    #[test]
    fn boot_ctl_reset_local_root_var_subvols_purges_var_preserving_amutable_etc() {
        now_or_never(async {
            let head_store = Rc::new(cowtree::memory::MemoryHeadStore::new());
            let pack_store = Rc::new(cowtree::memory::MemoryPackStore::new());
            let clock: cowfs::CowFsClock = Rc::new(now_timespec);
            let vol_id = cowtree::VolumeId("os-root-stage0-reset-test".to_string());

            // 1. Provision an `amutable-v1` root volume with `@var` and write a sentinel inside `@var`.
            {
                CowFs::format_volume(
                    &*head_store,
                    &*pack_store,
                    vol_id.clone(),
                    0,
                    0,
                    0o755,
                    now_timespec(),
                )
                .await
                .unwrap();
                let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(ArenaConfig::fixed_32mib());
                let fs = Rc::new(
                    CowFs::open(
                        Rc::clone(&head_store),
                        Rc::clone(&pack_store),
                        vol_id.clone(),
                        CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                        cfg,
                    )
                    .await
                    .unwrap(),
                );
                crate::local_accounts::seed_fresh_cowfs_root(&*fs)
                    .await
                    .unwrap();
                crate::cowfs_bridge::stamp_amutable_root_layout(&fs)
                    .await
                    .unwrap();
                crate::cowfs_bridge::ensure_amutable_subvols(&fs)
                    .await
                    .unwrap();

                let var_view = fs.open_subvol_view("@var").unwrap();
                let cred = Cred::root();
                let mut opts = OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                let (_, open) = var_view
                    .create(&cred, &var_view.root(), "p5-reset-sentinel", 0o600, &opts)
                    .await
                    .unwrap();
                var_view
                    .write_at(&open, b"secret-var-data", WriteAt::Offset(0))
                    .await
                    .unwrap();
                var_view.release(&open).await.unwrap();
                drop(var_view);

                fs.commit_tx_group().await.unwrap();
                fs.close_clean().await.unwrap();
            }

            // 2. Simulate Stage 0 factory reset (`active_root_uuid = None`)!
            let reset_vols = reset_local_root_var_subvols(
                Rc::clone(&head_store),
                Rc::clone(&pack_store),
                None,
                Rc::clone(&clock),
            )
            .await
            .unwrap();
            assert_eq!(reset_vols, vec!["os-root-stage0-reset-test".to_string()]);

            // 3. Re-open the root volume: `amutable-v1` `/etc` digest is 100% intact, `@var`
            //    exists with clean FHS subdirs, and `p5-reset-sentinel` is GONE!
            {
                let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(ArenaConfig::fixed_32mib());
                let fs = Rc::new(
                    CowFs::open(
                        Rc::clone(&head_store),
                        Rc::clone(&pack_store),
                        vol_id,
                        CowFsOpenMode::ReadOnly,
                        cfg,
                    )
                    .await
                    .unwrap(),
                );
                crate::cowfs_bridge::verify_amutable_root_layout(&fs)
                    .await
                    .expect("amutable-v1 /etc digest must survive @var factory reset");
                assert!(fs.has_subvol("@var"));
                let var_view = fs.open_subvol_view("@var").unwrap();
                let cred = Cred::root();
                assert_eq!(
                    var_view
                        .lookup(&cred, &var_view.root(), "p5-reset-sentinel")
                        .await
                        .unwrap_err(),
                    Errno::ENOENT,
                    "sentinel inside @var must not survive Stage 0 factory reset"
                );
                var_view
                    .lookup(&cred, &var_view.root(), "lib")
                    .await
                    .expect("fresh blank @var must seed standard FHS /lib dir");
                drop(var_view);
                fs.close_clean().await.unwrap();
            }
        })
        .expect("future ready");
    }

    #[test]
    fn refresh_exhausted_tries_for_signed_upgrade_enforces_monotonic_seq_and_floor() {
        let mut store = BootStateStore::new();
        store.next_attempt_id = 5;
        store.entries.insert(
            "local:os-local.conf".into(),
            BootEntryAttemptRecord {
                qualified_id: "local:os-local.conf".into(),
                tries_left: 0,
                tries_done: 3,
                status: BootAttemptStatus::Bad,
                release_seq: None,
                last_attempt_id: 4,
                last_blessed_attempt_id: None,
                updated_at_sec: 1_700_000_010,
            },
        );

        // 1. Unsequenced (0) or below min_release_seq MUST NOT refresh tries.
        assert!(!refresh_exhausted_tries_for_signed_upgrade(
            &mut store,
            "local:os-local.conf",
            0,
            0,
            1_700_000_020,
        ));
        assert!(!refresh_exhausted_tries_for_signed_upgrade(
            &mut store,
            "local:os-local.conf",
            1,
            2,
            1_700_000_020,
        ));
        assert_eq!(store.entries["local:os-local.conf"].status, BootAttemptStatus::Bad);
        assert_eq!(store.entries["local:os-local.conf"].tries_left, 0);

        // 2. Upgrading from `release_seq: None` (unsigned failures) to verified `release_seq = 1`
        //    refreshes tries while preserving `last_attempt_id` and bumping `updated_at_sec`.
        let stale_esp_mirror = store.clone();
        assert!(refresh_exhausted_tries_for_signed_upgrade(
            &mut store,
            "local:os-local.conf",
            1,
            1,
            1_700_000_005, // even with backward clock skew, updated_at_sec strictly advances!
        ));
        let rec = &store.entries["local:os-local.conf"];
        assert_eq!(rec.status, BootAttemptStatus::Unblessed);
        assert_eq!(rec.tries_left, DEFAULT_BOOT_TRIES);
        assert_eq!(rec.tries_done, 0);
        assert_eq!(rec.release_seq, Some(1));
        assert_eq!(rec.last_attempt_id, 4);
        assert!(rec.updated_at_sec > 1_700_000_010);
        store.validate().expect("refreshed boot state must stay valid");

        // Stale ESP mirror with old `Bad` record MUST NOT clobber the refreshed record on merge.
        assert!(!merge_boot_state_monotonic(&mut store, &stale_esp_mirror));
        assert_eq!(store.entries["local:os-local.conf"].status, BootAttemptStatus::Unblessed);
        assert_eq!(store.entries["local:os-local.conf"].tries_left, DEFAULT_BOOT_TRIES);

        // 3. Exhausting `release_seq = 1` marks it `Bad` again; same-seq (1) and lower-seq MUST stay blocked!
        {
            let r = store.entries.get_mut("local:os-local.conf").unwrap();
            r.tries_left = 0;
            r.tries_done = 3;
            r.status = BootAttemptStatus::Bad;
        }
        assert!(!refresh_exhausted_tries_for_signed_upgrade(
            &mut store,
            "local:os-local.conf",
            1,
            1,
            1_700_000_050,
        ));
        assert_eq!(store.entries["local:os-local.conf"].status, BootAttemptStatus::Bad);

        // 4. Upgrading to strictly higher `release_seq = 2` (>= min_release_seq 2) refreshes tries!
        assert!(refresh_exhausted_tries_for_signed_upgrade(
            &mut store,
            "local:os-local.conf",
            2,
            2,
            1_700_000_060,
        ));
        assert_eq!(store.entries["local:os-local.conf"].status, BootAttemptStatus::Unblessed);
        assert_eq!(store.entries["local:os-local.conf"].tries_left, DEFAULT_BOOT_TRIES);
        assert_eq!(store.entries["local:os-local.conf"].release_seq, Some(2));

        // 5. Already-blessed `Good` entry is NEVER downgraded back to `Unblessed`.
        {
            let r = store.entries.get_mut("local:os-local.conf").unwrap();
            r.status = BootAttemptStatus::Good;
            r.tries_left = 0;
            r.last_blessed_attempt_id = Some(4);
        }
        assert!(!refresh_exhausted_tries_for_signed_upgrade(
            &mut store,
            "local:os-local.conf",
            3,
            2,
            1_700_000_070,
        ));
        assert_eq!(store.entries["local:os-local.conf"].status, BootAttemptStatus::Good);
    }

    #[test]
    fn select_boot_attempt_refreshes_exhausted_default_entry_on_signed_upgrade_only() {
        now_or_never(async {
            let ml_seed = [0x69u8; image::ML_DSA_87_SEED_LEN];
            let (trust, slh_sk) = crate::linux_boot::test_dual_trust(&ml_seed, 1, 2);
            let kernel_sha = sha384_hex(b"bundled-kernel-v2-bytes");
            let initrd_sha = sha384_hex(b"bundled-initramfs-v2-bytes");
            let mut kdesc_v2 = abi::boot::default_kernel_descriptor_with_digests(
                "3.0.0-os",
                &kernel_sha,
                &initrd_sha,
            );
            kdesc_v2.release_seq = Some(2);
            let kdesc_v2_raw = serde_json::to_vec(&kdesc_v2).unwrap();
            let kdesc_v2_sig = crate::linux_boot::test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &kdesc_v2_raw,
                &ml_seed,
                &slh_sk,
            );
            let idesc_v2 =
                abi::boot::default_initramfs_descriptor_with_digest("3.0.0-os", &initrd_sha);
            let idesc_v2_raw = serde_json::to_vec(&idesc_v2).unwrap();
            let idesc_v2_sig = crate::linux_boot::test_sign_dual_bytes(
                image::SIGNING_DOMAIN_KERNEL_V4,
                &idesc_v2_raw,
                &ml_seed,
                &slh_sk,
            );

            let esp = MemFs::new(
                FsId("tmpfs:esp-upgrade".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            );
            let rcred = Cred::root();
            let root = esp.root();
            let mut wopts = OpenOptions::new();
            wopts.write(true).create(true).truncate(true);
            for (name, bytes) in [
                ("vmlinuz-os-wasm", kdesc_v2_raw.as_slice()),
                ("vmlinuz-os-wasm.sig", kdesc_v2_sig.as_slice()),
                ("initramfs-os.img", idesc_v2_raw.as_slice()),
                ("initramfs-os.img.sig", idesc_v2_sig.as_slice()),
            ] {
                let (_, open) = esp
                    .create(&rcred, &root, name, 0o444, &wopts)
                    .await
                    .unwrap();
                esp.write_at(&open, bytes, WriteAt::Offset(0))
                    .await
                    .unwrap();
                esp.release(&open).await.unwrap();
            }

            let entry = abi::boot::default_local_bls_entry(None, "3.0.0-os");
            let binding = crate::linux_boot::ReleaseKernelBinding {
                client_kernel_sha384: kernel_sha,
                kernel_descriptor_sha384: sha384_hex(&kdesc_v2_raw),
                initramfs_descriptor_sha384: sha384_hex(&idesc_v2_raw),
                initramfs_sha384: initrd_sha,
                root_template_sha384: None,
                release_seq: Some(2),
            };
            let policy = KernelVerificationPolicy {
                trust: Some(&trust),
                binding: Some(&binding),
                allow_unsigned_kernel: false,
                dispatched_kernel_sha384: None,
            };

            // Case A: Previously exhausted unsigned boot (`release_seq: None`, `Bad`, `tries_left: 0`)
            // recovers cleanly on dual-PQC-verified `release_seq: 2`!
            let mut ctl = BootCtlState::new();
            ctl.boot_state.next_attempt_id = 4;
            ctl.boot_state.entries.insert(
                "local:os-local.conf".into(),
                BootEntryAttemptRecord {
                    qualified_id: "local:os-local.conf".into(),
                    tries_left: 0,
                    tries_done: 3,
                    status: BootAttemptStatus::Bad,
                    release_seq: None,
                    last_attempt_id: 3,
                    last_blessed_attempt_id: None,
                    updated_at_sec: 1_700_000_000,
                },
            );
            let (chosen, kdesc, sel) = select_boot_attempt_with_fallback(
                &esp,
                &mut ctl,
                &entry,
                std::slice::from_ref(&entry),
                &policy,
                false,
                1_700_000_100,
            )
            .await
            .expect("verified signed release upgrade must refresh exhausted unsigned boot tries");
            assert_eq!(chosen.qualified_id, "local:os-local.conf");
            assert_eq!(kdesc.release_seq, Some(2));
            assert!(!sel.fallback_used);
            assert_eq!(ctl.boot_state.entries["local:os-local.conf"].release_seq, Some(2));
            assert_eq!(
                ctl.boot_state.entries["local:os-local.conf"].tries_left,
                DEFAULT_BOOT_TRIES - 1
            );

            // Case B: Once `release_seq == 2` itself exhausts tries (`Bad`), re-booting the SAME
            // `release_seq == 2` MUST remain strictly blocked!
            {
                let rec = ctl.boot_state.entries.get_mut("local:os-local.conf").unwrap();
                rec.tries_left = 0;
                rec.tries_done = 3;
                rec.status = BootAttemptStatus::Bad;
            }
            let err = select_boot_attempt_with_fallback(
                &esp,
                &mut ctl,
                &entry,
                std::slice::from_ref(&entry),
                &policy,
                false,
                1_700_000_200,
            )
            .await
            .expect_err("same-seq exhausted entry must remain strictly blocked");
            assert_eq!(err.errno, Errno::ENOENT);
            assert_eq!(
                ctl.boot_state.entries["local:os-local.conf"].status,
                BootAttemptStatus::Bad
            );
        })
        .expect("future ready");
    }
}
