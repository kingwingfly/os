//! `pcrlock` (`PolicyAuthorize` + `PolicyOR`) store managing named expected pre-unlock PCR
//! policy sets, canonical TCG `PolicyPCR` / `PolicyOR` digest calculation, signed
//! `TPM2_PolicyAuthorize` approvals, atomic persistence to `$STATE/tpm2-pcrlock.json`, and
//! `prune_others` rollback-slot eviction.

use crate::wire::{self, MAX_POLICY_OR_DIGESTS, PCRLOCK_POLICY_REF, TpmSignature};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use os_abi::Errno;
use os_abi::tpm_ctl::{
    PcrBank, TpmPcrlockUpdateReq, TpmPcrlockUpdateResp, validate_pre_unlock_pcrs,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

/// Canonical filename persisted inside `$STATE` for `pcrlock` policy definitions & approvals.
pub const PCRLOCK_STATE_FILENAME: &str = "tpm2-pcrlock.json";
const PCRLOCK_FILE_VERSION: u32 = 2;

/// Signed `TPM2_PolicyAuthorize` approval over the active `PolicyPCR` / `PolicyOR` root digest
/// for a canonical pre-unlock PCR selection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcrlockSignedApproval {
    /// Canonical sorted pre-unlock PCR indices (e.g. `[11, 12, 13]`).
    pub pcrs: Vec<u8>,
    /// Currently approved `PolicyPCR` / `PolicyOR` root digest hex for `pcrs`.
    pub approved_policy_hex: String,
    /// Base64-encoded `TPMT_SIGNATURE` over `H_bank(approved_policy || b"os-pcrlock-v1")`
    /// produced by the TPM's `pcrlock` authority key.
    pub signature_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PcrlockStateFile {
    version: u32,
    bank: PcrBank,
    authority_name_hex: String,
    authorize_policy_hex: String,
    policies: BTreeMap<String, BTreeMap<u8, String>>,
    #[serde(default)]
    approvals: BTreeMap<String, PcrlockSignedApproval>,
}

/// Computed canonical `PolicyPCR` / `PolicyOR` plan over the active `pcrlock` entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrlockPolicyPlan {
    /// Final `PolicyPCR` (1 unique branch) or `PolicyOR` root digest (>= 2 unique branches)
    /// approved via `TPM2_PolicyAuthorize`.
    pub root_digest: Vec<u8>,
    /// Canonical sorted unique `PolicyPCR` leaf branch digests.
    pub branch_digests: Vec<Vec<u8>>,
}

/// Persistent manager for named pre-unlock expected PCR policy sets (`policy_id -> {pcr -> hex}`)
/// and TPM-signed `TPM2_PolicyAuthorize` approvals.
#[derive(Clone, Debug)]
pub struct PcrlockStore {
    bank: PcrBank,
    authority_name: Option<Vec<u8>>,
    authorize_policy: Option<Vec<u8>>,
    policies: BTreeMap<String, BTreeMap<u8, String>>,
    approvals: BTreeMap<String, PcrlockSignedApproval>,
    state_path: Option<PathBuf>,
}

impl PcrlockStore {
    /// Open or initialize a `PcrlockStore` bound to `bank`, loading `$STATE/tpm2-pcrlock.json`
    /// if `state_dir` is provided and the file exists.
    pub fn open(bank: PcrBank, state_dir: Option<&Path>) -> Result<Self, Errno> {
        Self::open_internal(bank, state_dir, None, None)
    }

    /// Open or initialize a `PcrlockStore` bound to `bank` and a TPM `pcrlock` authority identity,
    /// loading `$STATE/tpm2-pcrlock.json` if present (never auto-signing untrusted disk state!).
    pub fn open_with_authority(
        bank: PcrBank,
        state_dir: Option<&Path>,
        authority_name: &[u8],
        authorize_policy: &[u8],
    ) -> Result<Self, Errno> {
        if authority_name.is_empty()
            || authority_name.len() > 128
            || authorize_policy.len() != bank.digest_len()
        {
            return Err(Errno::EINVAL);
        }
        Self::open_internal(
            bank,
            state_dir,
            Some(authority_name.to_vec()),
            Some(authorize_policy.to_vec()),
        )
    }

    fn open_internal(
        bank: PcrBank,
        state_dir: Option<&Path>,
        default_authority_name: Option<Vec<u8>>,
        default_authorize_policy: Option<Vec<u8>>,
    ) -> Result<Self, Errno> {
        let state_path = state_dir.map(|d| d.join(PCRLOCK_STATE_FILENAME));
        let mut authority_name = default_authority_name;
        let mut authorize_policy = default_authorize_policy;
        let mut policies = BTreeMap::new();
        let mut approvals = BTreeMap::new();

        if let Some(ref path) = state_path
            && path.exists()
        {
            let raw = fs::read_to_string(path).map_err(|_| Errno::EIO)?;
            let parsed: PcrlockStateFile =
                serde_json::from_str(&raw).map_err(|_| Errno::EINVAL)?;
            if parsed.version != PCRLOCK_FILE_VERSION || parsed.bank != bank {
                return Err(Errno::EINVAL);
            }
            let auth_name = wire::decode_hex(&parsed.authority_name_hex).map_err(|_| Errno::EINVAL)?;
            if auth_name.is_empty() || auth_name.len() > 128 {
                return Err(Errno::EINVAL);
            }
            if !bank.is_valid_digest_hex(&parsed.authorize_policy_hex) {
                return Err(Errno::EINVAL);
            }
            let auth_policy =
                wire::decode_hex(&parsed.authorize_policy_hex).map_err(|_| Errno::EINVAL)?;
            let expected_auth_policy =
                wire::compute_policy_authorize_digest(bank, &auth_name, PCRLOCK_POLICY_REF)
                    .map_err(|_| Errno::EINVAL)?;
            if auth_policy.len() != expected_auth_policy.len()
                || !bool::from(
                    auth_policy
                        .as_slice()
                        .ct_eq(expected_auth_policy.as_slice()),
                )
            {
                return Err(Errno::EINVAL);
            }

            for (policy_id, expected_pcrs) in &parsed.policies {
                validate_policy_id(policy_id)?;
                validate_expected_pcrs(bank, expected_pcrs)?;
            }
            for (sel_key, approval) in &parsed.approvals {
                validate_signed_approval(bank, sel_key, approval)?;
            }

            authority_name = Some(auth_name);
            authorize_policy = Some(auth_policy);
            policies = parsed.policies;
            approvals = parsed.approvals;
        }

        Ok(Self {
            bank,
            authority_name,
            authorize_policy,
            policies,
            approvals,
            state_path,
        })
    }

    /// Return the active [`PcrBank`] bound to this store.
    pub const fn bank(&self) -> PcrBank {
        self.bank
    }

    /// Return `true` when no `pcrlock` policies are currently registered.
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    /// Return the sorted list of registered `policy_id` names.
    pub fn policy_ids(&self) -> Vec<String> {
        self.policies.keys().cloned().collect()
    }

    /// Return a read-only view of all registered policy sets.
    pub fn policies(&self) -> &BTreeMap<String, BTreeMap<u8, String>> {
        &self.policies
    }

    /// Return the persisted `pcrlock` authority `TPM2B_NAME`, if bound.
    pub fn authority_name(&self) -> Option<&[u8]> {
        self.authority_name.as_deref()
    }

    /// Return the persisted stable `PolicyAuthorize` root digest, if bound.
    pub fn authorize_policy(&self) -> Option<&[u8]> {
        self.authorize_policy.as_deref()
    }

    /// Return `true` iff this store's bound authority matches `(authority_name, authorize_policy)`
    /// in constant time.
    pub fn matches_authority(&self, authority_name: &[u8], authorize_policy: &[u8]) -> bool {
        let (Some(stored_name), Some(stored_policy)) =
            (self.authority_name.as_deref(), self.authorize_policy.as_deref())
        else {
            return false;
        };
        stored_name.len() == authority_name.len()
            && stored_policy.len() == authorize_policy.len()
            && bool::from(stored_name.ct_eq(authority_name))
            && bool::from(stored_policy.ct_eq(authorize_policy))
    }

    /// Look up the persisted signed `PolicyAuthorize` approval for a canonical PCR selection.
    pub fn approval_for_pcrs(&self, canonical_pcrs: &[u8]) -> Option<&PcrlockSignedApproval> {
        let key = pcr_selection_key(canonical_pcrs);
        self.approvals.get(&key)
    }

    /// Return all persisted signed approvals keyed by canonical PCR selection string.
    pub fn approvals(&self) -> &BTreeMap<String, PcrlockSignedApproval> {
        &self.approvals
    }

    /// Return the optional persistence path (`$STATE/tpm2-pcrlock.json`).
    pub fn state_path(&self) -> Option<&Path> {
        self.state_path.as_deref()
    }

    /// Verify that every existing persisted approval in `self.approvals` matches `self.policies`
    /// under `(authority_name, authorize_policy)` AND passes `verify_existing` (`TPM2_VerifySignature`).
    fn verify_existing_approvals<V>(
        &self,
        authority_name: &[u8],
        authorize_policy: &[u8],
        verify_existing: &mut V,
    ) -> Result<(), Errno>
    where
        V: FnMut(&PcrlockSignedApproval) -> Result<(), Errno>,
    {
        if !self.matches_authority(authority_name, authorize_policy) || self.approvals.is_empty() {
            return Err(Errno::EACCES);
        }
        for existing in self.approvals.values() {
            let existing_plan = self
                .compute_policy_plan(Some(&existing.pcrs))
                .map_err(|_| Errno::EACCES)?;
            let existing_expected = wire::encode_hex(&existing_plan.root_digest);
            if existing.approved_policy_hex.len() != existing_expected.len()
                || !bool::from(
                    existing
                        .approved_policy_hex
                        .as_bytes()
                        .ct_eq(existing_expected.as_bytes()),
                )
            {
                return Err(Errno::EACCES);
            }
            verify_existing(existing)?;
        }
        Ok(())
    }

    /// Insert or replace a named expected-PCR policy set, optionally pruning all other
    /// policy IDs (`prune_others: true` after `bless-boot` / `vacuum`), sign the updated
    /// canonical `PolicyPCR`/`PolicyOR` approval digest(s) under `authority_name`, and persist
    /// atomically to `$STATE/tpm2-pcrlock.json`.
    ///
    /// When `prune_others == false` and existing policies are present, verifies existing
    /// approvals match `self.policies` before merging. For full cryptographic verification
    /// against the TPM authority key, prefer [`Self::update_signed_verified`].
    pub fn update_signed<F>(
        &mut self,
        req: &TpmPcrlockUpdateReq,
        authority_name: &[u8],
        authorize_policy: &[u8],
        signer: F,
    ) -> Result<TpmPcrlockUpdateResp, Errno>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, Errno>,
    {
        self.update_signed_verified(req, authority_name, authorize_policy, |_| Ok(()), signer)
    }

    /// Like [`Self::update_signed`], additionally invoking `verify_existing` (`TPM2_VerifySignature`)
    /// on EVERY existing approval before merging when `prune_others == false` and existing policies
    /// are present, preventing offline edits to `$STATE/tpm2-pcrlock.json` from ever being
    /// laundered into freshly TPM-signed `PolicyOR` approvals.
    pub fn update_signed_verified<V, S>(
        &mut self,
        req: &TpmPcrlockUpdateReq,
        authority_name: &[u8],
        authorize_policy: &[u8],
        mut verify_existing: V,
        mut signer: S,
    ) -> Result<TpmPcrlockUpdateResp, Errno>
    where
        V: FnMut(&PcrlockSignedApproval) -> Result<(), Errno>,
        S: FnMut(&[u8]) -> Result<Vec<u8>, Errno>,
    {
        req.validate()?;
        validate_policy_id(&req.policy_id)?;
        validate_expected_pcrs(self.bank, &req.expected_pcrs)?;
        if authority_name.is_empty()
            || authority_name.len() > 128
            || authorize_policy.len() != self.bank.digest_len()
        {
            return Err(Errno::EINVAL);
        }

        // Security invariant (M1): before merging existing on-disk policies into a newly signed
        // PolicyOR tree (`prune_others == false`), prove EVERY existing approval matches the
        // current `self.policies` AND verifies cryptographically under the TPM authority!
        if !req.prune_others && !self.policies.is_empty() {
            self.verify_existing_approvals(authority_name, authorize_policy, &mut verify_existing)?;
        }

        let mut next_policies = self.policies.clone();
        let mut pruned_policies = Vec::new();
        if req.prune_others {
            next_policies.retain(|k, _| {
                if k == &req.policy_id {
                    true
                } else {
                    pruned_policies.push(k.clone());
                    false
                }
            });
        }
        next_policies.insert(req.policy_id.clone(), req.expected_pcrs.clone());

        let common_pcrs = common_pcrs_across_policies(&next_policies);
        if common_pcrs.is_empty() {
            return Err(Errno::EINVAL);
        }
        let common_set: BTreeSet<u8> = common_pcrs.iter().copied().collect();

        // Re-sign the full common PCR selection plus any previously tracked subset selections
        // still covered by all active policies (dropping old signatures completely!).
        let mut selections_to_sign: BTreeSet<Vec<u8>> = BTreeSet::new();
        selections_to_sign.insert(common_pcrs.clone());
        for existing in self.approvals.values() {
            if !existing.pcrs.is_empty() && existing.pcrs.iter().all(|p| common_set.contains(p)) {
                selections_to_sign.insert(existing.pcrs.clone());
            }
        }

        let mut next_approvals: BTreeMap<String, PcrlockSignedApproval> = BTreeMap::new();
        let mut primary_root_digest: Option<Vec<u8>> = None;

        for sel in selections_to_sign {
            let plan = compute_plan_for_policies(self.bank, &next_policies, Some(&sel))?;
            let a_hash = wire::compute_policy_authorize_a_hash(
                self.bank,
                &plan.root_digest,
                PCRLOCK_POLICY_REF,
            )
            .map_err(|_| Errno::EINVAL)?;
            let sig_bytes = signer(&a_hash)?;
            TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EIO)?;
            let approval = PcrlockSignedApproval {
                pcrs: sel.clone(),
                approved_policy_hex: wire::encode_hex(&plan.root_digest),
                signature_b64: STANDARD.encode(&sig_bytes),
            };
            if sel == common_pcrs {
                primary_root_digest = Some(plan.root_digest);
            }
            next_approvals.insert(pcr_selection_key(&sel), approval);
        }

        let root_digest = primary_root_digest.ok_or(Errno::EIO)?;
        if let Some(ref path) = self.state_path {
            persist_pcrlock_atomic(
                path,
                self.bank,
                authority_name,
                authorize_policy,
                &next_policies,
                &next_approvals,
            )?;
        }

        self.authority_name = Some(authority_name.to_vec());
        self.authorize_policy = Some(authorize_policy.to_vec());
        self.policies = next_policies;
        self.approvals = next_approvals;

        Ok(TpmPcrlockUpdateResp {
            policy_id: req.policy_id.clone(),
            bank: self.bank,
            policy_hash_hex: wire::encode_hex(&root_digest),
            active_policies: self.policy_ids(),
            pruned_policies,
        })
    }

    /// Ensure a signed `TPM2_PolicyAuthorize` approval exists for `canonical_pcrs` matching the
    /// currently authenticated `policies`.
    ///
    /// Security invariant: NEVER auto-signs policies whose existing approvals do not match
    /// `self.policies` or fail `verify_existing`, preventing an offline edit of
    /// `$STATE/tpm2-pcrlock.json` from being laundered into a valid approval during `seal_secret`.
    pub fn ensure_approval_signed<V, S>(
        &mut self,
        canonical_pcrs: &[u8],
        authority_name: &[u8],
        authorize_policy: &[u8],
        mut verify_existing: V,
        mut signer: S,
    ) -> Result<PcrlockSignedApproval, Errno>
    where
        V: FnMut(&PcrlockSignedApproval) -> Result<(), Errno>,
        S: FnMut(&[u8]) -> Result<Vec<u8>, Errno>,
    {
        if self.policies.is_empty() {
            return Err(Errno::ENOENT);
        }

        // Always prove EVERY existing approval matches the current policies AND verifies
        // cryptographically under the TPM's pcrlock authority — even on the cache-hit early-return
        // path — so offline tampering with `$STATE/tpm2-pcrlock.json` can never be accepted or
        // laundered into a subset approval (M1).
        self.verify_existing_approvals(authority_name, authorize_policy, &mut verify_existing)?;

        let plan = self.compute_policy_plan(Some(canonical_pcrs))?;
        let expected_hex = wire::encode_hex(&plan.root_digest);
        let sel_key = pcr_selection_key(canonical_pcrs);

        if let Some(existing) = self.approvals.get(&sel_key) {
            if existing.approved_policy_hex.len() != expected_hex.len()
                || !bool::from(
                    existing
                        .approved_policy_hex
                        .as_bytes()
                        .ct_eq(expected_hex.as_bytes()),
                )
            {
                return Err(Errno::EACCES);
            }
            return Ok(existing.clone());
        }

        let a_hash = wire::compute_policy_authorize_a_hash(
            self.bank,
            &plan.root_digest,
            PCRLOCK_POLICY_REF,
        )
        .map_err(|_| Errno::EINVAL)?;
        let sig_bytes = signer(&a_hash)?;
        TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EIO)?;

        let approval = PcrlockSignedApproval {
            pcrs: canonical_pcrs.to_vec(),
            approved_policy_hex: expected_hex,
            signature_b64: STANDARD.encode(&sig_bytes),
        };
        let mut next_approvals = self.approvals.clone();
        next_approvals.insert(sel_key, approval.clone());

        if let Some(ref path) = self.state_path {
            persist_pcrlock_atomic(
                path,
                self.bank,
                authority_name,
                authorize_policy,
                &self.policies,
                &next_approvals,
            )?;
        }
        self.approvals = next_approvals;
        Ok(approval)
    }

    /// Compute the canonical `PolicyPCR` / `PolicyOR` plan across all registered policies.
    ///
    /// When `pcrs` is `Some(selection)`, every registered policy must supply values for all
    /// PCRs in `selection`, and each branch is computed over `selection`.
    pub fn compute_policy_plan(&self, pcrs: Option<&[u8]>) -> Result<PcrlockPolicyPlan, Errno> {
        if self.policies.is_empty() {
            return Err(Errno::ENOENT);
        }
        compute_plan_for_policies(self.bank, &self.policies, pcrs)
    }

    /// Return `true` iff at least one currently registered `pcrlock` policy produces a
    /// `PolicyPCR` digest matching `live_policy_pcr_digest` in constant time.
    pub fn matches_live_branch(
        &self,
        pcrs: &[u8],
        live_policy_pcr_digest: &[u8],
    ) -> Result<bool, Errno> {
        if self.policies.is_empty() {
            return Ok(false);
        }
        let plan = compute_plan_for_policies(self.bank, &self.policies, Some(pcrs))?;
        let mut matched = subtle::Choice::from(0u8);
        for branch in &plan.branch_digests {
            if branch.len() == live_policy_pcr_digest.len() {
                matched |= branch.as_slice().ct_eq(live_policy_pcr_digest);
            }
        }
        Ok(bool::from(matched))
    }
}

/// Format a canonical sorted PCR list into a deterministic map key (e.g. `"11,12,13"`).
pub fn pcr_selection_key(canonical_pcrs: &[u8]) -> String {
    let mut out = String::new();
    for (idx, pcr) in canonical_pcrs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&pcr.to_string());
    }
    out
}

fn common_pcrs_across_policies(policies: &BTreeMap<String, BTreeMap<u8, String>>) -> Vec<u8> {
    let mut iter = policies.values();
    let Some(first) = iter.next() else {
        return Vec::new();
    };
    let mut common: BTreeSet<u8> = first.keys().copied().collect();
    for map in iter {
        common.retain(|p| map.contains_key(p));
    }
    common.into_iter().collect()
}

/// Partition `len` elements into chunks of size `2..=8` (strictly respecting TCG
/// `TPM2_PolicyOR`'s requirement that every call receives at least 2 and at most 8 digests).
fn partition_policy_or_chunks(len: usize) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    while start < len {
        let rem = len - start;
        if rem <= MAX_POLICY_OR_DIGESTS {
            ranges.push(start..len);
            break;
        }
        // Avoid leaving a trailing chunk of size 1 (invalid for TPM2_PolicyOR).
        if rem == MAX_POLICY_OR_DIGESTS + 1 {
            ranges.push(start..start + (MAX_POLICY_OR_DIGESTS - 1));
            ranges.push(start + (MAX_POLICY_OR_DIGESTS - 1)..len);
            break;
        }
        ranges.push(start..start + MAX_POLICY_OR_DIGESTS);
        start += MAX_POLICY_OR_DIGESTS;
    }
    ranges
}

/// Compute the canonical TCG `PolicyOR` root digest from 1 or more unique sorted branch digests.
///
/// - 1 branch: returns that branch digest directly (single `PolicyPCR`).
/// - 2..=8 branches: single `TPM2_PolicyOR` digest.
/// - >8 branches: deterministic multi-level `TPM2_PolicyOR` tree (every node has 2..=8 children).
pub fn compute_policy_or_tree_root(
    bank: PcrBank,
    branches: &[Vec<u8>],
) -> Result<Vec<u8>, Errno> {
    if branches.is_empty() {
        return Err(Errno::EINVAL);
    }
    let expected_len = bank.digest_len();
    for b in branches {
        if b.len() != expected_len {
            return Err(Errno::EINVAL);
        }
    }
    if branches.len() == 1 {
        return Ok(branches[0].clone());
    }
    let mut level: Vec<Vec<u8>> = branches.to_vec();
    while level.len() > 1 {
        let ranges = partition_policy_or_chunks(level.len());
        let mut next = Vec::with_capacity(ranges.len());
        for range in ranges {
            let digest = wire::compute_policy_or_digest(bank, &level[range])
                .map_err(|_| Errno::EINVAL)?;
            next.push(digest);
        }
        level = next;
    }
    Ok(level.remove(0))
}

/// Compute the ordered list of `TPM2_PolicyOR` `pHashList` arguments needed to satisfy the
/// `PolicyOR` tree starting from `leaf_digest`.
///
/// - For 1 branch: returns empty `Vec` (after confirming `leaf_digest` matches).
/// - For 2..=8 branches: returns `[branches]` (single `TPM2_PolicyOR` step).
/// - For >8 branches: walks from the chunk containing `leaf_digest` up to the root, failing
///   closed with [`Errno::EACCES`] if `leaf_digest` is absent.
pub fn policy_or_steps_for_leaf(
    bank: PcrBank,
    branches: &[Vec<u8>],
    leaf_digest: &[u8],
) -> Result<Vec<Vec<Vec<u8>>>, Errno> {
    if branches.is_empty() {
        return Err(Errno::EACCES);
    }
    if branches.len() == 1 {
        if branches[0].len() == leaf_digest.len()
            && bool::from(branches[0].as_slice().ct_eq(leaf_digest))
        {
            return Ok(Vec::new());
        }
        return Err(Errno::EACCES);
    }
    if branches.len() <= MAX_POLICY_OR_DIGESTS {
        return Ok(vec![branches.to_vec()]);
    }

    let mut level: Vec<Vec<u8>> = branches.to_vec();
    let mut target = leaf_digest.to_vec();
    let mut steps: Vec<Vec<Vec<u8>>> = Vec::new();
    while level.len() > 1 {
        let ranges = partition_policy_or_chunks(level.len());
        let mut next_level = Vec::with_capacity(ranges.len());
        let mut matched_step: Option<(Vec<Vec<u8>>, Vec<u8>)> = None;

        for range in ranges {
            let chunk = level[range].to_vec();
            let node_digest =
                wire::compute_policy_or_digest(bank, &chunk).map_err(|_| Errno::EINVAL)?;
            let mut found_in_chunk = subtle::Choice::from(0u8);
            for item in &chunk {
                if item.len() == target.len() {
                    found_in_chunk |= item.as_slice().ct_eq(&target);
                }
            }
            if bool::from(found_in_chunk) {
                matched_step = Some((chunk, node_digest.clone()));
            }
            next_level.push(node_digest);
        }

        let (step_chunk, next_target) = matched_step.ok_or(Errno::EACCES)?;
        steps.push(step_chunk);
        target = next_target;
        level = next_level;
    }
    Ok(steps)
}

fn validate_policy_id(policy_id: &str) -> Result<(), Errno> {
    if policy_id.is_empty()
        || policy_id.len() > 128
        || policy_id.contains('\0')
        || policy_id.chars().any(char::is_control)
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn validate_expected_pcrs(
    bank: PcrBank,
    expected_pcrs: &BTreeMap<u8, String>,
) -> Result<(), Errno> {
    let keys: Vec<u8> = expected_pcrs.keys().copied().collect();
    validate_pre_unlock_pcrs(&keys)?;
    for digest_hex in expected_pcrs.values() {
        if !bank.is_valid_digest_hex(digest_hex) {
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

fn validate_signed_approval(
    bank: PcrBank,
    sel_key: &str,
    approval: &PcrlockSignedApproval,
) -> Result<(), Errno> {
    validate_pre_unlock_pcrs(&approval.pcrs)?;
    let canon = wire::canonicalize_pcrs(&approval.pcrs).map_err(|_| Errno::EINVAL)?;
    if canon != approval.pcrs || pcr_selection_key(&canon) != sel_key {
        return Err(Errno::EINVAL);
    }
    if !bank.is_valid_digest_hex(&approval.approved_policy_hex) {
        return Err(Errno::EINVAL);
    }
    let sig_bytes = STANDARD
        .decode(&approval.signature_b64)
        .map_err(|_| Errno::EINVAL)?;
    TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EINVAL)?;
    Ok(())
}

fn compute_plan_for_policies(
    bank: PcrBank,
    policies: &BTreeMap<String, BTreeMap<u8, String>>,
    pcrs_filter: Option<&[u8]>,
) -> Result<PcrlockPolicyPlan, Errno> {
    if policies.is_empty() {
        return Err(Errno::ENOENT);
    }
    let canonical_filter = match pcrs_filter {
        Some(list) => {
            validate_pre_unlock_pcrs(list)?;
            Some(wire::canonicalize_pcrs(list).map_err(|_| Errno::EINVAL)?)
        }
        None => None,
    };

    let mut unique_branches: BTreeSet<Vec<u8>> = BTreeSet::new();
    for expected in policies.values() {
        let mut pcr_map: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
        let indices: Vec<u8> = match &canonical_filter {
            Some(req_pcrs) => {
                for &pcr in req_pcrs {
                    let hex = expected.get(&pcr).ok_or(Errno::EINVAL)?;
                    let bytes = wire::decode_hex(hex).map_err(|_| Errno::EINVAL)?;
                    pcr_map.insert(pcr, bytes);
                }
                req_pcrs.clone()
            }
            None => {
                let mut idxs = Vec::with_capacity(expected.len());
                for (&pcr, hex) in expected {
                    let bytes = wire::decode_hex(hex).map_err(|_| Errno::EINVAL)?;
                    pcr_map.insert(pcr, bytes);
                    idxs.push(pcr);
                }
                idxs
            }
        };
        let composite =
            wire::compute_pcr_composite_digest(bank, &pcr_map).map_err(|_| Errno::EINVAL)?;
        let branch = wire::compute_policy_pcr_digest(bank, &indices, &composite)
            .map_err(|_| Errno::EINVAL)?;
        unique_branches.insert(branch);
    }

    let branch_digests: Vec<Vec<u8>> = unique_branches.into_iter().collect();
    let root_digest = compute_policy_or_tree_root(bank, &branch_digests)?;
    Ok(PcrlockPolicyPlan {
        root_digest,
        branch_digests,
    })
}

fn persist_pcrlock_atomic(
    path: &Path,
    bank: PcrBank,
    authority_name: &[u8],
    authorize_policy: &[u8],
    policies: &BTreeMap<String, BTreeMap<u8, String>>,
    approvals: &BTreeMap<String, PcrlockSignedApproval>,
) -> Result<(), Errno> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|_| Errno::EIO)?;
    }
    let payload = PcrlockStateFile {
        version: PCRLOCK_FILE_VERSION,
        bank,
        authority_name_hex: wire::encode_hex(authority_name),
        authorize_policy_hex: wire::encode_hex(authorize_policy),
        policies: policies.clone(),
        approvals: approvals.clone(),
    };
    let json = serde_json::to_string_pretty(&payload).map_err(|_| Errno::EIO)?;
    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix).map_err(|_| Errno::EIO)?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tpm2-pcrlock"),
        wire::encode_hex(&rand_suffix)
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp_path).map_err(|_| Errno::EIO)?;
        f.write_all(json.as_bytes()).map_err(|_| Errno::EIO)?;
        f.sync_all().map_err(|_| Errno::EIO)?;
    }
    fs::rename(&tmp_path, path).map_err(|_| Errno::EIO)?;
    Ok(())
}
