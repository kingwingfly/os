//! `pcrlock` (`PolicyOR`) store managing named expected pre-unlock PCR policy sets,
//! canonical TCG `PolicyPCR` / `PolicyOR` digest calculation, atomic persistence to
//! `$STATE/tpm2-pcrlock.json`, and `prune_others` rollback-slot eviction.

use crate::wire::{self, MAX_POLICY_OR_DIGESTS};
use os_abi::Errno;
use os_abi::tpm_ctl::{
    PcrBank, TpmPcrlockUpdateReq, TpmPcrlockUpdateResp, validate_pre_unlock_pcrs,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

/// Canonical filename persisted inside `$STATE` for `pcrlock` policy definitions.
pub const PCRLOCK_STATE_FILENAME: &str = "tpm2-pcrlock.json";
const PCRLOCK_FILE_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PcrlockStateFile {
    version: u32,
    bank: PcrBank,
    policies: BTreeMap<String, BTreeMap<u8, String>>,
}

/// Computed canonical `PolicyPCR` / `PolicyOR` plan over the active `pcrlock` entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrlockPolicyPlan {
    /// Final TPM 2.0 `authPolicy` digest (single `PolicyPCR` for 1 unique branch, or
    /// `PolicyOR` root digest for >= 2 unique branches).
    pub root_digest: Vec<u8>,
    /// Canonical sorted unique `PolicyPCR` leaf branch digests.
    pub branch_digests: Vec<Vec<u8>>,
}

/// Persistent manager for named pre-unlock expected PCR policy sets (`policy_id -> {pcr -> hex}`).
#[derive(Clone, Debug)]
pub struct PcrlockStore {
    bank: PcrBank,
    policies: BTreeMap<String, BTreeMap<u8, String>>,
    state_path: Option<PathBuf>,
}

impl PcrlockStore {
    /// Open or initialize a `PcrlockStore` bound to `bank`, loading `$STATE/tpm2-pcrlock.json`
    /// if `state_dir` is provided and the file exists.
    pub fn open(bank: PcrBank, state_dir: Option<&Path>) -> Result<Self, Errno> {
        let state_path = state_dir.map(|d| d.join(PCRLOCK_STATE_FILENAME));
        let mut policies = BTreeMap::new();

        if let Some(ref path) = state_path
            && path.exists()
        {
            let raw = fs::read_to_string(path).map_err(|_| Errno::EIO)?;
            let parsed: PcrlockStateFile =
                serde_json::from_str(&raw).map_err(|_| Errno::EINVAL)?;
            if parsed.version != PCRLOCK_FILE_VERSION || parsed.bank != bank {
                return Err(Errno::EINVAL);
            }
            for (policy_id, expected_pcrs) in &parsed.policies {
                validate_policy_id(policy_id)?;
                validate_expected_pcrs(bank, expected_pcrs)?;
            }
            policies = parsed.policies;
        }

        Ok(Self {
            bank,
            policies,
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

    /// Return the optional persistence path (`$STATE/tpm2-pcrlock.json`).
    pub fn state_path(&self) -> Option<&Path> {
        self.state_path.as_deref()
    }

    /// Insert or replace a named expected-PCR policy set, optionally pruning all other
    /// policy IDs (`prune_others: true` after `bless-boot` / `vacuum`), compute the updated
    /// canonical `PolicyPCR`/`PolicyOR` digest, and persist atomically to disk.
    pub fn update(&mut self, req: &TpmPcrlockUpdateReq) -> Result<TpmPcrlockUpdateResp, Errno> {
        req.validate()?;
        validate_policy_id(&req.policy_id)?;
        validate_expected_pcrs(self.bank, &req.expected_pcrs)?;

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

        let plan = compute_plan_for_policies(self.bank, &next_policies, None)?;
        if let Some(ref path) = self.state_path {
            persist_pcrlock_atomic(path, self.bank, &next_policies)?;
        }

        self.policies = next_policies;
        Ok(TpmPcrlockUpdateResp {
            policy_id: req.policy_id.clone(),
            bank: self.bank,
            policy_hash_hex: wire::encode_hex(&plan.root_digest),
            active_policies: self.policy_ids(),
            pruned_policies,
        })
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
/// - For 2..=8 branches: returns `[branches]` (single `TPM2_PolicyOR` step; note that even if
///   the caller passed a non-matching leaf, returning `[branches]` allows the TPM itself to
///   enforce rejection, though callers normally check membership first).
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
    policies: &BTreeMap<String, BTreeMap<u8, String>>,
) -> Result<(), Errno> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|_| Errno::EIO)?;
    }
    let payload = PcrlockStateFile {
        version: PCRLOCK_FILE_VERSION,
        bank,
        policies: policies.clone(),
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
        let mut f = fs::File::create(&tmp_path).map_err(|_| Errno::EIO)?;
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| Errno::EIO)?;
        f.write_all(json.as_bytes()).map_err(|_| Errno::EIO)?;
        f.sync_all().map_err(|_| Errno::EIO)?;
    }
    fs::rename(&tmp_path, path).map_err(|_| Errno::EIO)?;
    Ok(())
}
