#![forbid(unsafe_code)]
//! Native-only pure-Rust TCG TPM 2.0 client, transports (`/dev/tpmrm0`, `swtpm`, and built-in
//! wire-protocol simulator), `SHA-384` with explicit `SHA-256` fallback, pre-unlock PCR
//! sealing, `pcrlock` (`PolicyOR`) upgrades, and `TPM2_Quote` attestation (Phase 6 #137).

#[cfg(target_arch = "wasm32")]
compile_error!("os-tpm2 is native-only and must never be compiled for wasm32");

pub mod pcrlock;
pub mod sim;
pub mod transport;
pub mod wire;

pub use pcrlock::{PCRLOCK_STATE_FILENAME, PcrlockPolicyPlan, PcrlockSignedApproval, PcrlockStore};
pub use sim::{SimTpm2Config, SimTpm2Transport};
pub use transport::{
    BoxedTransport, DEFAULT_TPM_RM_DEVICE, LinuxTpmRmTransport, SwtpmFraming,
    SwtpmSocketTransport, Tpm2Transport,
};
pub use wire::{
    AttestQuote, PCRLOCK_POLICY_REF, PcrSelection, TpmSignature, VerifiedTicket, WireError,
    decode_hex, encode_hex, hash_for_bank,
};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use os_abi::Errno;
use os_abi::tpm_ctl::{
    AttestationBackend, MAX_PCR_INDEX, PRE_UNLOCK_PCRS, PcrBank, PreUnlockMeasurementInput,
    STAGE2_EXT_PCR, TpmEventLogEntry, TpmEventLogResp, TpmMeasureReq, TpmMeasureResp,
    TpmPcrlockUpdateReq, TpmPcrlockUpdateResp, TpmQuoteReq, TpmQuoteResp, TpmReadPcrsReq,
    TpmReadPcrsResp, TpmSealReq, TpmSealResp, TpmStatusResp, TpmUnsealReq, TpmUnsealResp,
    build_pre_unlock_measurement_events, validate_pcr_list, validate_pre_unlock_pcrs,
};
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Canonical filename persisted inside `$STATE` (`0o600`) for the SRK-bound `pcrlock`
/// `PolicyAuthorize` signing authority key and its random 32-byte `userAuth` secret (H1).
pub const PCRLOCK_AUTHORITY_STATE_FILENAME: &str = "tpm2-pcrlock-authority.json";

const SEALED_ENVELOPE_VERSION: u32 = 1;
const SEALED_DEK_LEN: usize = 32;
const SEALED_NONCE_LEN: usize = 12;
const SEALED_GCM_TAG_LEN: usize = 16;
const PCRLOCK_AUTHORITY_FILE_VERSION: u32 = 1;
const PCRLOCK_AUTHORITY_AUTH_LEN: usize = 32;
const SIM_STATE_FILENAME: &str = "tpm2-sim-state.json";
const AUTO_SEED_PCRLOCK_POLICY_ID: &str = "boot-current";

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PcrlockAuthorityStateFile {
    #[zeroize(skip)]
    version: u32,
    #[zeroize(skip)]
    bank: PcrBank,
    #[zeroize(skip)]
    authority_name_hex: String,
    #[zeroize(skip)]
    authorize_policy_hex: String,
    #[zeroize(skip)]
    tpm_private_b64: String,
    #[zeroize(skip)]
    tpm_public_b64: String,
    user_auth_b64: String,
}

#[derive(Clone, ZeroizeOnDrop)]
struct PcrlockAuthorityKey {
    #[zeroize(skip)]
    bank: PcrBank,
    #[zeroize(skip)]
    out_private: Vec<u8>,
    #[zeroize(skip)]
    out_public: Vec<u8>,
    #[zeroize(skip)]
    name: Vec<u8>,
    #[zeroize(skip)]
    authorize_policy: Vec<u8>,
    user_auth: Zeroizing<[u8; PCRLOCK_AUTHORITY_AUTH_LEN]>,
    #[zeroize(skip)]
    persisted: bool,
}

impl PcrlockAuthorityKey {
    fn load_from_file(path: &Path, expected_bank: PcrBank) -> Result<Self, Errno> {
        let raw = Zeroizing::new(fs::read_to_string(path).map_err(|_| Errno::EIO)?);
        let parsed: PcrlockAuthorityStateFile =
            serde_json::from_str(&raw).map_err(|_| Errno::EINVAL)?;
        if parsed.version != PCRLOCK_AUTHORITY_FILE_VERSION || parsed.bank != expected_bank {
            return Err(Errno::EINVAL);
        }
        let out_private = STANDARD
            .decode(&parsed.tpm_private_b64)
            .map_err(|_| Errno::EINVAL)?;
        let out_public = STANDARD
            .decode(&parsed.tpm_public_b64)
            .map_err(|_| Errno::EINVAL)?;
        if out_private.is_empty() || out_private.len() > 4096 || out_public.is_empty() || out_public.len() > 4096 {
            return Err(Errno::EINVAL);
        }
        let parsed_pub = wire::parse_public_area(&out_public).map_err(|_| Errno::EINVAL)?;
        if parsed_pub.obj_type != wire::TPM_ALG_KEYEDHASH
            || parsed_pub.name_alg != expected_bank.tpm_alg_id()
            || parsed_pub.scheme_alg != wire::TPM_ALG_HMAC
            || (parsed_pub.object_attributes & wire::TPMA_OBJECT_SIGN_ENCRYPT) == 0
            || (parsed_pub.object_attributes & wire::TPMA_OBJECT_RESTRICTED) != 0
            || (parsed_pub.object_attributes & wire::TPMA_OBJECT_USERWITHAUTH) == 0
        {
            return Err(Errno::EINVAL);
        }

        let name = wire::compute_object_name(parsed_pub.name_alg, &out_public)
            .map_err(|_| Errno::EINVAL)?;
        let declared_name =
            wire::decode_hex(&parsed.authority_name_hex).map_err(|_| Errno::EINVAL)?;
        if name.len() != declared_name.len()
            || !bool::from(name.as_slice().ct_eq(declared_name.as_slice()))
        {
            return Err(Errno::EINVAL);
        }

        let authorize_policy = wire::compute_policy_authorize_digest(
            expected_bank,
            &name,
            wire::PCRLOCK_POLICY_REF,
        )
        .map_err(|_| Errno::EINVAL)?;
        if !expected_bank.is_valid_digest_hex(&parsed.authorize_policy_hex) {
            return Err(Errno::EINVAL);
        }
        let declared_policy =
            wire::decode_hex(&parsed.authorize_policy_hex).map_err(|_| Errno::EINVAL)?;
        if authorize_policy.len() != declared_policy.len()
            || !bool::from(
                authorize_policy
                    .as_slice()
                    .ct_eq(declared_policy.as_slice()),
            )
        {
            return Err(Errno::EINVAL);
        }

        let raw_auth = Zeroizing::new(
            STANDARD
                .decode(&parsed.user_auth_b64)
                .map_err(|_| Errno::EINVAL)?,
        );
        if raw_auth.len() != PCRLOCK_AUTHORITY_AUTH_LEN {
            return Err(Errno::EINVAL);
        }
        let mut user_auth = Zeroizing::new([0u8; PCRLOCK_AUTHORITY_AUTH_LEN]);
        user_auth.copy_from_slice(raw_auth.as_slice());

        Ok(Self {
            bank: expected_bank,
            out_private,
            out_public,
            name,
            authorize_policy,
            user_auth,
            persisted: true,
        })
    }

    fn persist_atomic(&mut self, state_dir: &Path) -> Result<(), Errno> {
        let path = state_dir.join(PCRLOCK_AUTHORITY_STATE_FILENAME);
        fs::create_dir_all(state_dir).map_err(|_| Errno::EIO)?;

        let payload = PcrlockAuthorityStateFile {
            version: PCRLOCK_AUTHORITY_FILE_VERSION,
            bank: self.bank,
            authority_name_hex: wire::encode_hex(&self.name),
            authorize_policy_hex: wire::encode_hex(&self.authorize_policy),
            tpm_private_b64: STANDARD.encode(&self.out_private),
            tpm_public_b64: STANDARD.encode(&self.out_public),
            user_auth_b64: STANDARD.encode(self.user_auth.as_slice()),
        };
        let json = Zeroizing::new(serde_json::to_string_pretty(&payload).map_err(|_| Errno::EIO)?);

        let mut rand_suffix = [0u8; 8];
        getrandom::fill(&mut rand_suffix).map_err(|_| Errno::EIO)?;
        let tmp_name = format!(
            ".{PCRLOCK_AUTHORITY_STATE_FILENAME}.tmp.{}",
            wire::encode_hex(&rand_suffix)
        );
        let tmp_path = state_dir.join(tmp_name);
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut f = opts.open(&tmp_path).map_err(|_| Errno::EIO)?;
            f.write_all(json.as_bytes()).map_err(|_| Errno::EIO)?;
            f.sync_all().map_err(|_| Errno::EIO)?;
        }
        fs::rename(&tmp_path, &path).map_err(|_| Errno::EIO)?;
        self.persisted = true;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedBlobEnvelope {
    version: u32,
    bank: PcrBank,
    pcrs: Vec<u8>,
    pcrlock: bool,
    purpose: String,
    policy_hash_hex: String,
    tpm_private_b64: String,
    tpm_public_b64: String,
    #[serde(default)]
    pcrlock_branches_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pcrlock_authority_name_hex: Option<String>,
    payload_nonce_b64: String,
    payload_ct_b64: String,
}

/// Native TPM 2.0 backend implementing [`AttestationBackend`] over [`BoxedTransport`].
pub struct NativeTpm2Backend {
    transport: Mutex<BoxedTransport>,
    backend_name: String,
    active_bank: PcrBank,
    supported_banks: Vec<PcrBank>,
    fallback_from_sha384: bool,
    pcrlock_authority: PcrlockAuthorityKey,
    pcrlock: PcrlockStore,
    events: Vec<TpmEventLogEntry>,
    next_sequence: u64,
    state_dir: Option<PathBuf>,
}

impl NativeTpm2Backend {
    /// Initialize a [`NativeTpm2Backend`] over an open [`BoxedTransport`].
    ///
    /// Sends `TPM2_Startup(TPM_SU_CLEAR)` (tolerating `TPM_RC_INITIALIZE` when firmware/kernel
    /// has already started the TPM), probes `TPM2_GetCapability(TPM_CAP_PCRS)`, selects
    /// `PcrBank::Sha384` if present or falls back explicitly to `PcrBank::Sha256` with
    /// `fallback_from_sha384 = true`, loads `$STATE/tpm2-pcrlock.json` if present, and
    /// records a bank-selection event in the measured-boot event log.
    pub fn new(transport: BoxedTransport, state_dir: Option<&Path>) -> Result<Self, Errno> {
        let backend_name = transport.backend_name().to_owned();
        let transport_mutex = Mutex::new(transport);

        // 1. Issue TPM2_Startup(TPM_SU_CLEAR); tolerate TPM_RC_INITIALIZE on already-started HW.
        {
            let mut guard = transport_mutex.lock().map_err(|_| Errno::EIO)?;
            let cmd = wire::encode_startup(wire::TPM_SU_CLEAR).map_err(|_| Errno::EINVAL)?;
            let resp = guard.transact(&cmd).map_err(map_io_err)?;
            match wire::decode_startup_response(&resp) {
                Ok(()) | Err(WireError::TpmError(wire::TPM_RC_INITIALIZE)) => {}
                Err(e) => return Err(map_wire_err(e)),
            }
        }

        // 2. Probe TPM2_GetCapability(TPM_CAP_PCRS) for SHA-384 and SHA-256 banks.
        let (active_bank, supported_banks, fallback_from_sha384) = {
            let mut guard = transport_mutex.lock().map_err(|_| Errno::EIO)?;
            let cmd = wire::encode_get_capability(wire::TPM_CAP_PCRS, 0, 16)
                .map_err(|_| Errno::EINVAL)?;
            let resp = guard.transact(&cmd).map_err(map_io_err)?;
            let cap = wire::decode_get_capability_pcrs_response(&resp).map_err(map_wire_err)?;

            let mut has_sha384 = false;
            let mut has_sha256 = false;
            for sel in &cap.selections {
                if sel.is_empty() {
                    continue;
                }
                match wire::pcr_bank_from_alg(sel.hash_alg) {
                    Some(PcrBank::Sha384) => has_sha384 = true,
                    Some(PcrBank::Sha256) => has_sha256 = true,
                    None => {}
                }
            }

            let mut banks = Vec::new();
            if has_sha384 {
                banks.push(PcrBank::Sha384);
            }
            if has_sha256 {
                banks.push(PcrBank::Sha256);
            }

            if has_sha384 {
                (PcrBank::Sha384, banks, false)
            } else if has_sha256 {
                (PcrBank::Sha256, banks, true)
            } else {
                return Err(Errno::ENODEV);
            }
        };

        // 3. Load persisted SRK-bound `pcrlock` signing authority (with random 32B `userAuth`)
        //    from `$STATE/tpm2-pcrlock-authority.json` if present, or create a fresh hardware-random
        //    SRK child authority via `TPM2_Create` (never a deterministic empty-auth primary, H1).
        let srk_name_alg = if supported_banks.contains(&PcrBank::Sha256) {
            wire::TPM_ALG_SHA256
        } else {
            active_bank.tpm_alg_id()
        };
        let pcrlock_authority = if let Some(dir) = state_dir
            && dir.join(PCRLOCK_AUTHORITY_STATE_FILENAME).exists()
        {
            PcrlockAuthorityKey::load_from_file(
                &dir.join(PCRLOCK_AUTHORITY_STATE_FILENAME),
                active_bank,
            )?
        } else {
            let mut guard = transport_mutex.lock().map_err(|_| Errno::EIO)?;
            create_pcrlock_authority_key(&mut guard, srk_name_alg, active_bank)?
        };

        // 4. Load persistent pcrlock store (if any).
        let pcrlock = PcrlockStore::open_with_authority(
            active_bank,
            state_dir,
            &pcrlock_authority.name,
            &pcrlock_authority.authorize_policy,
        )?;

        let mut backend = Self {
            transport: transport_mutex,
            backend_name,
            active_bank,
            supported_banks,
            fallback_from_sha384,
            pcrlock_authority,
            pcrlock,
            events: Vec::new(),
            next_sequence: 1,
            state_dir: state_dir.map(Path::to_path_buf),
        };

        // 5. Record bank-selection event in the measured-boot event log without mutating PCRs.
        backend.record_bank_selection_event()?;

        Ok(backend)
    }

    /// Open a TPM 2.0 device by spec string: `"auto"`, `"/dev/tpmrm0"`, `"swtpm:<addr>"`,
    /// `"sim"`, or `"sim:<state-file>"`.
    pub fn open_device(spec: &str, state_dir: Option<&Path>) -> Result<Self, Errno> {
        open_device(spec, state_dir)
    }

    /// Return the active [`PcrBank`] (`Sha384` preferred, `Sha256` fallback).
    pub const fn active_bank(&self) -> PcrBank {
        self.active_bank
    }

    /// Return `true` if SHA-384 was absent on this TPM and the backend fell back to SHA-256.
    pub const fn fallback_from_sha384(&self) -> bool {
        self.fallback_from_sha384
    }

    /// Return the list of supported PCR banks reported by the TPM (`Sha384`, `Sha256`).
    pub fn supported_banks(&self) -> &[PcrBank] {
        &self.supported_banks
    }

    /// Return the optional state directory configured on this backend.
    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    /// Return a read-only reference to the active [`PcrlockStore`].
    pub fn pcrlock_store(&self) -> &PcrlockStore {
        &self.pcrlock
    }

    /// Return the stable TPM-bound `pcrlock` `PolicyAuthorize` authority `TPM2B_NAME`.
    pub fn pcrlock_authority_name(&self) -> &[u8] {
        &self.pcrlock_authority.name
    }

    /// Return the stable `TPM2_PolicyAuthorize(authority_name, b"os-pcrlock-v1")` digest bound
    /// into every `use_pcrlock: true` sealed object on this TPM.
    pub fn pcrlock_authorize_policy(&self) -> &[u8] {
        &self.pcrlock_authority.authorize_policy
    }

    /// Return the lowercase hex encoding of [`Self::pcrlock_authorize_policy`].
    pub fn pcrlock_authorize_policy_hex(&self) -> String {
        wire::encode_hex(&self.pcrlock_authority.authorize_policy)
    }

    /// Render the measured-boot event log as deterministic NDJSON suitable for
    /// `/run/log/systemd/tpm2-measure.log`.
    pub fn render_event_log_ndjson(&self) -> String {
        let log = TpmEventLogResp {
            active_bank: Some(self.active_bank),
            fallback_from_sha384: self.fallback_from_sha384,
            events: self.events.clone(),
        };
        log.to_ndjson().unwrap_or_default()
    }

    /// Reset a built-in [`SimTpm2Transport`] for a simulated reboot (resetting volatile PCRs
    /// to all-zeros while preserving persistent hardware seeds and reloading `$STATE/tpm2-pcrlock.json`).
    pub fn reset_sim_for_reboot(&mut self) -> Result<(), Errno> {
        {
            let mut guard = self.transport.lock().map_err(|_| Errno::EIO)?;
            let sim = guard.as_sim_mut().ok_or(Errno::EOPNOTSUPP)?;
            sim.reset_for_reboot().map_err(map_io_err)?;
            let cmd = wire::encode_startup(wire::TPM_SU_CLEAR).map_err(|_| Errno::EINVAL)?;
            let resp = guard.transact(&cmd).map_err(map_io_err)?;
            wire::decode_startup_response(&resp).map_err(map_wire_err)?;
        }
        if let Some(ref state_dir) = self.state_dir {
            self.pcrlock = PcrlockStore::open_with_authority(
                self.active_bank,
                Some(state_dir.as_path()),
                &self.pcrlock_authority.name,
                &self.pcrlock_authority.authorize_policy,
            )?;
        }
        self.events.clear();
        self.next_sequence = 1;
        self.record_bank_selection_event()?;
        Ok(())
    }

    /// Cryptographically verify a [`TpmQuoteResp`] against `expected_nonce`, optional
    /// `expected_pcrs`, AND this TPM's Attestation Key via `TPM2_VerifySignature`.
    pub fn verify_quote(
        &mut self,
        resp: &TpmQuoteResp,
        expected_nonce: &[u8],
        expected_pcrs: Option<&BTreeMap<u8, String>>,
    ) -> Result<AttestQuote, Errno> {
        let attest = verify_quote_attestation(resp, expected_nonce, expected_pcrs)?;
        let quote_bytes = STANDARD
            .decode(&resp.quote_b64)
            .map_err(|_| Errno::EACCES)?;
        let sig_bytes = STANDARD
            .decode(&resp.signature_b64)
            .map_err(|_| Errno::EACCES)?;
        let ak_pub_bytes = STANDARD
            .decode(&resp.ak_pub_b64)
            .map_err(|_| Errno::EACCES)?;
        let signature = TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EACCES)?;

        let mut guard = self.transport.lock().map_err(|_| Errno::EIO)?;
        let ak = create_ak_primary(&mut guard, resp.bank)?;
        let verify_res = (|| -> Result<(), Errno> {
            if ak.out_public.len() != ak_pub_bytes.len()
                || !bool::from(ak.out_public.as_slice().ct_eq(&ak_pub_bytes))
            {
                return Err(Errno::EACCES);
            }
            let attest_hash = wire::hash_for_bank(resp.bank, &quote_bytes);
            let cmd = wire::encode_verify_signature(ak.object_handle, &attest_hash, &signature)
                .map_err(|_| Errno::EACCES)?;
            let raw = guard.transact(&cmd).map_err(map_io_err)?;
            wire::decode_verify_signature_response(&raw)
                .map(|_| ())
                .map_err(|e| match e {
                    WireError::TpmError(rc) if wire::is_policy_or_auth_failure(rc) => Errno::EACCES,
                    other => map_wire_err(other),
                })
        })();
        flush_handle_best_effort(&mut guard, ak.object_handle);
        verify_res?;
        Ok(attest)
    }

    fn record_bank_selection_event(&mut self) -> Result<(), Errno> {
        let pcr0_map = self.read_pcrs_raw(self.active_bank, &[0])?;
        let pcr0 = pcr0_map
            .get(&0)
            .ok_or(Errno::EIO)?;
        let description = if self.fallback_from_sha384 {
            "SHA-384 PCR bank absent; explicitly fell back to SHA-256".to_owned()
        } else {
            "Selected preferred SHA-384 PCR bank".to_owned()
        };
        let event_digest = wire::hash_for_bank(self.active_bank, description.as_bytes());
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.events.push(TpmEventLogEntry {
            sequence: seq,
            timestamp_sec: unix_timestamp_sec(),
            pcr: 0,
            bank: self.active_bank,
            event_type: "tpm2-bank-select".to_owned(),
            description,
            event_digest_hex: wire::encode_hex(&event_digest),
            pcr_after_hex: wire::encode_hex(pcr0),
        });
        Ok(())
    }

    fn srk_name_alg(&self) -> u16 {
        // Prefer standard TCG H-2 SHA-256 SRK nameAlg when SHA-256 is present for maximum
        // real-hardware / swtpm compatibility; otherwise use active_bank.
        if self.supported_banks.contains(&PcrBank::Sha256) {
            wire::TPM_ALG_SHA256
        } else {
            self.active_bank.tpm_alg_id()
        }
    }

    fn read_pcrs_raw(
        &self,
        bank: PcrBank,
        pcrs: &[u8],
    ) -> Result<BTreeMap<u8, Vec<u8>>, Errno> {
        let mut remaining = wire::canonicalize_pcrs(pcrs).map_err(|_| Errno::EINVAL)?;
        let mut out: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
        let mut guard = self.transport.lock().map_err(|_| Errno::EIO)?;

        // Real hardware TPM 2.0 chips return at most 8 PCRs per TPM2_PCR_Read call.
        while !remaining.is_empty() {
            let chunk_len = remaining.len().min(8);
            let chunk = &remaining[..chunk_len];
            let sel = PcrSelection::from_bank_and_pcrs(bank, chunk).map_err(|_| Errno::EINVAL)?;
            let cmd = wire::encode_pcr_read(&[sel]).map_err(|_| Errno::EINVAL)?;
            let raw = guard.transact(&cmd).map_err(map_io_err)?;
            let resp = wire::decode_pcr_read_response(&raw).map_err(map_wire_err)?;

            let mut returned_any = false;
            let mut value_iter = resp.pcr_values.into_iter();
            for s in &resp.pcr_selection_out {
                for pcr in s.selected_pcrs() {
                    let val = value_iter.next().ok_or(Errno::EIO)?;
                    if s.hash_alg == bank.tpm_alg_id() {
                        if val.len() != bank.digest_len() || !chunk.contains(&pcr) {
                            return Err(Errno::EIO);
                        }
                        out.insert(pcr, val);
                        returned_any = true;
                    }
                }
            }
            if !returned_any {
                return Err(Errno::EOPNOTSUPP);
            }
            let prev_len = remaining.len();
            remaining.retain(|p| !out.contains_key(p));
            if remaining.len() >= prev_len {
                return Err(Errno::EIO);
            }
        }

        Ok(out)
    }
}

impl AttestationBackend for NativeTpm2Backend {
    fn has_tpm2(&self) -> bool {
        true
    }

    fn status(&self) -> Result<TpmStatusResp, Errno> {
        Ok(TpmStatusResp {
            has_tpm2: true,
            backend: self.backend_name.clone(),
            active_bank: Some(self.active_bank),
            fallback_from_sha384: self.fallback_from_sha384,
            pre_unlock_pcrs: PRE_UNLOCK_PCRS.to_vec(),
            stage2_ext_pcr: STAGE2_EXT_PCR,
            pcrlock_policies: self.pcrlock.policy_ids(),
            event_count: self.events.len() as u64,
        })
    }

    fn measure_event(&mut self, req: &TpmMeasureReq) -> Result<TpmMeasureResp, Errno> {
        req.validate()?;

        let digest_bytes = match (&req.digest_hex, &req.data_b64) {
            (Some(hex), None) => {
                if !self.active_bank.is_valid_digest_hex(hex) {
                    return Err(Errno::EINVAL);
                }
                wire::decode_hex(hex).map_err(|_| Errno::EINVAL)?
            }
            (None, Some(b64)) => {
                let raw = STANDARD.decode(b64).map_err(|_| Errno::EINVAL)?;
                wire::hash_for_bank(self.active_bank, &raw)
            }
            (Some(hex), Some(b64)) => {
                if !self.active_bank.is_valid_digest_hex(hex) {
                    return Err(Errno::EINVAL);
                }
                let expected = wire::decode_hex(hex).map_err(|_| Errno::EINVAL)?;
                let raw = STANDARD.decode(b64).map_err(|_| Errno::EINVAL)?;
                let computed = wire::hash_for_bank(self.active_bank, &raw);
                if !bool::from(expected.as_slice().ct_eq(&computed)) {
                    return Err(Errno::EINVAL);
                }
                expected
            }
            (None, None) => return Err(Errno::EINVAL),
        };

        {
            let mut guard = self.transport.lock().map_err(|_| Errno::EIO)?;
            let cmd = wire::encode_pcr_extend(req.pcr, &[(self.active_bank, &digest_bytes)])
                .map_err(|_| Errno::EINVAL)?;
            let raw = guard.transact(&cmd).map_err(map_io_err)?;
            wire::decode_pcr_extend_response(&raw).map_err(map_wire_err)?;
        }

        let after_map = self.read_pcrs_raw(self.active_bank, &[req.pcr])?;
        let pcr_after = after_map.get(&req.pcr).ok_or(Errno::EIO)?;
        let event_digest_hex = wire::encode_hex(&digest_bytes);
        let new_pcr_value_hex = wire::encode_hex(pcr_after);

        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.events.push(TpmEventLogEntry {
            sequence,
            timestamp_sec: unix_timestamp_sec(),
            pcr: req.pcr,
            bank: self.active_bank,
            event_type: req.event_type.clone(),
            description: req.description.clone(),
            event_digest_hex: event_digest_hex.clone(),
            pcr_after_hex: new_pcr_value_hex.clone(),
        });

        Ok(TpmMeasureResp {
            sequence,
            pcr: req.pcr,
            bank: self.active_bank,
            event_digest_hex,
            new_pcr_value_hex,
        })
    }

    fn read_pcrs(&self, req: &TpmReadPcrsReq) -> Result<TpmReadPcrsResp, Errno> {
        req.validate()?;
        let bank = req.bank.unwrap_or(self.active_bank);
        if !self.supported_banks.contains(&bank) {
            return Err(Errno::EOPNOTSUPP);
        }
        let indices: Vec<u8> = if req.pcrs.is_empty() {
            (0..=MAX_PCR_INDEX).collect()
        } else {
            req.pcrs.clone()
        };
        let raw_map = self.read_pcrs_raw(bank, &indices)?;
        let mut pcrs = BTreeMap::new();
        for (idx, val) in raw_map {
            pcrs.insert(idx, wire::encode_hex(&val));
        }
        Ok(TpmReadPcrsResp { bank, pcrs })
    }

    fn event_log(&self) -> Result<TpmEventLogResp, Errno> {
        Ok(TpmEventLogResp {
            active_bank: Some(self.active_bank),
            fallback_from_sha384: self.fallback_from_sha384,
            events: self.events.clone(),
        })
    }

    fn seal_secret(&mut self, req: &TpmSealReq) -> Result<TpmSealResp, Errno> {
        // Explicit structural pre-unlock guard (rejecting PCR 14 with EINVAL when pre_unlock_only).
        if req.pre_unlock_only {
            validate_pre_unlock_pcrs(&req.pcrs)?;
        } else {
            validate_pcr_list(&req.pcrs)?;
        }
        req.validate()?;

        let canonical_pcrs = wire::canonicalize_pcrs(&req.pcrs).map_err(|_| Errno::EINVAL)?;
        let plaintext = Zeroizing::new(
            STANDARD
                .decode(&req.plaintext_b64)
                .map_err(|_| Errno::EINVAL)?,
        );

        let (auth_policy, pcrlock_authority_name_hex) = if req.use_pcrlock {
            validate_pre_unlock_pcrs(&canonical_pcrs)?;

            // B2: Automatically seed an empty PcrlockStore from the current live PRE_UNLOCK_PCRS
            // under "boot-current" so sealing on fresh TPM2 hosts never fails with ENOENT.
            if self.pcrlock.is_empty() {
                let live_pre_unlock = self.read_pcrs_raw(self.active_bank, &PRE_UNLOCK_PCRS)?;
                let mut expected_pcrs = BTreeMap::new();
                for (idx, val) in live_pre_unlock {
                    expected_pcrs.insert(idx, wire::encode_hex(&val));
                }
                self.update_pcrlock(&TpmPcrlockUpdateReq {
                    policy_id: AUTO_SEED_PCRLOCK_POLICY_ID.to_owned(),
                    expected_pcrs,
                    prune_others: false,
                })?;
            }

            // Ensure a TPM-signed PolicyAuthorize approval exists for `canonical_pcrs`
            // (verifying existing approvals first on BOTH cache-hit and subset-derivation paths).
            let bank = self.active_bank;
            let srk_name_alg = self.srk_name_alg();
            let authority = self.pcrlock_authority.clone();
            let transport = &self.transport;
            self.pcrlock.ensure_approval_signed(
                &canonical_pcrs,
                &authority.name,
                &authority.authorize_policy,
                |existing| {
                    let approved_bytes =
                        wire::decode_hex(&existing.approved_policy_hex).map_err(|_| Errno::EACCES)?;
                    let sig_bytes = STANDARD
                        .decode(&existing.signature_b64)
                        .map_err(|_| Errno::EACCES)?;
                    let sig = TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EACCES)?;
                    let mut guard = transport.lock().map_err(|_| Errno::EIO)?;
                    verify_pcrlock_approval_ticket(
                        &mut guard,
                        srk_name_alg,
                        bank,
                        &authority,
                        &approved_bytes,
                        &sig,
                    )
                    .map(|_| ())
                },
                |a_hash| {
                    let mut guard = transport.lock().map_err(|_| Errno::EIO)?;
                    sign_pcrlock_a_hash(&mut guard, srk_name_alg, bank, &authority, a_hash)
                },
            )?;

            (
                self.pcrlock_authority.authorize_policy.clone(),
                Some(wire::encode_hex(&self.pcrlock_authority.name)),
            )
        } else {
            let live_pcrs = self.read_pcrs_raw(self.active_bank, &canonical_pcrs)?;
            let composite = wire::compute_pcr_composite_digest(self.active_bank, &live_pcrs)
                .map_err(|_| Errno::EIO)?;
            let policy =
                wire::compute_policy_pcr_digest(self.active_bank, &canonical_pcrs, &composite)
                    .map_err(|_| Errno::EIO)?;
            (policy, None)
        };

        let policy_hash_hex = wire::encode_hex(&auth_policy);

        // Generate a fresh 32-byte random DEK, wrap the payload with AES-256-GCM bound to AAD,
        // and seal the 32-byte DEK inside the TPM via TPM2_Create (always <= 128B MAX_SYM_DATA).
        let mut dek = Zeroizing::new([0u8; SEALED_DEK_LEN]);
        getrandom::fill(&mut *dek).map_err(|_| Errno::EIO)?;

        let mut payload_nonce = [0u8; SEALED_NONCE_LEN];
        getrandom::fill(&mut payload_nonce).map_err(|_| Errno::EIO)?;

        let wrap_key = derive_envelope_key(&dek, &payload_nonce)?;
        let aad = build_envelope_aad(
            self.active_bank,
            &canonical_pcrs,
            &policy_hash_hex,
            req.use_pcrlock,
            &req.purpose,
        );
        let cipher = <Aes256Gcm as AesKeyInit>::new((&*wrap_key).into());
        let nonce = Nonce::from(payload_nonce);
        let payload_ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| Errno::EIO)?;
        // Immediately drop & zeroize plaintext before TPM I/O.
        drop(plaintext);

        let srk_name_alg = self.srk_name_alg();
        let sealed_public_template =
            wire::build_sealed_data_public(self.active_bank, &auth_policy)
                .map_err(|_| Errno::EINVAL)?;

        let created = {
            let mut guard = self.transport.lock().map_err(|_| Errno::EIO)?;
            let srk = create_srk_primary(&mut guard, srk_name_alg)?;
            let create_res = (|| -> Result<wire::CreateResp, Errno> {
                let cmd = wire::encode_create_zeroizing(
                    srk.object_handle,
                    &[],
                    dek.as_slice(),
                    &sealed_public_template,
                )
                .map_err(|_| Errno::EINVAL)?;
                let raw = Zeroizing::new(guard.transact(cmd.as_slice()).map_err(map_io_err)?);
                drop(cmd);
                wire::decode_create_response(raw.as_slice()).map_err(map_wire_err)
            })();
            flush_handle_best_effort(&mut guard, srk.object_handle);
            create_res?
        };
        drop(dek);

        let envelope = SealedBlobEnvelope {
            version: SEALED_ENVELOPE_VERSION,
            bank: self.active_bank,
            pcrs: canonical_pcrs.clone(),
            pcrlock: req.use_pcrlock,
            purpose: req.purpose.clone(),
            policy_hash_hex: policy_hash_hex.clone(),
            tpm_private_b64: STANDARD.encode(&created.out_private),
            tpm_public_b64: STANDARD.encode(&created.out_public),
            pcrlock_branches_hex: Vec::new(),
            pcrlock_authority_name_hex,
            payload_nonce_b64: STANDARD.encode(payload_nonce),
            payload_ct_b64: STANDARD.encode(&payload_ct),
        };
        let env_json = serde_json::to_vec(&envelope).map_err(|_| Errno::EIO)?;

        Ok(TpmSealResp {
            bank: self.active_bank,
            pcrs: canonical_pcrs,
            blob_b64: STANDARD.encode(&env_json),
            policy_hash_hex,
            pcrlock: req.use_pcrlock,
        })
    }

    fn unseal_secret(&mut self, req: &TpmUnsealReq) -> Result<TpmUnsealResp, Errno> {
        req.validate()?;

        let raw_blob = STANDARD
            .decode(&req.blob_b64)
            .map_err(|_| Errno::EACCES)?;
        let env: SealedBlobEnvelope =
            serde_json::from_slice(&raw_blob).map_err(|_| Errno::EACCES)?;
        if env.version != SEALED_ENVELOPE_VERSION {
            return Err(Errno::EACCES);
        }
        validate_pcr_list(&env.pcrs).map_err(|_| Errno::EACCES)?;
        let env_pcrs = wire::canonicalize_pcrs(&env.pcrs).map_err(|_| Errno::EACCES)?;
        if env_pcrs != env.pcrs || !env.bank.is_valid_digest_hex(&env.policy_hash_hex) {
            return Err(Errno::EACCES);
        }
        if !self.supported_banks.contains(&env.bank) {
            return Err(Errno::EACCES);
        }

        // Verify caller-supplied policy expectations against sealed envelope metadata.
        if let Some(req_bank) = req.bank
            && req_bank != env.bank
        {
            return Err(Errno::EACCES);
        }
        if !req.pcrs.is_empty() {
            let req_pcrs = wire::canonicalize_pcrs(&req.pcrs).map_err(|_| Errno::EACCES)?;
            if req_pcrs != env.pcrs {
                return Err(Errno::EACCES);
            }
        }
        if let Some(ref expected_hash) = req.policy_hash_hex
            && (expected_hash.len() != env.policy_hash_hex.len()
                || !bool::from(
                    expected_hash
                        .as_bytes()
                        .ct_eq(env.policy_hash_hex.as_bytes()),
                ))
        {
            return Err(Errno::EACCES);
        }
        if let Some(ref purpose) = req.purpose
            && purpose != &env.purpose
        {
            return Err(Errno::EACCES);
        }
        if req.pcrlock && !env.pcrlock {
            return Err(Errno::EACCES);
        }

        let tpm_private = STANDARD
            .decode(&env.tpm_private_b64)
            .map_err(|_| Errno::EACCES)?;
        let tpm_public = STANDARD
            .decode(&env.tpm_public_b64)
            .map_err(|_| Errno::EACCES)?;
        let payload_nonce_vec = STANDARD
            .decode(&env.payload_nonce_b64)
            .map_err(|_| Errno::EACCES)?;
        let payload_ct = STANDARD
            .decode(&env.payload_ct_b64)
            .map_err(|_| Errno::EACCES)?;
        if payload_nonce_vec.len() != SEALED_NONCE_LEN
            || payload_ct.len() < SEALED_GCM_TAG_LEN
        {
            return Err(Errno::EACCES);
        }
        let mut payload_nonce = [0u8; SEALED_NONCE_LEN];
        payload_nonce.copy_from_slice(&payload_nonce_vec);

        // For pcrlock-sealed blobs, prepare dynamic `TPM2_PolicyAuthorize` steps from the active
        // PcrlockStore: live PCRs MUST match an active branch, AND the active PolicyPCR/PolicyOR
        // root digest MUST carry a valid TPM signature from this TPM's `pcrlock` authority key.
        struct PcrlockAuthorizeUnsealPlan {
            policy_or_steps: Vec<Vec<Vec<u8>>>,
            approved_policy: Vec<u8>,
            signature: TpmSignature,
        }

        let authorize_plan: Option<PcrlockAuthorizeUnsealPlan> = if env.pcrlock {
            if self.pcrlock.is_empty()
                || self.pcrlock.bank() != env.bank
                || !self.pcrlock.matches_authority(
                    &self.pcrlock_authority.name,
                    &self.pcrlock_authority.authorize_policy,
                )
            {
                return Err(Errno::EACCES);
            }

            let expected_auth_policy_hex = self.pcrlock_authorize_policy_hex();
            if env.policy_hash_hex.len() != expected_auth_policy_hex.len()
                || !bool::from(
                    env.policy_hash_hex
                        .as_bytes()
                        .ct_eq(expected_auth_policy_hex.as_bytes()),
                )
            {
                return Err(Errno::EACCES);
            }
            let Some(ref env_auth_name_hex) = env.pcrlock_authority_name_hex else {
                return Err(Errno::EACCES);
            };
            let expected_name_hex = wire::encode_hex(&self.pcrlock_authority.name);
            if env_auth_name_hex.len() != expected_name_hex.len()
                || !bool::from(
                    env_auth_name_hex
                        .as_bytes()
                        .ct_eq(expected_name_hex.as_bytes()),
                )
            {
                return Err(Errno::EACCES);
            }

            let plan = self
                .pcrlock
                .compute_policy_plan(Some(&env.pcrs))
                .map_err(|_| Errno::EACCES)?;
            let approval = self
                .pcrlock
                .approval_for_pcrs(&env.pcrs)
                .ok_or(Errno::EACCES)?;
            let expected_approved_hex = wire::encode_hex(&plan.root_digest);
            if approval.approved_policy_hex.len() != expected_approved_hex.len()
                || !bool::from(
                    approval
                        .approved_policy_hex
                        .as_bytes()
                        .ct_eq(expected_approved_hex.as_bytes()),
                )
            {
                return Err(Errno::EACCES);
            }
            let sig_bytes = STANDARD
                .decode(&approval.signature_b64)
                .map_err(|_| Errno::EACCES)?;
            let signature = TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EACCES)?;

            let live_pcrs = self.read_pcrs_raw(env.bank, &env.pcrs)?;
            let composite = wire::compute_pcr_composite_digest(env.bank, &live_pcrs)
                .map_err(|_| Errno::EACCES)?;
            let live_branch = wire::compute_policy_pcr_digest(env.bank, &env.pcrs, &composite)
                .map_err(|_| Errno::EACCES)?;

            if !self
                .pcrlock
                .matches_live_branch(&env.pcrs, &live_branch)
                .map_err(|_| Errno::EACCES)?
            {
                return Err(Errno::EACCES);
            }

            let policy_or_steps =
                pcrlock::policy_or_steps_for_leaf(env.bank, &plan.branch_digests, &live_branch)?;
            Some(PcrlockAuthorizeUnsealPlan {
                policy_or_steps,
                approved_policy: plan.root_digest,
                signature,
            })
        } else {
            None
        };

        // Execute live TPM2 unseal sequence (keeping at most 2 transient object slots occupied):
        // [VerifySignature(authority) -> TPMT_TK_VERIFIED] ->
        // CreatePrimary(SRK) -> Load -> Flush(SRK) ->
        // StartAuthSession(Policy) -> PolicyPCR -> [PolicyOR*] -> [PolicyAuthorize] -> Unseal.
        let srk_name_alg = self.srk_name_alg();
        let dek = {
            let mut guard = self.transport.lock().map_err(|_| Errno::EIO)?;

            let verified_ticket: Option<wire::VerifiedTicket> =
                if let Some(ref plan) = authorize_plan {
                    Some(verify_pcrlock_approval_ticket(
                        &mut guard,
                        srk_name_alg,
                        env.bank,
                        &self.pcrlock_authority,
                        &plan.approved_policy,
                        &plan.signature,
                    )?)
                } else {
                    None
                };

            let srk = create_srk_primary(&mut guard, srk_name_alg)?;
            let mut srk_flushed = false;
            let mut loaded_handle: Option<u32> = None;
            let mut session_handle: Option<u32> = None;

            let unseal_res = (|| -> Result<Zeroizing<Vec<u8>>, Errno> {
                let load_cmd = wire::encode_load(srk.object_handle, &tpm_private, &tpm_public)
                    .map_err(|_| Errno::EACCES)?;
                let load_raw = guard.transact(&load_cmd).map_err(map_io_err)?;
                let loaded = wire::decode_load_response(&load_raw).map_err(map_unseal_wire_err)?;
                loaded_handle = Some(loaded.object_handle);

                // Flush SRK immediately after Load to stay well within 3-slot HW TPM limits.
                flush_handle_best_effort(&mut guard, srk.object_handle);
                srk_flushed = true;

                let mut nonce_caller = [0u8; 16];
                getrandom::fill(&mut nonce_caller).map_err(|_| Errno::EIO)?;
                let sess_cmd =
                    wire::encode_start_auth_session(wire::TPM_SE_POLICY, env.bank, &nonce_caller)
                        .map_err(|_| Errno::EIO)?;
                let sess_raw = guard.transact(&sess_cmd).map_err(map_io_err)?;
                let sess = wire::decode_start_auth_session_response(&sess_raw)
                    .map_err(map_unseal_wire_err)?;
                session_handle = Some(sess.session_handle);

                let sel = PcrSelection::from_bank_and_pcrs(env.bank, &env.pcrs)
                    .map_err(|_| Errno::EACCES)?;
                let pcr_cmd = wire::encode_policy_pcr(sess.session_handle, &[], &[sel])
                    .map_err(|_| Errno::EACCES)?;
                let pcr_raw = guard.transact(&pcr_cmd).map_err(map_io_err)?;
                wire::decode_policy_pcr_response(&pcr_raw).map_err(map_unseal_wire_err)?;

                if let Some(ref plan) = authorize_plan {
                    for step_digests in &plan.policy_or_steps {
                        let or_cmd = wire::encode_policy_or(sess.session_handle, step_digests)
                            .map_err(|_| Errno::EACCES)?;
                        let or_raw = guard.transact(&or_cmd).map_err(map_io_err)?;
                        wire::decode_policy_or_response(&or_raw).map_err(map_unseal_wire_err)?;
                    }
                    let ticket = verified_ticket.as_ref().ok_or(Errno::EACCES)?;
                    let authz_cmd = wire::encode_policy_authorize(
                        sess.session_handle,
                        &plan.approved_policy,
                        wire::PCRLOCK_POLICY_REF,
                        &self.pcrlock_authority.name,
                        ticket,
                    )
                    .map_err(|_| Errno::EACCES)?;
                    let authz_raw = guard.transact(&authz_cmd).map_err(map_io_err)?;
                    wire::decode_policy_authorize_response(&authz_raw)
                        .map_err(map_unseal_wire_err)?;
                }

                let auth = wire::AuthCommand::policy_session(sess.session_handle, false);
                let unseal_cmd =
                    wire::encode_unseal(loaded.object_handle, &auth).map_err(|_| Errno::EACCES)?;
                let unseal_raw = Zeroizing::new(guard.transact(&unseal_cmd).map_err(map_io_err)?);
                let unsealed =
                    wire::decode_unseal_response(unseal_raw.as_slice()).map_err(map_unseal_wire_err)?;
                drop(unseal_raw);
                Ok(unsealed)
            })();

            if let Some(sh) = session_handle {
                flush_handle_best_effort(&mut guard, sh);
            }
            if let Some(lh) = loaded_handle {
                flush_handle_best_effort(&mut guard, lh);
            }
            if !srk_flushed {
                flush_handle_best_effort(&mut guard, srk.object_handle);
            }
            unseal_res?
        };

        if dek.len() != SEALED_DEK_LEN {
            return Err(Errno::EACCES);
        }
        let mut dek_arr = Zeroizing::new([0u8; SEALED_DEK_LEN]);
        dek_arr.copy_from_slice(&dek);
        drop(dek);

        let wrap_key = derive_envelope_key(&dek_arr, &payload_nonce)?;
        drop(dek_arr);

        let aad = build_envelope_aad(
            env.bank,
            &env.pcrs,
            &env.policy_hash_hex,
            env.pcrlock,
            &env.purpose,
        );
        let cipher = <Aes256Gcm as AesKeyInit>::new((&*wrap_key).into());
        let nonce = Nonce::from(payload_nonce);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &payload_ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| Errno::EACCES)?,
        );

        let plaintext_b64 = STANDARD.encode(plaintext.as_slice());
        drop(plaintext);

        Ok(TpmUnsealResp {
            plaintext_b64,
            bank: env.bank,
            pcrs: env.pcrs,
            pcrlock_used: env.pcrlock,
        })
    }

    fn quote_attestation(&mut self, req: &TpmQuoteReq) -> Result<TpmQuoteResp, Errno> {
        req.validate()?;
        let bank = req.bank.unwrap_or(self.active_bank);
        if !self.supported_banks.contains(&bank) {
            return Err(Errno::EOPNOTSUPP);
        }
        let pcr_indices: Vec<u8> = if req.pcrs.is_empty() {
            let mut defaults = PRE_UNLOCK_PCRS.to_vec();
            defaults.push(STAGE2_EXT_PCR);
            defaults
        } else {
            wire::canonicalize_pcrs(&req.pcrs).map_err(|_| Errno::EINVAL)?
        };
        let nonce = STANDARD.decode(&req.nonce_b64).map_err(|_| Errno::EINVAL)?;

        let pcr_raw = self.read_pcrs_raw(bank, &pcr_indices)?;
        let mut pcrs_hex = BTreeMap::new();
        for (idx, val) in &pcr_raw {
            pcrs_hex.insert(*idx, wire::encode_hex(val));
        }

        let sel = PcrSelection::from_bank_and_pcrs(bank, &pcr_indices).map_err(|_| Errno::EINVAL)?;
        let (ak_pub, quote) = {
            let mut guard = self.transport.lock().map_err(|_| Errno::EIO)?;
            let ak = create_ak_primary(&mut guard, bank)?;
            let quote_res = (|| -> Result<wire::QuoteResp, Errno> {
                let cmd = wire::encode_quote(ak.object_handle, &nonce, &[sel])
                    .map_err(|_| Errno::EINVAL)?;
                let raw = guard.transact(&cmd).map_err(map_io_err)?;
                wire::decode_quote_response(&raw).map_err(map_wire_err)
            })();
            flush_handle_best_effort(&mut guard, ak.object_handle);
            (ak.out_public, quote_res?)
        };

        let signature_alg = quote.signature.alg_name();
        let signature_bytes = quote.signature.marshal().map_err(|_| Errno::EIO)?;

        Ok(TpmQuoteResp {
            bank,
            pcrs: pcrs_hex,
            nonce_b64: req.nonce_b64.clone(),
            quote_b64: STANDARD.encode(&quote.quoted_bytes),
            signature_b64: STANDARD.encode(&signature_bytes),
            ak_pub_b64: STANDARD.encode(&ak_pub),
            signature_alg,
        })
    }

    fn update_pcrlock(&mut self, req: &TpmPcrlockUpdateReq) -> Result<TpmPcrlockUpdateResp, Errno> {
        req.validate()?;
        let pcr_keys: Vec<u8> = req.expected_pcrs.keys().copied().collect();
        validate_pre_unlock_pcrs(&pcr_keys)?;
        for hex in req.expected_pcrs.values() {
            if !self.active_bank.is_valid_digest_hex(hex) {
                return Err(Errno::EINVAL);
            }
        }

        // Persist the SRK-bound `pcrlock` signing authority (with `0o600` perms) BEFORE writing
        // `tpm2-pcrlock.json` when initializing a fresh store or resetting with `prune_others`.
        if let Some(ref state_dir) = self.state_dir
            && !self.pcrlock_authority.persisted
            && (self.pcrlock.is_empty() || req.prune_others)
        {
            self.pcrlock_authority.persist_atomic(state_dir)?;
        }

        let bank = self.active_bank;
        let srk_name_alg = self.srk_name_alg();
        let authority = self.pcrlock_authority.clone();
        let transport = &self.transport;
        self.pcrlock.update_signed_verified(
            req,
            &authority.name,
            &authority.authorize_policy,
            |existing| {
                let approved_bytes =
                    wire::decode_hex(&existing.approved_policy_hex).map_err(|_| Errno::EACCES)?;
                let sig_bytes = STANDARD
                    .decode(&existing.signature_b64)
                    .map_err(|_| Errno::EACCES)?;
                let sig = TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EACCES)?;
                let mut guard = transport.lock().map_err(|_| Errno::EIO)?;
                verify_pcrlock_approval_ticket(
                    &mut guard,
                    srk_name_alg,
                    bank,
                    &authority,
                    &approved_bytes,
                    &sig,
                )
                .map(|_| ())
            },
            |a_hash| {
                let mut guard = transport.lock().map_err(|_| Errno::EIO)?;
                sign_pcrlock_a_hash(&mut guard, srk_name_alg, bank, &authority, a_hash)
            },
        )
    }
}

/// Open a [`NativeTpm2Backend`] from a device specification string:
/// - `"auto"`: probes `/dev/tpmrm0` ONLY (fails closed with [`Errno::ENODEV`] if absent — never
///   silently falls back to a simulator!)
/// - `"/dev/tpmrm0"` (or any `/dev/...` path): opens Linux TPM2 character device
/// - `"swtpm:<addr>"`: connects to an external `swtpm` Unix socket or TCP `host:port`
///   (`"swtpm:mssim:<host:port>"`, `"swtpm:tcp:<host:port>"`, `"swtpm:unix:<path>"`,
///   `"swtpm:/path"`, or `"swtpm:<host:port>"`)
/// - `"sim"`: opens the built-in pure-Rust TPM 2.0 simulator (persisting seeds inside
///   `state_dir/tpm2-sim-state.json` when `state_dir` is `Some`, or ephemeral in-memory if `None`)
/// - `"sim:<state-file>"`: opens the built-in simulator persisting seeds in `<state-file>`
pub fn open_device(spec: &str, state_dir: Option<&Path>) -> Result<NativeTpm2Backend, Errno> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(Errno::EINVAL);
    }

    let transport: BoxedTransport = if trimmed == "auto" {
        let dev = LinuxTpmRmTransport::open_default().map_err(|_| Errno::ENODEV)?;
        dev.into()
    } else if trimmed == "sim" {
        let cfg = SimTpm2Config {
            state_file: state_dir.map(|d| d.join(SIM_STATE_FILENAME)),
            ..SimTpm2Config::default()
        };
        SimTpm2Transport::new(cfg).map_err(map_io_err)?.into()
    } else if let Some(rest) = trimmed.strip_prefix("sim:") {
        if rest.is_empty() {
            return Err(Errno::EINVAL);
        }
        let cfg = SimTpm2Config {
            state_file: Some(PathBuf::from(rest)),
            ..SimTpm2Config::default()
        };
        SimTpm2Transport::new(cfg).map_err(map_io_err)?.into()
    } else if let Some(rest) = trimmed.strip_prefix("swtpm:") {
        if rest.is_empty() {
            return Err(Errno::EINVAL);
        }
        if let Some(addr) = rest.strip_prefix("mssim:") {
            if addr.is_empty() {
                return Err(Errno::EINVAL);
            }
            SwtpmSocketTransport::connect_tcp(addr, SwtpmFraming::Mssim)
                .map_err(map_io_err)?
                .into()
        } else if let Some(addr) = rest.strip_prefix("tcp:") {
            if addr.is_empty() {
                return Err(Errno::EINVAL);
            }
            SwtpmSocketTransport::connect_tcp(addr, SwtpmFraming::Raw)
                .map_err(map_io_err)?
                .into()
        } else if let Some(path) = rest.strip_prefix("unix:") {
            if path.is_empty() {
                return Err(Errno::EINVAL);
            }
            #[cfg(unix)]
            {
                SwtpmSocketTransport::connect_unix(path, SwtpmFraming::Raw)
                    .map_err(map_io_err)?
                    .into()
            }
            #[cfg(not(unix))]
            {
                return Err(Errno::EOPNOTSUPP);
            }
        } else if rest.starts_with('/') {
            #[cfg(unix)]
            {
                SwtpmSocketTransport::connect_unix(rest, SwtpmFraming::Raw)
                    .map_err(map_io_err)?
                    .into()
            }
            #[cfg(not(unix))]
            {
                return Err(Errno::EOPNOTSUPP);
            }
        } else {
            SwtpmSocketTransport::connect_tcp(rest, SwtpmFraming::Raw)
                .map_err(map_io_err)?
                .into()
        }
    } else if trimmed.starts_with("/dev/") {
        LinuxTpmRmTransport::open(trimmed)
            .map_err(map_device_open_err)?
            .into()
    } else {
        return Err(Errno::EINVAL);
    };

    NativeTpm2Backend::new(transport, state_dir)
}

/// Pure helper predicting a PCR value after extending `initial_hex` (or all-zeros if `None`)
/// sequentially with each raw event digest in `event_digests` (`PCR_new = H(PCR_old || digest)`).
pub fn predict_pcr_extend(
    bank: PcrBank,
    initial_hex: Option<&str>,
    event_digests: &[&[u8]],
) -> Result<String, Errno> {
    let mut current = match initial_hex {
        Some(hex) => {
            if !bank.is_valid_digest_hex(hex) {
                return Err(Errno::EINVAL);
            }
            wire::decode_hex(hex).map_err(|_| Errno::EINVAL)?
        }
        None => vec![0u8; bank.digest_len()],
    };
    for digest in event_digests {
        if digest.len() != bank.digest_len() {
            return Err(Errno::EINVAL);
        }
        current = wire::hash_chunks(bank, &[&current, digest]);
    }
    Ok(wire::encode_hex(&current))
}

/// Deterministically predict the resulting pre-unlock PCR 11, 12, and 13 hex digests for `bank`
/// from canonical [`PreUnlockMeasurementInput`] events produced by
/// [`os_abi::tpm_ctl::build_pre_unlock_measurement_events`].
pub fn predict_pre_unlock_pcrs(
    bank: PcrBank,
    input: &PreUnlockMeasurementInput,
) -> Result<BTreeMap<u8, String>, Errno> {
    let events = build_pre_unlock_measurement_events(input);
    let mut by_pcr: BTreeMap<u8, Vec<Vec<u8>>> = BTreeMap::new();
    for pcr in PRE_UNLOCK_PCRS {
        by_pcr.insert(pcr, Vec::new());
    }
    for ev in events {
        let digest = wire::hash_for_bank(bank, &ev.payload);
        by_pcr.entry(ev.pcr).or_default().push(digest);
    }

    let mut out = BTreeMap::new();
    for pcr in PRE_UNLOCK_PCRS {
        let digests = by_pcr.get(&pcr).map(Vec::as_slice).unwrap_or(&[]);
        let slices: Vec<&[u8]> = digests.iter().map(Vec::as_slice).collect();
        let predicted = predict_pcr_extend(bank, None, &slices)?;
        out.insert(pcr, predicted);
    }
    Ok(out)
}

/// Offline structural, nonce, AK-identity, and PCR-digest verification of a [`TpmQuoteResp`].
///
/// Fails closed with [`Errno::EACCES`] on any nonce mismatch, PCR digest mismatch, malformed
/// `TPMS_ATTEST` / `TPMT_SIGNATURE` / `TPMT_PUBLIC`, or signer mismatch.
pub fn verify_quote_attestation(
    resp: &TpmQuoteResp,
    expected_nonce: &[u8],
    expected_pcrs: Option<&BTreeMap<u8, String>>,
) -> Result<AttestQuote, Errno> {
    if expected_nonce.is_empty() {
        return Err(Errno::EINVAL);
    }

    let resp_nonce = STANDARD
        .decode(&resp.nonce_b64)
        .map_err(|_| Errno::EACCES)?;
    if resp_nonce.len() != expected_nonce.len()
        || !bool::from(resp_nonce.as_slice().ct_eq(expected_nonce))
    {
        return Err(Errno::EACCES);
    }

    let quote_bytes = STANDARD
        .decode(&resp.quote_b64)
        .map_err(|_| Errno::EACCES)?;
    let sig_bytes = STANDARD
        .decode(&resp.signature_b64)
        .map_err(|_| Errno::EACCES)?;
    let ak_pub_bytes = STANDARD
        .decode(&resp.ak_pub_b64)
        .map_err(|_| Errno::EACCES)?;

    let attest = AttestQuote::parse(&quote_bytes).map_err(|_| Errno::EACCES)?;
    if attest.extra_data.len() != expected_nonce.len()
        || !bool::from(attest.extra_data.as_slice().ct_eq(expected_nonce))
    {
        return Err(Errno::EACCES);
    }

    let ak_parsed = wire::parse_public_area(&ak_pub_bytes).map_err(|_| Errno::EACCES)?;
    let ak_name = wire::compute_object_name(ak_parsed.name_alg, &ak_pub_bytes)
        .map_err(|_| Errno::EACCES)?;
    let ak_qualified_name = wire::compute_qualified_name(
        ak_parsed.name_alg,
        &wire::TPM_RH_ENDORSEMENT.to_be_bytes(),
        &ak_name,
    )
    .map_err(|_| Errno::EACCES)?;
    if ak_qualified_name.len() != attest.qualified_signer.len()
        || !bool::from(ak_qualified_name.as_slice().ct_eq(&attest.qualified_signer))
    {
        return Err(Errno::EACCES);
    }

    let signature = TpmSignature::parse(&sig_bytes).map_err(|_| Errno::EACCES)?;
    if signature.alg_name() != resp.signature_alg {
        return Err(Errno::EACCES);
    }

    // Recompute composite PCR digest from resp.pcrs according to attest.pcr_select.
    let mut quoted_indices = Vec::new();
    for sel in &attest.pcr_select {
        if sel.hash_alg != resp.bank.tpm_alg_id() {
            return Err(Errno::EACCES);
        }
        quoted_indices.extend(sel.selected_pcrs());
    }
    let resp_indices: Vec<u8> = resp.pcrs.keys().copied().collect();
    if quoted_indices != resp_indices || quoted_indices.is_empty() {
        return Err(Errno::EACCES);
    }

    let mut pcr_bytes: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    for (&idx, hex) in &resp.pcrs {
        if !resp.bank.is_valid_digest_hex(hex) {
            return Err(Errno::EACCES);
        }
        pcr_bytes.insert(idx, wire::decode_hex(hex).map_err(|_| Errno::EACCES)?);
    }
    let computed_pcr_digest =
        wire::compute_pcr_composite_digest(resp.bank, &pcr_bytes).map_err(|_| Errno::EACCES)?;
    if computed_pcr_digest.len() != attest.pcr_digest.len()
        || !bool::from(computed_pcr_digest.as_slice().ct_eq(&attest.pcr_digest))
    {
        return Err(Errno::EACCES);
    }

    if let Some(exp) = expected_pcrs {
        if exp.len() != resp.pcrs.len() {
            return Err(Errno::EACCES);
        }
        for (idx, exp_hex) in exp {
            let actual = resp.pcrs.get(idx).ok_or(Errno::EACCES)?;
            if actual.len() != exp_hex.len()
                || !bool::from(actual.as_bytes().ct_eq(exp_hex.as_bytes()))
            {
                return Err(Errno::EACCES);
            }
        }
    }

    Ok(attest)
}

fn create_srk_primary(
    transport: &mut BoxedTransport,
    srk_name_alg: u16,
) -> Result<wire::CreatePrimaryResp, Errno> {
    let srk_pub = wire::build_srk_ecc_p256_public(srk_name_alg);
    let cmd =
        wire::encode_create_primary(wire::TPM_RH_OWNER, &srk_pub).map_err(|_| Errno::EINVAL)?;
    let raw = transport.transact(&cmd).map_err(map_io_err)?;
    wire::decode_create_primary_response(&raw).map_err(map_wire_err)
}

fn create_ak_primary(
    transport: &mut BoxedTransport,
    bank: PcrBank,
) -> Result<wire::CreatePrimaryResp, Errno> {
    let ak_pub = wire::build_keyedhash_ak_public(bank);
    let cmd = wire::encode_create_primary(wire::TPM_RH_ENDORSEMENT, &ak_pub)
        .map_err(|_| Errno::EINVAL)?;
    let raw = transport.transact(&cmd).map_err(map_io_err)?;
    wire::decode_create_primary_response(&raw).map_err(map_wire_err)
}

fn create_pcrlock_authority_key(
    transport: &mut BoxedTransport,
    srk_name_alg: u16,
    bank: PcrBank,
) -> Result<PcrlockAuthorityKey, Errno> {
    let mut user_auth = Zeroizing::new([0u8; PCRLOCK_AUTHORITY_AUTH_LEN]);
    getrandom::fill(&mut *user_auth).map_err(|_| Errno::EIO)?;

    let auth_pub_template = wire::build_pcrlock_authority_child_public(bank);
    let srk = create_srk_primary(transport, srk_name_alg)?;
    let create_res = (|| -> Result<wire::CreateResp, Errno> {
        let cmd = wire::encode_create_zeroizing(
            srk.object_handle,
            user_auth.as_slice(),
            &[],
            &auth_pub_template,
        )
        .map_err(|_| Errno::EINVAL)?;
        let raw = Zeroizing::new(transport.transact(cmd.as_slice()).map_err(map_io_err)?);
        drop(cmd);
        wire::decode_create_response(raw.as_slice()).map_err(map_wire_err)
    })();
    flush_handle_best_effort(transport, srk.object_handle);
    let created = create_res?;

    let name = wire::compute_object_name(bank.tpm_alg_id(), &created.out_public)
        .map_err(|_| Errno::EIO)?;
    let authorize_policy =
        wire::compute_policy_authorize_digest(bank, &name, wire::PCRLOCK_POLICY_REF)
            .map_err(|_| Errno::EIO)?;

    Ok(PcrlockAuthorityKey {
        bank,
        out_private: created.out_private,
        out_public: created.out_public,
        name,
        authorize_policy,
        user_auth,
        persisted: false,
    })
}

fn load_pcrlock_authority_under_srk(
    transport: &mut BoxedTransport,
    srk_name_alg: u16,
    authority: &PcrlockAuthorityKey,
) -> Result<wire::LoadResp, Errno> {
    let srk = create_srk_primary(transport, srk_name_alg)?;
    let load_res = (|| -> Result<wire::LoadResp, Errno> {
        let load_cmd =
            wire::encode_load(srk.object_handle, &authority.out_private, &authority.out_public)
                .map_err(|_| Errno::EACCES)?;
        let load_raw = transport.transact(&load_cmd).map_err(map_io_err)?;
        let loaded = wire::decode_load_response(&load_raw).map_err(map_unseal_wire_err)?;
        if loaded.name.len() != authority.name.len()
            || !bool::from(loaded.name.as_slice().ct_eq(authority.name.as_slice()))
        {
            flush_handle_best_effort(transport, loaded.object_handle);
            return Err(Errno::EACCES);
        }
        Ok(loaded)
    })();
    flush_handle_best_effort(transport, srk.object_handle);
    load_res
}

fn sign_pcrlock_a_hash(
    transport: &mut BoxedTransport,
    srk_name_alg: u16,
    bank: PcrBank,
    authority: &PcrlockAuthorityKey,
    a_hash: &[u8],
) -> Result<Vec<u8>, Errno> {
    if authority.bank != bank {
        return Err(Errno::EACCES);
    }
    let loaded = load_pcrlock_authority_under_srk(transport, srk_name_alg, authority)?;
    let res = (|| -> Result<Vec<u8>, Errno> {
        let cmd = wire::encode_sign_with_auth(
            loaded.object_handle,
            authority.user_auth.as_slice(),
            a_hash,
        )
        .map_err(|_| Errno::EINVAL)?;
        let raw = transport.transact(cmd.as_slice()).map_err(map_io_err)?;
        drop(cmd);
        let sig = wire::decode_sign_response(&raw).map_err(map_wire_err)?;
        sig.marshal().map_err(|_| Errno::EIO)
    })();
    flush_handle_best_effort(transport, loaded.object_handle);
    res
}

fn verify_pcrlock_approval_ticket(
    transport: &mut BoxedTransport,
    srk_name_alg: u16,
    bank: PcrBank,
    authority: &PcrlockAuthorityKey,
    approved_policy: &[u8],
    sig: &TpmSignature,
) -> Result<wire::VerifiedTicket, Errno> {
    if authority.bank != bank {
        return Err(Errno::EACCES);
    }
    let a_hash =
        wire::compute_policy_authorize_a_hash(bank, approved_policy, wire::PCRLOCK_POLICY_REF)
            .map_err(|_| Errno::EACCES)?;
    let loaded = load_pcrlock_authority_under_srk(transport, srk_name_alg, authority)?;
    let res = (|| -> Result<wire::VerifiedTicket, Errno> {
        let cmd = wire::encode_verify_signature(loaded.object_handle, &a_hash, sig)
            .map_err(|_| Errno::EACCES)?;
        let raw = transport.transact(&cmd).map_err(map_io_err)?;
        wire::decode_verify_signature_response(&raw).map_err(map_unseal_wire_err)
    })();
    flush_handle_best_effort(transport, loaded.object_handle);
    res
}

fn flush_handle_best_effort(transport: &mut BoxedTransport, handle: u32) {
    if let Ok(cmd) = wire::encode_flush_context(handle) {
        let _ = transport.transact(&cmd);
    }
}

fn derive_envelope_key(
    dek: &[u8; SEALED_DEK_LEN],
    nonce: &[u8; SEALED_NONCE_LEN],
) -> Result<Zeroizing<[u8; 32]>, Errno> {
    let hk = Hkdf::<Sha384>::new(Some(nonce.as_slice()), dek.as_slice());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"os-tpm2-envelope-key-v1", &mut *key)
        .map_err(|_| Errno::EIO)?;
    Ok(key)
}

fn build_envelope_aad(
    bank: PcrBank,
    pcrs: &[u8],
    policy_hash_hex: &str,
    pcrlock: bool,
    purpose: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + pcrs.len() + policy_hash_hex.len() + purpose.len());
    aad.extend_from_slice(b"os-tpm2-envelope-aad-v1\0");
    aad.extend_from_slice(bank.as_str().as_bytes());
    aad.push(0);
    aad.push(pcrs.len() as u8);
    aad.extend_from_slice(pcrs);
    aad.push(u8::from(pcrlock));
    aad.extend_from_slice(policy_hash_hex.as_bytes());
    aad.push(0);
    aad.extend_from_slice(purpose.as_bytes());
    aad
}

fn unix_timestamp_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn map_io_err(err: io::Error) -> Errno {
    match err.kind() {
        io::ErrorKind::NotFound => Errno::ENODEV,
        io::ErrorKind::PermissionDenied => Errno::EACCES,
        io::ErrorKind::InvalidInput => Errno::EINVAL,
        io::ErrorKind::TimedOut => Errno::ETIMEDOUT,
        io::ErrorKind::ConnectionRefused => Errno::ECONNREFUSED,
        _ => Errno::EIO,
    }
}

fn map_device_open_err(err: io::Error) -> Errno {
    match err.kind() {
        io::ErrorKind::NotFound => Errno::ENODEV,
        io::ErrorKind::PermissionDenied => Errno::EACCES,
        _ => Errno::EIO,
    }
}

fn map_wire_err(err: WireError) -> Errno {
    match err {
        WireError::TpmError(rc) if wire::is_policy_or_auth_failure(rc) => Errno::EACCES,
        WireError::TpmError(wire::TPM_RC_HASH) => Errno::EOPNOTSUPP,
        WireError::TpmError(_) => Errno::EIO,
        WireError::Truncated
        | WireError::Oversized
        | WireError::InvalidHeader
        | WireError::UnexpectedTag { .. }
        | WireError::MalformedField(_)
        | WireError::TrailingBytes(_) => Errno::EIO,
    }
}

fn map_unseal_wire_err(err: WireError) -> Errno {
    match err {
        WireError::TpmError(rc) if wire::is_policy_or_auth_failure(rc) => Errno::EACCES,
        WireError::TpmError(wire::TPM_RC_SIZE | wire::TPM_RC_HANDLE | wire::TPM_RC_ATTRIBUTES) => {
            Errno::EACCES
        }
        other => map_wire_err(other),
    }
}

#[cfg(test)]
mod tests;
